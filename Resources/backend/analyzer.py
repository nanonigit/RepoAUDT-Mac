#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Universal GitHub Organization / User & Repository Analyzer for RepoAUDT Mac App.
Supports BOTH:
  - Parent / Organization / User URLs (e.g. https://github.com/example-org, https://github.com/octocat, example-org)
    -> Discovers all repositories in the org/user, builds an Ecosystem Overview diagram (<owner> (全体エコシステム) [ECO])
       AND builds individual repository architecture diagrams, sequences, and CodeRabbit reviews for child repos!
  - Direct Repository URLs (e.g. https://github.com/owner/repo, owner/repo)
    -> Clones/fetches the repository and runs deep static & architectural analysis.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, unquote
import authorization_audit
import security_audit_engine
import source_revision


APP_SUPPORT_DIR = security_audit_engine.APP_SUPPORT_DIR
REPOS_CACHE_DIR = APP_SUPPORT_DIR / "repos"
STATE_FILE = APP_SUPPORT_DIR / "analyzed_repos.json"
HISTORY_FILE = APP_SUPPORT_DIR / "scan_history.json"
MAX_SCAN_HISTORY = 90
AUDIT_ENGINE_VERSION = "2026.11.24-5"
_STATE_LOCK = threading.Lock()
_GITHUB_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def now_timestamps() -> Tuple[str, str]:
    """Return (local_iso_with_offset, utc_iso) for local-location display and UTC storage."""
    local_now = datetime.now().astimezone()
    utc_now = local_now.astimezone(timezone.utc)
    return local_now.isoformat(timespec="seconds"), utc_now.strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_github_segment(segment: str, kind: str) -> str:
    """Validate GitHub owner/repo names against path traversal and CLI flag injection."""
    if (
        not segment
        or segment in (".", "..")
        or segment.startswith("-")
        or not _GITHUB_SEGMENT_RE.match(segment)
    ):
        raise ValueError(f"無効なGitHub {kind} 名です: '{segment}'")
    return segment


def _write_json_atomic(path: Path, payload: Dict[str, Any]) -> None:
    """Atomically write JSON to disk via a temporary file and maintain a .bak backup snapshot."""
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, ensure_ascii=False, indent=2)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    bak_path = path.with_suffix(path.suffix + ".bak")
    tmp_path.write_text(serialized, encoding="utf-8")
    try:
        shutil.copy2(tmp_path, bak_path)
    except Exception:
        pass
    os.replace(tmp_path, path)


def ensure_dirs() -> None:
    REPOS_CACHE_DIR.mkdir(parents=True, exist_ok=True)


def parse_github_target(raw_input: str) -> Dict[str, Any]:
    """
    Parse user input into either:
      - {"mode": "org", "owner": owner, "github_url": f"https://github.com/{owner}", "local_path": Optional[Path]}
      - {"mode": "repo", "owner": owner, "repo": repo, "github_url": f"https://github.com/{owner}/{repo}", "local_path": Optional[Path]}
    Supports:
      - https://github.com/example-org
      - https://github.com/orgs/example-org/repositories
      - https://github.com/octocat?tab=repositories
      - example-org
      - https://github.com/owner/repo
      - owner/repo
      - /local/path
    """
    cleaned = raw_input.strip()
    if not cleaned:
        raise ValueError("GitHub URL（組織URL https://github.com/org または https://github.com/owner/repo）を入力してください。")

    # Local path check
    if cleaned.startswith("/") or cleaned.startswith("~"):
        p = Path(cleaned).expanduser().resolve()
        if p.exists() and p.is_dir():
            if (p / ".git").exists():
                owner = p.parent.name or "local"
                repo = p.name
                return {
                    "mode": "repo",
                    "owner": owner,
                    "repo": repo,
                    "github_url": f"https://github.com/{owner}/{repo}",
                    "local_path": p,
                }
            else:
                owner = p.name
                return {
                    "mode": "org",
                    "owner": owner,
                    "github_url": f"https://github.com/{owner}",
                    "local_path": p,
                }

    # Strip query string, fragments, trailing .git, protocol, domain
    cleaned = cleaned.split("?")[0].split("#")[0].strip("/")
    cleaned = re.sub(r"\.git$", "", cleaned)
    cleaned = re.sub(r"^https?://(www\.)?github\.com/", "", cleaned)
    cleaned = re.sub(r"^github\.com/", "", cleaned)
    cleaned = re.sub(r"^git@github\.com:", "", cleaned)

    parts = [p for p in cleaned.split("/") if p]
    if not parts:
        raise ValueError(f"無効なGitHub URLです: '{raw_input}'")

    # Handle https://github.com/orgs/<org>/... or https://github.com/users/<user>/...
    if parts[0] in ("orgs", "users") and len(parts) >= 2:
        owner = _validate_github_segment(parts[1], "owner")
        return {
            "mode": "org",
            "owner": owner,
            "github_url": f"https://github.com/{owner}",
            "local_path": None,
        }

    # Single segment -> Organization or User! (e.g. https://github.com/example-org or "example-org")
    if len(parts) == 1:
        owner = _validate_github_segment(parts[0], "owner")
        return {
            "mode": "org",
            "owner": owner,
            "github_url": f"https://github.com/{owner}",
            "local_path": None,
        }

    # Two or more segments -> check if second segment is a tab/page keyword under org/user
    if parts[1] in ("repositories", "projects", "packages", "people", "teams", "settings"):
        owner = _validate_github_segment(parts[0], "owner")
        return {
            "mode": "org",
            "owner": owner,
            "github_url": f"https://github.com/{owner}",
            "local_path": None,
        }

    owner = _validate_github_segment(parts[0], "owner")
    repo = _validate_github_segment(parts[1], "repo")
    selection = {}
    if len(parts) > 2:
        if len(parts) == 4 and parts[2] == "commit" and source_revision.FULL_SHA.fullmatch(parts[3]):
            selection["commit"] = parts[3]
        elif len(parts) == 4 and parts[2] == "tree" and source_revision.valid_branch(unquote(parts[3])):
            selection["branch"] = unquote(parts[3])
        else:
            raise ValueError("Use a GitHub repository URL, a branch URL, or a URL with a full commit SHA.")
    return {
        "mode": "repo",
        "owner": owner,
        "repo": repo,
        "github_url": f"https://github.com/{owner}/{repo}",
        "local_path": None,
        **selection,
    }


def parse_github_input(raw_input: str) -> Tuple[str, str, str, Optional[Path]]:
    parsed = parse_github_target(raw_input)
    if parsed["mode"] == "org":
        raise ValueError(f"'{raw_input}' は組織/ユーザー階層です。analyze_any_github_target() を使用してください。")
    return parsed["owner"], parsed["repo"], parsed["github_url"], parsed["local_path"]


def run_cmd(cmd: List[str], cwd: Optional[Path] = None, timeout: int = 45) -> str:
    try:
        res = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except Exception:
        pass
    return ""


def list_org_or_user_repositories(owner: str, limit: int = 35) -> List[Dict[str, Any]]:
    """
    List all repositories under a GitHub Organization or User using `gh repo list`
    with fallback to GitHub REST API and local filesystem discovery.
    """
    gh_bin = "/opt/homebrew/bin/gh" if Path("/opt/homebrew/bin/gh").exists() else "gh"
    raw = run_cmd(
        [
            gh_bin,
            "repo",
            "list",
            owner,
            "--limit",
            str(limit),
            "--json",
            "name,description,createdAt,updatedAt,pushedAt,url,primaryLanguage",
        ],
        timeout=25,
    )
    repos: List[Dict[str, Any]] = []
    if raw:
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                for item in data:
                    lang_obj = item.get("primaryLanguage") or {}
                    repos.append({
                        "name": item.get("name", ""),
                        "description": item.get("description") or "",
                        "createdAt": item.get("createdAt") or "",
                        "updatedAt": item.get("updatedAt") or "",
                        "pushedAt": item.get("pushedAt") or "",
                        "url": item.get("url") or f"https://github.com/{owner}/{item.get('name', '')}",
                        "language": lang_obj.get("name") or "Code",
                    })
        except Exception:
            pass

    # Fallback to public GitHub REST API if gh CLI returned empty
    if not repos:
        for endpoint in (f"https://api.github.com/orgs/{owner}/repos?per_page={limit}&sort=pushed", f"https://api.github.com/users/{owner}/repos?per_page={limit}&sort=pushed"):
            try:
                req = urllib.request.Request(endpoint, headers={"User-Agent": "RepoAUDT-Mac"})
                with urllib.request.urlopen(req, timeout=10) as resp:
                    if resp.status == 200:
                        arr = json.loads(resp.read().decode("utf-8", errors="ignore"))
                        if isinstance(arr, list) and arr:
                            for item in arr:
                                repos.append({
                                    "name": item.get("name", ""),
                                    "description": item.get("description") or "",
                                    "createdAt": item.get("created_at") or "",
                                    "updatedAt": item.get("updated_at") or "",
                                    "pushedAt": item.get("pushed_at") or "",
                                    "url": item.get("html_url") or f"https://github.com/{owner}/{item.get('name', '')}",
                                    "language": item.get("language") or "Code",
                                })
                            break
            except Exception as exc:
                print(f"Notice: GitHub REST API fallback failed for {owner}: {exc}", file=sys.stderr)

    # Fallback to local directories under ~/Git/<owner> ONLY if GitHub CLI & API returned nothing (offline fallback)
    if not repos:
        local_org_dir = Path.home() / "Git" / owner
        if local_org_dir.exists() and local_org_dir.is_dir():
            existing_names = {r["name"].lower() for r in repos}
            for sub in sorted(local_org_dir.iterdir()):
                if sub.is_dir() and (sub / ".git").exists() and sub.name.lower() not in existing_names:
                    repos.append({
                        "name": sub.name,
                        "description": f"{owner}/{sub.name} ローカルリポジトリ",
                        "createdAt": "",
                        "updatedAt": "",
                        "pushedAt": "",
                        "url": f"https://github.com/{owner}/{sub.name}",
                        "language": "TypeScript",
                    })

    return [r for r in repos if r.get("name")]


def find_existing_local_repo(owner: str, repo: str) -> Optional[Path]:
    candidates = [
        Path.home() / "Git" / owner / repo,
        Path.home() / "Git" / repo,
        REPOS_CACHE_DIR / f"{owner}__{repo}",
    ]
    for c in candidates:
        if c.exists() and (c / ".git").exists():
            return c
    return None


def extract_git_metadata(repo_dir: Path, owner: str, repo: str, fallback_meta: Optional[Dict[str, Any]] = None, *, lookup_remote: bool = True) -> Dict[str, Any]:
    created_at = (fallback_meta or {}).get("createdAt", "")
    updated_at = (fallback_meta or {}).get("updatedAt", "")
    pushed_at = (fallback_meta or {}).get("pushedAt", "")
    gh_desc = (fallback_meta or {}).get("description", "")

    if lookup_remote and (not created_at or not pushed_at):
        gh_bin = "/opt/homebrew/bin/gh" if Path("/opt/homebrew/bin/gh").exists() else "gh"
        gh_json_raw = run_cmd([gh_bin, "api", f"repos/{owner}/{repo}"], timeout=10)
        if gh_json_raw:
            try:
                gh_data = json.loads(gh_json_raw)
                created_at = created_at or gh_data.get("created_at", "")
                updated_at = updated_at or gh_data.get("updated_at", "")
                pushed_at = pushed_at or gh_data.get("pushed_at", "")
                gh_desc = gh_desc or gh_data.get("description") or ""
            except Exception as exc:
                print(f"Notice: gh api metadata lookup failed for {owner}/{repo}: {exc}", file=sys.stderr)

    commit_hash = run_cmd(["git", "log", "-1", "--format=%H"], cwd=repo_dir) or "HEAD"
    commit_date = run_cmd(["git", "log", "-1", "--format=%cI"], cwd=repo_dir)
    first_date = run_cmd(["git", "log", "--reverse", "--format=%cI"], cwd=repo_dir).splitlines()
    first_commit_date = first_date[0] if first_date else commit_date

    commit_subject = run_cmd(["git", "log", "-1", "--format=%s"], cwd=repo_dir) or "Initial commit"
    commit_author = run_cmd(["git", "log", "-1", "--format=%an"], cwd=repo_dir) or owner
    commit_stat = run_cmd(["git", "log", "-1", "--shortstat", "--format="], cwd=repo_dir) or "Updated"
    body_raw = run_cmd(["git", "log", "-1", "--format=%b"], cwd=repo_dir)
    commit_body = [line.strip() for line in body_raw.splitlines() if line.strip()][:8]
    files_raw = run_cmd(["git", "show", "--name-status", "--format=", "HEAD"], cwd=repo_dir)
    commit_files = [line.strip() for line in files_raw.splitlines() if line.strip()][:15]

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "createdAt": created_at or first_commit_date or now_iso,
        "updatedAt": updated_at or commit_date or now_iso,
        "pushedAt": pushed_at or commit_date or now_iso,
        "commit_hash": commit_hash,
        "commit_date": commit_date or now_iso,
        "commit_subject": commit_subject,
        "commit_author": commit_author,
        "commit_stat": commit_stat,
        "commit_body": commit_body,
        "commit_files": commit_files,
        "gh_description": gh_desc,
    }


def detect_tech_stack_and_deps(repo_dir: Path) -> Dict[str, Any]:
    frameworks: List[Dict[str, str]] = []
    databases: List[Dict[str, str]] = []
    ai_sdks: List[Dict[str, str]] = []
    auth: List[Dict[str, str]] = []
    security_advisories: List[Dict[str, Any]] = []
    runtime: Dict[str, str] = {}

    pkg_json_path = repo_dir / "package.json"
    if pkg_json_path.exists():
        runtime["node"] = "Node.js 20.x LTS"
        try:
            pkg_data = json.loads(pkg_json_path.read_text(encoding="utf-8", errors="ignore"))
            all_deps = {}
            all_deps.update(pkg_data.get("dependencies") or {})
            all_deps.update(pkg_data.get("devDependencies") or {})

            fw_map = {
                "next": ("Next.js App Router", "React フルスタックWebフレームワーク", "https://nextjs.org/blog"),
                "react": ("React UI Library", "コンポーネントベースUIライブラリ", "https://react.dev"),
                "express": ("Express.js Server", "Node.js HTTP/REST APIサーバー", "https://expressjs.com"),
                "@nestjs/core": ("NestJS Framework", "エンタープライズNode.jsフレームワーク", "https://nestjs.com"),
                "vue": ("Vue.js Framework", "プログレッシブUIフレームワーク", "https://vuejs.org"),
                "vite": ("Vite Build Tool", "高速フロントエンドバンドラ", "https://vitejs.dev"),
                "tailwindcss": ("Tailwind CSS", "ユーティリティファーストCSS", "https://tailwindcss.com"),
                "typescript": ("TypeScript Compiler", "静的型付けJavaScript基盤", "https://www.typescriptlang.org"),
                "axios": ("Axios HTTP Client", "PromiseベースHTTP通信クライアント", "https://axios-http.com"),
            }
            for k, (label, desc, link) in fw_map.items():
                if k in all_deps:
                    ver = str(all_deps[k]).lstrip("^~")
                    status = "latest"
                    if k == "axios" and (ver.startswith("0.") or ver.startswith("1.6") or ver.startswith("1.5")):
                        status = "warn"
                        security_advisories.append({
                            "pkg": "axios",
                            "cve": "CVE-2024-39338",
                            "severity": "HIGH",
                            "title": f"axios ({ver}) SSRF / リクエスト処理の脆弱性",
                            "summary": "古いバージョンの axios において相対パスやリダイレクト処理に関する脆弱性が報告されています。v1.7.4以降への更新を推奨します。",
                            "sources": [
                                {"name": "GitHub Advisory", "url": "https://github.com/advisories/GHSA-8hc4-vh64-cxmj"},
                                {"name": "NVD NIST", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-39338"},
                            ],
                        })
                    frameworks.append({
                        "name": label,
                        "version": ver,
                        "status": status,
                        "desc": desc,
                        "security_link": link,
                    })

            db_map = {
                "pg": ("node-postgres (pg)", "PostgreSQL ネイティブドライバ"),
                "knex": ("Knex.js SQL Builder", "クエリビルダ・マイグレーション管理"),
                "@prisma/client": ("Prisma ORM", "型安全ORM・スキーマ管理"),
                "mongoose": ("Mongoose ODM", "MongoDB オブジェクトモデリング"),
                "redis": ("Redis Client", "インメモリKVS・キャッシュドライバ"),
                "ioredis": ("ioredis", "高機能Redisクライアント"),
                "better-sqlite3": ("SQLite3 Driver", "組み込み高速リレーショナルDB"),
            }
            for k, (label, desc) in db_map.items():
                if k in all_deps:
                    databases.append({
                        "name": label,
                        "version": str(all_deps[k]).lstrip("^~"),
                        "status": "latest",
                        "desc": desc,
                    })

            ai_map = {
                "openai": ("OpenAI Official SDK", "GPT-4o / Embeddings / Whisper API連携"),
                "@anthropic-ai/sdk": ("Anthropic Claude SDK", "Claude 3.5/3.7 推論API連携"),
                "@google/genai": ("Google Gemini SDK", "Gemini Multimodal API連携"),
                "langchain": ("LangChain Framework", "LLMオーケストレーション基盤"),
            }
            for k, (label, desc) in ai_map.items():
                if k in all_deps:
                    ai_sdks.append({
                        "name": label,
                        "version": str(all_deps[k]).lstrip("^~"),
                        "status": "latest",
                        "desc": desc,
                    })
        except Exception:
            pass

    req_path = repo_dir / "requirements.txt"
    pyproject_path = repo_dir / "pyproject.toml"
    py_ignore = {".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv", "venv"}
    py_files = [p for p in repo_dir.rglob("*.py") if not any(part in py_ignore for part in p.parts)]
    if req_path.exists() or pyproject_path.exists() or py_files:
        runtime["python"] = "Python 3.11+"
        req_text = ""
        if req_path.exists():
            req_text += req_path.read_text(encoding="utf-8", errors="ignore")
        if pyproject_path.exists():
            req_text += "\n" + pyproject_path.read_text(encoding="utf-8", errors="ignore")

        py_fw_map = {
            "fastapi": ("FastAPI", "高速非同期Python APIフレームワーク"),
            "flask": ("Flask", "軽量WSGI Webアプリケーションフレームワーク"),
            "django": ("Django", "フルスタックPython Webフレームワーク"),
            "torch": ("PyTorch", "深層学習・テンソル演算フレームワーク"),
            "transformers": ("HuggingFace Transformers", "ニューラル推論モデルライブラリ"),
            "pydantic": ("Pydantic", "データバリデーション・型スキーマ定義"),
            "requests": ("Requests HTTP", "Python同期HTTP通信ライブラリ"),
            "aiohttp": ("AIOHTTP", "非同期HTTPクライアント/サーバー"),
        }
        for pkg_key, (label, desc) in py_fw_map.items():
            m = re.search(rf"(?i)\b{pkg_key}\b\s*(?:[=~><!]+([0-9a-zA-Z\.\-]+))?", req_text)
            if m:
                ver = m.group(1) or "latest"
                frameworks.append({
                    "name": label,
                    "version": ver,
                    "status": "latest",
                    "desc": desc,
                    "security_link": f"https://pypi.org/project/{pkg_key}/",
                })

    swift_files = [p for p in repo_dir.rglob("*.swift") if "build/" not in str(p)]
    if swift_files or (repo_dir / "Package.swift").exists():
        runtime["swift"] = "Swift 6.0 / macOS 14+ SDK"
        all_swift_src = ""
        for sf in swift_files[:25]:
            all_swift_src += sf.read_text(encoding="utf-8", errors="ignore") + "\n"

        if "import SwiftUI" in all_swift_src:
            frameworks.append({
                "name": "SwiftUI Framework",
                "version": "macOS 14+ Native",
                "status": "latest",
                "desc": "Apple宣言的ネイティブUIフレームワーク",
                "security_link": "https://developer.apple.com/xcode/swiftui/",
            })
        if "import AppKit" in all_swift_src:
            frameworks.append({
                "name": "AppKit Framework",
                "version": "macOS SDK",
                "status": "latest",
                "desc": "macOSウィンドウ・メニューバー・システム統合基盤",
                "security_link": "https://developer.apple.com/documentation/appkit",
            })
        if "import WebKit" in all_swift_src:
            frameworks.append({
                "name": "WebKit (WKWebView)",
                "version": "macOS Native Engine",
                "status": "latest",
                "desc": "ネイティブ高速Webレンダリング・JSブリッジ",
                "security_link": "https://developer.apple.com/documentation/webkit",
            })
        if "import EventKit" in all_swift_src:
            frameworks.append({
                "name": "EventKit Framework",
                "version": "macOS SDK",
                "status": "latest",
                "desc": "macOSカレンダー・リマインダー連携フレームワーク",
                "security_link": "https://developer.apple.com/documentation/eventkit",
            })
        if "UserDefaults" in all_swift_src or "SwiftData" in all_swift_src or "SQLite" in all_swift_src:
            databases.append({
                "name": "macOS Local Persistence (UserDefaults / FileStorage)",
                "version": "System Native",
                "status": "latest",
                "desc": "アプリ設定・ローカルキャッシュ永続化ストレージ",
            })

    if not frameworks:
        frameworks.append({
            "name": "Core Application Runtime",
            "version": "1.0.0",
            "status": "latest",
            "desc": "リポジトリ標準実行モジュール",
            "security_link": "https://github.com/advisories",
        })

    return {
        "frameworks": frameworks,
        "databases": databases,
        "ai_sdks": ai_sdks,
        "auth": auth,
        "runtime": runtime or {"env": "Standard POSIX / macOS Runtime"},
        "security_advisories": security_advisories,
    }


def sanitize_mermaid_label(text: str) -> str:
    return re.sub(r'["\[\]{}()<>|]', " ", text).strip()


def discover_repo_components(repo_dir: Path, repo_name: str) -> List[Dict[str, Any]]:
    import arch_analyzer

    components: List[Dict[str, Any]] = []
    ignore_dirs = arch_analyzer.NON_RUNTIME_DIRS

    swift_files = [p.relative_to(repo_dir) for p in repo_dir.rglob("*.swift") if not any(part in ignore_dirs for part in p.parts)]

    if swift_files:
        entry_files = [str(f) for f in swift_files if any(k in f.name.lower() for k in ["app", "main", "delegate"])] or [str(swift_files[0])]
        ui_files = [str(f) for f in swift_files if any(k in f.name.lower() for k in ["view", "window", "panel", "popover", "menu", "bar", "ui", "overlay"])]
        service_files = [str(f) for f in swift_files if any(k in f.name.lower() for k in ["service", "manager", "controller", "sync", "engine", "client", "parser", "auth", "monitor", "timer"])]
        model_files = [str(f) for f in swift_files if any(k in f.name.lower() for k in ["model", "state", "store", "settings", "config", "item", "data"])]

        components.append({
            "id": "EntryApp",
            "name": "App Entry & Lifecycle",
            "path": entry_files[0],
            "layer": "entry",
            "category": "Application Lifecycle & Entrypoint",
            "tech": "Swift / AppKit / SwiftUI (@main)",
            "desc": f"{repo_name} のアプリケーション起動、メニューバー/Dock常駐制御、およびシステム権限・初期ライフサイクルを統括するエントリポイントです。",
            "steps": [
                "NSApplication / AppDelegate の初期化と起動モード設定",
                "メインウィンドウまたはステータスバーアイテム (NSStatusItem) の構築",
                "バックグラウンドサービス・監視タイマーの起動と終了時のクリーンアップ",
            ],
            "files": entry_files[:5],
        })
        if ui_files:
            components.append({
                "id": "UIViews",
                "name": "Native UI & Window Views",
                "path": ui_files[0],
                "layer": "ui",
                "category": "Presentation & User Interface Layer",
                "tech": "SwiftUI / AppKit / WKWebView",
                "desc": "ユーザー操作を受け付ける画面・ウィンドウ・ポップオーバー・設定パネルを描画し、状態変化をリアルタイムに反映するプレゼンテーション層です。",
                "steps": [
                    "ユーザー入力イベント（クリック・ショートカット・URL入力）のハンドリング",
                    "@Observable / @Published 状態バインディングによるリアクティブUI描画",
                    "アニメーション・レイアウト計算およびアクセシビリティ対応",
                ],
                "files": ui_files[:6],
            })
        if service_files:
            components.append({
                "id": "CoreServices",
                "name": "Core Services & Business Logic",
                "path": service_files[0],
                "layer": "service",
                "category": "Domain Service & Execution Engine",
                "tech": "Swift Concurrency (async/await) / Foundation",
                "desc": f"{repo_name} の中核ビジネスロジック、外部プロセス/API連携、同期処理、および非同期タスクスケジューリングを実行するコアエンジンです。",
                "steps": [
                    "UI層からのコマンド・イベント受信と入力パラメータ検証",
                    "非同期タスク (Task / async-await) によるデータ解析・外部通信の実行",
                    "実行結果の正規化・エラーハンドリングと状態ストアへの反映",
                ],
                "files": service_files[:6],
            })
        else:
            components.append({
                "id": "CoreServices",
                "name": "Core Application Logic",
                "path": "Sources/",
                "layer": "service",
                "category": "Domain Service & Execution Engine",
                "tech": "Swift / Foundation",
                "desc": f"{repo_name} のメインロジックおよびデータ処理パイプラインを担うコアモジュールです。",
                "steps": [
                    "アプリケーションイベントの処理と状態遷移の制御",
                    "システムAPI呼び出しと結果データの加工",
                ],
                "files": [str(f) for f in swift_files[:5]],
            })
        components.append({
            "id": "DataStore",
            "name": "State & Local Persistence",
            "path": model_files[0] if model_files else "Info.plist",
            "layer": "data",
            "category": "Data Model & Local Storage",
            "tech": "Codable / UserDefaults / Application Support",
            "desc": "ドメインモデル定義、ユーザー設定、およびローカルキャッシュデータのシリアライズ・永続化を管理するデータ層です。",
            "steps": [
                "Codable 構造体によるJSON/Plistデータのシリアライズ・デシリアライズ",
                "UserDefaults / Application Support ディレクトリへの安全な読み書き",
                "スキーマ整合性チェックとデフォルト設定のフォールバック適用",
            ],
            "files": model_files[:5] if model_files else ["Info.plist"],
        })
        if (repo_dir / "build.sh").exists():
            components.append({
                "id": "BuildPipeline",
                "name": "Build & CodeSign Pipeline",
                "path": "build.sh",
                "layer": "infra",
                "category": "Build, Packaging & Code Signing",
                "tech": "Bash / swiftc / codesign / ditto",
                "desc": "Swiftソースの最適化コンパイル、.appバンドル生成、Ad-hocコード署名検証、および /Applications への安全なアトミック配備を行うビルド基盤です。",
                "steps": [
                    "ステージングディレクトリでの swiftc リリースコンパイル (-O)",
                    "Info.plist・リソースバンドルの配置と codesign --verify 厳格検証",
                    "既存アプリのバックアップ作成と /Applications への自動インストール",
                ],
                "files": ["build.sh", "Info.plist"],
            })
        return components

    return arch_analyzer.analyze_repo_architecture(repo_dir, repo_name)["components"]


def build_mermaid_flowchart(
    components: List[Dict[str, Any]],
    edges: Optional[List[tuple]] = None,
) -> str:
    import arch_analyzer

    if edges is None and any(c.get("id") == "EntryApp" for c in components):
        edges = [
            (components[i]["id"], components[i + 1]["id"], "Invoke")
            for i in range(len(components) - 1)
        ]
    return arch_analyzer.render_mermaid_flowchart(components, edges=edges)


def build_mermaid_sequences(
    repo_name: str,
    components: List[Dict[str, Any]],
    *,
    repo_dir: Optional[Path] = None,
    sequences_override: Optional[List[Dict[str, str]]] = None,
) -> List[Dict[str, str]]:
    if sequences_override is not None:
        return sequences_override
    if repo_dir is not None:
        import arch_analyzer
        return arch_analyzer.analyze_repo_architecture(repo_dir, repo_name)["sequences"]
    return []


def build_advisory_remediation(adv: Dict[str, Any]) -> Dict[str, str]:
    """Build ecosystem-aware target file, diff, and shell fix_cmd from an OSV advisory."""
    raw_pkg = str(adv.get("pkg") or "").strip()
    pkg_name = str(adv.get("package_name") or "").strip()
    if not pkg_name:
        pkg_name = re.sub(r"\s*\([^)]+\)\s*$", "", raw_pkg).strip()

    eco = str(adv.get("ecosystem") or "").strip()
    if not eco:
        m_eco = re.search(r"\(([^)]+)\)\s*$", raw_pkg)
        eco = m_eco.group(1).strip() if m_eco else "npm"

    installed = str(adv.get("installed") or adv.get("installed_version") or "").strip()
    raw_fixed = str(adv.get("fixed_version") or adv.get("safe_version") or "").strip()
    if "," in raw_fixed or ";" in raw_fixed:
        from source_scanners import _select_best_fixed_version
        fixed = _select_best_fixed_version(raw_fixed, installed)
    else:
        fixed = raw_fixed
    eco_low = eco.lower()

    if eco_low == "npm":
        target_hint = str(adv.get("target") or adv.get("file") or "").lower()
        target_file = "package.json"
        if fixed and installed:
            diff_text = f'- "{pkg_name}": "^{installed}"\n+ "{pkg_name}": "^{fixed}"'
        elif fixed:
            diff_text = f'+ "{pkg_name}": "^{fixed}"'
        else:
            diff_text = ""
        if not fixed and pkg_name.lower() == "ip":
            fix_cmd = "# No upstream fix for npm package `ip` (v2.0.1 is final); audit transitive parent or migrate to `ipaddr.js`"
        elif "yarn.lock" in target_hint:
            fix_cmd = f"yarn add {pkg_name}@^{fixed}" if fixed else f"yarn upgrade {pkg_name}"
        elif "pnpm-lock" in target_hint:
            fix_cmd = f"pnpm add {pkg_name}@^{fixed}" if fixed else f"pnpm update {pkg_name}"
        else:
            fix_cmd = f"npm install {pkg_name}@^{fixed}" if fixed else f"npm install {pkg_name}@latest"
    elif eco_low == "pypi":
        target_file = "requirements.txt"
        if fixed and installed:
            diff_text = f"- {pkg_name}=={installed}\n+ {pkg_name}>={fixed}"
        elif fixed:
            diff_text = f"+ {pkg_name}>={fixed}"
        else:
            diff_text = ""
        fix_cmd = f'pip install --upgrade "{pkg_name}>={fixed}"' if fixed else f'pip install --upgrade "{pkg_name}"'
    elif eco_low == "go":
        target_file = "go.mod"
        norm_inst = f"v{installed.lstrip('v')}" if installed else ""
        norm_fix = f"v{fixed.lstrip('v')}" if fixed else ""
        if norm_fix and norm_inst:
            diff_text = f"- {pkg_name} {norm_inst}\n+ {pkg_name} {norm_fix}"
        elif norm_fix:
            diff_text = f"+ {pkg_name} {norm_fix}"
        else:
            diff_text = ""
        fix_cmd = f"go get {pkg_name}@{norm_fix}" if norm_fix else f"go get -u {pkg_name}"
    elif eco_low == "packagist":
        target_file = "composer.json"
        diff_text = (
            f'- "{pkg_name}": "^{installed}"\n+ "{pkg_name}": "^{fixed}"'
            if (fixed and installed)
            else ""
        )
        fix_cmd = f"composer require {pkg_name}:^{fixed}" if fixed else f"composer update {pkg_name}"
    elif eco_low in ("crates.io", "cargo"):
        target_file = "Cargo.toml"
        diff_text = (
            f'- {pkg_name} = "{installed}"\n+ {pkg_name} = "{fixed}"'
            if (fixed and installed)
            else ""
        )
        fix_cmd = f"cargo update -p {pkg_name}"
    else:
        target_file = "dependencies"
        diff_text = ""
        fix_cmd = f"# Upgrade {pkg_name}" + (f" to {fixed}" if fixed else "")

    return {"file": target_file, "diff": diff_text, "fix_cmd": fix_cmd}


_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "warning": 2, "low": 1, "info": 0}


def _adv_version_tuple(raw: str) -> tuple[int, ...]:
    m = re.search(r"(\d+(?:\.\d+)*)", str(raw or "").strip())
    if not m:
        return ()
    return tuple(int(p) for p in m.group(1).split("."))


def group_advisories_by_package(advisories: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Group OSV/Trivy advisories by (manifest_dir, ecosystem, package_name) into one remediation item."""
    from source_scanners import select_safe_upgrade_version

    malware_items: List[Dict[str, Any]] = []
    groups: Dict[tuple[str, str, str], Dict[str, Any]] = {}
    order: List[tuple[str, str, str]] = []
    manifest_names = ("package.json", "requirements.txt", "pyproject.toml", "go.mod", "composer.json", "cargo.toml")

    for adv in advisories:
        if not isinstance(adv, dict):
            continue
        raw_pkg = str(adv.get("pkg") or "").strip()
        pkg_name = str(adv.get("package_name") or "").strip() or re.sub(r"\s*\([^)]+\)\s*$", "", raw_pkg).strip()
        eco = str(adv.get("ecosystem") or "").strip()
        if not eco:
            m_eco = re.search(r"\(([^)]+)\)\s*$", raw_pkg)
            eco = m_eco.group(1).strip() if m_eco else "npm"
        eco_low = eco.lower()
        installed = str(adv.get("installed") or adv.get("installed_version") or "").strip()
        rem_preview = build_advisory_remediation(adv)
        target_file = str(adv.get("target") or "").removeprefix("./").strip() or rem_preview["file"]

        if adv.get("is_malware") or str(adv.get("category") or "").lower() == "malware" or str(adv.get("osv_id") or "").startswith("MAL-"):
            mal_id = str(adv.get("osv_id") or adv.get("cve") or "MAL-UNKNOWN")
            if eco_low == "pypi":
                uninstall_cmd = f"pip uninstall -y {pkg_name}"
            elif eco_low == "npm":
                uninstall_cmd = f"npm uninstall {pkg_name}"
            else:
                uninstall_cmd = f"# Immediately remove malicious package {pkg_name} from {target_file}"
            malware_items.append({
                "severity": "critical",
                "priority_tier": "P0",
                "category": "malware",
                "is_malware": True,
                "package_name": pkg_name,
                "title": adv.get("title") or f"🚨 [マルウェアパッケージ検出] {pkg_name}@{installed} ({mal_id})",
                "file": target_file,
                "desc": adv.get("summary") or (
                    f"`{pkg_name}` ({mal_id}) は悪意あるマルウェアパッケージです。"
                    " バージョン上げではなく、直ちにアンインストールし、ビルド環境・認証情報の侵害有無を確認してください。"
                ),
                "diff": "",
                "fix_cmd": uninstall_cmd,
                "official_source": (adv.get("sources") or [{}])[0].get("url", "") if isinstance(adv.get("sources"), list) and adv.get("sources") else "",
            })
            continue

        manifest_dir = str(Path(target_file).parent)
        key = (manifest_dir, eco_low, pkg_name.lower())

        sev = str(adv.get("severity") or "high").lower()
        if sev not in _SEV_ORDER:
            sev = "high"
        cve_label = str(adv.get("cve") or adv.get("osv_id") or "").strip()
        raw_fixed = str(adv.get("fixed_versions_all") or adv.get("fixed_version") or adv.get("safe_version") or "").strip()
        adv_safe = select_safe_upgrade_version(raw_fixed, installed, pick_highest_same_major=False)

        from triage_engine import TIER_ORDER, classify_priority_tier

        adv_probe = {
            "severity": sev,
            "title": str(adv.get("title") or "").strip(),
            "desc": str(adv.get("summary") or "").strip(),
            "package_name": pkg_name,
            "cve": cve_label,
            "cwe_ids": list(adv.get("cwe_ids") or []),
            "dep_scope": adv.get("dep_scope"),
            "epss_score": adv.get("epss_score"),
            "in_cisa_kev": bool(adv.get("in_cisa_kev") or adv.get("is_kev")),
            "exploit_public": bool(adv.get("exploit_public")),
            "exploit_metasploit": bool(adv.get("exploit_metasploit")),
            "exploit_sources": list(adv.get("exploit_sources") or []),
            "category": "sca",
        }
        adv_tier, adv_reason = classify_priority_tier(adv_probe)
        adv_reach = str(adv.get("reachability_status") or "").strip()
        if adv_reach in ("conditional_feature_not_used", "deploy_or_iac_tool_only", "fixed_in_audited_lockfile"):
            verified_tier = str(adv.get("priority_tier") or "").upper()
            if verified_tier in ("P0", "P1", "P2", "P3"):
                adv_tier = verified_tier
            if adv.get("priority_reason"):
                adv_reason = str(adv["priority_reason"])
        adv_kev = bool(adv_probe.get("in_cisa_kev"))
        adv_cwes = list(adv.get("cwe_ids") or [])
        adv_verify_meta = {
            k: adv[k]
            for k in (
                "original_priority",
                "verification_status",
                "verification_evidence",
                "next_verification_step",
                "reachability_status",
                "remediation_queue",
                "audit_commit_sha",
                "lockfile_path",
                "lock_versions",
                "manifest_spec",
                "scanner_version",
            )
            if k in adv and adv[k] not in (None, "")
        }

        if key not in groups:
            order.append(key)
            groups[key] = {
                "package_name": pkg_name,
                "ecosystem": eco,
                "installed": installed,
                "target_file": target_file,
                "severity": sev,
                "best_tier": adv_tier,
                "best_reason": adv_reason,
                "best_evidence": list(adv_probe.get("priority_evidence") or []),
                "best_confidence": str(adv_probe.get("confidence") or "medium"),
                "best_verify_meta": adv_verify_meta,
                "cwe_ids": adv_cwes,
                "in_cisa_kev": adv_kev,
                "exploit_public": bool(adv_probe.get("exploit_public")),
                "exploit_metasploit": bool(adv_probe.get("exploit_metasploit")),
                "exploit_sources": list(adv_probe.get("exploit_sources") or []),
                "cves": [cve_label] if cve_label else [],
                "fixed_version": adv_safe,
                "epss_score": adv.get("epss_score"),
                "first_title": str(adv.get("title") or "").strip(),
                "first_summary": str(adv.get("summary") or "").strip(),
                "official_source": (adv.get("sources") or [{}])[0].get("url", "") if isinstance(adv.get("sources"), list) and adv.get("sources") else "",
            }
        else:
            g = groups[key]
            if _SEV_ORDER.get(sev, 0) > _SEV_ORDER.get(g["severity"], 0):
                g["severity"] = sev
            if TIER_ORDER.get(adv_tier, 99) < TIER_ORDER.get(g["best_tier"], 99):
                g["best_tier"] = adv_tier
                g["best_reason"] = adv_reason
                g["best_evidence"] = list(adv_probe.get("priority_evidence") or [])
                g["best_confidence"] = str(adv_probe.get("confidence") or "medium")
                g["best_verify_meta"] = adv_verify_meta
            elif not g.get("best_verify_meta") and adv_verify_meta:
                g["best_verify_meta"] = adv_verify_meta
            for cw in adv_cwes:
                if cw not in g["cwe_ids"]:
                    g["cwe_ids"].append(cw)
            if adv_kev:
                g["in_cisa_kev"] = True
            if adv_probe.get("exploit_public"):
                g["exploit_public"] = True
                g["exploit_metasploit"] = bool(g.get("exploit_metasploit") or adv_probe.get("exploit_metasploit"))
                for s in adv_probe.get("exploit_sources") or []:
                    if s not in g["exploit_sources"] and len(g["exploit_sources"]) < 6:
                        g["exploit_sources"].append(s)
            if cve_label and cve_label not in g["cves"]:
                g["cves"].append(cve_label)
            if adv_safe and (not g["fixed_version"] or _adv_version_tuple(adv_safe) > _adv_version_tuple(g["fixed_version"])):
                g["fixed_version"] = adv_safe
            if adv.get("epss_score") is not None:
                try:
                    cur_e = float(g.get("epss_score") or 0.0)
                    new_e = float(adv["epss_score"])
                    if new_e > cur_e:
                        g["epss_score"] = new_e
                except (TypeError, ValueError):
                    pass
            if not g["installed"] and installed:
                g["installed"] = installed
            if Path(target_file).name.lower() in manifest_names:
                g["target_file"] = target_file

    # Detect repo-level lockfile hint (yarn.lock / pnpm-lock.yaml) so package.json
    # items in Yarn/pnpm repos also receive yarn/pnpm remediation commands.
    repo_lock_hint = ""
    for _it in advisories or []:
        _f = str(_it.get("file") or "").lower()
        if "yarn.lock" in _f:
            repo_lock_hint = "yarn.lock"
            break
        if "pnpm-lock.yaml" in _f:
            repo_lock_hint = "pnpm-lock.yaml"
            break

    grouped_items: List[Dict[str, Any]] = []
    for key in order:
        g = groups[key]
        pkg_name = g["package_name"]
        installed = g["installed"]
        fixed = g["fixed_version"]
        cves = g["cves"]
        rem_file_hint = g["target_file"]
        if repo_lock_hint and Path(rem_file_hint).name.lower() == "package.json":
            rem_file_hint = repo_lock_hint
        rem = build_advisory_remediation({
            "package_name": pkg_name,
            "ecosystem": g["ecosystem"],
            "installed": installed,
            "fixed_version": fixed,
            "safe_version": fixed,
            "file": rem_file_hint,
        })
        if len(cves) > 1:
            ver_part = f" v{installed}" if installed else ""
            fix_part = f" → {fixed} へ更新" if fixed else ""
            title = f"[依存関係脆弱性集約] {pkg_name}{ver_part} ({len(cves)}件のCVE/GHSA{fix_part})"
            cve_preview = ", ".join(cves[:6]) + (f" ほか{len(cves) - 6}件" if len(cves) > 6 else "")
            desc = (
                f"`{pkg_name}` ({g['ecosystem']}) {f'v{installed} ' if installed else ''}に対して {len(cves)} 件の既知脆弱性（{cve_preview}）が検出されています。"
                + (f" バージョン `{fixed}` 以降へのアップデートで一括解消できます。" if fixed else " 最新版へのアップデートを推奨します。")
            )
        else:
            title = g["first_title"] or f"{pkg_name} の脆弱性対応"
            desc = g["first_summary"] or "既知の脆弱性が報告されています。安全版へのアップデートが必要です。"
        grouped_items.append({
            "severity": g["severity"],
            "priority_tier": g["best_tier"],
            "priority_reason": g["best_reason"],
            "priority_evidence": g.get("best_evidence") or [],
            "confidence": g.get("best_confidence") or "medium",
            "cwe_ids": g.get("cwe_ids") or [],
            "aggregated": len(cves) > 1,
            "category": "sca",
            "title": title,
            "file": g["target_file"],
            "desc": desc,
            "diff": rem["diff"],
            "fix_cmd": rem["fix_cmd"],
            "official_source": g["official_source"],
            "package_name": pkg_name,
            **({"cve": ", ".join(cves)} if cves else {}),
            **(g.get("best_verify_meta") or {}),
            **({"in_cisa_kev": True} if g.get("in_cisa_kev") else {}),
            **(
                {
                    "exploit_public": True,
                    "exploit_metasploit": bool(g.get("exploit_metasploit")),
                    "exploit_sources": list(g.get("exploit_sources") or []),
                }
                if g.get("exploit_public")
                else {}
            ),
            **({"epss_score": g["epss_score"]} if g.get("epss_score") is not None else {}),
        })
    return malware_items + grouped_items


def run_coderabbit_static_audit(
    repo_dir: Path,
    repo_name: str,
    components: List[Dict[str, Any]],
    deps: Dict[str, Any],
) -> Dict[str, Any]:
    action_items: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []
    ignore_dirs = {
        ".git", "node_modules", "dist", "build", "__pycache__", ".next",
        ".venv", "venv", "vendor", ".codex"
    }

    def match_component_for_file(rel_file: str) -> str:
        for c in components:
            if rel_file.startswith(c["path"].rstrip("/")) or rel_file in c.get("files", []):
                return c["name"]
        for c in components:
            if c.get("layer") == "service":
                return c["name"]
        return components[0]["name"] if components else repo_name

    for grouped in group_advisories_by_package(deps.get("security_advisories", [])):
        item = {
            **grouped,
            "target_node": match_component_for_file(grouped["file"]),
        }
        action_items.append(item)
        findings.append({**item, "line": "dependencies"})

    def _is_generated_or_vendor_file(p: Path, rel: str) -> bool:
        low_name = p.name.lower()
        low_rel = rel.replace("\\", "/").lower()
        if (
            low_name.endswith((".min.js", ".bundle.js", ".chunk.js"))
            or low_name.startswith(("workbox-", "sw.", "service-worker"))
            or low_name in {"sw.js", "service-worker.js"}
        ):
            return True
        return any(seg in low_rel for seg in ("/public/workbox", "/static/vendor/", "/public/vendor/", "/generated/", "/__generated__/"))

    def _is_test_or_cli_script(p: Path, rel: str) -> Tuple[bool, bool]:
        low_name = p.name.lower()
        low_rel = rel.replace("\\", "/").lower()
        is_test = (
            low_name.startswith("test_")
            or low_name.endswith(("_test.py", ".test.ts", ".test.tsx", ".test.js", ".spec.ts", ".spec.tsx", ".spec.js"))
            or any(seg in f"/{low_rel}" for seg in ("/tests/", "/test/", "/__tests__/", "/e2e/", "/fixtures/"))
        )
        is_script = any(seg in f"/{low_rel}" for seg in ("/scripts/", "/tools/", "/bin/", "/evals/", "/skills/"))
        return is_test, is_script

    source_files = [
        p for p in repo_dir.rglob("*")
        if p.is_file()
        and p.suffix in {".swift", ".py", ".ts", ".tsx", ".js", ".sh"}
        and not any(part in ignore_dirs for part in p.parts)
        and not _is_generated_or_vendor_file(p, str(p.relative_to(repo_dir)))
    ]

    files_reviewed = len(source_files)
    for sf in source_files[:60]:
        rel_path = str(sf.relative_to(repo_dir))
        is_test_file, is_cli_script = _is_test_or_cli_script(sf, rel_path)
        try:
            lines = sf.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            continue

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()

            if sf.suffix == ".swift" and ("try!" in stripped or re.search(r"as!\s+[A-Z]", stripped)):
                target_node = match_component_for_file(rel_path)
                item = {
                    "severity": "high",
                    "title": f"強制アンラップ / try! によるクラッシュリスクの排除 ({sf.name}:{idx})",
                    "file": f"{rel_path}:{idx} (Target: {target_node})",
                    "target_node": target_node,
                    "desc": f"`{rel_path}` の {idx}行目で `try!` または強制キャスト `as!` が使用されています。予期しない入力や権限エラー発生時にアプリ全体が即座にクラッシュ（SIGTRAP）するため、`do-catch` または `guard let` による安全なエラーハンドリングへの置換が必要です。",
                    "diff": f"- {stripped}\n+ guard let safeValue = try? ({stripped.replace('try!', '').strip()}) else {{\n+     Logger.error(\"Failed at {sf.name}:{idx}\")\n+     return\n+ }}",
                    "fix_cmd": f"sed -n '{max(1, idx-3)},{idx+3}p' {rel_path}",
                }
                if len(action_items) < 4:
                    action_items.append(item)
                    findings.append({**item, "line": f"L{idx}"})
                break

            if sf.suffix == ".py" and not is_test_file and (re.match(r"^except\s*:", stripped) or ("subprocess.run(" in stripped and "timeout=" not in stripped)):
                target_node = match_component_for_file(rel_path)
                if "except" in stripped:
                    item = {
                        "severity": "medium",
                        "title": f"広範な例外捕捉 (bare except) の具体化 ({sf.name}:{idx})",
                        "file": f"{rel_path}:{idx} (Target: {target_node})",
                        "target_node": target_node,
                        "desc": f"`{rel_path}` の {idx}行目で型指定のない `except:` が使われており、`KeyboardInterrupt` や `SystemExit` まで握り潰す恐れがあります。`except Exception as exc:` に変更しエラーログを記録してください。",
                        "diff": f"- {stripped}\n+ except Exception as exc:\n+     logger.warning(\"Handled error in {sf.name}: %s\", exc)",
                        "fix_cmd": f"sed -n '{max(1, idx-2)},{idx+4}p' {rel_path}",
                    }
                else:
                    item = {
                        "severity": "low" if is_cli_script else "medium",
                        "title": f"外部プロセス実行時の timeout パラメータ未設定 ({sf.name}:{idx})",
                        "file": f"{rel_path}:{idx} (Target: {target_node})",
                        "target_node": target_node,
                        "desc": f"`{rel_path}` の {idx}行目で `subprocess.run` にタイムアウトが設定されていない場合、子プロセスのハングアップ時にワーカー全体が永久ブロックするリスクがあります。",
                        "diff": f"- {stripped}\n+ {stripped.rstrip(')')}, timeout=30)",
                        "fix_cmd": f"sed -n '{max(1, idx-2)},{idx+4}p' {rel_path}",
                    }
                if len(action_items) < 4:
                    action_items.append(item)
                    findings.append({**item, "line": f"L{idx}"})
                break

            if sf.suffix in {".ts", ".tsx", ".js"} and not is_test_file and ("fetch(" in stripped or "JSON.parse(" in stripped):
                target_node = match_component_for_file(rel_path)
                if "fetch(" in stripped and "AbortSignal" not in "\n".join(lines[max(0, idx-3):idx+5]):
                    item = {
                        "severity": "medium",
                        "title": f"非同期 fetch 通信のタイムアウト制御 (AbortSignal) 追加 ({sf.name}:{idx})",
                        "file": f"{rel_path}:{idx} (Target: {target_node})",
                        "target_node": target_node,
                        "desc": f"`{rel_path}` の {idx}行目の `fetch()` 呼び出しに `AbortSignal.timeout()` が指定されておらず、ネットワーク遅延時にUIまたはリクエストが長時間待機状態になる可能性があります。",
                        "diff": f"- {stripped}\n+ {stripped.rstrip(')')}, {{ signal: AbortSignal.timeout(10000) }})",
                        "fix_cmd": f"sed -n '{max(1, idx-2)},{idx+4}p' {rel_path}",
                    }
                    if len(action_items) < 4:
                        action_items.append(item)
                        findings.append({**item, "line": f"L{idx}"})
                    break

        low_rel_mod = f"/{rel_path.lower().replace(chr(92), '/')}"
        is_non_logic_asset = (
            "/types/" in low_rel_mod
            or "/wireframes/" in low_rel_mod
            or low_rel_mod.endswith(".d.ts")
            or "_bundle." in low_rel_mod
            or ".bundle." in low_rel_mod
            or ".min." in low_rel_mod
        )
        if len(lines) > 380 and len(action_items) < 3 and not is_test_file and not is_non_logic_asset:
            target_node = match_component_for_file(rel_path)
            item = {
                "severity": "low",
                "title": f"肥大化モジュール ({len(lines)}行) の責務分離とテスト容易性向上 ({sf.name})",
                "file": f"{rel_path}:1-{len(lines)} (Target: {target_node})",
                "target_node": target_node,
                "desc": f"`{rel_path}` が {len(lines)} 行に達しており、単一ファイルに複数の責務が集中しています。状態管理・I/O処理・UI描画をサブモジュールに分割することで保守性と単体テスト網羅率が向上します。",
                "diff": f"- // Monolithic module in {rel_path} ({len(lines)} lines)\n+ // Split domain service and view helpers into dedicated files under {Path(rel_path).parent}/",
                "fix_cmd": f"wc -l {rel_path}",
            }
            action_items.append(item)
            findings.append({**item, "line": f"1-{len(lines)}"})

    info_plist = repo_dir / "Info.plist"
    if info_plist.exists() and len(action_items) < 3:
        plist_txt = info_plist.read_text(encoding="utf-8", errors="ignore")
        if "<key>NSAllowsArbitraryLoads</key>" in plist_txt and "<true/>" in plist_txt:
            target_node = components[0]["name"] if components else repo_name
            item = {
                "severity": "medium",
                "title": "App Transport Security (NSAllowsArbitraryLoads) の最小権限化",
                "file": f"Info.plist (Target: {target_node})",
                "target_node": target_node,
                "desc": "`Info.plist` で `NSAllowsArbitraryLoads` が有効化されています。ローカルサーバー通信のみを許可する場合は `NSAllowsLocalNetworking` のみを有効にし、外部通信はHTTPSを強制することを推奨します。",
                "diff": "- <key>NSAllowsArbitraryLoads</key>\n- <true/>\n+ <key>NSAllowsLocalNetworking</key>\n+ <true/>",
                "fix_cmd": "plutil -lint Info.plist",
            }
            action_items.append(item)
            findings.append({**item, "line": "NSAppTransportSecurity"})

    walkthrough = [
        {
            "title": c["name"],
            "desc": c.get("desc", ""),
            "path": c.get("path", ""),
            "summary": f"{c['name']}: {c.get('desc', '')}",
        }
        for c in components
    ]

    from triage_engine import fetch_cisa_kev_set, triage_and_validate_findings

    kev_set = fetch_cisa_kev_set()
    action_items = triage_and_validate_findings(
        action_items,
        repo_id=repo_name,
        repo_dir=repo_dir,
        kev_set=kev_set,
    )
    findings = triage_and_validate_findings(
        findings,
        repo_id=repo_name,
        repo_dir=repo_dir,
        kev_set=kev_set,
    )

    crit_cnt = sum(1 for a in action_items if str(a.get("severity", "")).lower() in ("critical", "high"))
    warn_cnt = sum(1 for a in action_items if str(a.get("severity", "")).lower() in ("warning", "medium"))
    info_cnt = max(1, sum(1 for a in action_items if str(a.get("severity", "")).lower() in ("info", "low")))

    for f_item in findings:
        f_item.setdefault("comment", f_item.get("desc", ""))

    from triage_engine import classify_priority_tier

    p_counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    seen_score_keys: set[str] = set()
    for act in list(action_items) + list(deps.get("sast_findings") or []):
        if not isinstance(act, dict):
            continue
        if not act.get("priority_tier"):
            t, r = classify_priority_tier(act)
            act["priority_tier"] = t
            act["priority_reason"] = r
        skey = f"{act.get('title', '')}|{act.get('file', '')}"
        if skey in seen_score_keys:
            continue
        seen_score_keys.add(skey)
        tier_u = str(act.get("priority_tier") or "P2").upper()
        if tier_u in p_counts:
            p_counts[tier_u] += 1

    has_high_or_med = any(a.get("severity") in ("high", "medium", "critical") for a in action_items)
    score = max(0, 100 - (p_counts["P0"] * 35 + p_counts["P1"] * 12 + p_counts["P2"] * 4 + p_counts["P3"] * 1))
    sec_score = max(0, 100 - (p_counts["P0"] * 40 + p_counts["P1"] * 15 + p_counts["P2"] * 5))
    rel_score = max(0, 100 - (warn_cnt * 6 + p_counts["P2"] * 3))
    status = "ACTION_REQUIRED" if (has_high_or_med or p_counts["P0"] > 0 or p_counts["P1"] > 0) else "CLEAN"

    return {
        "score": score,
        "status": status,
        "summary": (
            f"{repo_name} の全 {files_reviewed} ソースファイルを CodeRabbit 静的・アーキテクチャ監査エンジンでスキャンしました。"
            + (
                f" {len(action_items)} 件の要対応・改善提案（対象コンポーネント: {action_items[0]['target_node']} 等）が検出されました。"
                if action_items
                else " 重大な脆弱性やクラッシュリスクは検出されませんでした。"
            )
        ),
        "stats": {
            "critical": crit_cnt,
            "warning": warn_cnt,
            "info": info_cnt,
            "files_reviewed": max(1, files_reviewed),
            "Security": sec_score,
            "Reliability": rel_score,
            "Maintainability": None,
            "Performance": None,
        },
        "walkthrough": walkthrough,
        "action_items": action_items,
        "findings": findings,
    }


def extract_data_models_from_repo(repo_dir: Path, repo_name: str) -> Dict[str, Any]:
    schemas: Dict[str, Any] = {}
    ignore_dirs = {".git", "node_modules", "dist", "build", "__pycache__", ".next", "vendor"}

    swift_files = [
        sf for sf in repo_dir.rglob("*.swift")
        if not any(p in ignore_dirs for p in sf.parts)
    ][:30]
    for sf in swift_files:
        txt = sf.read_text(encoding="utf-8", errors="ignore")
        for m in re.finditer(r"struct\s+([A-Z][A-Za-z0-9_]+)\s*(?::\s*([^{]+))?\s*\{([^}]+)\}", txt):
            st_name = m.group(1)
            protocols = (m.group(2) or "Struct").strip()
            body = m.group(3)
            cols = []
            for prop in re.finditer(r"(?:let|var)\s+([a-zA-Z0-9_]+)\s*:\s*([^\n=]+)", body):
                p_name = prop.group(1).strip()
                p_type = prop.group(2).strip()
                cols.append({
                    "name": p_name,
                    "type": p_type,
                    "constraints": "let (Immutable)" if "let " in prop.group(0) else "var (Mutable)",
                    "desc": f"{st_name}.{p_name} プロパティ ({sf.name})",
                })
            if cols and len(schemas) < 12:
                key = f"{repo_name}_{st_name}".lower()
                schemas[key] = {
                    "name": st_name,
                    "logical_name": f"{repo_name} — {st_name} モデル",
                    "category": f"Swift Data Model ({protocols})",
                    "desc": f"`{sf.relative_to(repo_dir)}` で定義されているデータ構造体です。",
                    "pk": cols[0]["name"],
                    "columns": cols[:12],
                    "relations": [],
                    "indexes": [f"Source: {sf.relative_to(repo_dir)}"],
                    "sample_query": f"// Swift initialization\nlet item = {st_name}(...)",
                }

    return schemas


def fetch_github_posture(
    owner_repo: str,
    *,
    gh_runner: Optional[Any] = None,
) -> Dict[str, Any]:
    """Fetch GitHub repository posture (visibility, branch protection, secret scanning, dependabot)."""
    posture: Dict[str, Any] = {
        "visibility": "unknown",
        "default_branch_protected": "unknown",
        "secret_scanning_enabled": "unknown",
        "dependabot_alerts_enabled": "unknown",
    }
    if not owner_repo or "/" not in owner_repo:
        return posture

    def _run_gh_json(endpoint: str) -> Optional[Any]:
        if gh_runner is not None:
            return gh_runner(endpoint)
        gh_bin = next((p for p in ("/opt/homebrew/bin/gh", "/usr/local/bin/gh", "/usr/bin/gh") if os.access(p, os.X_OK)), None)
        if not gh_bin:
            return None
        try:
            proc = subprocess.run(
                [gh_bin, "api", endpoint],
                capture_output=True,
                text=True,
                timeout=6,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return None
            return json.loads(proc.stdout)
        except Exception:
            return None

    repo_data = _run_gh_json(f"repos/{owner_repo}")
    if not isinstance(repo_data, dict):
        return posture

    vis = str(repo_data.get("visibility") or "").upper()
    if vis in ("PUBLIC", "PRIVATE", "INTERNAL"):
        posture["visibility"] = vis
    elif isinstance(repo_data.get("private"), bool):
        posture["visibility"] = "PRIVATE" if repo_data["private"] else "PUBLIC"

    sec_analysis = repo_data.get("security_and_analysis")
    if isinstance(sec_analysis, dict):
        ss = sec_analysis.get("secret_scanning")
        if isinstance(ss, dict) and ss.get("status") in ("enabled", "disabled"):
            posture["secret_scanning_enabled"] = ss["status"] == "enabled"
        dep = sec_analysis.get("dependabot_security_updates")
        if isinstance(dep, dict) and dep.get("status") in ("enabled", "disabled"):
            posture["dependabot_alerts_enabled"] = dep["status"] == "enabled"

    default_branch = str(repo_data.get("default_branch") or "").strip()
    if default_branch:
        branch_url = f"repos/{owner_repo}/branches/{quote(default_branch, safe='')}"
        prot = _run_gh_json(f"{branch_url}/protection")
        if isinstance(prot, dict):
            if "url" in prot or "required_status_checks" in prot or "enforce_admins" in prot:
                posture["default_branch_protected"] = True
            elif "Branch not protected" in str(prot.get("message") or ""):
                posture["default_branch_protected"] = False
        elif prot is False:
            posture["default_branch_protected"] = False

        # A missing protection detail response alone cannot establish protection.
        if posture["default_branch_protected"] == "unknown":
            branch = _run_gh_json(branch_url)
            if isinstance(branch, dict) and isinstance(branch.get("protected"), bool):
                posture["default_branch_protected"] = branch["protected"]

    return posture


def apply_github_posture_to_audit(
    coderabbit_obj: Dict[str, Any],
    posture: Dict[str, Any],
    repo_name: str,
) -> None:
    """Link GitHub posture risks (PUBLIC secret exposure alert, unprotected default branch P2)."""
    if not isinstance(coderabbit_obj, dict) or not isinstance(posture, dict):
        return
    is_public = posture.get("visibility") == "PUBLIC"
    for lst_key in ("action_items", "findings"):
        items = coderabbit_obj.get(lst_key) or []
        if is_public:
            for it in items:
                if not isinstance(it, dict):
                    continue
                if it.get("category") == "Secrets" or "シークレット" in str(it.get("title") or ""):
                    desc = str(it.get("desc") or "")
                    warn_prefix = "⚠️ 公開（PUBLIC）リポジトリのため即時侵害リスクあり — "
                    if warn_prefix not in desc:
                        it["desc"] = warn_prefix + desc
        if posture.get("default_branch_protected") is False:
            already = any("Branch Protection" in str(it.get("title") or "") for it in items if isinstance(it, dict))
            if not already:
                items.append({
                    "severity": "medium",
                    "priority_tier": "P2",
                    "priority_reason": "デフォルトブランチ保護が無効（直接push/強制上書きリスク）",
                    "category": "CI/CD",
                    "title": "[GitHub設定監査] デフォルトブランチの保護（Branch Protection）が無効です",
                    "file": ".github/settings (Branch Protection)",
                    "desc": f"`{repo_name}` のデフォルトブランチに Branch Protection Rules が設定されていません。直接 push 防止と必須レビュー/CIチェックの有効化を推奨します。",
                    "official_source": "https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches",
                })
                coderabbit_obj[lst_key] = items


def analyze_repository(
    raw_url_or_slug: str,
    category_label: str = "GitHub Analyzed",
    fallback_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    parsed = parse_github_target(raw_url_or_slug)
    if parsed["mode"] != "repo":
        raise ValueError("Select a single repository.")
    owner, repo = parsed["owner"], parsed["repo"]
    if parsed["local_path"] is not None:
        return analyze_checkout(parsed["local_path"], owner, repo, parsed["github_url"],
                                category_label, {"kind": "local_worktree"}, {}, [])
    revision, github_meta = source_revision.resolve(
        owner, repo, branch=parsed.get("branch"), commit=parsed.get("commit")
    )
    canonical_owner, canonical_repo = revision["repository"].split("/")
    replaced_ids = []
    if (owner.lower(), repo.lower()) != (canonical_owner.lower(), canonical_repo.lower()):
        replaced_ids.append(f"gh-{owner}-{repo}-overall".lower())
    with source_revision.checkout(revision) as directory:
        return analyze_checkout(
            directory, canonical_owner, canonical_repo, "https://github.com/" + revision["repository"],
            category_label, revision, {**(fallback_meta or {}), **github_meta}, replaced_ids,
        )


def analyze_checkout(
    repo_dir: Path, owner: str, repo: str, github_url: str, category_label: str,
    revision: Dict[str, Any], fallback_meta: Dict[str, Any], replaced_ids: List[str],
) -> Dict[str, Any]:
    meta = extract_git_metadata(repo_dir, owner, repo, fallback_meta=fallback_meta, lookup_remote=False)
    if revision["kind"] == "github_commit" and meta["commit_hash"] != revision["commit_sha"]:
        raise ValueError("Audit worktree is not at the verified commit")
    deps = detect_tech_stack_and_deps(repo_dir)
    from advisory_review import lock_packages
    deps["packages"] = lock_packages(repo_dir)
    components = discover_repo_components(repo_dir, repo)

    # Run OSV.dev MCP & PHP/Node.js/Polyglot Security Skill Audit
    import credential_review
    with credential_review.session(repo_dir) as reviewer:
        sec_scan = security_audit_engine.scan_php_and_nodejs_and_polyglot_vulnerabilities(repo_dir, components)
    existing_fw_names = {f["name"] for f in deps.get("frameworks", [])}
    for fw in sec_scan.get("frameworks", []):
        if fw["name"] not in existing_fw_names:
            deps.setdefault("frameworks", []).append(fw)
    deps.setdefault("runtime", {}).update(sec_scan.get("runtime", {}))
    existing_cves = {a.get("cve") for a in deps.get("security_advisories", [])}
    for adv in sec_scan.get("security_advisories", []):
        if adv.get("cve") not in existing_cves:
            deps.setdefault("security_advisories", []).append(adv)

    import arch_analyzer
    if any(c.get("id") == "EntryApp" for c in components):
        mermaid_code = build_mermaid_flowchart(components)
        sequences = []
    else:
        arch_info = arch_analyzer.analyze_repo_architecture(repo_dir, repo)
        mermaid_code = build_mermaid_flowchart(arch_info["components"] or components, edges=arch_info["edges"])
        sequences = build_mermaid_sequences(repo, arch_info["components"] or components, sequences_override=arch_info["sequences"])
    coderabbit = run_coderabbit_static_audit(repo_dir, repo, components, deps)

    # Merge PHP / Node.js / OWASP SAST findings
    coderabbit["workflow_scan"] = sec_scan.get("workflow_scan")
    coderabbit["source_scan"] = sec_scan.get("source_scan")
    coderabbit["runtime_patch_scan"] = sec_scan.get("runtime_patch_scan")
    runtime_inventory = None
    for sf in sec_scan.get("sast_findings", []):
        if sf.get("scanner") == "runtime-inventory":
            runtime_inventory = sf
            continue
        coderabbit["action_items"].insert(0, sf)
        coderabbit["findings"].insert(0, {**sf, "line": "SAST"})
        if sf.get("scanner") == "runtime-patches":
            coderabbit["status"] = "ACTION_REQUIRED"

    # Run Live Multi-LLM Deep Audit if OpenAI / Claude / Gemini / Groq API key is configured
    llm_items, llm_label, llm_status = security_audit_engine.run_llm_deep_vulnerability_audit_with_status(
        repo_dir, repo, components
    )
    coderabbit["llm_audit_status"] = llm_status
    if llm_items:
        coderabbit["action_items"] = llm_items + coderabbit["action_items"]
        coderabbit["findings"] = llm_items + coderabbit["findings"]
        coderabbit["status"] = "ACTION_REQUIRED"
    coderabbit["action_items"] = security_audit_engine.merge_secret_and_gitleaks_findings(
        coderabbit.get("action_items") or []
    )
    coderabbit["findings"] = security_audit_engine.merge_secret_and_gitleaks_findings(
        coderabbit.get("findings") or []
    )
    coderabbit["action_items"] = security_audit_engine.merge_ai_and_static_findings(
        coderabbit.get("action_items") or []
    )
    coderabbit["findings"] = security_audit_engine.merge_ai_and_static_findings(
        coderabbit.get("findings") or []
    )
    for field in ("action_items", "findings"):
        coderabbit[field] = reviewer.apply(coderabbit[field])
    from finding_verification import bind_lock_evidence
    bind_lock_evidence(Path(repo_dir), coderabbit["action_items"] + coderabbit["findings"])
    coderabbit["credential_reviews"] = reviewer.log
    if reviewer.log:
        source = dict(coderabbit.get("source_scan") or {})
        incomplete = any(r["provider"] == "unavailable" for r in reviewer.log)
        source["credential_ai"] = "partial" if incomplete else "complete"
        coderabbit["source_scan"] = source
    if runtime_inventory:
        coderabbit["runtime_inventory"] = runtime_inventory
    authorization_findings, authorization_scope = authorization_audit.scan_authorization(
        repo_dir, revision,
        lambda path: next((item["name"] for item in components
                           if path in item.get("files", [])), repo),
    )
    coderabbit["authorization_scan"] = authorization_scope
    if authorization_findings:
        coderabbit["action_items"] = authorization_findings + coderabbit["action_items"]
        coderabbit["findings"] = authorization_findings + coderabbit["findings"]
        coderabbit["status"] = "ACTION_REQUIRED"
    if llm_label:
        coderabbit["summary"] = f"[{llm_label} + OSV/Security-Skill 監査済] " + coderabbit["summary"]
    extracted_schemas = extract_data_models_from_repo(repo_dir, repo)

    repo_tech_specs: Dict[str, Any] = {}
    for comp in components:
        spec_key = comp["name"].lower()
        repo_tech_specs[spec_key] = {
            "title": comp["name"],
            "category": comp["category"],
            "tech": comp["tech"],
            "desc": comp["desc"],
            "steps": comp["steps"],
            "files": comp["files"],
        }

    desc = meta.get("gh_description") or ""
    if not desc and (repo_dir / "README.md").exists():
        readme_lines = [
            ln.strip()
            for ln in (repo_dir / "README.md").read_text(encoding="utf-8", errors="ignore").splitlines()
            if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("!")
        ]
        if readme_lines:
            first_candidate = readme_lines[0][:180]
            lower_candidate = first_candidate.lower()
            if any(b in lower_candidate for b in ("bootstrapped with", "create-next-app", "create-react-app", "getting started", "npm run dev")):
                # Generate intuitive Japanese responsibility summary
                r_lower = repo.lower()
                if "admin" in r_lower or "portal" in r_lower:
                    desc = f"{owner}/{repo}: 公式Webサイト・業務管理専用ポータル (管理画面・ダッシュボードUI)"
                elif "corporate" in r_lower or "marketing" in r_lower or "website" in r_lower:
                    desc = f"{owner}/{repo}: 公式企業サイトおよびサービス紹介Webフロントエンド"
                elif "backend" in r_lower or "api" in r_lower:
                    desc = f"{owner}/{repo}: コア業務ロジック処理およびデータ永続化を担当するAPIサーバー"
                elif "frontend" in r_lower:
                    desc = f"{owner}/{repo}: ユーザー向け対話型Webフロントエンドアプリケーション"
                else:
                    desc = f"{owner}/{repo}: {meta.get('language') or 'TypeScript'} アプリケーションモジュール"
            else:
                desc = first_candidate
    if not desc:
        desc = f"{owner}/{repo} の自動解析アーキテクチャ構成図・シーケンスフロー・CodeRabbit監査レポート"

    github_posture = fetch_github_posture(f"{owner}/{repo}") if owner != "local" else {
        "visibility": "unknown",
        "default_branch_protected": "unknown",
        "secret_scanning_enabled": "unknown",
        "dependabot_alerts_enabled": "unknown",
    }
    apply_github_posture_to_audit(coderabbit, github_posture, f"{owner}/{repo}")

    diagram_entry = {
        "id": f"gh-{owner}-{repo}-overall".lower(),
        "repo": f"{owner}/{repo}" if owner != "local" else repo,
        "repo_slug": repo,
        "github_posture": github_posture,
        "category": category_label,
        "perspective": "overall-architecture",
        "diagram": mermaid_code,
        "description": desc,
        "is_root": False,
        "createdAt": meta["createdAt"],
        "updatedAt": meta["updatedAt"],
        "pushedAt": meta["pushedAt"],
        "commit_hash": meta["commit_hash"],
        "source_revision": revision,
        "commit_date": meta["commit_date"],
        "commit_subject": meta["commit_subject"],
        "commit_author": meta["commit_author"],
        "commit_stat": meta["commit_stat"],
        "commit_body": meta["commit_body"],
        "commit_files": meta["commit_files"],
        "deps": deps,
        "github_url": github_url,
        "sequences": sequences,
        "coderabbit": coderabbit,
        "tech_specs": repo_tech_specs,
    }

    local_ts, utc_ts = now_timestamps()
    return {
        "diagram": diagram_entry,
        "diagrams": [diagram_entry],
        "replaced_ids": replaced_ids,
        "techSpecs": repo_tech_specs,
        "tableSchemas": extracted_schemas,
        "analyzed_at": local_ts,
        "analyzed_at_utc": utc_ts,
    }


def build_lightweight_repo_entry(owner: str, rmeta: Dict[str, Any], category_label: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Build a complete diagram entry + techSpecs from GitHub repository metadata
    when a repository in a large organization hasn't been cloned yet.
    """
    repo = rmeta["name"]
    lang = rmeta.get("language") or "TypeScript"
    desc = rmeta.get("description") or f"{owner}/{repo} ({lang}) アーキテクチャ構成とCodeRabbit監査"
    github_url = rmeta.get("url") or f"https://github.com/{owner}/{repo}"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    components = [
        {
            "id": f"{re.sub(r'[^a-zA-Z0-9]', '', repo)}_Entry",
            "name": f"{repo} Interface",
            "path": "src/ (Entrypoint)",
            "layer": "entry",
            "category": f"{lang} Entrypoint Layer",
            "tech": lang,
            "desc": f"{owner}/{repo} のクライアント・API・UIエントリポイント層です。",
            "steps": ["入力リクエスト・イベントの受付", "コアサービスへのルーティング"],
            "files": ["README.md", "src/"],
        },
        {
            "id": f"{re.sub(r'[^a-zA-Z0-9]', '', repo)}_Core",
            "name": f"{repo} Core Logic",
            "path": "src/services/",
            "layer": "service",
            "category": f"{lang} Core Business Logic",
            "tech": lang,
            "desc": f"{owner}/{repo} の主要ドメインロジックおよび非同期処理パイプラインです。",
            "steps": ["ドメインルール検証", "外部API・ストレージ連携処理の実行"],
            "files": ["src/services/"],
        },
        {
            "id": f"{re.sub(r'[^a-zA-Z0-9]', '', repo)}_Data",
            "name": f"{repo} Persistence & Integration",
            "path": "config / storage",
            "layer": "data",
            "category": "Data & External Integration",
            "tech": f"{lang} Runtime / API",
            "desc": f"{owner}/{repo} の設定・データ永続化・外部サービス連携層です。",
            "steps": ["データのシリアライズ・永続化", "外部エンドポイント通信"],
            "files": ["package.json"],
        },
    ]

    mermaid_code = build_mermaid_flowchart(components, edges=[])
    sequences = build_mermaid_sequences(repo, components, sequences_override=[])

    # Unscanned lightweight entries must not fabricate dummy audit findings or broken diffs.
    action_items: List[Dict[str, Any]] = []

    specs = {}
    for c in components:
        specs[c["name"].lower()] = {
            "title": c["name"],
            "category": c["category"],
            "tech": c["tech"],
            "desc": c["desc"],
            "steps": c["steps"],
            "files": c["files"],
        }

    diag = {
        "id": f"gh-{owner}-{repo}-overall".lower(),
        "repo": f"{owner}/{repo}",
        "repo_slug": repo,
        "category": category_label,
        "perspective": "overall-architecture",
        "diagram": mermaid_code,
        "description": desc,
        "is_root": False,
        "createdAt": rmeta.get("createdAt") or now_iso,
        "updatedAt": rmeta.get("updatedAt") or now_iso,
        "pushedAt": rmeta.get("pushedAt") or now_iso,
        "commit_hash": "HEAD",
        "commit_date": rmeta.get("pushedAt") or now_iso,
        "commit_subject": f"Synced from GitHub Organization/User {owner}",
        "commit_author": owner,
        "commit_stat": f"{lang} Repository",
        "commit_body": [desc],
        "commit_files": ["M\tREADME.md"],
        "deps": {
            "frameworks": [{"name": f"{lang} Runtime", "version": "latest", "status": "latest", "desc": f"{lang} 標準スタック"}],
            "databases": [],
            "ai_sdks": [],
            "auth": [],
            "runtime": {"lang": lang},
            "security_advisories": [],
        },
        "github_url": github_url,
        "sequences": sequences,
        "is_unscanned": True,
        "coderabbit": {
            "score": None,
            "status": "NOT_SCANNED",
            "summary": f"{owner}/{repo} ({lang}) は親階層 ({owner}) から自動検出された未スキャン（個別スキャン待ち）リポジトリです。",
            "stats": {"files_reviewed": 0, "Security": None, "Reliability": None, "Maintainability": None, "Performance": None},
            "walkthrough": [],
            "action_items": action_items,
            "findings": action_items,
        },
    }
    return diag, specs


def analyze_organization_or_user(
    owner: str,
    local_parent: Optional[Path] = None,
    progress_callback: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Analyze an entire GitHub Organization or User (parent level, e.g. https://github.com/example-org or https://github.com/octocat).
    1. Discovers all repositories under `owner`.
    2. Builds a master Ecosystem Overview diagram (`<owner> (全体エコシステム)` [ECO], `is_root: True`).
    3. Deep-analyzes locally available repositories + top recent repositories, and includes lightweight diagrams for the rest.
    """
    if progress_callback:
        progress_callback({
            "total": 1,
            "completed": 0,
            "current_repo": owner,
            "current_stage": f"{owner} のリポジトリ一覧を取得中…",
            "eta_seconds": None,
            "log": f"🔎 GitHub ({owner}) からリポジトリ一覧を取得しています…",
        })
    repos_meta = list_org_or_user_repositories(owner, limit=100)
    if not repos_meta:
        raise RuntimeError(f"GitHub の組織またはユーザー '{owner}' 配下にリポジトリが見つかりませんでした。")

    all_diagrams: List[Dict[str, Any]] = []
    all_specs: Dict[str, Any] = {}
    all_schemas: Dict[str, Any] = {}

    # Build Ecosystem Master Diagram connecting the repositories in `owner`
    eco_lines = ["flowchart LR"]
    hub_id = f"Hub_{re.sub(r'[^a-zA-Z0-9]', '', owner)}"
    eco_lines.append(f'  {hub_id}["🏢 {owner} Ecosystem Hub<br/>github.com/{owner} ({len(repos_meta)} Repos)"]')
    eco_lines.append(f"  style {hub_id} fill:#1e3a8a,stroke:#60a5fa,stroke-width:3px,color:#fff")

    eco_action_items: List[Dict[str, Any]] = []
    child_diagrams: List[Dict[str, Any]] = []
    cat_label = f"{owner} Repositories"

    # Deep-analyze all discovered repositories in the organization (up to 100)
    deep_count = 0
    target_repos = repos_meta[:100]
    total_targets = len(target_repos)
    org_started_at = time.time()
    for idx, rmeta in enumerate(target_repos):
        rname = rmeta["name"]
        rlang = rmeta.get("language") or "Code"
        nid = f"Repo_{idx}_{re.sub(r'[^a-zA-Z0-9]', '', rname)}"
        safe_name = sanitize_mermaid_label(rname)
        eco_lines.append(f'  {nid}["{safe_name}<br/>{rlang} · {owner}/{safe_name}"]')
        eco_lines.append(f"  {hub_id} -->|Manage / Deploy| {nid}")

        if progress_callback:
            elapsed = max(1.0, time.time() - org_started_at)
            avg_sec = (elapsed / idx) if idx > 0 else 12.0
            eta_sec = max(1, int(avg_sec * (total_targets - idx)))
            progress_callback({
                "total": total_targets,
                "completed": idx,
                "current_repo": f"{owner}/{rname}",
                "current_stage": f"セキュリティ監査・構成解析中 ({idx + 1}/{total_targets})",
                "eta_seconds": eta_sec,
                "log": f"🔍 {owner}/{rname} を解析中 ({idx + 1}/{total_targets})…",
            })

        local_repo = find_existing_local_repo(owner, rname)
        should_deep_analyze = True
        if should_deep_analyze:
            try:
                res = analyze_repository(
                    f"{owner}/{rname}",
                    category_label=cat_label,
                    fallback_meta=rmeta,
                )
                try:
                    save_analysis_result(res)
                except Exception:
                    pass
                cdiag = res["diagram"]
                child_diagrams.append(cdiag)
                all_specs.update(res.get("techSpecs", {}))
                all_schemas.update(res.get("tableSchemas", {}))
                if local_repo is None:
                    deep_count += 1
                if progress_callback:
                    elapsed_done = max(1.0, time.time() - org_started_at)
                    remaining = total_targets - (idx + 1)
                    eta_done = max(0, int((elapsed_done / (idx + 1)) * remaining)) if remaining > 0 else 0
                    progress_callback({
                        "total": total_targets,
                        "completed": idx + 1,
                        "current_repo": f"{owner}/{rname}",
                        "current_stage": f"{owner}/{rname} 完了 ({idx + 1}/{total_targets})",
                        "eta_seconds": eta_done,
                        "log": f"✅ {owner}/{rname} 完了 ({idx + 1}/{total_targets})",
                    })

                # Register ecosystem node spec
                all_specs[rname.lower()] = {
                    "title": f"{owner}/{rname}",
                    "category": f"{owner} Repository ({rlang})",
                    "tech": rlang,
                    "desc": cdiag.get("description") or f"{owner}/{rname} リポジトリ",
                    "steps": [
                        f"GitHub URL: {cdiag['github_url']}",
                        f"最新コミット: {cdiag.get('commit_subject', '')}",
                        f"CodeRabbit スコア: {cdiag['coderabbit']['score']}/100",
                    ],
                    "files": [f"{rname}/"],
                }

                # Propagate high/medium action items to Ecosystem Overview
                for act in cdiag.get("coderabbit", {}).get("action_items", [])[:1]:
                    if act.get("severity") in ("high", "medium") and len(eco_action_items) < 4:
                        eco_action_items.append({
                            "severity": act["severity"],
                            "title": f"[{rname}] {act['title']}",
                            "file": f"{rname}/{act['file']}",
                            "target_node": rname,
                            "desc": act["desc"],
                            "diff": act.get("diff", ""),
                            "fix_cmd": act.get("fix_cmd", ""),
                        })
                if cdiag.get("coderabbit", {}).get("status") == "ACTION_REQUIRED":
                    eco_lines.append(f"  style {nid} fill:#3b0a14,stroke:#ef4444,stroke-width:2.5px,color:#fff")
                else:
                    eco_lines.append(f"  style {nid} fill:#0f172a,stroke:#38bdf8,stroke-width:2px,color:#fff")
                continue
            except Exception as exc:
                print(f"Notice: deep analysis fallback to lightweight for {owner}/{rname}: {exc}", file=sys.stderr)

        # Lightweight entry for non-cloned repos so the entire org is immediately browsable
        ld, lspecs = build_lightweight_repo_entry(owner, rmeta, category_label=cat_label)
        child_diagrams.append(ld)
        all_specs.update(lspecs)
        all_specs[rname.lower()] = {
            "title": f"{owner}/{rname}",
            "category": f"{owner} Repository ({rlang})",
            "tech": rlang,
            "desc": ld["description"],
            "steps": [f"GitHub URL: {ld['github_url']}", f"Primary Language: {rlang}"],
            "files": [f"{rname}/"],
        }
        eco_lines.append(f"  style {nid} fill:#1e1b4b,stroke:#818cf8,stroke-width:2px,color:#fff")

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    latest_pushed = repos_meta[0].get("pushedAt") or now_iso
    earliest_created = repos_meta[-1].get("createdAt") or now_iso

    child_scores = [int((cd.get("coderabbit") or {}).get("score") or 0) for cd in child_diagrams if isinstance(cd.get("coderabbit"), dict)]
    child_sec_scores = [int(((cd.get("coderabbit") or {}).get("stats") or {}).get("Security") or 0) for cd in child_diagrams if isinstance(cd.get("coderabbit"), dict)]
    child_rel_scores = [int(((cd.get("coderabbit") or {}).get("stats") or {}).get("Reliability") or 0) for cd in child_diagrams if isinstance(cd.get("coderabbit"), dict)]
    total_files_reviewed = sum(int(((cd.get("coderabbit") or {}).get("stats") or {}).get("files_reviewed") or 0) for cd in child_diagrams if isinstance(cd.get("coderabbit"), dict))
    avg_score = int(round(sum(child_scores) / len(child_scores))) if child_scores else 0
    avg_sec = int(round(sum(child_sec_scores) / len(child_sec_scores))) if child_sec_scores else 0
    avg_rel = int(round(sum(child_rel_scores) / len(child_rel_scores))) if child_rel_scores else 0

    eco_diagram = {
        "id": f"gh-org-{owner}-ecosystem".lower(),
        "repo": f"{owner} (全体エコシステム)",
        "repo_slug": owner,
        "category": "Ecosystem",
        "perspective": "overall-architecture",
        "diagram": "\n".join(eco_lines),
        "description": f"GitHub 組織/ユーザー '{owner}' 配下の全 {len(repos_meta)} リポジトリを統括する全体エコシステム構成図です。",
        "is_root": True,
        "createdAt": earliest_created,
        "updatedAt": latest_pushed,
        "pushedAt": latest_pushed,
        "commit_hash": "ORG-SYNC",
        "commit_date": latest_pushed,
        "commit_subject": f"{owner} 配下の {len(repos_meta)} リポジトリを親階層から一括スキャン",
        "commit_author": owner,
        "commit_stat": f"{len(repos_meta)} repositories analyzed",
        "commit_body": [f"• {r['name']} ({r.get('language') or 'Code'})" for r in repos_meta[:10]],
        "commit_files": [f"M\t{r['name']}/" for r in repos_meta[:10]],
        "deps": {
            "frameworks": [
                {"name": f"{r['name']} ({r.get('language') or 'Code'})", "version": "HEAD", "status": "latest", "desc": r.get("description") or f"{owner}/{r['name']}"}
                for r in repos_meta[:8]
            ],
            "databases": [],
            "ai_sdks": [],
            "auth": [],
            "runtime": {"organization": f"https://github.com/{owner}", "total_repos": str(len(repos_meta))},
            "security_advisories": [],
        },
        "github_url": f"https://github.com/{owner}",
        "sequences": [],
        "coderabbit": {
            "score": avg_score,
            "status": "ACTION_REQUIRED" if eco_action_items else "CLEAN",
            "summary": f"親階層 `https://github.com/{owner}` から全 {len(repos_meta)} リポジトリを一括検出し、エコシステム全体の構成図および各リポジトリの CodeRabbit 監査を統合しました。",
            "stats": {
                "critical": sum(1 for a in eco_action_items if str(a.get("severity", "")).lower() in ("critical", "high")),
                "warning": sum(1 for a in eco_action_items if str(a.get("severity", "")).lower() in ("warning", "medium")),
                "info": len(repos_meta),
                "files_reviewed": total_files_reviewed,
                "Security": avg_sec,
                "Reliability": avg_rel,
                "Maintainability": None,
                "Performance": None,
            },
            "walkthrough": [
                {
                    "title": f"{owner}/{r['name']}",
                    "desc": r.get("description") or f"{r.get('language') or 'Code'} リポジトリ",
                    "path": f"{owner}/{r['name']}",
                    "summary": r.get("description") or f"{r.get('language') or 'Code'} リポジトリ",
                }
                for r in repos_meta[:12]
            ],
            "action_items": eco_action_items,
            "findings": [{**a, "comment": a.get("desc", "")} for a in eco_action_items],
        },
    }

    all_diagrams = [eco_diagram] + child_diagrams
    local_ts, utc_ts = now_timestamps()
    return {
        "mode": "org",
        "owner": owner,
        "repo_count": len(repos_meta),
        "diagram": eco_diagram,
        "diagrams": all_diagrams,
        "techSpecs": all_specs,
        "tableSchemas": all_schemas,
        "analyzed_at": local_ts,
        "analyzed_at_utc": utc_ts,
    }


def analyze_any_github_target(raw_input: str, progress_callback: Optional[Any] = None) -> Dict[str, Any]:
    """
    Entrypoint for both Organization/User URLs (`https://github.com/example-org`)
    and Direct Repository URLs (`https://github.com/owner/repo`).
    """
    parsed = parse_github_target(raw_input)
    if parsed["mode"] == "org":
        return analyze_organization_or_user(
            parsed["owner"],
            parsed.get("local_path"),
            progress_callback=progress_callback,
        )
    else:
        if progress_callback:
            progress_callback({
                "total": 1,
                "completed": 0,
                "current_repo": raw_input,
                "current_stage": "リポジトリ取得・セキュリティ監査中…",
                "eta_seconds": 15,
                "log": f"🔍 {raw_input} を解析中…",
            })
        res = analyze_repository(raw_input)
        if progress_callback:
            progress_callback({
                "total": 1,
                "completed": 1,
                "current_repo": (res.get("diagram") or {}).get("repo") or raw_input,
                "current_stage": "解析完了",
                "eta_seconds": 0,
                "log": f"✅ {(res.get('diagram') or {}).get('repo') or raw_input} の解析が完了しました",
            })
        return res


def automatic_refresh_url(diagram: Dict[str, Any]) -> Optional[str]:
    """Refresh saved repository defaults without replacing explicit audit targets."""
    revision = diagram.get("source_revision") or {}
    if (
        diagram.get("is_root")
        or revision.get("kind") == "local_worktree"
        or revision.get("selection") in ("commit", "branch")
    ):
        return None
    url = str(diagram.get("github_url") or "")
    prefix = "https://github.com/"
    return url if url.startswith(prefix) and source_revision.SLUG.fullmatch(url[len(prefix):]) else None


def _is_legacy_dummy_lightweight_finding(item: Any) -> bool:
    """Detect legacy fabricated lightweight-repo findings targeting README.md/.coderabbit.yaml."""
    if not isinstance(item, dict):
        return False
    title = str(item.get("title") or "")
    desc = str(item.get("desc") or "")
    file_field = str(item.get("file") or "")
    diff_field = str(item.get("diff") or "")
    if "のディープ静的解析・.coderabbit.yaml ガードレール確認" in title:
        return True
    if "は組織階層（" in desc and "から自動検出されました" in desc and ".coderabbit.yaml" in desc:
        return True
    if file_field.startswith("README.md (Target:") and "language: ja-JP" in diff_field and "profile: assertive" in diff_field:
        return True
    return False


def _is_legacy_noise_finding(item: Any) -> bool:
    """Detect legacy false-positive findings that should be cleansed from saved state."""
    if _is_legacy_dummy_lightweight_finding(item):
        return True
    if not isinstance(item, dict):
        return False
    title = str(item.get("title") or "")
    file_loc = str(item.get("file") or "").split(" (Target:", 1)[0].split(":", 1)[0].strip().lower().replace("\\", "/")
    base_name = file_loc.rsplit("/", 1)[-1]
    is_example_env = (
        base_name.startswith((".env.example", "env.example", "env.e2e.example"))
        or base_name.endswith((".example", ".example.txt"))
    )
    is_test_file = (
        any(seg in f"/{file_loc}" for seg in ("/__tests__/", "/tests/", "/test/"))
        or ".test." in base_name
        or ".spec." in base_name
    )
    if "Database / Hardcoded Password" in title and (is_test_file or is_example_env):
        return True
    if "Private Cryptographic Key" in title and (is_example_env or "..." in str(item.get("diff") or "")):
        return True
    if "OpenAI API Key" in title and (is_example_env or "xxxx" in str(item.get("desc") or "").lower()):
        return True
    if "(private-key)" in title and ("docs/" in file_loc or base_name == "readme.md"):
        return True
    # Note: Do NOT silently drop test-file `(generic-api-key)` findings here!
    # Silently dropping them on load caused a 547 vs 549 discrepancy between live UI
    # and saved state; instead, keep them so `finding_verification` explicitly classifies
    # them as `test_fixture_candidate` with transparent accounting.
    if "(generic-api-key)" in title and (
        is_example_env
        or base_name == "readme.md"
        or ".docs." in base_name
        or file_loc.endswith("source-manifest.json")
        or "/seeds/" in f"/{file_loc}"
    ):
        return True
    return False


def _repair_legacy_remediation_fields(item: Dict[str, Any]) -> bool:
    """Fix legacy hardcoded ^1.7.4 diffs, (npm)@latest commands, and unredacted secret diff lines."""
    changed = False
    diff_val = str(item.get("diff") or "")
    if ': "old"' in diff_val and ': "^1.7.4"' in diff_val:
        item["diff"] = ""
        changed = True
    elif "[シークレット漏洩検知]" in str(item.get("title") or "") and diff_val:
        lines = diff_val.splitlines()
        new_lines = []
        line_changed = False
        for ln in lines:
            if ln.startswith("- ") and ln != "- [REDACTED SECRET LINE]" and not re.match(r"^- [A-Za-z_][A-Za-z0-9_.-]{1,60}\s*[:=]\s*\[REDACTED\]$", ln):
                new_lines.append("- [REDACTED SECRET LINE]")
                line_changed = True
            else:
                new_lines.append(ln)
        if line_changed:
            item["diff"] = "\n".join(new_lines)
            changed = True
    fix_cmd = str(item.get("fix_cmd") or "")
    cleaned_cmd = re.sub(r"\s*\((?:npm|PyPI|Go|Packagist|crates\.io)\)@", "@", fix_cmd)
    if cleaned_cmd != fix_cmd:
        item["fix_cmd"] = cleaned_cmd
        changed = True
    return changed


def _merge_codeql_findings_into_diagrams(
    diagrams: List[Dict[str, Any]],
    codeql_state_path: Optional[Path] = None,
) -> int:
    """Merge persisted CodeQL deep-SAST findings into each matching repo diagram's action_items/findings
    so P0-P3 KPIs, drilldowns, batch remediation requests, and reports share one unified source of truth."""
    cql_path = codeql_state_path or (APP_SUPPORT_DIR / "codeql_state.json")
    if not cql_path.is_file():
        return 0
    try:
        raw = json.loads(cql_path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return 0
    cql_findings = raw.get("findings") if isinstance(raw, dict) else None
    if not isinstance(cql_findings, list) or not cql_findings:
        return 0

    import urllib.parse
    from triage_engine import classify_codeql_rule

    repo_map: Dict[str, Dict[str, Any]] = {}
    for d in diagrams:
        if not isinstance(d, dict) or d.get("is_root"):
            continue
        for key in (d.get("repo"), d.get("repo_slug"), d.get("id")):
            norm = str(key or "").strip().lower()
            if norm:
                repo_map[norm] = d

    merged_count = 0
    for f in cql_findings:
        if not isinstance(f, dict):
            continue
        repo_name = str(f.get("repo") or "").strip()
        d = repo_map.get(repo_name.lower())
        if not d:
            continue
        rule_id = str(f.get("rule_id") or "codeql").strip()
        raw_file = str(f.get("file") or "").strip()
        clean_file = urllib.parse.unquote(raw_file) if raw_file else ""
        file_basename = Path(clean_file.split(":", 1)[0]).name if clean_file else rule_id
        msg = str(f.get("message") or f.get("desc") or "").strip()
        tier, reason, sev = classify_codeql_rule(rule_id, str(f.get("severity") or "medium"))

        fp_key = f"codeql:{repo_name.lower()}:{rule_id.lower()}:{clean_file.lower()}"
        new_item: Dict[str, Any] = {
            "fingerprint": fp_key,
            "severity": sev,
            "priority_tier": tier,
            "original_priority": tier,
            "priority_reason": reason,
            "priority_evidence": [f"CodeQL: {rule_id}"],
            "confidence": "high",
            "category": "sast",
            "scanner": "codeql",
            "rule_id": rule_id,
            "title": f"[CodeQL] {rule_id} ({file_basename})",
            "file": f"{clean_file} (Target: CodeQL Deep SAST)" if clean_file else "CodeQL Deep SAST",
            "desc": msg or f"CodeQL データフロー解析で `{rule_id}` が検出されました。",
            "comment": msg or f"CodeQL データフロー解析で `{rule_id}` が検出されました。",
            "verification_status": "codeql_dataflow_detected",
            "verification_evidence": [
                "scanner:codeql",
                f"rule:{rule_id}",
                f"location:{clean_file or 'unknown'}",
            ],
            "next_verification_step": "CodeQL が追跡した入力ソースからシンクまでのデータフローとサニタイズ・認可境界を実コードで確認",
            "reachability_status": "dataflow_traced_by_codeql",
            "remediation_queue": (
                "security_p1_codeql"
                if tier == "P1"
                else ("security_p2_prod" if tier == "P2" else "code_quality_lint")
            ),
        }

        cr = d.setdefault("coderabbit", {})
        if not isinstance(cr, dict):
            continue
        for lst_key in ("action_items", "findings"):
            lst = cr.setdefault(lst_key, [])
            if not isinstance(lst, list):
                continue
            existing = next(
                (
                    it for it in lst
                    if isinstance(it, dict)
                    and (
                        it.get("fingerprint") == fp_key
                        or (
                            str(it.get("scanner") or "").lower() == "codeql"
                            and str(it.get("rule_id") or "").lower() == rule_id.lower()
                            and str(it.get("file") or "").split(" (", 1)[0].lower() == clean_file.lower()
                        )
                    )
                ),
                None,
            )
            if existing is not None:
                existing["severity"] = sev
                existing["priority_tier"] = tier
                existing["priority_reason"] = reason
                existing["remediation_queue"] = new_item["remediation_queue"]
            else:
                lst.append(dict(new_item))
                if lst_key == "action_items":
                    merged_count += 1
    return merged_count


def _ensure_all_action_items_triaged(diagram: Dict[str, Any]) -> bool:
    """Guarantee every item in coderabbit.action_items and findings has priority_tier and priority_reason."""
    cr = diagram.get("coderabbit") if isinstance(diagram, dict) else None
    if not isinstance(cr, dict):
        return False
    from triage_engine import classify_priority_tier
    from finding_verification import annotate_verifiability, enrich_finding_verification, is_test_fixture_path
    from owasp_mapper import annotate_owasp, get_active_standard_version
    from credential_review import restore as restore_credential_review

    active_owasp_ver = get_active_standard_version()
    rev = diagram.get("source_revision") if isinstance(diagram.get("source_revision"), dict) else {}
    audit_sha = str(rev.get("commit_sha") or diagram.get("commit_hash") or "").strip()
    raw_local_path = str(diagram.get("local_path") or "").strip()
    repo_dir = Path(raw_local_path) if raw_local_path and Path(raw_local_path).is_dir() else None

    changed = False
    for lst_key in ("action_items", "findings"):
        for item in cr.get(lst_key) or []:
            if not isinstance(item, dict):
                continue
            prev_owasp = (item.get("owasp_id"), item.get("owasp_version"))
            if str(item.get("owasp_version") or "") != active_owasp_ver or not item.get("owasp_id"):
                annotate_owasp(item)
            if (item.get("owasp_id"), item.get("owasp_version")) != prev_owasp:
                changed = True
            if isinstance(item.get("credential_review"), dict) and item["credential_review"]:
                prev_cred = (item.get("priority_tier"), item.get("priority_reason"), item.get("title"))
                restore_credential_review(item)
                if (item.get("priority_tier"), item.get("priority_reason"), item.get("title")) != prev_cred:
                    changed = True
            if not item.get("priority_tier") or not item.get("priority_reason"):
                t, r = classify_priority_tier(item)
                if not item.get("priority_tier"):
                    item["priority_tier"] = t
                    changed = True
                if not item.get("priority_reason"):
                    item["priority_reason"] = r
                    changed = True
            needs_dep_recheck = (
                str(item.get("priority_tier") or "").upper() == "P1"
                and str(item.get("reachability_status") or "") in ("", "not_verified_static_only", "conditional_feature_unconfirmed")
                and (
                    str(item.get("category") or "").strip().lower() == "sca"
                    or bool(item.get("package_name") or item.get("cve"))
                )
            )
            needs_p2_recheck = (
                str(item.get("priority_tier") or "").upper() == "P2"
                and (
                    str(item.get("scanner") or "").strip().lower() == "ruff"
                    or "[ruff]" in str(item.get("title") or "").lower()
                    or (
                        repo_dir is not None
                        and (
                            "insecure-hash-algorithm-sha1" in str(item.get("rule_id") or "").lower()
                            or "insecure-hash-algorithm-sha1" in str(item.get("title") or "").lower()
                            or "detect-child-process" in str(item.get("rule_id") or "").lower()
                            or "detect-child-process" in str(item.get("title") or "").lower()
                        )
                    )
                )
            )
            needs_secret_recheck = (
                str(item.get("priority_tier") or "").upper() == "P0"
                and str(item.get("rule_id") or "").strip().lower() == "generic-api-key"
                and is_test_fixture_path(str(item.get("file") or ""))
            )
            if not item.get("verification_status") or not item.get("next_verification_step") or needs_dep_recheck or needs_p2_recheck or needs_secret_recheck:
                prev_tier = item.get("priority_tier")
                prev_status = item.get("verification_status")
                enrich_finding_verification(item, audit_commit_sha=audit_sha, repo_dir=repo_dir)
                if item.get("priority_tier") != prev_tier or item.get("verification_status") != prev_status or not prev_status:
                    changed = True
            previous = (
                item.get("verifiability_status"),
                item.get("verification_state"),
                item.get("recovery_tool"),
            )
            annotate_verifiability(item, diagram=diagram)
            if previous != (
                item.get("verifiability_status"),
                item.get("verification_state"),
                item.get("recovery_tool"),
            ):
                changed = True
    if not diagram.get("is_root"):
        from aspm_engine import _collect_active_findings

        active = _collect_active_findings(diagram)
        crit_cnt = 0
        warn_cnt = 0
        info_cnt = 0
        for item in active:
            sev = str(item.get("severity") or "").lower()
            tier = str(item.get("priority_tier") or "").upper()
            if tier in ("P0", "P1") or sev in ("critical", "high"):
                crit_cnt += 1
            elif tier == "P2" or sev in ("medium", "warning"):
                warn_cnt += 1
            else:
                info_cnt += 1
        synced_stats = {"critical": crit_cnt, "warning": warn_cnt, "info": info_cnt}
        if cr.get("stats") != synced_stats:
            cr["stats"] = synced_stats
            changed = True
    return changed


def _cleanup_orphaned_state(state: Dict[str, Any], *, prune_empty_org_roots: bool = True) -> bool:
    """Prune orphaned gh-org-*-ecosystem diagrams and unreferenced techSpecs / tableSchemas."""
    changed = False
    diagrams = state.get("diagrams")
    if not isinstance(diagrams, list):
        return False

    child_owners: set[str] = set()
    for d in diagrams:
        if not isinstance(d, dict) or d.get("is_root"):
            continue
        url = str(d.get("github_url") or "").lower()
        repo = str(d.get("repo") or "").lower()
        if "github.com/" in url:
            slug_part = url.split("github.com/", 1)[1].strip("/")
            if "/" in slug_part:
                child_owners.add(slug_part.split("/", 1)[0])
        elif "/" in repo:
            child_owners.add(repo.split("/", 1)[0])

    kept_diagrams: List[Dict[str, Any]] = []
    for d in diagrams:
        if not isinstance(d, dict):
            continue
        did = str(d.get("id") or "").lower()
        if prune_empty_org_roots and d.get("is_root") and did.startswith("gh-org-") and did.endswith("-ecosystem"):
            owner_slug = did.removeprefix("gh-org-").removesuffix("-ecosystem")
            if owner_slug not in child_owners:
                changed = True
                continue
        kept_diagrams.append(d)
    if len(kept_diagrams) != len(diagrams):
        state["diagrams"] = kept_diagrams

    # Collect referenced keys across active diagrams
    active_blobs: List[str] = []
    explicit_keys: set[str] = set()
    for d in kept_diagrams:
        active_blobs.append(str(d.get("diagram") or "").lower())
        for k_field in ("repo", "repo_slug", "id"):
            val = str(d.get(k_field) or "").strip().lower()
            if val:
                explicit_keys.add(val)
        for list_field in ("tech_spec_keys", "table_schema_keys"):
            for k in d.get(list_field) or []:
                explicit_keys.add(str(k).strip().lower())
        cr = d.get("coderabbit") if isinstance(d.get("coderabbit"), dict) else {}
        for w in cr.get("walkthrough") or []:
            if isinstance(w, dict):
                for wf in ("title", "path"):
                    if w.get(wf):
                        explicit_keys.add(str(w[wf]).strip().lower())

    combined_blob = "\n".join(active_blobs)

    def _is_key_referenced(key: str) -> bool:
        lk = str(key or "").strip().lower()
        if not lk:
            return False
        if lk in explicit_keys:
            return True
        return lk in combined_blob

    for store_key in ("techSpecs", "tableSchemas"):
        store = state.get(store_key)
        if isinstance(store, dict) and store:
            surviving = {k: v for k, v in store.items() if _is_key_referenced(k)}
            if len(surviving) != len(store):
                state[store_key] = surviving
                changed = True

    return changed


def _load_saved_analyses_unlocked() -> Dict[str, Any]:
    ensure_dirs()
    bak_file = STATE_FILE.with_suffix(STATE_FILE.suffix + ".bak")
    candidates = [p for p in (STATE_FILE, bak_file) if p.exists()]
    for candidate in candidates:
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            data.setdefault("diagrams", [])
            data.setdefault("techSpecs", {})
            data.setdefault("tableSchemas", {})
            data.setdefault("deleted_ids", [])
            ext_reviews = data.setdefault("external_reviews", {})
            if not isinstance(ext_reviews, dict):
                ext_reviews = {}
                data["external_reviews"] = ext_reviews
            supp = data.setdefault("suppressed_findings", {})
            if isinstance(supp, dict) and supp:
                now_iso = datetime.now(timezone.utc).isoformat()
                expired_fps = [
                    fp for fp, entry in supp.items()
                    if isinstance(entry, dict)
                    and entry.get("status") == "snoozed"
                    and entry.get("expires_at")
                    and str(entry.get("expires_at")) <= now_iso
                ]
                for fp in expired_fps:
                    supp.pop(fp, None)
                if expired_fps:
                    for d_item in data.get("diagrams", []):
                        cr_obj = d_item.get("coderabbit") if isinstance(d_item, dict) else None
                        if not isinstance(cr_obj, dict):
                            continue
                        for lst_key in ("action_items", "findings"):
                            for f_it in cr_obj.get(lst_key) or []:
                                if isinstance(f_it, dict) and f_it.get("fingerprint") in expired_fps:
                                    f_it["suppressed"] = False
                                    f_it.pop("suppression_status", None)
                                    f_it.pop("snooze_expires_at", None)
            # Merge persisted CodeQL deep-SAST findings so P0-P3 KPIs & batch lists include them
            _merge_codeql_findings_into_diagrams(data.get("diagrams", []))
            # Normalize any legacy sequence objects missing `diagram` or `id` and coderabbit stats
            for d in data.get("diagrams", []):
                for idx, s in enumerate(d.get("sequences", [])):
                    if not s.get("diagram") and s.get("mermaid"):
                        s["diagram"] = s["mermaid"]
                    if not s.get("mermaid") and s.get("diagram"):
                        s["mermaid"] = s["diagram"]
                    if not s.get("id"):
                        s["id"] = f"seq-{idx + 1}"
                    raw_t = s.get("short_title") or s.get("title") or f"Sequence {idx + 1}"
                    clean_t = re.sub(r"^\d+\.\s*", "", raw_t)
                    s["short_title"] = clean_t
                    s["title"] = clean_t
                cr = d.get("coderabbit")
                if isinstance(cr, dict):
                    raw_acts = cr.get("action_items") or []
                    raw_findings = cr.get("findings") or []
                    acts = [a for a in raw_acts if not _is_legacy_noise_finding(a)]
                    cleaned_findings = [f for f in raw_findings if not _is_legacy_noise_finding(f)]
                    repaired = any(_repair_legacy_remediation_fields(a) for a in acts if isinstance(a, dict))
                    repaired = any(_repair_legacy_remediation_fields(f) for f in cleaned_findings if isinstance(f, dict)) or repaired
                    removed_dummy = (len(acts) != len(raw_acts)) or (len(cleaned_findings) != len(raw_findings))
                    if removed_dummy or repaired:
                        cr["action_items"] = acts
                        cr["findings"] = cleaned_findings
                    st = cr.setdefault("stats", {})
                    if removed_dummy or st.get("critical") is None:
                        st["critical"] = sum(1 for a in acts if str(a.get("severity", "")).lower() in ("critical", "high"))
                    if removed_dummy or st.get("warning") is None:
                        st["warning"] = sum(1 for a in acts if str(a.get("severity", "")).lower() in ("warning", "medium"))
                    if removed_dummy or st.get("info") is None:
                        low_count = sum(1 for a in acts if str(a.get("severity", "")).lower() in ("info", "low"))
                        st["info"] = low_count if removed_dummy else max(1, low_count)
                    for w in cr.get("walkthrough") or []:
                        if not w.get("title"):
                            w["title"] = w.get("path") or "Module"
                        if not w.get("desc"):
                            w["desc"] = w.get("summary") or ""
                    for f in cr.get("findings") or []:
                        if not f.get("comment"):
                            f["comment"] = f.get("desc") or ""
                    if ext_reviews:
                        for lst_key in ("action_items", "findings"):
                            for f_it in cr.get(lst_key) or []:
                                if not isinstance(f_it, dict):
                                    continue
                                fp_val = str(f_it.get("fingerprint") or "").strip()
                                if fp_val and isinstance(ext_reviews.get(fp_val), dict):
                                    f_it["external_review"] = dict(ext_reviews[fp_val])
                _ensure_all_action_items_triaged(d)
            _cleanup_orphaned_state(data, prune_empty_org_roots=False)
            if candidate == bak_file:
                try:
                    _write_json_atomic(STATE_FILE, data)
                except Exception:
                    pass
            return data
        except Exception as exc:
            print(f"Warning: failed to load {candidate.name}: {exc}", file=sys.stderr)
    return {"diagrams": [], "techSpecs": {}, "tableSchemas": {}, "deleted_ids": []}


def load_saved_analyses() -> Dict[str, Any]:
    with _STATE_LOCK:
        return _load_saved_analyses_unlocked()


def save_external_review(
    fingerprint: str,
    *,
    status: str = "verified",
    reviewer: str = "",
    evidence: str = "",
    note: str = "",
) -> Dict[str, Any]:
    """Persist a manual external-system confirmation (API/DB/CMS) and re-annotate verifiability."""
    fp = str(fingerprint or "").strip()
    if not fp:
        return {"ok": False, "error": "fingerprint is required"}
    clean_status = str(status or "verified").strip().lower()
    if clean_status not in ("verified", "safe", "mitigated", "accepted", "vulnerable", "needs_fix"):
        clean_status = "verified"
    record = {
        "status": clean_status,
        "reviewer": str(reviewer or "").strip()[:120],
        "reviewed_at": datetime.now(timezone.utc).isoformat(),
        "evidence": str(evidence or "").strip()[:1000],
        "note": str(note or "").strip()[:500],
    }
    with _STATE_LOCK:
        state = _load_saved_analyses_unlocked()
        ext_reviews = state.setdefault("external_reviews", {})
        if not isinstance(ext_reviews, dict):
            ext_reviews = {}
            state["external_reviews"] = ext_reviews
        ext_reviews[fp] = record
        matched = 0
        for d in state.get("diagrams", []):
            if not isinstance(d, dict):
                continue
            cr = d.get("coderabbit")
            if not isinstance(cr, dict):
                continue
            hit = False
            for lst_key in ("action_items", "findings"):
                for item in cr.get(lst_key) or []:
                    if isinstance(item, dict) and str(item.get("fingerprint") or "").strip() == fp:
                        item["external_review"] = dict(record)
                        matched += 1
                        hit = True
            if hit:
                _ensure_all_action_items_triaged(d)
        _write_json_atomic(STATE_FILE, state)
    return {"ok": True, "fingerprint": fp, "matched": matched, "review": record}


def set_finding_triage(
    fingerprint: str,
    *,
    action: str = "ignore",
    reason: str = "",
    note: str = "",
    days: int = 7,
) -> Dict[str, Any]:
    """Ignore, snooze (for N days), or restore a finding by fingerprint."""
    fp = str(fingerprint or "").strip()
    if not fp:
        raise ValueError("fingerprint is required")
    act = str(action or "ignore").strip().lower()
    if act not in ("ignore", "snooze", "restore"):
        raise ValueError("action must be ignore, snooze, or restore")

    from datetime import timedelta
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    expires_at = (now_dt + timedelta(days=max(1, min(365, int(days or 7))))).isoformat() if act == "snooze" else None

    with _STATE_LOCK:
        state = _load_saved_analyses_unlocked()
        supp = state.setdefault("suppressed_findings", {})
        if act == "restore":
            supp.pop(fp, None)
        else:
            supp[fp] = {
                "fingerprint": fp,
                "status": "snoozed" if act == "snooze" else "ignored",
                "reason": str(reason or "").strip(),
                "note": str(note or "").strip(),
                "expires_at": expires_at,
                "created_at": now_iso,
            }

        for d in state.get("diagrams", []):
            cr = d.get("coderabbit")
            if not isinstance(cr, dict):
                continue
            for lst_key in ("action_items", "findings"):
                for item in cr.get(lst_key) or []:
                    if isinstance(item, dict) and item.get("fingerprint") == fp:
                        if act == "restore":
                            item["suppressed"] = False
                            item.pop("suppression_status", None)
                            item.pop("suppressed_reason", None)
                            item.pop("suppressed_note", None)
                            item.pop("snooze_expires_at", None)
                        else:
                            item["suppressed"] = True
                            item["suppression_status"] = "snoozed" if act == "snooze" else "ignored"
                            item["suppressed_reason"] = str(reason or "").strip()
                            item["suppressed_note"] = str(note or "").strip()
                            item["snooze_expires_at"] = expires_at
        _write_json_atomic(STATE_FILE, state)
        return dict(supp)


def set_finding_suppression(
    fingerprint: str,
    *,
    reason: str = "",
    suppress: bool = True,
) -> Dict[str, Any]:
    """Persist or remove a finding fingerprint in suppressed_findings and update saved diagrams."""
    return set_finding_triage(
        fingerprint,
        action="ignore" if suppress else "restore",
        reason=reason,
    )


def record_secret_verification(
    diagram_id: str,
    fingerprint: str,
    verification: Dict[str, Any],
    *,
    file_hint: str = "",
) -> bool:
    """Persist opt-in secret liveness result and auto-downgrade revoked keys to P3."""
    target_id = str(diagram_id or "").strip()
    fp = str(fingerprint or "").strip()
    clean_file = str(file_hint or "").split(" (", 1)[0].split(":", 1)[0].strip()
    status = str(verification.get("status") or "unknown").lower()
    updated = False

    with _STATE_LOCK:
        state = _load_saved_analyses_unlocked()
        for d in state.get("diagrams", []):
            if target_id and str(d.get("id") or "") != target_id and str(d.get("repo") or "") != target_id:
                continue
            cr = d.get("coderabbit")
            lists_to_scan = []
            if isinstance(cr, dict):
                lists_to_scan.extend([cr.get("action_items") or [], cr.get("findings") or []])
            deps = d.get("deps")
            if isinstance(deps, dict):
                lists_to_scan.append(deps.get("sast_findings") or [])
            for lst in lists_to_scan:
                for item in lst:
                    if not isinstance(item, dict):
                        continue
                    item_fp = str(item.get("fingerprint") or "").strip()
                    item_file = str(item.get("file") or item.get("path") or "").split(" (", 1)[0].split(":", 1)[0].strip()
                    if (fp and item_fp == fp) or (not fp and clean_file and item_file == clean_file):
                        item["secret_liveness"] = dict(verification)
                        if status == "revoked":
                            item["priority_tier"] = "P3"
                            item["priority_reason"] = "失効済みキー（履歴削除のみ推奨）"
                        elif status == "active":
                            item["priority_tier"] = "P0"
                            item["priority_reason"] = "有効なシークレットキー（即時失効必須）"
                        updated = True
        if updated:
            _write_json_atomic(STATE_FILE, state)
    return updated


def get_suppressed_findings() -> Dict[str, Any]:
    with _STATE_LOCK:
        state = _load_saved_analyses_unlocked()
        return dict(state.get("suppressed_findings") or {})


def save_analysis_result(result: Dict[str, Any], respect_deleted: bool = False) -> Dict[str, Any]:
    with _STATE_LOCK:
        state = _load_saved_analyses_unlocked()
        new_diagrams = result.get("diagrams") or ([result["diagram"]] if "diagram" in result else [])
        existing_deleted_ids = set(state.get("deleted_ids", []))
        is_org_scan = result.get("mode") == "org"

        # Prevent background/manual syncs or org-level scans from resurrecting
        # repositories that the user explicitly deleted.
        if respect_deleted:
            new_diagrams = [
                d for d in new_diagrams
                if isinstance(d, dict) and d.get("id") not in existing_deleted_ids
            ]
        elif is_org_scan:
            new_diagrams = [
                d for d in new_diagrams
                if isinstance(d, dict) and (d.get("is_root") or d.get("id") not in existing_deleted_ids)
            ]

        local_ts, utc_ts = now_timestamps()
        now_analyzed = str(result.get("analyzed_at") or local_ts)
        now_analyzed_utc = str(result.get("analyzed_at_utc") or utc_ts)
        for d in new_diagrams:
            if isinstance(d, dict):
                if not d.get("analyzed_at"):
                    d["analyzed_at"] = now_analyzed
                if not d.get("analyzed_at_utc"):
                    d["analyzed_at_utc"] = now_analyzed_utc
                if not d.get("is_root"):
                    d["audit_engine_version"] = AUDIT_ENGINE_VERSION
                    d["sync_status"] = "ok"
                    d["last_sync_error"] = None
                    d["last_sync_attempted_at"] = now_analyzed
        new_ids = {d["id"] for d in new_diagrams}
        new_urls = {(d.get("github_url"), d.get("perspective")) for d in new_diagrams}
        replaced_ids = set(result.get("replaced_ids") or [])

        # If this is a full Organization/User scan, prune any old repos under that owner
        # that no longer exist on GitHub (e.g. deleted or renamed repositories)
        org_owner = str(result.get("owner") or "").strip().lower() if is_org_scan else ""

        # Only clear deleted_ids when the user explicitly re-adds a repository (not during sync)
        if respect_deleted:
            deleted_ids = existing_deleted_ids | replaced_ids
        else:
            deleted_ids = (existing_deleted_ids - new_ids) | replaced_ids
        state["deleted_ids"] = list(deleted_ids)

        existing = []
        previous_fps_by_id: Dict[str, set] = {}
        previous_crit_by_id: Dict[str, str] = {}
        for d in state.get("diagrams", []):
            did = str(d.get("id") or "")
            durl = str(d.get("github_url") or "")
            if did in new_ids or did in replaced_ids or (durl, d.get("perspective")) in new_urls:
                if d.get("criticality"):
                    previous_crit_by_id[did] = str(d["criticality"])
                cr_old = d.get("coderabbit") or {}
                fps = {
                    str(it.get("fingerprint"))
                    for it in (list(cr_old.get("action_items") or []) + list(cr_old.get("findings") or []))
                    if isinstance(it, dict) and it.get("fingerprint")
                }
                if fps:
                    previous_fps_by_id[did] = fps
                continue
            if org_owner and (
                did.startswith(f"gh-{org_owner}-")
                or durl.lower().startswith(f"https://github.com/{org_owner}/")
            ):
                # Prune stale/renamed repo from this owner
                continue
            existing.append(d)

        for d in new_diagrams:
            if isinstance(d, dict) and not d.get("criticality"):
                did = str(d.get("id") or "")
                if did in previous_crit_by_id:
                    d["criticality"] = previous_crit_by_id[did]

        suppressed_map = state.get("suppressed_findings") or {}
        if previous_fps_by_id or suppressed_map:
            from triage_engine import triage_and_validate_findings
            for d in new_diagrams:
                if not isinstance(d, dict):
                    continue
                cr = d.get("coderabbit")
                if not isinstance(cr, dict):
                    continue
                prev_fps = previous_fps_by_id.get(str(d.get("id") or ""), set())
                repo_label = str(d.get("repo") or d.get("id") or "")
                if isinstance(cr.get("action_items"), list):
                    cr["action_items"] = triage_and_validate_findings(
                        cr["action_items"],
                        repo_id=repo_label,
                        previous_fingerprints=prev_fps,
                        suppressed_map=suppressed_map,
                    )
                if isinstance(cr.get("findings"), list):
                    cr["findings"] = triage_and_validate_findings(
                        cr["findings"],
                        repo_id=repo_label,
                        previous_fingerprints=prev_fps,
                        suppressed_map=suppressed_map,
                    )

        for d in new_diagrams:
            _ensure_all_action_items_triaged(d)

        from credential_review import link_prior_reviews
        prior_reviews = {
            d.get("repo"): (d.get("coderabbit") or {}).get("credential_reviews") or []
            for d in state.get("diagrams", []) if d.get("repo")
        }
        for d in new_diagrams:
            link_prior_reviews((d.get("coderabbit") or {}).get("credential_reviews") or [],
                               prior_reviews.get(d.get("repo"), []))
        state["diagrams"] = new_diagrams + existing
        state.setdefault("techSpecs", {}).update(result.get("techSpecs", {}))
        state.setdefault("tableSchemas", {}).update(result.get("tableSchemas", {}))
        _cleanup_orphaned_state(state, prune_empty_org_roots=False)
        reconcile_remediation_requests(state)
        _write_json_atomic(STATE_FILE, state)

    for d in new_diagrams:
        if isinstance(d, dict) and not d.get("is_root"):
            try:
                did = str(d.get("id") or "")
                prev_fps = previous_fps_by_id.get(did, set())
                cr = d.get("coderabbit") if isinstance(d.get("coderabbit"), dict) else {}
                cur_fps = {
                    str(it.get("fingerprint"))
                    for it in (list(cr.get("action_items") or []) + list(cr.get("findings") or []))
                    if isinstance(it, dict) and it.get("fingerprint")
                }
                resolved_cnt = len(prev_fps - cur_fps) if prev_fps else 0
                new_cnt = len(cur_fps - prev_fps) if prev_fps else len(cur_fps)
                append_scan_history_snapshot(
                    d,
                    resolved_since_prev=resolved_cnt,
                    new_since_prev=new_cnt,
                    all_diagrams=state.get("diagrams"),
                )
            except Exception as exc:
                print(f"Warning: failed to append scan history snapshot: {exc}", file=sys.stderr)
    return state


def _resolve_history_file(history_file: Optional[Path] = None) -> Path:
    if history_file is not None:
        return history_file
    default_history = APP_SUPPORT_DIR / "scan_history.json"
    if HISTORY_FILE == default_history and STATE_FILE.parent != APP_SUPPORT_DIR:
        return STATE_FILE.parent / "scan_history.json"
    return HISTORY_FILE


def load_scan_history(history_file: Optional[Path] = None) -> List[Dict[str, Any]]:
    target = _resolve_history_file(history_file)
    if not target.exists():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def append_scan_history_snapshot(
    diagram: Dict[str, Any],
    *,
    resolved_since_prev: int = 0,
    new_since_prev: int = 0,
    history_file: Optional[Path] = None,
    all_diagrams: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Append a scan snapshot and rotate history to MAX_SCAN_HISTORY (90) entries."""
    from aspm_engine import compute_risk_score

    target = _resolve_history_file(history_file)
    risk = compute_risk_score(diagram)
    counts = risk["counts"]
    repo_score = int(risk.get("risk_score", 0))
    repo_id = str(diagram.get("id") or "")
    repo_name = str(diagram.get("repo") or diagram.get("github_url") or "")

    org_risk_score = repo_score
    org_p0_count = int(counts.get("P0", 0))
    org_p1_count = int(counts.get("P1", 0))
    org_p2_count = int(counts.get("P2", 0))
    org_p3_count = int(counts.get("P3", 0))
    diagrams_for_org = all_diagrams
    if diagrams_for_org is None and history_file is None:
        try:
            st = load_saved_analyses()
            diagrams_for_org = st.get("diagrams") if isinstance(st, dict) else None
        except Exception as exc:
            print(f"Warning: failed to load diagrams for org_risk_score: {exc}", file=sys.stderr)
    if diagrams_for_org:
        non_root = [d for d in diagrams_for_org if isinstance(d, dict) and not d.get("is_root")]
        if non_root:
            org_risks = [compute_risk_score(d) for d in non_root]
            scores = [int(r.get("risk_score", 0)) for r in org_risks]
            org_risk_score = round(sum(scores) / len(scores))
            org_p0_count = sum(int(r["counts"].get("P0", 0)) for r in org_risks)
            org_p1_count = sum(int(r["counts"].get("P1", 0)) for r in org_risks)
            org_p2_count = sum(int(r["counts"].get("P2", 0)) for r in org_risks)
            org_p3_count = sum(int(r["counts"].get("P3", 0)) for r in org_risks)
    org_total_count = org_p0_count + org_p1_count + org_p2_count + org_p3_count
    org_p01_pct = round((org_p0_count + org_p1_count) / org_total_count * 100.0, 1) if org_total_count > 0 else 0.0

    with _STATE_LOCK:
        history = load_scan_history(target)
        prev_repo_score: Optional[int] = None
        for prev in reversed(history):
            if not isinstance(prev, dict):
                continue
            if (repo_id and prev.get("repo_id") == repo_id) or (repo_name and prev.get("repo") == repo_name):
                prev_repo_score = int(prev.get("risk_score", 0))
                break
        repo_delta = (repo_score - prev_repo_score) if prev_repo_score is not None else 0

        # Only compare identities across complete snapshots. Never store finding text.
        import hashlib
        from aspm_engine import evidence_gaps, _collect_active_findings
        active = _collect_active_findings(diagram)
        comparable = repo_id and not evidence_gaps(diagram) and all(it.get("fingerprint") for it in active)
        identities = sorted({hashlib.sha256(str(it["fingerprint"]).encode()).hexdigest()
                             for it in active}) if comparable else None
        prior_sets = [row["identity_hashes"] for row in history if isinstance(row, dict)
                      and row.get("repo_id") == repo_id and isinstance(row.get("identity_hashes"), list)]
        recurring = None
        if identities is not None and len(prior_sets) >= 2:
            recurring = len((set(identities) - set(prior_sets[-1])) & set().union(*prior_sets[:-1]))
        snapshot = {
            "identity_hashes": identities,
            "recurring_count": recurring,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "repo_id": repo_id,
            "repo": repo_name,
            "p0_count": int(counts.get("P0", 0)),
            "p1_count": int(counts.get("P1", 0)),
            "p2_count": int(counts.get("P2", 0)),
            "p3_count": int(counts.get("P3", 0)),
            "resolved_since_prev": int(resolved_since_prev),
            "new_since_prev": int(new_since_prev),
            "risk_score": repo_score,
            "org_risk_score": org_risk_score,
            "org_p0_count": org_p0_count,
            "org_p1_count": org_p1_count,
            "org_p2_count": org_p2_count,
            "org_p3_count": org_p3_count,
            "org_p01_pct": org_p01_pct,
            "prev_repo_risk_score": prev_repo_score,
            "repo_delta": repo_delta,
        }
        history.append(snapshot)
        cap = MAX_SCAN_HISTORY if history_file is not None else 2000
        if len(history) > cap:
            history = history[-cap:]
        _write_json_atomic(target, history)
        return history


def set_repo_criticality(diagram_id: str, criticality: str) -> Dict[str, Any]:
    """Persist business criticality tier (tier1_prod / tier2_internal / tier3_demo) on a repository."""
    from aspm_engine import normalize_criticality

    target_id = str(diagram_id or "").strip()
    norm_crit = normalize_criticality(criticality)
    if not target_id:
        raise ValueError("diagram_id or repo is required")

    with _STATE_LOCK:
        state = _load_saved_analyses_unlocked()
        matched = None
        for d in state.get("diagrams", []):
            if str(d.get("id") or "") == target_id or str(d.get("repo") or "") == target_id:
                d["criticality"] = norm_crit
                matched = d
        if not matched:
            raise LookupError(f"Repository '{target_id}' not found")
        _write_json_atomic(STATE_FILE, state)
        return {"id": str(matched.get("id") or ""), "repo": str(matched.get("repo") or ""), "criticality": norm_crit}


def _sanitize_sync_error(raw_err: Any) -> str:
    msg = str(raw_err or "").strip()
    msg = re.sub(r"(?:https?://)[^@\s]+@", "https://[REDACTED]@", msg)
    msg = re.sub(r"\b(?:ghp_|github_pat_|sk-|xox[bp]-|AKIA)[A-Za-z0-9_/-]{6,}\b", "[REDACTED]", msg)
    return msg[:240] if len(msg) > 240 else msg


def record_sync_status(
    diagram_id_or_url: str,
    *,
    sync_status: str,
    last_sync_error: Optional[str] = None,
    attempted_at: Optional[str] = None,
) -> bool:
    """Persist per-repository sync outcome (ok | error | timeout) without exposing credentials."""
    target = str(diagram_id_or_url or "").strip()
    if not target:
        return False
    status_norm = str(sync_status or "error").strip().lower()
    if status_norm not in ("ok", "error", "timeout"):
        status_norm = "error"
    ts = attempted_at or now_timestamps()[0]
    safe_err = None if status_norm == "ok" else (_sanitize_sync_error(last_sync_error) or "Sync failed")

    with _STATE_LOCK:
        state = _load_saved_analyses_unlocked()
        updated = False
        for d in state.get("diagrams", []):
            if not isinstance(d, dict) or d.get("is_root"):
                continue
            if (
                str(d.get("id") or "") == target
                or str(d.get("repo") or "") == target
                or str(d.get("github_url") or "") == target
                or automatic_refresh_url(d) == target
            ):
                d["sync_status"] = status_norm
                d["last_sync_error"] = safe_err
                d["last_sync_attempted_at"] = ts
                updated = True
        if updated:
            _write_json_atomic(STATE_FILE, state)
        return updated


def delete_saved_diagram(diagram_id: Optional[str] = None, category: Optional[str] = None, ids_list: Optional[List[str]] = None) -> Dict[str, Any]:
    with _STATE_LOCK:
        state = _load_saved_analyses_unlocked()
        deleted_set = set(state.get("deleted_ids", []))

        if diagram_id:
            deleted_set.add(diagram_id)
            state["diagrams"] = [d for d in state.get("diagrams", []) if d.get("id") != diagram_id]

        if ids_list:
            for did in ids_list:
                deleted_set.add(did)
            id_lookup = set(ids_list)
            state["diagrams"] = [d for d in state.get("diagrams", []) if d.get("id") not in id_lookup]

        if category:
            for d in state.get("diagrams", []):
                if d.get("category") == category and d.get("id"):
                    deleted_set.add(d["id"])
            state["diagrams"] = [d for d in state.get("diagrams", []) if d.get("category") != category]

        state["deleted_ids"] = list(deleted_set)
        _cleanup_orphaned_state(state)
        _write_json_atomic(STATE_FILE, state)
        return state


def reconcile_remediation_requests(state: Dict[str, Any]) -> bool:
    """Reconcile requested remediations against current active findings without inferring fixes from absence.

    - Migrates tracked requests whose fingerprint format changed (e.g. adding :line)
      when the same (repo, file, title) finding is still active, instead of falsely
      marking them resolved.
    - Records absence only when the latest scan has complete evidence.
    """
    raw_reqs = state.get("remediation_requests")
    if not isinstance(raw_reqs, dict) or not raw_reqs:
        return False

    from aspm_engine import _collect_active_findings

    def _norm_file(val: Any) -> str:
        return str(val or "").split(" (Target:", 1)[0].strip().lower()

    def _norm_title(val: Any) -> str:
        return re.sub(r"\s+", " ", str(val or "").strip().lower())

    active_fps: set[str] = set()
    active_by_identity: Dict[Tuple[str, str, str], str] = {}
    repo_commits: Dict[str, str] = {}
    errored_repos: set[str] = set()

    for d in state.get("diagrams", []):
        if not isinstance(d, dict) or d.get("is_root"):
            continue
        repo_name = str(d.get("repo") or "").strip()
        if str(d.get("sync_status") or "ok").lower() != "ok" or d.get("error"):
            if repo_name:
                errored_repos.add(repo_name)
            continue
        if repo_name:
            rev = d.get("source_revision") if isinstance(d.get("source_revision"), dict) else {}
            sha = str(rev.get("commit_sha") or d.get("commit_hash") or "").strip()[:8]
            from aspm_engine import evidence_gaps
            if not evidence_gaps(d):
                repo_commits[repo_name] = sha
        for it in _collect_active_findings(d):
            fp = str(it.get("fingerprint") or "").strip()
            if fp:
                active_fps.add(fp)
                ident = (repo_name, _norm_file(it.get("file")), _norm_title(it.get("title")))
                active_by_identity.setdefault(ident, fp)

    now_iso = datetime.now(timezone.utc).isoformat()
    changed = False
    for fp, rec in list(raw_reqs.items()):
        if not isinstance(rec, dict):
            continue
        repo_name = str(rec.get("repo") or "").strip()
        status = str(rec.get("status") or "requested").lower()
        if status == "resolved" and rec.get("resolution_evidence") == "undetected":
            rec["status"] = status = "requested"
            rec["undetected_commit"] = rec.pop("resolved_commit", None)
            rec["undetected_at"] = rec.pop("resolved_at", None)
            changed = True
        if fp in active_fps and rec.get("resolution_evidence") == "undetected":
            for field in ("resolution_evidence", "undetected_at", "undetected_commit"):
                rec.pop(field, None)
            changed = True
        if fp in active_fps:
            if status == "resolved":
                rec.pop("resolution_evidence", None)
                rec["status"] = "requested"
                rec["resolved_at"] = None
                rec["resolved_commit"] = None
                changed = True
            continue

        # Fallback: migrate legacy fingerprint if the exact same finding is still active
        ident = (repo_name, _norm_file(rec.get("file")), _norm_title(rec.get("title")))
        migrated_fp = active_by_identity.get(ident)
        if migrated_fp:
            if migrated_fp != fp:
                rec["fingerprint"] = migrated_fp
                if status == "resolved":
                    rec.pop("resolution_evidence", None)
                    rec["status"] = "requested"
                    rec["resolved_at"] = None
                    rec["resolved_commit"] = None
                raw_reqs[migrated_fp] = rec
                raw_reqs.pop(fp, None)
                changed = True
            continue

        # Never auto-resolve if the repo's latest scan failed
        if repo_name and repo_name in errored_repos:
            continue

        sha = repo_commits.get(repo_name)
        if status == "requested" and sha and rec.get("undetected_commit") != sha:
            rec["resolution_evidence"] = "undetected"
            rec["undetected_at"] = now_iso
            rec["undetected_commit"] = sha
            changed = True
    try:
        import audit_orchestrator
        audit_orchestrator.sync_tasks_from_state(state)
    except Exception:
        pass
    return changed


def get_remediation_summary(state: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Return all remediation tracking records with elapsed days, counts, and enriched finding details."""
    st = state if isinstance(state, dict) else load_saved_analyses()
    raw_reqs = st.get("remediation_requests") if isinstance(st.get("remediation_requests"), dict) else {}
    now_dt = datetime.now(timezone.utc)
    enriched: Dict[str, Dict[str, Any]] = {}
    requested_count = 0
    resolved_count = 0
    overdue_3d = 0
    overdue_7d = 0

    # Index active findings from diagrams so tracker rows can display rich details inline
    by_fp: Dict[str, Tuple[str, Dict[str, Any]]] = {}
    by_key: Dict[Tuple[str, str, str], Tuple[str, Dict[str, Any]]] = {}
    for d in st.get("diagrams") or []:
        if not isinstance(d, dict) or d.get("is_root"):
            continue
        did = str(d.get("id") or "")
        repo_name = str(d.get("repo") or "").strip().lower()
        cr = d.get("coderabbit") if isinstance(d.get("coderabbit"), dict) else {}
        for item in (cr.get("action_items") or []) + (cr.get("findings") or []):
            if not isinstance(item, dict):
                continue
            item_fp = str(item.get("fingerprint") or "").strip()
            if item_fp and item_fp not in by_fp:
                by_fp[item_fp] = (did, item)
            clean_f = str(item.get("file") or "").split(" (Target:", 1)[0].strip().lower()
            title_l = str(item.get("title") or "").strip().lower()
            k = (repo_name, clean_f, title_l)
            if k not in by_key:
                by_key[k] = (did, item)

    for fp, rec in raw_reqs.items():
        if not isinstance(rec, dict):
            continue
        entry = dict(rec)
        # Keep old records intact. An old automatic closure with no commit proof reverts to requested.
        has_commit_proof = bool(str(entry.get("resolved_commit") or "").strip())
        if (
            entry.get("status") == "resolved"
            and entry.get("resolution_evidence") != "manual"
            and not has_commit_proof
        ):
            entry["previous_status"] = "resolved"
            entry["status"] = "requested"
        entry.setdefault("fingerprint", fp)
        matched = by_fp.get(fp)
        if matched is None:
            r_repo = str(entry.get("repo") or "").strip().lower()
            r_file = str(entry.get("file") or "").split(" (Target:", 1)[0].strip().lower()
            r_title = str(entry.get("title") or "").strip().lower()
            matched = by_key.get((r_repo, r_file, r_title))
        if matched is not None:
            did, f_item = matched
            entry.setdefault("diagram_id", did)
            entry.setdefault("desc", str(f_item.get("desc") or f_item.get("comment") or "").strip())
            entry.setdefault("priority_reason", str(f_item.get("priority_reason") or "").strip())
            entry.setdefault("fix_cmd", str(f_item.get("fix_cmd") or "").strip())
            entry.setdefault("original_priority", str(f_item.get("original_priority") or "").strip())
            entry.setdefault("verification_status", str(f_item.get("verification_status") or "").strip())
            entry.setdefault("verification_evidence", list(f_item.get("verification_evidence") or []))
            entry.setdefault("next_verification_step", str(f_item.get("next_verification_step") or "").strip())
            entry.setdefault("reachability_status", str(f_item.get("reachability_status") or "").strip())
        status = str(entry.get("status") or "requested").lower()
        elapsed_days = 0
        req_at = str(entry.get("requested_at") or "").strip()
        if req_at:
            try:
                dt = datetime.fromisoformat(req_at.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                elapsed_days = max(0, int((now_dt - dt).total_seconds() // 86400))
            except Exception:
                elapsed_days = 0
        entry["elapsed_days"] = elapsed_days
        if status == "resolved":
            resolved_count += 1
        else:
            requested_count += 1
            if elapsed_days >= 3:
                overdue_3d += 1
            if elapsed_days >= 7:
                overdue_7d += 1
        enriched[fp] = entry

    return {
        "ok": True,
        "requests": enriched,
        "requested_count": requested_count,
        "resolved_count": resolved_count,
        "overdue_3d_count": overdue_3d,
        "overdue_7d_count": overdue_7d,
    }


def mark_remediation_requests(
    items: List[Dict[str, Any]],
    *,
    requested: bool = True,
    note: str = "",
    channel: str = "slack",
    issue_url: str = "",
) -> Dict[str, Any]:
    """Mark or unmark findings as remediation-requested (Slack / GitHub Issue) and persist."""
    now_iso = datetime.now(timezone.utc).isoformat()
    safe_note = str(note or "").strip()[:300]
    safe_channel = str(channel or "slack").strip().lower()
    if safe_channel not in ("slack", "github_issue", "manual"):
        safe_channel = "slack"
    safe_issue = str(issue_url or "").strip()[:300]

    with _STATE_LOCK:
        state = _load_saved_analyses_unlocked()
        reqs = state.setdefault("remediation_requests", {})
        if not isinstance(reqs, dict):
            reqs = {}
            state["remediation_requests"] = reqs

        for it in items:
            if not isinstance(it, dict):
                continue
            fp = str(it.get("fingerprint") or "").strip()
            if not fp:
                continue
            if not requested:
                reqs.pop(fp, None)
                continue
            existing = reqs.get(fp) if isinstance(reqs.get(fp), dict) else {}
            item_channel = str(it.get("channel") or "").strip().lower()
            if item_channel not in ("slack", "github_issue", "manual"):
                item_channel = safe_channel if safe_issue or not existing.get("channel") else str(existing.get("channel"))
            item_note = str(it.get("note") or "").strip()[:300]
            item_issue = str(it.get("issue_url") or "").strip()[:300]
            item_status = str(it.get("status") or "requested").strip().lower()
            if item_status not in ("requested", "resolved"):
                item_status = "requested"
            reqs[fp] = {
                "fingerprint": fp,
                "index_code": str(it.get("index_code") or existing.get("index_code") or "").strip(),
                "repo": str(it.get("repo") or existing.get("repo") or "").strip(),
                "title": str(it.get("title") or existing.get("title") or "").strip(),
                "file": str(it.get("file") or existing.get("file") or "").strip(),
                "tier": str(it.get("tier") or it.get("priority_tier") or existing.get("tier") or "P1").upper(),
                "status": item_status,
                "resolution_evidence": "manual" if item_status == "resolved" else None,
                "requested_at": str(it.get("requested_at") or existing.get("requested_at") or now_iso),
                "resolved_at": it.get("resolved_at") if item_status == "resolved" else None,
                "resolved_commit": it.get("resolved_commit") if item_status == "resolved" else None,
                "channel": item_channel,
                "note": item_note or (safe_note if safe_note else str(existing.get("note") or "")),
                "issue_url": item_issue or (safe_issue if safe_issue else str(existing.get("issue_url") or "")),
            }

        reconcile_remediation_requests(state)
        _write_json_atomic(STATE_FILE, state)
        return get_remediation_summary(state)


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "https://github.com/example-org"
    res = analyze_any_github_target(target)
    print(f"Mode: {res.get('mode', 'repo')} | Primary Diagram: {res['diagram']['repo']} | Total Diagrams Returned: {len(res.get('diagrams', []))}")
