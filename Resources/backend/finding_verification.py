"""Deterministic finding verification, lockfile resolution, secret redaction,
and unified aggregation/export for RepoAUDT Mac.

Separates scanner priority (`original_priority`) from static verification status
(`verification_status`), evidence (`verification_evidence`), reachability
(`reachability_status`), and next human verification step (`next_verification_step`).
"""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


# ---------------------------------------------------------------------------
# 1. Secret Redaction Guard (never leak raw secret values to UI/logs/CSV/JSON/AI)
# ---------------------------------------------------------------------------

_SECRET_VALUE_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "-----BEGIN PRIVATE KEY [REDACTED]-----",
    ),
    (re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{25,}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{16,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "[REDACTED_JWT]"),
    (
        re.compile(
            r"(?i)(\b(?:password|passwd|secret|secret_?key|api_?key|access_?token|auth_?token|private_?key|hashSecretKey)\b\s*[:=]\s*['\"])([^'\"]{6,})(['\"])"
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(r"(?i)([a-z]+://[^:\s/]+:)([^@\s/]{4,})(@)"),
        r"\1[REDACTED]\3",
    ),
)


def redact_secret_values(text: Any) -> str:
    """Deterministically scrub potential secret literals from any output string."""
    s = str(text or "")
    if not s:
        return ""
    for pat, repl in _SECRET_VALUE_PATTERNS:
        s = pat.sub(repl, s)
    return s


# ---------------------------------------------------------------------------
# 2. P0 Secret Classification
# ---------------------------------------------------------------------------

_TEST_PATH_SEGMENTS = (
    "/__test__/",
    "/__tests__/",
    "/tests/",
    "/test/",
    "/fixtures/",
    "/__fixtures__/",
    "/mocks/",
    "/__mocks__/",
    "/seeds/",
    "/stories/",
)

_EXAMPLE_FILE_SUFFIXES = (".example", ".example.txt", ".sample", ".template")


def is_test_fixture_path(file_path: str) -> bool:
    """Return True if path points to a test, fixture, mock, or example file."""
    clean = str(file_path or "").split(" (Target:", 1)[0].split(":", 1)[0].strip().lower().replace("\\", "/")
    if not clean:
        return False
    base = clean.rsplit("/", 1)[-1]
    padded = f"/{clean}"
    if any(seg in padded for seg in _TEST_PATH_SEGMENTS):
        return True
    if ".test." in base or ".spec." in base or base.startswith("test_"):
        return True
    if base.startswith((".env.example", "env.example", "env.e2e.example")) or base.endswith(_EXAMPLE_FILE_SUFFIXES):
        return True
    return False


def classify_secret_finding(item: Dict[str, Any]) -> Dict[str, Any]:
    """Classify a secret finding into active/history/test-fixture/private-key/tracked-env
    and attach verification metadata without exposing raw values or auto-revoking."""
    file_raw = str(item.get("file") or "")
    file_path = file_raw.split(" (Target:", 1)[0].split(":", 1)[0].strip()
    low_path = file_path.lower().replace("\\", "/")
    base_name = low_path.rsplit("/", 1)[-1]
    title = str(item.get("title") or "")
    desc = str(item.get("desc") or item.get("description") or "")
    low_blob = f"{title} {desc}".lower()
    scanner = str(item.get("scanner") or "").strip().lower()

    original_priority = str(item.get("original_priority") or item.get("priority_tier") or "P0").upper()
    if original_priority not in ("P0", "P1", "P2", "P3"):
        original_priority = "P0"

    sec_ver = item.get("secret_verification") if isinstance(item.get("secret_verification"), dict) else {}
    revoked = str(sec_ver.get("status") or "").lower() in ("revoked", "invalid", "inactive")

    evidence: List[str] = []
    if file_path:
        evidence.append(f"location:{file_path}")
    if scanner:
        evidence.append(f"scanner:{scanner}")

    # Determine secret category
    is_history_only = (
        scanner == "gitleaks-git"
        or bool(item.get("git_history_only"))
        or item.get("in_head") is False
        or "git履歴のみ" in low_blob
        or "履歴のみ" in low_blob
        or "git history" in low_blob
    )
    is_fixture = is_test_fixture_path(file_path)
    is_private_key = (
        base_name.endswith((".pem", ".key", ".p12", ".pfx"))
        or "private-key" in low_blob
        or "private cryptographic key" in low_blob
    )
    is_tracked_env = (
        base_name == ".env"
        or (base_name.startswith(".env.") and not is_fixture)
        or "環境設定ファイルコミット" in title
    )

    if is_fixture:
        v_status = "test_fixture_candidate"
        queue = "test_fixture"
        reach = "dev_or_test_only"
        evidence.append("path_scope:test_or_fixture")
        next_step = (
            "テスト用ダミー値か実キーかを目視確認（本番キーでなければテストフィクスチャとして管理し、"
            "実キー混入時のみ権限者が失効・ローテーションを実施）"
        )
    elif revoked:
        v_status = "revoked_confirmed"
        queue = "security_p0_secret"
        reach = "mitigated"
        evidence.append("revocation:confirmed_revoked")
        next_step = "失効確認済み。コード・Git履歴からの除去と再利用防止（pre-commit/secret scanning）を確認"
    elif is_history_only:
        v_status = "git_history_only_candidate"
        queue = "security_p0_secret"
        reach = "history_only_revocation_unverified"
        evidence.append("presence:git_history_only")
        evidence.append("revocation:unverified")
        next_step = (
            "現行HEADには不在。権限者が該当キーの失効・ローテーションと利用ログを確認"
            "（履歴書き換えやforce-pushはAIで自動実行せず権限者判断で実施）"
        )
    elif is_private_key:
        v_status = "private_key_candidate"
        queue = "security_p0_secret"
        reach = "active_code_revocation_unverified"
        evidence.append("presence:active_head")
        evidence.append("artifact:private_key_file")
        evidence.append("revocation:unverified")
        next_step = (
            "鍵ファイルの実利用有無と紐づく証明書/サービスを権限者が確認し、"
            "有効であれば失効・再発行・シークレットマネージャ移行を実施（値の転載禁止）"
        )
    elif is_tracked_env:
        v_status = "tracked_env_candidate"
        queue = "security_p0_secret"
        reach = "active_code_revocation_unverified"
        evidence.append("presence:active_head")
        evidence.append("artifact:tracked_env_file")
        evidence.append("revocation:unverified")
        next_step = (
            "追跡されている環境設定ファイル内の実キー有無を権限者が確認し、"
            "失効・ローテーションと .gitignore / 環境変数管理への移行を実施"
        )
    else:
        v_status = "active_code_candidate"
        queue = "security_p0_secret"
        reach = "active_code_revocation_unverified"
        evidence.append("presence:active_head")
        evidence.append("revocation:unverified")
        next_step = (
            "現行コードに残存する認証情報候補。権限者が有効性確認・失効/ローテーション・"
            "依存システム・利用ログを確認し、設定移行を実施（自動失効・値転載は行わない）"
        )

    rule_id_low = str(item.get("rule_id") or "").strip().lower()
    is_generic_key_rule = (
        rule_id_low == "generic-api-key"
        or "generic-api-key" in low_blob
    )
    result: Dict[str, Any] = {
        "original_priority": original_priority,
        "verification_status": v_status,
        "verification_evidence": evidence,
        "next_verification_step": next_step,
        "reachability_status": reach,
        "remediation_queue": queue,
        "revocation_status": "revoked_confirmed" if revoked else "revocation_unverified",
        "is_test_fixture_candidate": is_fixture,
    }
    # Generic (non provider-specific) key heuristics inside test/fixture paths are typically
    # UUIDs / dummy request keys: demote P0 -> P3. Provider-specific keys (OpenAI, AWS, private keys)
    # stay at P0 even in tests because they may be real credentials.
    if is_fixture and is_generic_key_rule and not is_private_key:
        result["priority_tier"] = "P3"
        result["priority_reason"] = (
            "テスト/フィクスチャ内の汎用APIキー候補（UUID・ダミー値の可能性が高い）のため P3 へ調整。"
            "プロバイダ固有形式の実キーが混入していないことのみ確認"
        )
        evidence.append("rule:generic-api-key_in_test_fixture")
    return result


# ---------------------------------------------------------------------------
# 3. P1 XSS Context Classifier (React dangerouslySetInnerHTML)
# ---------------------------------------------------------------------------

_DANGEROUS_HTML_EXPR_RE = re.compile(
    r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+)\}\}",
    re.DOTALL,
)

_SANITIZER_TOKENS = (
    "dompurify.sanitize",
    "sanitizehtml(",
    "sanitize_html(",
    "xss(",
    "purify.sanitize",
)

_DYNAMIC_API_DB_TOKENS = (
    "fetch(",
    "axios",
    "usequery",
    "useswr",
    "getserversideprops",
    "prisma",
    "supabase",
    "trpc",
    "graphql",
    "contentful",
    "microcms",
    "sanity",
    "strapi",
    "wordpress",
    "wp-json",
    "/api/",
    "res.json(",
    "response.json(",
    "apiclient",
    "fetchblog",
    "fetcharticle",
    "fetchinterview",
    "getarticle",
    "getblog",
)

_EDITOR_OR_PREVIEW_TOKENS = (
    "onchange",
    "textarea",
    "contenteditable",
    "ckeditor",
    "tiptap",
    "quill",
    "tinymce",
    "react-quill",
    "campaign",
    "preview",
    "draft",
    "bodyhtml",
    "htmlcontent",
    "emailbody",
)

_STATIC_REPO_CONTENT_TOKENS = (
    "fs.readfilesync",
    "readfilesync(",
    "fs.promises",
    "gray-matter",
    "getstaticprops",
    "getstaticpaths",
    "process.cwd()",
    "path.join(",
    "content/blog",
    "content/media",
    "src/data/",
    "data/blog",
    "data/media",
    "articlesdata",
    "mediadata",
    "blogposts",
)

_DYNAMIC_HTML_NAME_TOKENS = (
    "html",
    "body",
    "article",
    "blog",
    "post",
    "content",
    "markup",
    "markdown",
    "template",
    "preview",
    "campaign",
    "email",
    "editor",
    "richtext",
    "description",
)

_STATIC_UI_PROP_NAMES = {
    "title",
    "subtitle",
    "heading",
    "label",
    "caption",
    "note",
    "colorsnote",
    "title_order",
    "text",
    "placeholder",
    "helpertext",
    "badge",
    "tagline",
}


def classify_react_xss_context(
    relative: str,
    src_lines: List[str],
    line: int,
) -> Dict[str, Any]:
    """Classify React `dangerouslySetInnerHTML` by input source and sanitization.

    Returns a dict with:
      - `severity`: None (already safe) | "low" (P3) | "medium" (P2) | "high" (P1)
      - `priority_tier`: None | "P3" | "P2" | "P1"
      - `original_priority`: "P1"
      - `desc`: human-readable Japanese description
      - `verification_status`: machine-readable classification
      - `verification_evidence`: list of factual strings
      - `next_verification_step`: concise verification instruction
      - `reachability_status`: reachability label
      - `remediation_queue`: queue bucket
    """
    full_text = "\n".join(src_lines)
    low_full = full_text.lower()
    ctx_window = "\n".join(src_lines[max(0, line - 6) : min(len(src_lines), line + 4)])
    low_ctx = ctx_window.lower()
    low_rel = str(relative or "").lower().replace("\\", "/")

    # Extract expression passed to __html
    expr = ""
    m = _DANGEROUS_HTML_EXPR_RE.search(ctx_window)
    if m:
        expr = m.group(1).strip()
    low_expr = expr.lower()
    root_var = re.split(r"[.\[\(?\s]", expr, maxsplit=1)[0].strip() if expr else ""
    leaf_prop = expr.rsplit(".", 1)[-1].strip().lower() if "." in expr else low_expr
    low_root = root_var.lower()

    # 1. Already sanitized inline or at variable declaration
    if any(tok in low_ctx for tok in _SANITIZER_TOKENS):
        return {
            "severity": None,
            "priority_tier": None,
            "original_priority": "P1",
            "desc": None,
            "verification_status": "sanitized_upstream",
            "verification_evidence": [f"location:{relative}:{line}", "sanitizer:inline_detected"],
            "next_verification_step": "サニタイザー設定（許可タグ・属性）が過剰でないかを確認",
            "reachability_status": "mitigated",
            "remediation_queue": "mitigated",
        }
    if root_var and re.search(
        rf"\b{re.escape(root_var)}\b\s*=\s*[^\n]*(?:dompurify\.sanitize|sanitizehtml|sanitize_html|xss|purify\.sanitize)\s*\(",
        low_full,
    ):
        return {
            "severity": None,
            "priority_tier": None,
            "original_priority": "P1",
            "desc": None,
            "verification_status": "sanitized_upstream",
            "verification_evidence": [f"location:{relative}:{line}", f"sanitizer:variable_{root_var}_sanitized"],
            "next_verification_step": "サニタイザー設定（許可タグ・属性）が過剰でないかを確認",
            "reachability_status": "mitigated",
            "remediation_queue": "mitigated",
        }

    # 2. JSON-LD <script type="application/ld+json">
    if "json.stringify(" in low_ctx and (
        "application/ld+json" in low_ctx or "jsonld" in low_ctx or "schema" in low_ctx
    ):
        if "\\u003c" in low_ctx or ".replace(/</" in low_ctx:
            return {
                "severity": None,
                "priority_tier": None,
                "original_priority": "P3",
                "desc": None,
                "verification_status": "jsonld_escaped",
                "verification_evidence": [f"location:{relative}:{line}", "context:jsonld", "escape:lt_escaped"],
                "next_verification_step": "既存のSEO構造化データ出力が維持されていることを確認",
                "reachability_status": "mitigated",
                "remediation_queue": "mitigated",
            }
        return {
            "severity": "low",
            "priority_tier": "P3",
            "original_priority": "P3",
            "desc": (
                'JSON-LD (`<script type="application/ld+json">`) で `JSON.stringify()` を直接出力しています。'
                "本文HTMLのXSSとは別枠ですが、値に `</script>` が含まれるとタグ抜けの原因になるため、"
                "`.replace(/</g, '\\\\u003c')` の適用を推奨します。"
            ),
            "verification_status": "jsonld_script_context",
            "verification_evidence": [
                f"location:{relative}:{line}",
                "context:jsonld_script_tag",
                "escape:missing_lt_escape",
            ],
            "next_verification_step": "JSON-LD専用のシリアライズ（< の \\u003c エスケープ）と既存SEO出力への影響を確認",
            "reachability_status": "conditional_input_dependent",
            "remediation_queue": "security_p3_jsonld",
        }

    # 3. Direct i18n / locales (use word-boundary for `t(...)` so `saveDraft(` or `BlogClient(` never false-match!)
    if any(tok in low_ctx for tok in ("locales?.", "locales.", "i18n", "translations")) or re.search(
        r"(?<![a-z0-9_$.])\bt\s*\(", low_ctx
    ):
        return {
            "severity": "medium",
            "priority_tier": "P2",
            "original_priority": "P1",
            "desc": (
                "翻訳・固定文言（`locales` 等）を `dangerouslySetInnerHTML` で描画しています。"
                "外部入力ではないため P2 としました（JSX 化または `DOMPurify.sanitize()` を推奨）。"
            ),
            "verification_status": "static_i18n_or_ui_prop",
            "verification_evidence": [f"location:{relative}:{line}", "input_source:i18n_locales"],
            "next_verification_step": "翻訳辞書の編集権限と将来のCMS連携有無を確認",
            "reachability_status": "static_content_only",
            "remediation_queue": "security_p2_prod",
        }

    if root_var:
        decl_re = re.compile(
            rf"(?:const|let|var)\s+(?:\[\s*)?{re.escape(root_var)}\b[\s\S]{{0,320}}",
            re.IGNORECASE,
        )
        for dm in decl_re.finditer(full_text):
            snippet = dm.group(0).lower()
            if any(tok in snippet for tok in ("locales?.", "locales.", "i18n", "translations", "usetranslations")):
                return {
                    "severity": "medium",
                    "priority_tier": "P2",
                    "original_priority": "P1",
                    "desc": (
                        f"`{expr}` はファイル内で `locales`（翻訳・固定文言）から初期化されています。"
                        "外部入力ではないため P2 として分類しました（JSX 化または `DOMPurify.sanitize()` を推奨）。"
                    ),
                    "verification_status": "static_i18n_or_ui_prop",
                    "verification_evidence": [f"location:{relative}:{line}", f"expr:{expr}", "input_source:i18n_locales"],
                    "next_verification_step": "翻訳辞書の編集権限と将来のCMS連携有無を確認",
                    "reachability_status": "static_content_only",
                    "remediation_queue": "security_p2_prod",
                }

    # 4. Inspect input source signals
    has_editor_setter = False
    if root_var:
        setter_name = f"set{root_var[0].upper()}{root_var[1:]}"
        if setter_name in full_text and any(tok in low_full for tok in ("onchange", "editor", "textarea", "<input")):
            has_editor_setter = True
    has_preview_or_editor = has_editor_setter or (
        any(tok in low_full for tok in ("onchange", "textarea", "editor", "ckeditor", "quill", "tiptap"))
        and any(tok in low_rel or tok in low_full for tok in ("preview", "campaign", "draft", "form"))
    )
    has_api_or_db = any(tok in low_full for tok in _DYNAMIC_API_DB_TOKENS)
    has_static_repo_source = any(tok in low_full for tok in _STATIC_REPO_CONTENT_TOKENS)
    expr_looks_dynamic_html = any(tok in low_expr for tok in _DYNAMIC_HTML_NAME_TOKENS)
    path_is_article = any(
        tok in low_rel
        for tok in ("blog", "article", "interview", "media/[slug]", "campaign", "email", "editor", "cms", "post")
    )

    # 4a. Stored preview / editor input -> P1 (highest XSS priority)
    if has_editor_setter or (has_preview_or_editor and expr_looks_dynamic_html):
        ev = [
            f"location:{relative}:{line}",
            f"expr:{expr or 'unknown'}",
            "input_source:editor_or_stored_preview",
            "sanitizer:none_detected_in_component",
        ]
        if has_api_or_db:
            ev.append("data_flow:api_db_save_and_preview")
        return {
            "severity": "high",
            "priority_tier": "P1",
            "original_priority": "P1",
            "desc": (
                f"エディタ／保存済み下書きプレビューに連動する `{expr or 'html'}` をサニタイズ無しで `dangerouslySetInnerHTML` 描画しています。"
                "Stored / Self-XSS の実リスクがあるため、`isomorphic-dompurify`（`DOMPurify.sanitize()`）の適用と保存側バリデーションが必要です。"
            ),
            "verification_status": "stored_preview_traced",
            "verification_evidence": ev,
            "next_verification_step": "保存API側の上流サニタイズ有無・編集権限（誰がHTMLを保存できるか）およびプレビュー表示の回帰を確認",
            "reachability_status": "prod_path_traced_upstream_unverified",
            "remediation_queue": "security_p1_xss",
        }

    # 4b. Static repo-local HTML/Markdown (no API/DB fetch, no editor) -> P2 (weaker static scope)
    if has_static_repo_source and not has_api_or_db and not has_preview_or_editor:
        return {
            "severity": "medium",
            "priority_tier": "P2",
            "original_priority": "P1",
            "desc": (
                f"リポジトリ内の静的HTML/Markdown（`{expr or 'content'}`）を `dangerouslySetInnerHTML` で描画しています。"
                "外部API/DBやユーザー入力経路は静的確認で見つからないため P2（静的本文）へ分離しました。"
                "将来のCMS化に備え `DOMPurify.sanitize()` の導入を推奨します。"
            ),
            "verification_status": "static_repo_content",
            "verification_evidence": [
                f"location:{relative}:{line}",
                f"expr:{expr or 'unknown'}",
                "input_source:repo_static_markdown_or_html",
                "external_input_path:not_found_statically",
            ],
            "next_verification_step": "コンテンツ格納元の書き込み権限（Git PRレビュー制か外部CMSか）を確認",
            "reachability_status": "static_content_only",
            "remediation_queue": "security_p2_prod",
        }

    # 4c. Dynamic API/DB HTML body -> P1
    if has_api_or_db and (expr_looks_dynamic_html or path_is_article):
        return {
            "severity": "high",
            "priority_tier": "P1",
            "original_priority": "P1",
            "desc": (
                f"API/DB・CMS 由来の動的 HTML 本文（`{expr or 'content'}`）をサニタイズ無しで `dangerouslySetInnerHTML` 描画しています。"
                "XSS リスクがあるため、`isomorphic-dompurify`（`DOMPurify.sanitize()`）を通してから描画してください。"
            ),
            "verification_status": "dynamic_html_unsanitized",
            "verification_evidence": [
                f"location:{relative}:{line}",
                f"expr:{expr or 'unknown'}",
                "input_source:api_or_db_dynamic_html",
                "sanitizer:none_detected_in_component",
            ],
            "next_verification_step": "上流API/CMSでのサニタイズ有無と記事作成・編集権限（信頼境界）を確認",
            "reachability_status": "prod_path_traced_upstream_unverified",
            "remediation_queue": "security_p1_xss",
        }

    # 4d. Article/blog component receiving props without explicit fs/static source -> check if API-backed component (e.g. ArticleContent / BlogClient)
    if (expr_looks_dynamic_html and path_is_article) or (low_expr == "content" and path_is_article):
        return {
            "severity": "high",
            "priority_tier": "P1",
            "original_priority": "P1",
            "desc": (
                f"記事・ブログ本文等（`{expr or 'content'}`）をサニタイズ無しで `dangerouslySetInnerHTML` 描画しています。"
                "上流のデータ元が API/DB/CMS の場合は Stored XSS となるため、`DOMPurify.sanitize()` の適用が必要です。"
            ),
            "verification_status": "dynamic_html_unsanitized",
            "verification_evidence": [
                f"location:{relative}:{line}",
                f"expr:{expr or 'unknown'}",
                "input_source:article_component_prop_unverified_upstream",
                "sanitizer:none_detected_in_component",
            ],
            "next_verification_step": "呼び出し元のデータ取得経路（API/DBか静的ファイルか）、上流サニタイズ、書き込み権限を確認",
            "reachability_status": "upstream_source_unverified",
            "remediation_queue": "security_p1_xss",
        }

    # 5. Presentational UI heading / label / config prop -> P2
    if (
        leaf_prop in _STATIC_UI_PROP_NAMES
        or low_root in _STATIC_UI_PROP_NAMES
        or leaf_prop.endswith(("title", "label", "note", "heading", "caption"))
        or "config" in low_full
        or "locales" in low_full
    ):
        return {
            "severity": "medium",
            "priority_tier": "P2",
            "original_priority": "P1",
            "desc": (
                f"UI 見出し・固定文言用の props（`{expr or 'prop'}`）を `dangerouslySetInnerHTML` で描画しています。"
                "外部入力の直接証拠はないため P2（予防的改善）としました。可能であれば通常の React JSX に置き換えてください。"
            ),
            "verification_status": "static_i18n_or_ui_prop",
            "verification_evidence": [f"location:{relative}:{line}", f"expr:{expr or 'prop'}", "input_source:ui_prop"],
            "next_verification_step": "呼び出し元が固定文言のみか（外部入力が渡らないか）を確認",
            "reachability_status": "static_content_only",
            "remediation_queue": "security_p2_prod",
        }

    return {
        "severity": "medium",
        "priority_tier": "P2",
        "original_priority": "P1",
        "desc": (
            f"非定数 `{expr or 'variable'}` を `dangerouslySetInnerHTML` で描画しています。"
            "データ元が外部入力・CMS の場合は `DOMPurify.sanitize()` を適用してください。"
        ),
        "verification_status": "unverified_html_prop",
        "verification_evidence": [f"location:{relative}:{line}", f"expr:{expr or 'variable'}", "input_source:unverified"],
        "next_verification_step": "データ供給元（API/DBか固定値か）、上流サニタイズ、書き込み権限を確認",
        "reachability_status": "upstream_source_unverified",
        "remediation_queue": "security_p2_prod",
    }


# ---------------------------------------------------------------------------
# 4. P1 Dependency Lockfile Resolution & Advisory Verification
# ---------------------------------------------------------------------------

_SEMVER_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")


def parse_semver_tuple(ver: str) -> Optional[Tuple[int, int, int]]:
    m = _SEMVER_RE.search(str(ver or ""))
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def is_version_at_least(resolved: str, fixed: str) -> Optional[bool]:
    """Compare resolved version against advisory fixed version within same major/semver."""
    rv = parse_semver_tuple(resolved)
    fv = parse_semver_tuple(fixed)
    if rv is None or fv is None:
        return None
    return rv >= fv


def parse_package_lock_versions(lock_path: Path) -> Dict[str, List[str]]:
    """Parse ALL resolved package versions from package-lock.json (v1/v2/v3)."""
    resolved: Dict[str, List[str]] = {}
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return resolved
    if not isinstance(data, dict):
        return resolved

    packages_obj = data.get("packages")
    if isinstance(packages_obj, dict) and packages_obj:
        for pkg_path, meta in packages_obj.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            ver = str(meta.get("version") or "").strip()
            if not ver:
                continue
            name = pkg_path.split("node_modules/")[-1] if "node_modules/" in pkg_path else pkg_path
            name = name.strip()
            if name:
                lst = resolved.setdefault(name, [])
                if ver not in lst:
                    lst.append(ver)
    else:
        # Lockfile v1 fallback
        def _walk_deps(deps_map: Dict[str, Any]) -> None:
            for name, meta in deps_map.items():
                if not isinstance(meta, dict):
                    continue
                ver = str(meta.get("version") or "").strip()
                if ver:
                    lst = resolved.setdefault(name, [])
                    if ver not in lst:
                        lst.append(ver)
                if isinstance(meta.get("dependencies"), dict):
                    _walk_deps(meta["dependencies"])

        if isinstance(data.get("dependencies"), dict):
            _walk_deps(data["dependencies"])
    return resolved


def parse_yarn_lock_versions(lock_path: Path) -> Dict[str, List[str]]:
    """Parse resolved package versions from yarn.lock (v1 classic and v2+/Berry)."""
    resolved: Dict[str, List[str]] = {}
    try:
        text = lock_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return resolved

    current_names: List[str] = []
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        if not line.startswith((" ", "\t")) and line.endswith(":"):
            current_names = []
            header = line[:-1]
            for part in header.split(","):
                spec = part.strip().strip('"').strip("'")
                if not spec:
                    continue
                # Extract package name before @version or @npm:
                if spec.startswith("@"):
                    idx = spec.find("@", 1)
                else:
                    idx = spec.find("@")
                name = spec[:idx].strip() if idx > 0 else spec
                if name and name not in current_names:
                    current_names.append(name)
        elif current_names:
            m = re.match(r'^\s+version(?:\s+|:\s*)"?([^"\s]+)"?', line)
            if m:
                ver = m.group(1).strip()
                if ver and parse_semver_tuple(ver):
                    for name in current_names:
                        lst = resolved.setdefault(name, [])
                        if ver not in lst:
                            lst.append(ver)
                current_names = []
    return resolved


def parse_pnpm_lock_versions(lock_path: Path) -> Dict[str, List[str]]:
    """Parse resolved package versions from pnpm-lock.yaml (v6 and v9)."""
    resolved: Dict[str, List[str]] = {}
    try:
        text = lock_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return resolved

    # Match pnpm v6 (`/next@15.5.29:` or `/@sentry/nextjs@10.40.0:`) and v9 (`next@15.5.29:` or `'@scope/pkg@1.2.3':`)
    pkg_key_re = re.compile(r"^\s{2,4}['\"]?/?(@?[A-Za-z0-9_.\-/]+)@([0-9]+\.[0-9]+\.[0-9A-Za-z.\-]+)(?:\([^)]*\))?['\"]?\s*:")
    in_packages_or_snapshots = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not raw_line.startswith((" ", "\t")) and stripped.endswith(":"):
            section = stripped[:-1]
            in_packages_or_snapshots = section in ("packages", "snapshots")
            continue
        if not in_packages_or_snapshots:
            continue
        m = pkg_key_re.match(raw_line)
        if m:
            name = m.group(1).strip()
            ver = m.group(2).strip().split("_", 1)[0]
            if name and ver:
                lst = resolved.setdefault(name, [])
                if ver not in lst:
                    lst.append(ver)
    return resolved


def resolve_repo_npm_lockfiles(repo_dir: Path) -> Dict[str, Any]:
    """Resolve npm lockfile versions and manifest specs for a repository directory.

    Returns:
      {
        "lockfile_path": "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "",
        "lock_versions": {pkg_name: [ver, ...]},
        "manifest_specs": {pkg_name: {"spec": "^15.3.6", "dep_scope": "prod"|"dev"}},
      }
    """
    manifest_specs: Dict[str, Dict[str, str]] = {}
    pkg_json = repo_dir / "package.json"
    if pkg_json.is_file():
        try:
            pdata = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            for scope_key, scope_label in (("dependencies", "prod"), ("devDependencies", "dev")):
                for k, v in (pdata.get(scope_key) or {}).items():
                    if k not in manifest_specs:
                        manifest_specs[k] = {"spec": str(v), "dep_scope": scope_label}
        except Exception:
            pass

    lockfile_path = ""
    lock_versions: Dict[str, List[str]] = {}
    parse_errors: List[str] = []
    for fname, parser in (
        ("pnpm-lock.yaml", parse_pnpm_lock_versions),
        ("yarn.lock", parse_yarn_lock_versions),
        ("package-lock.json", parse_package_lock_versions),
    ):
        cand = repo_dir / fname
        if cand.is_file():
            parsed = parser(cand)
            if parsed:
                lockfile_path = fname
                lock_versions = parsed
                break
            else:
                try:
                    if cand.stat().st_size > 0:
                        parse_errors.append(fname)
                except OSError:
                    pass

    return {
        "has_lockfile": bool(lockfile_path),
        "lockfile_path": lockfile_path,
        "lock_versions": lock_versions,
        "manifest_specs": manifest_specs,
        "parse_errors": parse_errors,
    }


_CONDITIONAL_REACHABILITY_HINTS: Dict[str, Tuple[str, str]] = {
    "GHSA-4c35-wcg5-mm9h": (
        "conditional_feature_unconfirmed",
        "next-intl の experimental.messages.precompile 有効化有無と本番設定を確認",
    ),
    "GHSA-jrqm-vmqc-gm93": (
        "conditional_feature_unconfirmed",
        "CKEditor 5 の General HTML Support 使用有無と設定を確認",
    ),
    "GHSA-2464-fhr4-w9xw": (
        "conditional_feature_unconfirmed",
        "Next.js Image Optimization と sharp の実導入版および本番デプロイ成果物を確認",
    ),
}


_DEPLOY_IAC_ONLY_PACKAGES = frozenset({
    "aws-cdk-lib",
    "aws-cdk",
    "cdktf",
    "pulumi",
    "@pulumi/pulumi",
    "@pulumi/aws",
    "@aws-cdk/core",
})

_CONDITIONAL_FEATURE_SPECS: Dict[str, Dict[str, Any]] = {
    "GHSA-4c35-wcg5-mm9h": {
        "feature_name": "experimental.messages.precompile",
        "token": "precompile",
        "file_globs": ("*.ts", "*.js", "*.mjs", "*.cjs"),
        "not_used_reason": "next-intl の発生条件（experimental.messages.precompile）がコード内で未検出のため P2（計画更新）へ調整",
        "confirmed_reason": "next-intl の experimental.messages.precompile を検出（P1 優先対応）",
    },
    "GHSA-mchm-gjx6-7h55": {
        "feature_name": "tunnelRoute",
        "token": "tunnelRoute",
        "file_globs": ("next.config.*",),
        "not_used_reason": "@sentry/nextjs の発生条件（tunnelRoute）が next.config で未検出のため P2（計画更新）へ調整",
        "confirmed_reason": "@sentry/nextjs の tunnelRoute が next.config で有効化されていることを確認（P1 優先対応）",
    },
    "GHSA-2p57-rm9w-gvfp": {
        "feature_name": "ip.isPublic()",
        "token": "isPublic(",
        "file_globs": ("*.ts", "*.tsx", "*.js", "*.jsx", "*.mjs", "*.cjs"),
        "not_used_reason": "ip パッケージの発生条件（isPublic() 呼び出し）がコード内で未検出かつ上流修正版なしのため P2（計画整理）へ調整",
        "confirmed_reason": "ip.isPublic() の使用を検出（上流修正版なしのため代替パッケージへの移行が必要）",
    },
}


def check_conditional_feature_in_repo(repo_dir: Optional[Path], advisory_id: str) -> Optional[bool]:
    """Deterministically check whether a conditional advisory feature token exists in repo_dir."""
    if not repo_dir or not repo_dir.is_dir():
        return None
    spec = None
    for k, v in _CONDITIONAL_FEATURE_SPECS.items():
        if k.lower() == str(advisory_id or "").lower():
            spec = v
            break
    if not spec:
        return None
    ignore_dirs = {".git", "node_modules", ".next", "dist", "build", "out", "coverage", ".venv", "venv"}
    token = spec["token"]
    for pat in spec["file_globs"]:
        for p in repo_dir.rglob(pat):
            if not p.is_file():
                continue
            try:
                rel_parts = p.relative_to(repo_dir).parts
            except ValueError:
                continue
            if any(part in ignore_dirs for part in rel_parts):
                continue
            try:
                if token in p.read_text(encoding="utf-8", errors="ignore"):
                    return True
            except OSError:
                continue
    return False


def verify_dependency_finding(
    item: Dict[str, Any],
    *,
    audit_commit_sha: str = "",
    lockfile_path: str = "",
    lock_versions: Optional[List[str]] = None,
    manifest_spec: str = "",
    repo_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Bind a dependency finding to audit SHA, lockfile path, actual resolved version(s),
    and official advisory fixed version, keeping reachability separate from version match."""
    pkg = str(item.get("package_name") or item.get("pkg") or "").strip()
    reported_ver = str(item.get("installed") or item.get("installed_version") or "").strip()
    if not reported_ver:
        m_ver = re.search(r"\bv([0-9]+\.[0-9]+(?:\.[0-9A-Za-z.\-]+)?)", str(item.get("title") or ""))
        if m_ver:
            reported_ver = m_ver.group(1)

    fixed_ver = str(item.get("fixed_version") or item.get("safe_version") or "").strip()
    advisory_ids = re.findall(r"(?:GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|CVE-\d{4}-\d{4,7})", f"{item.get('cve', '')} {item.get('title', '')}", re.IGNORECASE)
    advisory_ids = list(dict.fromkeys(a.upper() if a.upper().startswith("CVE-") else a for a in advisory_ids))

    orig_tier = str(item.get("original_priority") or item.get("priority_tier") or "P2").upper()
    if orig_tier not in ("P0", "P1", "P2", "P3"):
        orig_tier = "P2"

    resolved_list = [str(v).strip() for v in (lock_versions or []) if str(v).strip()]
    evidence: List[str] = []
    if audit_commit_sha:
        evidence.append(f"audit_sha:{audit_commit_sha[:12]}")
    if lockfile_path:
        evidence.append(f"lockfile:{lockfile_path}")
    if manifest_spec:
        evidence.append(f"manifest_spec:{manifest_spec}")
    if reported_ver:
        evidence.append(f"scanner_reported_version:{reported_ver}")
    if resolved_list:
        evidence.append(f"lock_resolved_versions:{','.join(resolved_list)}")
    if fixed_ver:
        evidence.append(f"advisory_fixed_version:{fixed_ver}")
    if advisory_ids:
        evidence.append(f"advisories:{','.join(advisory_ids[:4])}")

    # Conditional reachability check (auto-downgrade P1 -> P2 when required feature is confirmed unused)
    reach_status = "not_verified_static_only"
    cond_next_step = ""
    cond_reason_override = ""
    effective_tier = orig_tier
    for aid in advisory_ids:
        for k, (r_label, step_txt) in _CONDITIONAL_REACHABILITY_HINTS.items():
            if aid.lower() == k.lower():
                reach_status = r_label
                cond_next_step = step_txt
                break
        used = check_conditional_feature_in_repo(repo_dir, aid)
        if used is True:
            spec = next(v for k, v in _CONDITIONAL_FEATURE_SPECS.items() if k.lower() == aid.lower())
            reach_status = "conditional_feature_confirmed"
            evidence.append(f"feature_used:{spec['feature_name']}")
        elif used is False:
            spec = next(v for k, v in _CONDITIONAL_FEATURE_SPECS.items() if k.lower() == aid.lower())
            reach_status = "conditional_feature_not_used"
            evidence.append(f"feature_unused:{spec['feature_name']}")
            if effective_tier == "P1":
                effective_tier = "P2"
                cond_reason_override = spec["not_used_reason"]
            cond_next_step = spec["not_used_reason"]

    # Deploy / IaC-only tool packages (e.g. aws-cdk-lib under infra/) are not production app runtime
    pkg_low = re.sub(r"\s*\([^)]+\)\s*$", "", pkg).strip().lower()
    file_low = str(item.get("file") or item.get("target") or "").lower().replace("\\", "/")
    is_iac_deploy_tool = (
        pkg_low in _DEPLOY_IAC_ONLY_PACKAGES
        or any(seg in f"/{file_low}" for seg in ("/infra/", "/cdk/", "/terraform/"))
    )
    if is_iac_deploy_tool and effective_tier == "P1":
        effective_tier = "P2"
        reach_status = "deploy_or_iac_tool_only"
        evidence.append("scope:deploy_or_iac_tool")
        cond_reason_override = cond_reason_override or "デプロイ・IaC管理用ツール（本番アプリランタイム外）のため P2（計画更新）へ調整"

    if not resolved_list:
        v_status = "manifest_only_unverified"
        next_step = (
            cond_next_step
            or "宣言版（manifest）のみ確認。監査時SHAのlockfileと本番デプロイ成果物の実解決版を確認"
        )
    elif reported_ver and reported_ver in resolved_list:
        v_status = "lock_version_matched"
        next_step = (
            cond_next_step
            or "lockfileの実解決版は一致したが、版の一致は悪用可能性を確定しない。対象機能の到達性と本番デプロイ成果物を確認"
        )
    else:
        # Lockfile resolved version(s) differ from scanner-reported version!
        all_fixed = bool(fixed_ver) and all(
            (is_version_at_least(rv, fixed_ver) is True) for rv in resolved_list
        )
        if all_fixed:
            v_status = "lock_version_differs_fixed"
            reach_status = "fixed_in_audited_lockfile"
            effective_tier = "P3"
            evidence.append(f"version_diff:lock({','.join(resolved_list)})>=fixed({fixed_ver})")
            next_step = (
                f"監査時lockfile({lockfile_path or 'lock'})の実解決版({','.join(resolved_list)})は"
                f"当該アドバイザリの修正版({fixed_ver})以上。本番デプロイ成果物・関連パッケージ（sharp等）・別アドバイザリを確認"
            )
        else:
            v_status = "lock_version_differs_other"
            evidence.append(f"version_diff:reported({reported_ver or '?'})!=lock({','.join(resolved_list)})")
            next_step = (
                f"スキャナ報告版({reported_ver or '不明'})と監査時lockfile実解決版({','.join(resolved_list)})に差異あり。"
                "実解決版に対する公式アドバイザリ影響範囲と本番デプロイ成果物を確認"
            )

    dep_scope = str(item.get("dep_scope") or "").lower()
    queue = "dev_or_sample" if dep_scope == "dev" else (
        "security_p1_dep" if effective_tier == "P1" else "security_p2_prod"
    )
    if v_status == "lock_version_differs_fixed":
        queue = "resolved_in_lockfile"

    result = {
        "original_priority": orig_tier,
        "priority_tier": effective_tier,
        "verification_status": v_status,
        "verification_evidence": evidence,
        "next_verification_step": next_step,
        "reachability_status": reach_status,
        "remediation_queue": queue,
        "audit_commit_sha": audit_commit_sha,
        "lockfile_path": lockfile_path,
        "lock_versions": resolved_list,
        "manifest_spec": manifest_spec,
        "scanner_version": reported_ver,
    }
    if cond_reason_override:
        result["priority_reason"] = cond_reason_override
    return result


# ---------------------------------------------------------------------------
# 5. P1 CI/CD Workflow Evidence Extraction
# ---------------------------------------------------------------------------

_WF_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*(github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|discussion|commits|head_commit|pages|workflow_run)\.[A-Za-z0-9_.\[\]]+))\s*\}\}",
    re.IGNORECASE,
)


def extract_workflow_evidence(
    yaml_text: str,
    *,
    file_path: str = "",
    line: int = 1,
    rule_id: str = "",
    mitigated: bool = False,
) -> Dict[str, Any]:
    """Extract trigger, input trust boundary, runner, and permissions from GitHub Actions YAML."""
    triggers: List[str] = []
    runners: List[str] = []
    permissions: List[str] = []
    untrusted_inputs: List[str] = []

    # Triggers (on: ...)
    m_on_inline = re.search(r"(?m)^on:\s*\[([^\]]+)\]", yaml_text)
    if m_on_inline:
        triggers.extend(t.strip().strip("'\"") for t in m_on_inline.group(1).split(",") if t.strip())
    else:
        m_on_single = re.search(r"(?m)^on:\s*([A-Za-z0-9_\-]+)\s*$", yaml_text)
        if m_on_single:
            triggers.append(m_on_single.group(1).strip())
        else:
            m_on_block = re.search(r"(?ms)^on:\s*\n((?:[ \t]+.*\n?)*)", yaml_text)
            if m_on_block:
                for blk_ln in m_on_block.group(1).splitlines():
                    km = re.match(r"^[ \t]{2}([A-Za-z0-9_\-]+)\s*:", blk_ln)
                    if km and km.group(1) not in triggers:
                        triggers.append(km.group(1))

    # Runners (runs-on:)
    for rm in re.finditer(r"(?m)^\s*runs-on:\s*(.+)$", yaml_text):
        val = rm.group(1).strip().strip("'\"")
        if val and val not in runners:
            runners.append(val)

    # Permissions
    for pm in re.finditer(r"(?m)^\s*permissions:\s*(.*)$", yaml_text):
        val = pm.group(1).strip()
        if val:
            if val not in permissions:
                permissions.append(val)
        else:
            # Capture indented permission lines
            start = pm.end()
            sub_lines = yaml_text[start : start + 400].splitlines()[:8]
            for sl in sub_lines:
                if not sl.strip():
                    continue
                if not sl.startswith((" ", "\t")):
                    break
                p_entry = sl.strip()
                if ":" in p_entry and p_entry not in permissions:
                    permissions.append(p_entry)

    # Untrusted expressions
    for um in _WF_UNTRUSTED_EXPR_RE.finditer(yaml_text):
        expr = um.group(1)
        if expr not in untrusted_inputs:
            untrusted_inputs.append(expr)

    is_self_hosted = any("self-hosted" in r.lower() for r in runners)
    has_pr_trigger = any(t in ("pull_request", "pull_request_target") for t in triggers)

    evidence: List[str] = []
    if file_path:
        evidence.append(f"location:{file_path}:{line}")
    if rule_id:
        evidence.append(f"rule:{rule_id}")
    evidence.append(f"triggers:{','.join(triggers) if triggers else 'unknown'}")
    evidence.append(f"runners:{','.join(runners) if runners else 'unknown'}")
    evidence.append(f"permissions:{','.join(permissions[:6]) if permissions else 'unspecified_default'}")
    if untrusted_inputs:
        evidence.append(f"untrusted_inputs:{','.join(untrusted_inputs[:4])}")
    if is_self_hosted and has_pr_trigger:
        evidence.append("trust_boundary:pr_code_on_self_hosted_runner")
    elif untrusted_inputs:
        evidence.append("trust_boundary:untrusted_event_input_in_workflow")

    if mitigated:
        v_status = "workflow_mitigated"
        reach = "mitigated"
        next_step = "緩和策（checkout SHA固定 / toJSON等）が全ジョブで維持されているかを確認"
    else:
        v_status = "workflow_pattern_matched_ops_unverified"
        reach = "pattern_matched_ops_unverified"
        next_step = (
            "YAMLパターンを静的確認。本番運用条件（フォークPR承認設定、ジョブif条件、ブランチ保護、"
            "self-hosted runnerの分離と実権限）はリポジトリ設定で要確認"
        )

    return {
        "workflow_triggers": triggers,
        "workflow_runners": runners,
        "workflow_permissions": permissions or ["unspecified_default"],
        "workflow_untrusted_inputs": untrusted_inputs,
        "verification_status": v_status,
        "verification_evidence": evidence,
        "next_verification_step": next_step,
        "reachability_status": reach,
    }


# ---------------------------------------------------------------------------
# 6. P2 / P3 Scope Classification & Generic Enricher
# ---------------------------------------------------------------------------

_RUFF_LINT_CODES = ("f401", "f821", "f841", "e501", "w291", "w293", "i001")


def enrich_finding_verification(
    item: Dict[str, Any],
    *,
    audit_commit_sha: str = "",
    repo_lock_info: Optional[Dict[str, Any]] = None,
    repo_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Ensure every finding carries original_priority, verification_status,
    verification_evidence, next_verification_step, reachability_status, and remediation_queue."""
    if not isinstance(item, dict):
        return item

    # Preserve scanner original priority once set
    cur_tier = str(item.get("priority_tier") or "P2").upper()
    if cur_tier not in ("P0", "P1", "P2", "P3"):
        cur_tier = "P2"
    if not item.get("original_priority"):
        item["original_priority"] = cur_tier

    # Skip re-overwriting if already explicitly verified with full metadata
    stale_cicd_queue = (
        item.get("remediation_queue") == "security_p1_cicd" and cur_tier != "P1"
    )
    needs_dep_recheck = (
        cur_tier == "P1"
        and str(item.get("reachability_status") or "") in ("", "not_verified_static_only", "conditional_feature_unconfirmed")
        and (
            str(item.get("category") or "").strip().lower() == "sca"
            or bool(item.get("package_name") or item.get("cve"))
        )
    )
    needs_p2_recheck = (
        cur_tier == "P2"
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
        cur_tier == "P0"
        and str(item.get("rule_id") or "").strip().lower() == "generic-api-key"
        and is_test_fixture_path(str(item.get("file") or ""))
    )
    if (
        not stale_cicd_queue
        and not needs_dep_recheck
        and not needs_p2_recheck
        and not needs_secret_recheck
        and item.get("verification_status")
        and item.get("verification_evidence")
        and item.get("next_verification_step")
        and item.get("remediation_queue")
    ):
        if audit_commit_sha and not item.get("audit_commit_sha"):
            item["audit_commit_sha"] = audit_commit_sha
        return item

    title = str(item.get("title") or "")
    low_title = title.lower()
    cat = str(item.get("category") or "").strip().lower()
    scanner = str(item.get("scanner") or "").strip().lower()
    rule_id = str(item.get("rule_id") or "").strip().lower()
    file_raw = str(item.get("file") or "")
    file_path = file_raw.split(" (Target:", 1)[0].split(":", 1)[0].strip()
    low_path = file_path.lower().replace("\\", "/")

    # 1. Secrets (P0)
    if (
        cat == "secrets"
        or scanner in ("gitleaks", "gitleaks-git", "trufflehog", "secret-scan")
        or "シークレット" in title
        or "exposed credential" in low_title
        or "環境設定ファイルコミット" in title
    ):
        meta = classify_secret_finding(item)
        item.update(meta)
        if item.get("credential_review"):
            from credential_review import restore
            restore(item)
        # Scrub any raw secret value that might appear in desc/diff
        if item.get("desc"):
            item["desc"] = redact_secret_values(item["desc"])
        if item.get("diff"):
            item["diff"] = redact_secret_values(item["diff"])
        if audit_commit_sha:
            item["audit_commit_sha"] = audit_commit_sha
        return item

    # 2. Dependencies (SCA)
    if (
        cat == "sca"
        or scanner in ("osv", "osv-deps", "trivy-vuln", "deps")
        or "[osv" in low_title
        or "依存関係脆弱性" in title
        or item.get("package_name")
        or item.get("cve")
    ):
        pkg = str(item.get("package_name") or item.get("pkg") or "").strip()
        pkg_clean = re.sub(r"\s*\([^)]+\)\s*$", "", pkg).strip()
        lock_path = str(item.get("lockfile_path") or "")
        lock_vers = list(item.get("lock_versions") or [])
        manifest_spec = str(item.get("manifest_spec") or "")
        if repo_lock_info and pkg_clean:
            if not lock_path:
                lock_path = str(repo_lock_info.get("lockfile_path") or "")
            if not lock_vers:
                lock_vers = list((repo_lock_info.get("lock_versions") or {}).get(pkg_clean) or [])
            if not manifest_spec:
                ms = (repo_lock_info.get("manifest_specs") or {}).get(pkg_clean) or {}
                manifest_spec = str(ms.get("spec") or "")
                if ms.get("dep_scope") and not item.get("dep_scope"):
                    item["dep_scope"] = ms["dep_scope"]
        meta = verify_dependency_finding(
            item,
            audit_commit_sha=audit_commit_sha or str(item.get("audit_commit_sha") or ""),
            lockfile_path=lock_path,
            lock_versions=lock_vers,
            manifest_spec=manifest_spec,
            repo_dir=repo_dir,
        )
        item.update(meta)
        return item

    # 3. CI/CD workflows
    if cat == "cicd" or ".github/workflows" in low_path or scanner in ("zizmor", "actionlint"):
        item.setdefault("verification_status", "workflow_pattern_matched_ops_unverified")
        item.setdefault(
            "verification_evidence",
            [f"location:{file_path}", f"scanner:{scanner or 'workflow_audit'}", f"rule:{rule_id or 'workflow'}"],
        )
        item.setdefault(
            "next_verification_step",
            "YAMLパターン一致を静的確認。フォークPR承認設定・ジョブ実行条件・ランナー分離と実権限をリポジトリ設定で確認",
        )
        item.setdefault("reachability_status", "pattern_matched_ops_unverified")
        item["remediation_queue"] = (
            "security_p1_cicd" if cur_tier == "P1" else ("sample_or_disabled_scope" if "example" in low_path or "sample" in low_path else "security_p2_prod")
        )
        if audit_commit_sha:
            item["audit_commit_sha"] = audit_commit_sha
        return item

    # 4. EOL
    if cat == "eol" or scanner == "eol" or "[eol]" in low_title:
        item.update({
            "verification_status": "eol_migration_plan",
            "verification_evidence": [f"location:{file_path or 'runtime'}", "source:endoflife.date"],
            "next_verification_step": "本番稼働中のランタイム/フレームワーク版を確認し、計画的なアップグレード日程を設定",
            "reachability_status": "lifecycle_maintenance",
            "remediation_queue": "eol_plan",
        })
        if audit_commit_sha:
            item["audit_commit_sha"] = audit_commit_sha
        return item

    # 5. Ruff / unused import, undefined name, & style lint (code quality queue, not security)
    if (
        scanner == "ruff"
        or "[ruff]" in low_title
        or any(code in low_title or code == rule_id for code in _RUFF_LINT_CODES)
    ):
        item.update({
            "priority_tier": "P3" if cur_tier == "P2" else cur_tier,
            "priority_reason": "コード品質 Lint（セキュリティ影響なし・計画的整理）",
            "verification_status": "code_quality_lint",
            "verification_evidence": [f"location:{file_path}", f"scanner:{scanner or 'ruff'}", f"rule:{rule_id or 'lint'}"],
            "next_verification_step": "コード品質改善キューとして対応（副作用のある import は自動削除せず動作確認を行う）",
            "reachability_status": "code_quality_only",
            "remediation_queue": "code_quality_lint",
        })
        if audit_commit_sha:
            item["audit_commit_sha"] = audit_commit_sha
        return item

    # 5b. Non-cryptographic short-ID SHA-1 & literal-union spawn() -> P3
    if repo_dir and file_path and ("insecure-hash-algorithm-sha1" in rule_id or "insecure-hash-algorithm-sha1" in low_title):
        target_p = Path(repo_dir) / file_path
        if target_p.is_file():
            try:
                src_lines = target_p.read_text(encoding="utf-8", errors="ignore").splitlines()
                ln_m = re.search(r":(\d+)\b", file_raw)
                ln_idx = (int(ln_m.group(1)) - 1) if ln_m else 0
                snippet = "\n".join(src_lines[max(0, ln_idx - 2) : min(len(src_lines), ln_idx + 3)])
                if ".hexdigest()[:" in snippet or "usedforsecurity=False" in snippet:
                    item.update({
                        "priority_tier": "P3" if cur_tier == "P2" else cur_tier,
                        "priority_reason": "非暗号用途（短い表示ID/キャッシュキー生成）の SHA-1 のため P3 へ調整",
                        "verification_status": "non_crypto_hash_id",
                        "verification_evidence": [f"location:{file_path}", "usage:short_id_or_non_crypto_hash"],
                        "next_verification_step": "暗号署名・パスワード用途でないことを確認済み。将来的に SHA-256 または usedforsecurity=False を推奨",
                        "reachability_status": "non_crypto_usage",
                        "remediation_queue": "code_quality_lint",
                    })
                    if audit_commit_sha:
                        item["audit_commit_sha"] = audit_commit_sha
                    return item
            except OSError:
                pass

    if repo_dir and file_path and ("detect-child-process" in rule_id or "detect-child-process" in low_title):
        target_p = Path(repo_dir) / file_path
        if target_p.is_file():
            try:
                src_lines = target_p.read_text(encoding="utf-8", errors="ignore").splitlines()
                ln_m = re.search(r":(\d+)\b", file_raw)
                ln_idx = (int(ln_m.group(1)) - 1) if ln_m else 0
                ctx_text = "\n".join(src_lines[max(0, ln_idx - 10) : min(len(src_lines), ln_idx + 8)])
                has_literal_union = bool(re.search(r"command\s*:\s*['\"][A-Za-z0-9_.-]+['\"]\s*\|", ctx_text))
                has_safe_spawn = "spawn(" in ctx_text and "shell: true" not in ctx_text.lower()
                if has_literal_union and has_safe_spawn:
                    item.update({
                        "priority_tier": "P3" if cur_tier == "P2" else cur_tier,
                        "priority_reason": "リテラル型でコマンド固定かつ shell 未使用の spawn() のため P3 へ調整",
                        "verification_status": "constrained_literal_spawn",
                        "verification_evidence": [f"location:{file_path}", "constraint:ts_literal_union_and_no_shell"],
                        "next_verification_step": "引数配列 args に未検証の外部入力（オプションインジェクション等）が入らないことのみ確認",
                        "reachability_status": "constrained_command_only",
                        "remediation_queue": "code_quality_lint",
                    })
                    if audit_commit_sha:
                        item["audit_commit_sha"] = audit_commit_sha
                    return item
            except OSError:
                pass

    # 6. JSON-LD (P3)
    if "json-ld" in low_title or "jsonld" in low_title or "application/ld+json" in str(item.get("desc") or "").lower():
        item.update({
            "verification_status": "jsonld_script_context",
            "verification_evidence": [f"location:{file_path}", "context:jsonld_script_tag"],
            "next_verification_step": "JSON-LD専用の < エスケープ（\\u003c）と既存SEO構造化データ出力を確認",
            "reachability_status": "conditional_input_dependent",
            "remediation_queue": "security_p3_jsonld",
        })
        if audit_commit_sha:
            item["audit_commit_sha"] = audit_commit_sha
        return item

    # 7. Dev-only / sample / test / disabled scope vs production-reachable P2/P3
    is_dev_or_sample = (
        str(item.get("dep_scope") or "").lower() == "dev"
        or is_test_fixture_path(file_path)
        or any(tok in low_path for tok in ("/examples/", "/example/", "/samples/", "/sample/", "/demo/", "/docs/"))
    )
    if is_dev_or_sample:
        item.update({
            "verification_status": "sample_or_disabled_scope" if any(tok in low_path for tok in ("example", "sample", "demo", "docs")) else "dev_only_scope",
            "verification_evidence": [f"location:{file_path}", "scope:dev_or_sample"],
            "next_verification_step": "本番デプロイ成果物に含まれないことを確認し、優先度を下げて計画対応",
            "reachability_status": "dev_or_test_only",
            "remediation_queue": "dev_or_sample",
        })
    else:
        item.update({
            "verification_status": "prod_reachable_candidate",
            "verification_evidence": [f"location:{file_path or 'repo'}", f"scanner:{scanner or 'static'}"],
            "next_verification_step": "本番到達経路と既存防御策を確認し、計画対応（P0/P1とは別PRで修正）",
            "reachability_status": "not_verified_static_only",
            "remediation_queue": "security_p2_prod" if cur_tier in ("P1", "P2") else "security_p3_hardening",
        })
    if audit_commit_sha:
        item["audit_commit_sha"] = audit_commit_sha
    return item


# ---------------------------------------------------------------------------
# 7. Unified Single-Source Aggregation & Masked CSV/JSON Export
# ---------------------------------------------------------------------------

def _dedup_key_for_finding(item: Dict[str, Any]) -> str:
    file_short = str(item.get("file") or "").split(" (Target:", 1)[0].strip()
    fp = str(item.get("fingerprint") or "").strip()
    if fp:
        return f"{fp}|{file_short}"
    return f"{item.get('title', '')}|{file_short}|{item.get('cve', '')}"


def build_unified_findings_snapshot(
    diagrams: Iterable[Dict[str, Any]],
    *,
    include_suppressed: bool = False,
) -> Dict[str, Any]:
    """Single source of truth for UI counts, engine counts, and CSV/JSON exports.

    Explicitly accounts for:
      - org summary (`is_root`) rows excluded from repository totals
      - suppressed/snoozed findings
      - deduplicated duplicates
      - test_fixture_candidate findings (kept visible & accounted for, never silently deleted)
    """
    org_summary_rows_excluded = 0
    suppressed_count = 0
    duplicate_excluded_count = 0
    test_fixture_candidate_count = 0
    repo_count = 0

    tier_counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    original_tier_counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    queue_counts: Dict[str, int] = {}
    verification_status_counts: Dict[str, int] = {}
    normalized_findings: List[Dict[str, Any]] = []

    for d in diagrams or []:
        if not isinstance(d, dict):
            continue
        if d.get("is_root"):
            org_summary_rows_excluded += 1
            continue
        repo_count += 1
        repo_name = str(d.get("repo") or d.get("github_url") or d.get("name") or d.get("id") or "Repository").strip()
        rev = d.get("source_revision") if isinstance(d.get("source_revision"), dict) else {}
        audit_sha = str(rev.get("commit_sha") or d.get("commit_hash") or "").strip()
        analyzed_at = str(d.get("analyzed_at") or d.get("updatedAt") or "").strip()

        cr = d.get("coderabbit") if isinstance(d.get("coderabbit"), dict) else {}
        raw_items: List[Dict[str, Any]] = []
        if cr:
            raw_items.extend(
                it for it in (list(cr.get("action_items") or []) + list(cr.get("findings") or []))
                if isinstance(it, dict)
            )
        if not raw_items:
            deps = d.get("deps") if isinstance(d.get("deps"), dict) else {}
            raw_items.extend(it for it in (deps.get("security_advisories") or []) if isinstance(it, dict))
            raw_items.extend(it for it in (deps.get("sast_findings") or []) if isinstance(it, dict))

        seen: set[str] = set()
        for raw_it in raw_items:
            is_supp = bool(raw_it.get("suppressed"))
            key = _dedup_key_for_finding(raw_it)
            if key in seen:
                duplicate_excluded_count += 1
                continue
            seen.add(key)

            if is_supp:
                suppressed_count += 1
                if not include_suppressed:
                    continue

            item = dict(raw_it)
            enrich_finding_verification(item, audit_commit_sha=audit_sha)

            eff_tier = str(item.get("priority_tier") or "P2").upper()
            if eff_tier not in tier_counts:
                eff_tier = "P2"
            orig_tier = str(item.get("original_priority") or eff_tier).upper()
            if orig_tier not in original_tier_counts:
                orig_tier = eff_tier

            v_status = str(item.get("verification_status") or "unverified")
            queue = str(item.get("remediation_queue") or "security_p2_prod")

            if not is_supp:
                tier_counts[eff_tier] += 1
                original_tier_counts[orig_tier] += 1
                queue_counts[queue] = queue_counts.get(queue, 0) + 1
                verification_status_counts[v_status] = verification_status_counts.get(v_status, 0) + 1
                if v_status == "test_fixture_candidate":
                    test_fixture_candidate_count += 1

            file_clean = str(item.get("file") or "").split(" (Target:", 1)[0].strip()
            ev_list = item.get("verification_evidence") or []
            ev_clean = [redact_secret_values(e) for e in (ev_list if isinstance(ev_list, list) else [ev_list])]

            normalized_findings.append({
                "fingerprint": str(item.get("fingerprint") or ""),
                "repo": repo_name,
                "diagram_id": str(d.get("id") or ""),
                "audit_commit_sha": audit_sha,
                "analyzed_at": analyzed_at,
                "priority_tier": eff_tier,
                "original_priority": orig_tier,
                "verification_status": v_status,
                "reachability_status": str(item.get("reachability_status") or "not_verified_static_only"),
                "remediation_queue": queue,
                "verification_evidence": ev_clean,
                "next_verification_step": redact_secret_values(item.get("next_verification_step") or ""),
                "category": str(item.get("category") or ""),
                "scanner": str(item.get("scanner") or ""),
                "rule_id": str(item.get("rule_id") or ""),
                "title": redact_secret_values(item.get("title") or ""),
                "file": file_clean,
                "package_name": str(item.get("package_name") or ""),
                "scanner_version": str(item.get("scanner_version") or item.get("installed") or ""),
                "lockfile_path": str(item.get("lockfile_path") or ""),
                "lock_versions": list(item.get("lock_versions") or []),
                "manifest_spec": str(item.get("manifest_spec") or ""),
                "fixed_version": str(item.get("fixed_version") or item.get("safe_version") or ""),
                "cve": str(item.get("cve") or ""),
                "official_source": str(item.get("official_source") or ""),
                "suppressed": is_supp,
                "revocation_status": str(item.get("revocation_status") or ""),
                "desc": redact_secret_values(item.get("desc") or item.get("description") or ""),
            })

    return {
        "repository_count": repo_count,
        "active_total": sum(tier_counts.values()),
        "tier_counts": tier_counts,
        "original_tier_counts": original_tier_counts,
        "accounting": {
            "active_total": sum(tier_counts.values()),
            "suppressed_excluded": suppressed_count,
            "duplicate_excluded": duplicate_excluded_count,
            "test_fixture_candidates": test_fixture_candidate_count,
            "org_summary_rows_excluded": org_summary_rows_excluded,
            "explanation": (
                f"有効指摘 {sum(tier_counts.values())}件"
                f"（うちテストフィクスチャ候補 {test_fixture_candidate_count}件） / "
                f"非表示(suppressed) {suppressed_count}件 / "
                f"重複除外 {duplicate_excluded_count}件 / "
                f"組織サマリー別枠除外 {org_summary_rows_excluded}件"
            ),
        },
        "queue_counts": queue_counts,
        "verification_status_counts": verification_status_counts,
        "findings": normalized_findings,
    }


CSV_EXPORT_COLUMNS: Tuple[str, ...] = (
    "repo",
    "audit_commit_sha",
    "priority_tier",
    "original_priority",
    "verification_status",
    "reachability_status",
    "remediation_queue",
    "category",
    "scanner",
    "rule_id",
    "title",
    "file",
    "package_name",
    "scanner_version",
    "lockfile_path",
    "lock_versions",
    "manifest_spec",
    "fixed_version",
    "cve",
    "revocation_status",
    "verification_evidence",
    "next_verification_step",
    "official_source",
    "suppressed",
    "fingerprint",
)


def export_masked_findings_csv(snapshot: Dict[str, Any]) -> str:
    """Serialize unified findings snapshot to masked CSV (zero raw secret values)."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(CSV_EXPORT_COLUMNS), extrasaction="ignore")
    writer.writeheader()
    for row in snapshot.get("findings") or []:
        flat = dict(row)
        flat["lock_versions"] = ";".join(str(v) for v in (row.get("lock_versions") or []))
        flat["verification_evidence"] = " | ".join(str(e) for e in (row.get("verification_evidence") or []))
        for k, v in list(flat.items()):
            if isinstance(v, str):
                flat[k] = redact_secret_values(v)
        writer.writerow(flat)
    return buf.getvalue()


def export_masked_findings_json(snapshot: Dict[str, Any]) -> str:
    """Serialize unified findings snapshot to masked JSON (zero raw secret values)."""
    return json.dumps(snapshot, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# Verifiability Classification (Permanent Unverifiable vs Temporarily Unverifiable)
# ---------------------------------------------------------------------------

def classify_verifiability(
    item: Dict[str, Any],
    *,
    diagram: Optional[Dict[str, Any]] = None,
) -> Dict[str, str]:
    """Deterministically classify whether a finding is verifiable, temporarily unverifiable,
    or permanently unverifiable via static/local code auditing.

    Returns:
        {
          "verifiability_status": "verifiable" | "temporary_unverifiable" | "permanent_unverifiable",
          "verifiability_reason_ja": str,
          "verifiability_reason_en": str,
          "verifiability_unblock_ja": str,
          "verifiability_unblock_en": str,
        }
    """
    if not isinstance(item, dict):
        return {
            "verifiability_status": "verifiable",
            "verifiability_reason_ja": "",
            "verifiability_reason_en": "",
            "verifiability_unblock_ja": "",
            "verifiability_unblock_en": "",
        }

    vs = str(item.get("verification_status") or "").strip().lower()
    title_l = str(item.get("title") or "").lower()
    cat_l = str(item.get("category") or "").strip().lower()
    ext_rev = item.get("external_review") if isinstance(item.get("external_review"), dict) else None
    gh_ver = item.get("github_admin_verification") if isinstance(item.get("github_admin_verification"), dict) else None

    # Already manually confirmed via external system review or verified via GitHub read-only API
    if ext_rev and str(ext_rev.get("status") or "").lower() in (
        "verified",
        "safe",
        "mitigated",
        "accepted",
        "needs_fix",
        "vulnerable",
        "confirmed_safe",
        "confirmed_risk",
    ):
        return {
            "verifiability_status": "verifiable",
            "verification_state": "verified",
            "verifiability_reason_ja": "",
            "verifiability_reason_en": "",
            "verifiability_unblock_ja": "",
            "verifiability_unblock_en": "",
        }
    if gh_ver and gh_ver.get("verified") is True:
        return {
            "verifiability_status": "verifiable",
            "verification_state": "verified",
            "verifiability_reason_ja": "",
            "verifiability_reason_en": "",
            "verifiability_unblock_ja": "",
            "verifiability_unblock_en": "",
        }

    # 1. Temporarily unverifiable (actionable steps exist to unlock verification)
    cred_rev = item.get("credential_review") if isinstance(item.get("credential_review"), dict) else None
    if cred_rev and str(cred_rev.get("provider") or "").strip().lower() == "unavailable":
        return {
            "verifiability_status": "temporary_unverifiable",
            "verification_state": "ai_review_pending",
            "verifiability_reason_ja": "認証情報候補の AI 検証が未完了（利用枠超過・接続失敗・未実行）です",
            "verifiability_reason_en": "AI credential verification did not complete (quota exceeded, connection error, or unavailable).",
            "verifiability_unblock_ja": "ローカルAI（Ollama等）または代替AIで再検証を実行してください",
            "verifiability_unblock_en": "Re-verify with local AI (Ollama) or fallback AI.",
        }

    if vs == "manifest_only_unverified":
        lock_file_hint = str(item.get("file") or "package-lock.json").split(" (Target:")[0].split(":")[0]
        return {
            "verifiability_status": "temporary_unverifiable",
            "verification_state": "dep_version_unconfirmed",
            "verifiability_reason_ja": "lockfile の実解決バージョン照合が未完了のため暫定判定です",
            "verifiability_reason_en": "Lockfile resolved version has not been verified yet.",
            "verifiability_unblock_ja": f"{lock_file_hint} / 対象コミットの lockfile とのバージョン照合を実行してください",
            "verifiability_unblock_en": f"Verify resolved dependency version against lockfile ({lock_file_hint}) at the audited commit.",
        }

    # Credential AI review pending / unavailable
    cred_rev = item.get("credential_review") if isinstance(item.get("credential_review"), dict) else None
    if vs == "credential_review" and cred_rev and str(cred_rev.get("provider") or "") == "unavailable":
        return {
            "verifiability_status": "temporary_unverifiable",
            "verification_state": "ai_review_pending",
            "verifiability_reason_ja": "AI 検証が完了していません（メインAI障害・利用枠超過・またはローカルLLM未応答）",
            "verifiability_reason_en": "AI credential verification did not complete (primary AI unavailable or local LLM not reached).",
            "verifiability_unblock_ja": "ローカルAI（Ollama）または代替AIで再検証を実行してください",
            "verifiability_unblock_en": "Re-verify using local LLM (Ollama) or an available fallback AI provider.",
        }

    # Check if the parent diagram has incomplete scan evidence for this finding's domain
    if isinstance(diagram, dict):
        try:
            from aspm_engine import evidence_gaps
            gaps = evidence_gaps(diagram)
            domain_match = (
                ("sast" in gaps and cat_l in ("sast", "code", ""))
                or ("secrets" in gaps and cat_l == "secrets")
                or ("sca" in gaps and cat_l == "sca")
                or ("cicd" in gaps and cat_l == "cicd")
                or ("iac" in gaps and cat_l == "iac")
                or ("sync" in gaps)
            )
            if domain_match:
                report = diagram.get("coderabbit") if isinstance(diagram.get("coderabbit"), dict) else {}
                scan = dict(report.get("source_scan") or {})
                if cat_l == "cicd":
                    scan = dict(report.get("workflow_scan") or {})
                r_kind, r_tool = recovery_route(item, scan)
                if r_kind == "install":
                    return {
                        "verifiability_status": "temporary_unverifiable",
                        "verification_state": "tool_missing",
                        "verifiability_reason_ja": f"{r_tool} がインストールされていません",
                        "verifiability_reason_en": f"{r_tool} is not installed.",
                        "verifiability_unblock_ja": f"{r_tool} をインストールしてから再検査してください",
                        "verifiability_unblock_en": f"Install {r_tool} and re-run the scan.",
                    }
                if r_kind == "local":
                    return {
                        "verifiability_status": "temporary_unverifiable",
                        "verification_state": "ai_review_pending",
                        "verifiability_reason_ja": "認証情報候補の AI 検証が一部未完了です",
                        "verifiability_reason_en": "AI credential verification is partially incomplete.",
                        "verifiability_unblock_ja": "ローカルAIで再検証を実行してください",
                        "verifiability_unblock_en": "Re-verify with local AI (Ollama).",
                    }
                gap_str = ", ".join(gaps[:3])
                tool_label = r_tool or gap_str
                return {
                    "verifiability_status": "temporary_unverifiable",
                    "verification_state": "scanner_failed",
                    "verifiability_reason_ja": f"スキャナー実行が一部未完了または失敗しました（{tool_label}）",
                    "verifiability_reason_en": f"Scanner execution was partial or failed ({tool_label}).",
                    "verifiability_unblock_ja": f"{tool_label} の失敗領域を再検査（分割スキャン／DB再取得）すると検証可能になります",
                    "verifiability_unblock_en": f"Re-run failed scanner ({tool_label}) with split scan / DB refresh to verify.",
                }
        except Exception:
            pass

    # 2. Permanently / externally unverifiable (with explicit granular state)
    if vs == "workflow_pattern_matched_ops_unverified" or "[github設定監査]" in title_l or "branch protection" in title_l:
        return {
            "verifiability_status": "permanent_unverifiable",
            "verification_state": "github_permission_missing",
            "verifiability_reason_ja": "GitHub 管理者設定（Actions権限・Fork PR承認・Branch Protection等）の読み取り権限が不足しています",
            "verifiability_reason_en": "Read permission for GitHub admin settings (Actions permissions, Fork PR approval, Branch Protection) is missing.",
            "verifiability_unblock_ja": "",
            "verifiability_unblock_en": "",
        }

    if vs in ("stored_preview_traced", "unverified_html_prop", "dynamic_html_unsanitized"):
        return {
            "verifiability_status": "permanent_unverifiable",
            "verification_state": "external_system_pending",
            "verifiability_reason_ja": "外部 API・DB・CMS 側の上流サニタイズや書き込み権限の確認が必要です",
            "verifiability_reason_en": "Upstream sanitization and write permissions in external API/DB/CMS must be confirmed.",
            "verifiability_unblock_ja": "開発担当者向け確認依頼をコピーして確認し、結果と根拠を記録してください",
            "verifiability_unblock_en": "Copy the confirmation request for the developer and record the verification outcome.",
        }

    if vs in ("active_code_candidate", "tracked_env_candidate"):
        return {
            "verifiability_status": "permanent_unverifiable",
            "verification_state": "manual_review_needed",
            "verifiability_reason_ja": "認証情報の有効性・権限範囲・不正利用履歴はプロバイダ管理画面での手動確認が必要です",
            "verifiability_reason_en": "Credential liveness, scope, and usage logs require manual verification on the provider console.",
            "verifiability_unblock_ja": "権限者がプロバイダ管理画面で有効性・失効状態を確認してください",
            "verifiability_unblock_en": "Have an authorized owner verify liveness and revocation on the provider console.",
        }

    return {
        "verifiability_status": "verifiable",
        "verification_state": "verified",
        "verifiability_reason_ja": "",
        "verifiability_reason_en": "",
        "verifiability_unblock_ja": "",
        "verifiability_unblock_en": "",
    }


def annotate_verifiability(
    item: Dict[str, Any],
    *,
    diagram: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Attach verifiability_status/reason/unblock fields to a finding dict in-place."""
    if not isinstance(item, dict):
        return item
    info = classify_verifiability(item, diagram=diagram)
    item.update(info)
    kind, tool = "", ""
    if info["verifiability_status"] == "temporary_unverifiable":
        if item.get("verification_status") == "manifest_only_unverified":
            kind, tool = "lock", "lockfile"
        else:
            report = (diagram or {}).get("coderabbit") or {}
            scan = dict(report.get("source_scan") or {})
            if str(item.get("category")).lower() == "cicd":
                scan = report.get("workflow_scan") or {}
            kind, tool = recovery_route(item, scan)
    elif info["verifiability_status"] == "permanent_unverifiable":
        kind = "manual"
    item.update(recovery_kind=kind, recovery_tool=tool)
    return item


def recovery_route(item, scan):
    domain = str(item.get("category") or "sast").lower()
    tools = {
        "sast": ("semgrep", "ruff"), "code": ("semgrep", "ruff"),
        "secrets": ("gitleaks", "gitleaks_git", "trufflehog", "credential_ai"),
        "sca": ("trivy",), "iac": ("trivy", "checkov", "hadolint"),
        "cicd": ("zizmor", "actionlint_status"),
    }.get(domain, ())
    for tool in tools:
        if scan.get(tool) in ("missing", "not_installed") and tool != "credential_ai":
            return "install", tool.replace("_git", "").replace("_status", "")
    for tool in tools:
        status = scan.get(tool)
        if status in ("partial", "tool_error", "timeout", "timed_out", "error", "failed"):
            if tool == "credential_ai":
                return "local", "AI"
            return "retry", f"{tool} ({status})"
    return "inspect", domain


def _parse_python_lockfile_versions(path: Path) -> Dict[str, List[str]]:
    """Parse poetry.lock, uv.lock, or pinned requirements.txt into {pkg_lower: [versions]}."""
    versions: Dict[str, set] = {}
    name = path.name.lower()
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return {}
    if name in ("poetry.lock", "uv.lock"):
        cur_name = ""
        for line in text.splitlines():
            s = line.strip()
            if s == "[[package]]":
                cur_name = ""
            elif s.startswith("name ="):
                m = re.search(r'"([^"]+)"', s)
                if m:
                    cur_name = m.group(1).strip().lower()
            elif cur_name and s.startswith("version ="):
                m = re.search(r'"([^"]+)"', s)
                if m:
                    versions.setdefault(cur_name, set()).add(m.group(1).strip())
                    cur_name = ""
    elif name.startswith("requirements") and name.endswith(".txt"):
        for line in text.splitlines():
            s = line.split("#", 1)[0].strip()
            m = re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)", s)
            if m:
                versions.setdefault(m.group(1).lower(), set()).add(m.group(2).strip())
    return {k: sorted(v) for k, v in versions.items()}


def _extract_pkg_and_ver_from_finding(item: Dict[str, Any]) -> Tuple[str, str]:
    """Extract (package_name, version) from structured fields or RepoAUDT title patterns."""
    pkg = str(item.get("package_name") or item.get("pkg") or "").strip()
    ver = str(item.get("installed_version") or item.get("installed") or "").strip()
    title = str(item.get("title") or "")
    if not pkg or not ver:
        # Pattern 1: "[node-forge 1.4.0] CVE-..."
        m1 = re.match(r"^\[([@\w./-]+)\s+v?(\d+\.\d+\.\d+[\w.+-]*)\]", title)
        if m1:
            pkg = pkg or m1.group(1)
            ver = ver or m1.group(2)
    if not pkg or not ver:
        # Pattern 2: "[依存関係脆弱性集約] next v13.1.2 (30件のCVE/GHSA → 15.5.29 へ更新)"
        m2 = re.search(r"\]\s+([@\w./-]+)\s+v?(\d+\.\d+\.\d+[\w.+-]*)", title)
        if m2:
            pkg = pkg or m2.group(1)
            ver = ver or m2.group(2)
    if not pkg:
        # Pattern 3: "[Trivy] @babel/traverse: ..."
        m3 = re.match(r"^\[(?:Trivy|OSV[^\]]*)\]\s+([@\w./-]+)\s*:", title, re.IGNORECASE)
        if m3:
            pkg = m3.group(1)
    return pkg, ver


def bind_lock_evidence(root, items):
    """Bind exact resolved package/version pairs from lockfiles (npm/yarn/pnpm/poetry/uv/requirements)
    in the audited checkout, including monorepo subdirectories and transitive dependencies."""
    root = Path(root)
    npm_cache: Dict[Path, Dict[str, Any]] = {}
    py_cache: Dict[Path, Dict[str, List[str]]] = {}
    lock_names = (
        "package.json",
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "poetry.lock",
        "uv.lock",
        "requirements.txt",
    )

    def _get_npm_info(folder: Path) -> Dict[str, Any]:
        if folder not in npm_cache:
            npm_cache[folder] = resolve_repo_npm_lockfiles(folder)
        return npm_cache[folder]

    # Pre-discover all lockfile directories in the repo (bounded depth <= 6) for monorepo fallback
    monorepo_npm_dirs: Optional[List[Path]] = None

    def _discover_npm_dirs() -> List[Path]:
        nonlocal monorepo_npm_dirs
        if monorepo_npm_dirs is not None:
            return monorepo_npm_dirs
        found: List[Path] = []
        skip = {".git", "node_modules", ".next", "dist", "build", ".venv", "venv", "__pycache__"}
        try:
            for p in root.rglob("*"):
                if any(part in skip for part in p.parts):
                    continue
                if p.name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml") and not p.is_symlink():
                    if p.parent not in found:
                        found.append(p.parent)
        except OSError:
            pass
        monorepo_npm_dirs = found
        return found

    for item in items:
        if not isinstance(item, dict):
            continue
        is_sca = (
            bool(item.get("cve"))
            or str(item.get("category") or "").strip().lower() == "sca"
            or str(item.get("verification_status") or "") == "manifest_only_unverified"
        )
        if not is_sca or item.get("lock_versions"):
            continue

        raw_file = str(item.get("file") or "").split(" (Target:")[0].split(":")[0].strip()
        pkg, ver = _extract_pkg_and_ver_from_finding(item)
        if not pkg:
            continue

        candidate_dirs: List[Path] = []
        loc = Path(raw_file) if raw_file else Path("")
        if raw_file and not loc.is_absolute() and ".." not in loc.parts and loc.name in lock_names:
            folder = root / loc.parent
            try:
                if folder.resolve().is_relative_to(root.resolve()) and not any((folder / n).is_symlink() for n in lock_names):
                    candidate_dirs.append(folder)
            except OSError:
                pass
        # If file is generic ("SCA", "package.json") or root lacked lockfile, check monorepo lockfile dirs
        if not candidate_dirs or loc.name in ("package.json", "SCA", ""):
            for d in _discover_npm_dirs():
                if d not in candidate_dirs:
                    candidate_dirs.append(d)

        # 1. Try JS/TS lockfiles (package-lock.json / yarn.lock / pnpm-lock.yaml)
        matched = False
        parse_err_file = ""
        for folder in candidate_dirs:
            info = _get_npm_info(folder)
            if not info.get("has_lockfile"):
                if info.get("parse_errors") and not parse_err_file:
                    parse_err_file = info["parse_errors"][0]
                continue
            # If the finding specifically named a lockfile in this folder, ensure it matches
            if loc.name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml") and folder == (root / loc.parent):
                if info.get("lockfile_path") and info["lockfile_path"] != loc.name:
                    # Parse the exact named lockfile directly if folder has multiple lockfiles
                    pass
            versions = info["lock_versions"].get(pkg, [])
            if not versions:
                # Case-insensitive fallback
                pkg_l = pkg.lower()
                for k, vlist in info["lock_versions"].items():
                    if k.lower() == pkg_l:
                        versions = vlist
                        break
            if not versions:
                continue
            # Strict exact match if version was given, or bind all resolved versions if Trivy omitted version
            if ver and ver not in versions:
                # Still record lock_versions for version_differs_fixed analysis ONLY if package_name was explicitly set
                if item.get("package_name") == pkg:
                    rel_lp = str((folder / info["lockfile_path"]).relative_to(root))
                    item.update(
                        package_name=pkg,
                        installed_version=ver,
                        lock_versions=versions,
                        lockfile_path=rel_lp,
                        lockfile_status="version_differs",
                    )
                    if item.get("verification_status") == "manifest_only_unverified":
                        item["verification_status"] = "lock_version_differs_fixed"
                    matched = True
                    break
                continue
            rel_lp = str((folder / info["lockfile_path"]).relative_to(root))
            item.update(
                package_name=pkg,
                installed_version=ver or versions[0],
                lock_versions=versions,
                lockfile_path=rel_lp,
                lockfile_status="matched",
            )
            if item.get("verification_status") == "manifest_only_unverified":
                item["verification_status"] = "lock_version_matched"
            matched = True
            break

        if matched:
            continue

        if parse_err_file:
            item["lockfile_status"] = "parse_error"
            item["lockfile_error"] = f"Failed to parse {parse_err_file}"

        # 2. Try Python lockfiles (poetry.lock / uv.lock / requirements.txt)
        for py_name in ("poetry.lock", "uv.lock", "requirements.txt"):
            py_path = (root / loc.parent / py_name) if (raw_file and not loc.is_absolute() and ".." not in loc.parts) else (root / py_name)
            if not py_path.is_file() or py_path.is_symlink():
                continue
            if py_path not in py_cache:
                py_cache[py_path] = _parse_python_lockfile_versions(py_path)
            py_vers = py_cache[py_path].get(pkg.lower(), [])
            if py_vers and (not ver or ver in py_vers):
                item.update(
                    package_name=pkg,
                    installed_version=ver or py_vers[0],
                    lock_versions=py_vers,
                    lockfile_path=str(py_path.relative_to(root)),
                    lockfile_status="matched",
                )
                if item.get("verification_status") == "manifest_only_unverified":
                    item["verification_status"] = "lock_version_matched"
                break
