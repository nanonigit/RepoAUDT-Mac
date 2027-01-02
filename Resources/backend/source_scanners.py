"""Bounded local Ruff and Gitleaks scans of tracked working-tree files."""

import base64
import credential_review as review
import hashlib
import struct
import zlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from workflow_audit import MAX_REPORT_BYTES, read_small_file

MAX_TRACKED_FILES = 12000
MAX_SOURCE_FILE_BYTES = 16 * 1024 * 1024
MAX_SCAN_OUTPUT = 32 * 1024 * 1024
MAX_SOURCE_BYTES = 512 * 1024 * 1024
TOOL_DIRS = (Path("/opt/homebrew/bin"), Path("/usr/local/bin"))
RULE_ID = re.compile(r"[A-Za-z0-9_-]{1,100}")
RUFF_RULES = {
    "F401": ("Unused import", "unused-import", "low"),
    "F811": ("Redefined unused name", "redefined-while-unused", "low"),
    "F821": ("Undefined name", "undefined-name", "medium"),
    "F822": ("Undefined export", "undefined-export", "medium"),
    "F823": ("Local name referenced before assignment", "undefined-local", "medium"),
    "F841": ("Unused local variable", "unused-variable", "low"),
}


def executable(name):
    return next(
        (str(path / name) for path in TOOL_DIRS if os.access(path / name, os.X_OK)),
        None,
    )


def run_read_only(command, directory, environment, *, allowed=(0,), timeout=30, output_limit=MAX_REPORT_BYTES):
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(
            command,
            cwd=directory,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
        if result.returncode not in allowed:
            raise ValueError("Scanner failed")
        output.seek(0)
        raw = output.read(output_limit + 1)
        if len(raw) > output_limit:
            raise ValueError("Scanner output exceeded limit")
        return raw


def stage_sources(repo, directory, environment, *, python_only):
    raw = run_read_only(
        ["/usr/bin/git", "ls-files", "--cached", "-z", "--"],
        repo,
        {**environment, "GIT_CONFIG_NOSYSTEM": "1", "GIT_OPTIONAL_LOCKS": "0"},
        timeout=10,
    )
    files = {}
    bytes_left = MAX_SOURCE_BYTES
    partial = False
    for raw_path in dict.fromkeys(raw.split(b"\0")):
        if not raw_path:
            continue
        try:
            path = raw_path.decode("utf-8")
        except UnicodeDecodeError:
            partial = True
            continue
        parts = path.split("/")
        if any(part in ("", ".", "..", ".git") for part in parts) or any(
            ord(c) < 32 for c in path
        ):
            partial = True
            continue
        if python_only and Path(path).suffix not in (".py", ".pyi"):
            continue
        if len(files) >= MAX_TRACKED_FILES or bytes_left <= 0:
            partial = True
            break
        source = repo / path
        if any(
            parent.is_symlink()
            for parent in source.parents
            if parent != repo and repo in parent.parents
        ):
            partial = True
            continue
        try:
            content = read_small_file(source, limit=min(MAX_SOURCE_FILE_BYTES, bytes_left))
        except OSError:
            partial = True
            continue
        if content is None or len(content) > bytes_left:
            partial = True
            continue
        target = directory / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        files[path] = content.count(b"\n") + int(bool(content) and not content.endswith(b"\n"))
        bytes_left -= len(content)
    return files, partial


_DOC_OR_TEST_DIRS = {"__tests__", "tests", "test", "fixtures", "__fixtures__", "docs", "e2e", "seeds", "migrations"}
_DOC_OR_TEST_PLACEHOLDERS = (
    "...",
    "unit-test-",
    "example-",
    "dummy-",
    "mock-",
    "fake-",
    "placeholder",
    "your_",
    "changeme",
)


_PUBLIC_CLIENT_KEY_RE = re.compile(
    r"(?:reCaptchaKey|RECAPTCHA_SITE_KEY|NEXT_PUBLIC_[A-Z0-9_]+|VITE_PUBLIC_[A-Z0-9_]+|aws_appsync_apiKey|(?:sitekey|site_key|data-sitekey)\b[^\n]{0,24}['\"]6L[A-Za-z0-9_-]{28,50}['\"])",
    re.IGNORECASE,
)

_QUOTED_ASSIGNMENT_RE = re.compile(
    r"""^\s*(?:export\s+)?(?:const|let|var)?\s*([A-Za-z0-9_."'\[\]-]+)\s*[:=]\s*(['"])([^'"\n]+)\2\s*[,;]?\s*$"""
)
_LOWER_SNAKE_IDENTIFIER_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z][a-z0-9]*){2,}$")
_SECRET_PREFIXES = ("sk_", "pk_", "rk_", "whsec_", "ghp_", "gho_", "ghu_", "ghs_", "xox", "akia")


def _is_public_client_key_line(line: str) -> bool:
    low = line.lower()
    if any(priv in low for priv in ("private_key", "secret_key", "client_secret", "api_secret")):
        return False
    return bool(_PUBLIC_CLIENT_KEY_RE.search(line))


def _is_snake_case_identifier_key_line(line: str) -> bool:
    """Return True for benign map/metadata key constants like `const PROVENANCE_KEY = 'cerebras_gemma4_retirement_provenance'`."""
    m = _QUOTED_ASSIGNMENT_RE.match(line)
    if not m:
        return False
    lhs, _, val = m.groups()
    lhs_low = lhs.lower()
    if any(s in lhs_low for s in ("secret", "password", "passwd", "token", "credential", "private")):
        return False
    if val.startswith(_SECRET_PREFIXES):
        return False
    return bool(_LOWER_SNAKE_IDENTIFIER_RE.fullmatch(val))


_STORAGE_KEY_CONST_RE = re.compile(
    r"""\b[A-Za-z0-9_]*(?:storage_?key|cache_?key|cookie_?key|pref_?key|state_?key)\b\s*(?::\s*[^=]+)?=\s*["']([a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+)["']""",
    re.IGNORECASE,
)
_FASTLY_PUBLIC_CDN_ASSET_RE = re.compile(
    r"""https?://[a-zA-Z0-9.-]*\.fastly\.net/[^\s"'`<>]+\.(?:png|jpe?g|webp|gif|svg|avif|ico|css|js|woff2?)(?:\?[^\s"'`<>]*)?""",
    re.IGNORECASE,
)


def _is_storage_key_constant_line(line_text: str) -> bool:
    """Return True if a line defines a browser localStorage/sessionStorage/cache key namespace (e.g. 'gic2027.utm.v1')."""
    m = _STORAGE_KEY_CONST_RE.search(line_text or "")
    if not m:
        return False
    val = m.group(1)
    return len(val) <= 64 and not any(tok in val.lower() for tok in ("secret", "token", "passwd", "bearer"))


def _is_public_fastly_cdn_url(repo: Path, rel: str, line_no: int) -> bool:
    """Return True if a FastlyPersonalToken hit is actually a public Fastly CDN image/asset URL."""
    try:
        lines = (repo / rel).read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return False
    if not (1 <= line_no <= len(lines)):
        return False
    line_text = lines[line_no - 1]
    return bool(_FASTLY_PUBLIC_CDN_ASSET_RE.search(line_text))


def _is_benign_generic_api_key(directory: Path, relative: str, line: int) -> bool:
    """Return True if a generic-api-key hit is an obvious doc/test/example/seed entry or public client key."""
    try:
        lines = (directory / relative).read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        lines = []
    if 1 <= line <= len(lines) and (
        _is_public_client_key_line(lines[line - 1])
        or _is_snake_case_identifier_key_line(lines[line - 1])
        or _is_storage_key_constant_line(lines[line - 1])
    ):
        return True
    rel_low = relative.lower().replace("\\", "/")
    parts = [p.lower() for p in Path(relative).parts]
    name = parts[-1] if parts else ""
    if (
        name.startswith((".env.example", "env.example", "env.e2e.example"))
        or name.endswith((".example", ".example.txt"))
        or name == "readme.md"
        or rel_low.endswith("source-manifest.json")
        or "/seeds/" in f"/{rel_low}"
        or name.endswith((".test.ts", ".test.js", ".spec.ts", ".spec.js", ".docs.ts", ".docs.js"))
    ):
        return True
    is_doc_or_test = (
        any(p in _DOC_OR_TEST_DIRS for p in parts[:-1])
        or ".docs." in name
        or ".test." in name
        or ".spec." in name
    )
    if not is_doc_or_test:
        return False
    try:
        lines = (directory / relative).read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return False
    if not 1 <= line <= len(lines):
        return False
    stripped = lines[line - 1].strip()
    low = stripped.lower()
    is_comment = stripped.startswith(("*", "//", "#", "/*"))
    has_placeholder = any(marker in low for marker in _DOC_OR_TEST_PLACEHOLDERS)
    return is_comment or has_placeholder


def _is_benign_private_key_doc(directory: Path, relative: str, line: int) -> bool:
    """Return True if a Gitleaks private-key hit is a single-line ellipsis/doc placeholder in docs/README."""
    rel_low = relative.lower().replace("\\", "/")
    parts = [p.lower() for p in Path(relative).parts]
    name = parts[-1] if parts else ""
    is_doc = (
        "docs" in parts[:-1]
        or name == "readme.md"
        or name.endswith((".md", ".mdx"))
    )
    if not is_doc:
        return False
    try:
        lines = (directory / relative).read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return False
    if not 1 <= line <= len(lines):
        return False
    low = lines[line - 1].lower()
    return "..." in low or "base64 content" in low or "placeholder" in low or "example" in low


def parse_findings(scanner, raw, directory, files, match_component):
    data = json.loads(raw)
    if data is None and scanner == "gitleaks":
        return []
    if not isinstance(data, list):
        raise ValueError("Unexpected scanner output")
    findings = []
    seen = set()
    for item in data:
        if scanner == "ruff":
            rule = item["code"]
            if rule not in RUFF_RULES:
                # Invalid Python syntax belongs to parser diagnostics, outside this rule set.
                continue
            source = item["filename"]
            line = item["location"]["row"]
            label, slug, severity = RUFF_RULES[rule]
            desc = "Review this Python quality finding using the linked Ruff rule."
            docs = f"https://docs.astral.sh/ruff/rules/{slug}/"
        else:
            source, line, rule = item["File"], item["StartLine"], item["RuleID"]
            if not RULE_ID.fullmatch(rule):
                raise ValueError("Invalid Gitleaks rule ID")
            label, severity = "Potential exposed credential", "high"
            desc = "Verify the credential candidate. If it is real, revoke or rotate it and move the value to a secret store."
            docs = "https://github.com/gitleaks/gitleaks"
        path = Path(source)
        if path.is_absolute():
            path = path.relative_to(directory)
        relative = path.as_posix()
        if (
            relative not in files
            or type(line) is not int
            or not 1 <= line <= files[relative]
        ):
            raise ValueError("Finding is outside the staged source")
        key = (rule, relative, line)
        if key in seen:
            continue
        seen.add(key)
        if review.SESSION.get() is None and scanner == "gitleaks" and rule == "generic-api-key" and _is_benign_generic_api_key(directory, relative, line):
            continue
        if review.SESSION.get() is None and scanner == "gitleaks" and rule == "private-key" and _is_benign_private_key_doc(directory, relative, line):
            continue
        component = match_component(relative)
        findings.append(
            {
                "severity": severity,
                "title": f"[{scanner}] {label} ({rule})",
                "file": f"{relative}:{line} (Target: {component})",
                "target_node": component,
                "desc": desc,
                "official_source": docs,
                "scanner": scanner,
                "rule_id": rule,
            }
        )
    return findings


def scan_source(repo, match_component, *, include_quality=True):
    binaries = {
        "ruff": executable("ruff") if include_quality else None,
        "gitleaks": executable("gitleaks"),
    }
    statuses = {name: "not_installed" for name in binaries}
    if not include_quality:
        statuses["ruff"] = "disabled"
    if not any(binaries.values()):
        return [], statuses

    with tempfile.TemporaryDirectory(prefix="repoaudt-source-") as temp:
        root = Path(temp).resolve()
        directory = root / "source"
        directory.mkdir()
        environment = {"HOME": temp, "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"}
        try:
            files, partial = stage_sources(
                repo.resolve(),
                directory,
                environment,
                python_only=not binaries["gitleaks"],
            )
        except (OSError, ValueError, subprocess.TimeoutExpired):
            statuses.update(
                {
                    name: "source_unavailable"
                    for name, binary in binaries.items()
                    if binary
                }
            )
            return [], statuses

        config = root / "gitleaks.toml"
        config.write_text(
            "[extend]\n"
            "useDefault = true\n\n"
            "[[allowlists]]\n"
            'description = "Ignore truncated JWT header-only documentation examples ending in ellipsis"\n'
            "regexes = [\n"
            "  '''eyJ[A-Za-z0-9_-]{10,}\\.\\.\\.'''\n"
            "]\n\n"
            "[[allowlists]]\n"
            'description = "Ignore env example templates and integrity manifest hashes"\n'
            "paths = [\n"
            "  '''(^|/)\\.env(\\..+)?\\.example$''',\n"
            "  '''(^|/)env(\\.e2e)?\\.example(\\.txt)?$''',\n"
            "  '''\\.github/astra_review/source-manifest\\.json$'''\n"
            "]\n",
            encoding="utf-8",
        )
        ignore = root / "gitleaksignore"
        ignore.touch()
        findings = []
        for name, binary in binaries.items():
            if binary is None:
                continue
            selected = {
                path: lines
                for path, lines in files.items()
                if name != "ruff" or Path(path).suffix in (".py", ".pyi")
            }
            if not selected:
                statuses[name] = "partial" if partial else "no_files"
                continue
            if name == "ruff":
                command = [
                    binary,
                    "check",
                    "--isolated",
                    "--no-cache",
                    "--no-fix",
                    "--no-respect-gitignore",
                    "--select",
                    ",".join(RUFF_RULES),
                    "--output-format=json",
                    ".",
                ]
            else:
                command = [
                    binary,
                    "dir",
                    "--config",
                    str(config),
                    "--gitleaks-ignore-path",
                    str(ignore),
                    "--ignore-gitleaks-allow",
                    "--no-banner",
                    "--log-level=error",
                    "--redact=100",
                    "--max-decode-depth=0",
                    "--report-format=json",
                    "--report-path=-",
                    "--exit-code=10",
                    ".",
                ]
            try:
                raw = run_read_only(
                    command,
                    directory,
                    environment,
                    allowed=(0, 1) if name == "ruff" else (0, 10),
                    timeout=120, output_limit=MAX_SCAN_OUTPUT,
                )
                findings.extend(
                    parse_findings(name, raw, directory, selected, match_component)
                )
                statuses[name] = "partial" if partial else "complete"
            except subprocess.TimeoutExpired:
                statuses[name] = "timeout"
            except (OSError, ValueError, KeyError, TypeError):
                statuses[name] = "tool_error"
        return findings, statuses


_SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
_TRIVY_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}

_DANGEROUS_HTML_EXPR_RE = re.compile(
    r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+)\}\}",
    re.DOTALL,
)
_STATIC_UI_PROP_NAMES = {
    "title", "subtitle", "heading", "subheading", "label", "caption",
    "note", "colorsnote", "title_order", "titleorder", "eyebrow", "kicker",
    "tagline", "badge", "footer", "copyright", "disclaimer", "summary",
}
_DYNAMIC_HTML_NAME_TOKENS = (
    "html", "blog", "article", "interview", "post", "email", "mail",
    "campaign", "markdown", "markup", "body", "rich", "cms", "editor",
)
_EXTERNAL_OR_EDITOR_FILE_TOKENS = (
    "marked(", "remark", "rehype", "showdown", "markdownit", "markdown-it",
    "emaileditor", "richeditor", "tiptap", "ckeditor", "quill", "tinymce",
    "textarea", "req.body", "searchparams", "useparams", "getserversideprops",
    "getstaticprops",
)


def _classify_react_dangerous_html(
    relative: str,
    src_lines: List[str],
    line: int,
) -> Tuple[Optional[str], Optional[str]]:
    """Deterministic, zero-AI classifier for React `dangerouslySetInnerHTML`.

    Returns `(norm_sev, desc_text)` or `(None, None)` to skip already-safe usages:
    - `None`: Already sanitized with DOMPurify/sanitizeHtml/xss, or escaped JSON-LD.
    - `"low"` (P3): Unescaped JSON-LD `<script type="application/ld+json">`.
    - `"medium"` (P2): Static / i18n (`locales`, `t(...)`) or presentational UI text props
      (`title`, `title_order`, `overview.colorsNote`, `step3Content.text` backed by `locales`, etc.).
    - `"high"` (P1): Confirmed dynamic / untrusted HTML (editor/user input, CMS/API/DB blog or
      article body, Markdown-to-HTML output).
    """
    full_text = "\n".join(src_lines)
    low_full = full_text.lower()
    ctx_window = "\n".join(src_lines[max(0, line - 6) : min(len(src_lines), line + 4)])
    low_ctx = ctx_window.lower()

    # 1. Already sanitized inline
    if any(tok in low_ctx for tok in ("dompurify.sanitize", "sanitizehtml(", "sanitize_html(", "xss(")):
        return None, None

    # 2. JSON-LD <script type="application/ld+json">
    if "json.stringify(" in low_ctx and (
        "application/ld+json" in low_ctx or "jsonld" in low_ctx or "schema" in low_ctx
    ):
        if "\\u003c" in low_ctx or ".replace(/</" in low_ctx:
            return None, None
        return (
            "low",
            'JSON-LD (`<script type="application/ld+json">`) で `JSON.stringify()` を直接出力しています。'
            "データに `</script>` が含まれるとタグ抜けの原因になるため、`.replace(/</g, '\\\\u003c')` の追加を推奨します。",
        )

    # 3. Extract the exact expression passed to `__html: <expr>`
    expr = ""
    m = _DANGEROUS_HTML_EXPR_RE.search(ctx_window)
    if m:
        expr = m.group(1).strip()
    low_expr = expr.lower()
    root_var = re.split(r"[.\[\(?\s]", expr, maxsplit=1)[0].strip() if expr else ""
    leaf_prop = expr.rsplit(".", 1)[-1].strip().lower() if "." in expr else low_expr
    low_root = root_var.lower()

    # Check if the root variable itself was sanitized earlier in the file
    if root_var and re.search(
        rf"\b{re.escape(root_var)}\b\s*=\s*[^\n]*(?:dompurify\.sanitize|sanitizehtml|sanitize_html|xss)\s*\(",
        low_full,
    ):
        return None, None

    # 4. Direct i18n / locales in local window or expression
    if any(tok in low_ctx for tok in ("locales?.", "locales.", "t(", "i18n", "translations")):
        return (
            "medium",
            "翻訳・固定文言（`locales` 等）を `dangerouslySetInnerHTML` で描画しています。"
            "外部入力ではないため直ちに緊急ではありませんが、将来の CMS 化等に備え `DOMPurify.sanitize()` または通常 JSX への置換を推奨します。",
        )

    # 5. File-level trace: check if `root_var` is initialized from `locales` / `i18n` / static config
    if root_var:
        decl_re = re.compile(
            rf"(?:const|let|var)\s+(?:\[\s*)?{re.escape(root_var)}\b[\s\S]{{0,320}}",
            re.IGNORECASE,
        )
        for dm in decl_re.finditer(full_text):
            snippet = dm.group(0).lower()
            if any(tok in snippet for tok in ("locales?.", "locales.", "i18n", "translations", "usetranslations")):
                return (
                    "medium",
                    f"`{expr}` はファイル内で `locales`（翻訳・固定文言）から初期化されています。"
                    "外部入力ではないため緊急度 P2 として分類しました（JSX 化または `DOMPurify.sanitize()` を推奨）。",
                )

    # 6. Positive evidence of REAL dynamic / untrusted HTML -> P1 (high)
    low_rel = relative.lower()
    has_editor_setter = False
    if root_var:
        setter_name = f"set{root_var[0].upper()}{root_var[1:]}"
        if setter_name in full_text and any(
            tok in low_full for tok in ("onchange", "editor", "textarea", "<input")
        ):
            has_editor_setter = True

    expr_looks_dynamic_html = any(tok in low_expr for tok in _DYNAMIC_HTML_NAME_TOKENS)
    path_is_article_or_editor = any(
        tok in low_rel
        for tok in ("blog", "article", "interview", "media/[slug]", "campaign", "email", "editor", "cms", "post")
    )
    file_has_dynamic_source = any(tok in low_full for tok in _EXTERNAL_OR_EDITOR_FILE_TOKENS)

    if has_editor_setter:
        return (
            "high",
            f"エディタ／ユーザー入力に連動する `{expr}` をサニタイズ無しで `dangerouslySetInnerHTML` 描画しています。"
            "Stored / Self-XSS の実リスクがあるため、`isomorphic-dompurify`（`DOMPurify.sanitize()`）の導入が必要です。",
        )

    if (expr_looks_dynamic_html and (path_is_article_or_editor or file_has_dynamic_source)) or (
        low_expr == "content" and path_is_article_or_editor
    ):
        return (
            "high",
            f"CMS・API・Markdown 等の動的 HTML 本文（`{expr}`）をサニタイズ無しで `dangerouslySetInnerHTML` 描画しています。"
            "XSS リスクがあるため、`isomorphic-dompurify`（`DOMPurify.sanitize()`）を通してから描画してください。",
        )

    # 7. Presentational UI heading / label / config prop (no external/editor source) -> P2 (medium)
    if (
        leaf_prop in _STATIC_UI_PROP_NAMES
        or low_root in _STATIC_UI_PROP_NAMES
        or leaf_prop.endswith(("title", "label", "note", "heading", "caption"))
        or "config" in low_full
        or "locales" in low_full
    ):
        return (
            "medium",
            f"UI 見出し・固定文言用の props（`{expr or 'prop'}`）を `dangerouslySetInnerHTML` で描画しています。"
            "外部入力の直接証拠はないため P2（予防的改善）としました。可能であれば通常の React JSX に置き換えてください。",
        )

    if file_has_dynamic_source or path_is_article_or_editor:
        return "high", None
    return (
        "medium",
        f"非定数 `{expr or 'variable'}` を `dangerouslySetInnerHTML` で描画しています。"
        "データ元が外部入力・CMS の場合は `DOMPurify.sanitize()` を適用してください。",
    )


def _is_inside_babel_jsx_script(src_lines: List[str], line: int) -> bool:
    """Return True if `line` (1-based) is inside an open `<script type="text/babel">` or `text/jsx` block."""
    for idx in range(line - 2, max(-1, line - 500), -1):
        low = src_lines[idx].lower()
        if "</script>" in low:
            return False
        if "<script" in low:
            return (
                'type="text/babel"' in low
                or "type='text/babel'" in low
                or 'type="text/jsx"' in low
                or "type='text/jsx'" in low
            )
    return False


def _is_jsx_babel_script_false_positive(src_lines: List[str], line: int) -> bool:
    """Detect Semgrep `var-in-script-tag` / `unquoted-attribute-var` false positives:
    1. JS/HTML comment lines containing example `{{...}}` placeholders (`/* ... */`, `// ...`, `<!-- ... -->`).
    2. JSX inline object literals (`style={{...}}`, `={{...}}`) or JSX expressions inside `<script type="text/babel">` / `<script type="text/jsx">`.
    """
    if not src_lines or line < 1 or line > len(src_lines):
        return False
    target_line = src_lines[line - 1]
    stripped = target_line.strip()
    # 1. Pure comment lines or `{{...}}` only appearing inside a comment on the line
    if stripped.startswith(("//", "/*", "*", "<!--")):
        return True
    no_block_comments = re.sub(r"/\*.*?\*/", "", target_line)
    no_comments = re.sub(r"//.*$", "", no_block_comments)
    if "{{" in target_line and "{{" not in no_comments:
        return True
    # 2. JSX attribute expressions (`style={{...}}`, `prop={...}`) inside `<script type="text/babel">` / `text/jsx`
    if ("style={{" in target_line or "={{" in target_line or "={" in target_line) and _is_inside_babel_jsx_script(src_lines, line):
        return True
    return False


_WEB_SERVER_IMPORT_RE = re.compile(
    r"^\s*(?:from|import)\s+(?:fastapi|flask|django|starlette|aiohttp|tornado|bottle|sanic|falcon)\b",
    re.MULTILINE,
)
_NON_PROD_SCRIPT_PATH_PARTS = (
    "docs/", "scripts/", ".github/", "skills/", "evals/", "tools/", "tests/", "test/", "benchmarks/",
)


def _is_safe_dynamic_urllib(relative: str, src_lines: List[str], line: int) -> bool:
    """Deterministic filter for Semgrep `dynamic-urllib-use-detected` false positives.

    Returns True (skip) when:
    1. Explicitly audited with `# noqa: S310`, `# nosec`, or `# nosemgrep`.
    2. URL scheme is validated to `http`/`https` in the surrounding window.
    3. `Request(...)` / `urlopen(...)` resolves to a hardcoded `https://` / `http://` literal or constant.
    4. The file is a local CLI / CI / docs / eval / skill script without any web-server framework.
    """
    if not src_lines or line < 1 or line > len(src_lines):
        return False
    target_line = src_lines[line - 1]
    low_target = target_line.lower()
    if any(tok in low_target for tok in ("noqa: s310", "noqa", "nosec", "nosemgrep")):
        return True

    ctx_window = "\n".join(src_lines[max(0, line - 14) : min(len(src_lines), line + 2)])
    low_ctx = ctx_window.lower()

    # Scheme validation guard present nearby
    if any(tok in low_ctx for tok in ('scheme not in ("http", "https")', "scheme not in ('http', 'https')", 'startswith(("http://", "https://"))', "startswith(('http://', 'https://'))", "startswith('https://')", 'startswith("https://")')):
        return True

    # Direct https:// / http:// literal in Request(...), urlopen(...), or nearby url assignment
    if re.search(r"""(?:Request|urlopen)\s*\(\s*f?['"]https?://""", ctx_window):
        return True
    if re.search(r"""\b(?:url|api_url|endpoint|target_url|webhook_url)\s*=\s*f?['"]https?://""", ctx_window):
        return True

    # Non-production CLI / CI / docs / eval / skill script with no web server imports
    low_rel = relative.replace("\\", "/").lower()
    full_text = "\n".join(src_lines)
    is_non_prod_script = any(
        low_rel.startswith(part) or f"/{part}" in low_rel for part in _NON_PROD_SCRIPT_PATH_PARTS
    )
    if is_non_prod_script and not _WEB_SERVER_IMPORT_RE.search(full_text):
        return True

    # Module-level constant URL starting with https:// (e.g. ENDPOINT = "https://...")
    req_var_match = re.search(r"Request\s*\(\s*(?:f?['\"]\{)?([A-Z][A-Z0-9_]{2,})", ctx_window)
    if req_var_match:
        const_name = req_var_match.group(1)
        if re.search(rf"""^\s*{re.escape(const_name)}\s*=\s*['"]https?://""", full_text, re.MULTILINE):
            return True

    return False


def parse_semgrep(raw, directory, files, match_component):
    """Parse Semgrep JSON output into normalized SAST findings."""
    text = raw.decode("utf-8", errors="ignore").strip() if isinstance(raw, (bytes, bytearray)) else str(raw).strip()
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("Unexpected Semgrep JSON output")
    results = data.get("results") or []
    findings = []
    seen = set()
    for item in results:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("check_id") or "semgrep-rule")
        raw_path = str(item.get("path") or "")
        start = item.get("start") or {}
        line = start.get("line")
        extra = item.get("extra") or {}
        sev_raw = str(extra.get("severity") or "WARNING").upper()
        message = str(extra.get("message") or "").strip()
        path = Path(raw_path)
        if path.is_absolute():
            path = path.relative_to(directory)
        relative = path.as_posix().removeprefix("./")
        if relative not in files or type(line) is not int or not 1 <= line <= files[relative]:
            continue
        key = (check_id, relative, line)
        if key in seen:
            continue
        seen.add(key)
        component = match_component(relative)
        short_rule = check_id.rsplit(".", 1)[-1]
        norm_sev = _SEMGREP_SEVERITY.get(sev_raw, "medium")
        desc_text = message or f"Semgrep rule `{check_id}` flagged this code pattern."

        # Context-aware refinement (deterministic, zero-AI):
        # 1) Filter JSX `style={{...}}` inside `<script type="text/babel">` false positives for `var-in-script-tag` & `unquoted-attribute-var`.
        # 2) Separate real dynamic-HTML XSS (P1/high) from static/i18n/UI-prop (P2/medium) & JSON-LD (P3/low).
        low_check_id = check_id.lower()
        extra_ver_meta: Dict[str, Any] = {}
        if "var-in-script-tag" in low_check_id or "unquoted-attribute-var" in low_check_id:
            try:
                src_lines = (directory / relative).read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                src_lines = []
            if _is_jsx_babel_script_false_positive(src_lines, line):
                continue
        elif "dynamic-urllib-use-detected" in low_check_id:
            try:
                src_lines = (directory / relative).read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                src_lines = []
            if _is_safe_dynamic_urllib(relative, src_lines, line):
                continue
        elif "dangerouslysetinnerhtml" in low_check_id:
            try:
                src_lines = (directory / relative).read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                src_lines = []
            from finding_verification import classify_react_xss_context

            xss_ctx = classify_react_xss_context(relative, src_lines, line)
            if xss_ctx["severity"] is None:
                continue
            norm_sev = str(xss_ctx["severity"])
            if xss_ctx.get("desc"):
                desc_text = str(xss_ctx["desc"])
            extra_ver_meta = {
                "original_priority": xss_ctx["original_priority"],
                "verification_status": xss_ctx["verification_status"],
                "verification_evidence": xss_ctx["verification_evidence"],
                "next_verification_step": xss_ctx["next_verification_step"],
                "reachability_status": xss_ctx["reachability_status"],
                "remediation_queue": xss_ctx["remediation_queue"],
            }

        finding_obj: Dict[str, Any] = {
            "severity": norm_sev,
            "title": f"[semgrep] {short_rule} ({Path(relative).name}:{line})",
            "file": f"{relative}:{line} (Target: {component})",
            "target_node": component,
            "desc": desc_text,
            "official_source": f"https://semgrep.dev/r/{check_id}",
            "scanner": "semgrep",
            "rule_id": check_id,
        }
        if extra_ver_meta:
            finding_obj.update(extra_ver_meta)
        findings.append(finding_obj)
    return findings


_TRIVY_ECOSYSTEM_BY_TYPE = {
    "npm": "npm",
    "yarn": "npm",
    "pnpm": "npm",
    "pip": "PyPI",
    "pipenv": "PyPI",
    "poetry": "PyPI",
    "uv": "PyPI",
    "gomod": "Go",
    "composer": "Packagist",
    "cargo": "crates.io",
}


def _infer_trivy_ecosystem(res: dict, target: str) -> str:
    res_type = str(res.get("Type") or "").strip().lower()
    if res_type in _TRIVY_ECOSYSTEM_BY_TYPE:
        return _TRIVY_ECOSYSTEM_BY_TYPE[res_type]
    low_target = target.lower()
    if low_target.endswith(("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml")):
        return "npm"
    if low_target.endswith(("requirements.txt", "pyproject.toml", "poetry.lock", "pipfile.lock")):
        return "PyPI"
    if low_target.endswith(("go.mod", "go.sum")):
        return "Go"
    if low_target.endswith(("composer.json", "composer.lock")):
        return "Packagist"
    if low_target.endswith(("cargo.toml", "cargo.lock")):
        return "crates.io"
    return "npm"


_PRERELEASE_RE = re.compile(r"-(?:rc|alpha|beta|dev|canary|preview|next|pre)(?:[.\-\d]|$)", re.IGNORECASE)


def _is_prerelease_version(raw: str) -> bool:
    return bool(_PRERELEASE_RE.search(str(raw or "").strip()))


def _parse_version_tuple(raw: str):
    m = re.search(r"(\d+(?:\.\d+)*)", str(raw or "").strip())
    if not m:
        return None
    parts = [int(part) for part in m.group(1).split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def select_safe_upgrade_version(candidates, installed: str = "", *, pick_highest_same_major: bool = False) -> str:
    """
    Pick a safe upgrade version from candidates:
      1. Never downgrade: exclude any candidate <= installed.
      2. Prefer stable (non-prerelease) candidates; if only prereleases exist, return "".
      3. Prefer same-major upgrade over next-major; if none in same major, pick smallest next-major.
         When pick_highest_same_major=True (e.g. merging multiple CVEs), pick the highest same-major
         upgrade so all CVEs in that branch are resolved at once.
    """
    if isinstance(candidates, str):
        raw_list = [part.strip() for part in re.split(r"[,;]", candidates) if part.strip()]
    else:
        raw_list = [str(c).strip() for c in (candidates or []) if str(c).strip()]
    if not raw_list:
        return ""

    stable_valid = []
    for cand in raw_list:
        if _is_prerelease_version(cand):
            continue
        ver = _parse_version_tuple(cand)
        if ver is not None:
            stable_valid.append((cand, ver))

    if not stable_valid:
        return ""

    inst_ver = _parse_version_tuple(installed)
    if inst_ver is not None:
        strictly_newer = [(cand, ver) for cand, ver in stable_valid if ver > inst_ver]
        if not strictly_newer:
            return ""
        same_major = [(cand, ver) for cand, ver in strictly_newer if ver[0] == inst_ver[0]]
        if same_major:
            chooser = max if pick_highest_same_major else min
            return chooser(same_major, key=lambda item: item[1])[0]
        return min(strictly_newer, key=lambda item: item[1])[0]

    return max(stable_valid, key=lambda item: item[1])[0]


def _select_best_fixed_version(raw_fixed: str, installed: str = "") -> str:
    """Pick the single best upgrade target from comma-separated Trivy FixedVersion values."""
    return select_safe_upgrade_version(raw_fixed, installed, pick_highest_same_major=False)


_RISKY_COPYLEFT_RE = re.compile(r"\b(?:AGPL|GPL|SSPL|BUSL)(?:-[\w.]+)?\b", re.IGNORECASE)


def parse_trivy_licenses(raw, files, match_component):
    """Parse Trivy FS JSON Licenses[] into (copyleft_findings, license_summary)."""
    text = raw.decode("utf-8", errors="ignore").strip() if isinstance(raw, (bytes, bytearray)) else str(raw).strip()
    summary = {"MIT": 0, "Apache-2.0": 0, "BSD": 0, "copyleft_risk": 0, "other": 0}
    if not text:
        return [], summary
    data = json.loads(text)
    if not isinstance(data, dict):
        return [], summary
    results = data.get("Results")
    if not isinstance(results, list):
        return [], summary

    findings = []
    seen = set()
    for res in results:
        if not isinstance(res, dict):
            continue
        target = str(res.get("Target") or "").removeprefix("./")
        component = match_component(target or "package.json")
        for lic in res.get("Licenses") or []:
            if not isinstance(lic, dict):
                continue
            pkg_name = str(lic.get("PkgName") or "").strip()
            lic_name = str(lic.get("Name") or "").strip()
            if not lic_name:
                continue
            low = lic_name.lower()
            if "mit" in low:
                summary["MIT"] += 1
            elif "apache-2.0" in low or "apache 2" in low:
                summary["Apache-2.0"] += 1
            elif "bsd" in low:
                summary["BSD"] += 1
            elif _RISKY_COPYLEFT_RE.search(lic_name):
                summary["copyleft_risk"] += 1
                key = (pkg_name, lic_name)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "severity": "medium",
                    "priority_tier": "P2",
                    "priority_reason": "法務・OSSライセンス要確認（強コピーレフト）",
                    "category": "license",
                    "package_name": pkg_name,
                    "title": f"[OSSライセンス監査] 強コピーレフトライセンス検出: {pkg_name} ({lic_name})",
                    "file": f"{target or 'package.json'}:1 (Target: {component})",
                    "target_node": component,
                    "desc": (
                        f"`{pkg_name}` に強コピーレフト系ライセンス `{lic_name}` が検出されました。"
                        "商用プロプライエタリ製品への組み込み・配布時のソース開示義務リスクについて法務確認または代替パッケージ検討を推奨します。"
                    ),
                    "official_source": str(lic.get("Link") or "https://spdx.org/licenses/"),
                    "scanner": "trivy-license",
                    "rule_id": lic_name,
                })
            else:
                summary["other"] += 1
    return findings, summary


def generate_trivy_cyclonedx_sbom(repo_dir: Path) -> Tuple[Optional[Dict[str, Any]], str]:
    """Generate a CycloneDX JSON SBOM for repo_dir using Trivy FS."""
    trivy_bin = executable("trivy")
    if not trivy_bin:
        return None, "Trivy がインストールされていないため CycloneDX SBOM を生成できません（`brew install trivy` で導入できます）。"
    if not repo_dir or not repo_dir.is_dir():
        return None, "対象リポジトリのローカルキャッシュが見つかりません。先にリポジトリを解析してください。"
    env = {"HOME": str(repo_dir), "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", "LANG": "en_US.UTF-8"}
    cmd = [trivy_bin, "fs", "--format", "cyclonedx", "--quiet", "--timeout", "35s", "--output", "-", "."]
    try:
        raw = run_read_only(cmd, repo_dir, env, allowed=(0,), timeout=40)
        data = json.loads(raw.decode("utf-8", errors="ignore"))
        if isinstance(data, dict):
            return data, ""
        return None, "Trivy SBOM の出力形式が不正です。"
    except subprocess.TimeoutExpired:
        return None, "Trivy SBOM 生成がタイムアウトしました。"
    except Exception as exc:
        return None, f"Trivy SBOM 生成に失敗しました: {exc}"


def _is_internal_alb_terraform(repo_dir: Optional[Path], target: str) -> bool:
    """Return True if the Terraform module containing target defines an internal=true aws_lb."""
    if not repo_dir:
        return False
    mod_dir = (Path(repo_dir) / target).parent
    if not mod_dir.is_dir():
        return False
    for tf in mod_dir.glob("*.tf"):
        try:
            text = tf.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if re.search(r'resource\s+"aws_lb"\s+"', text) and re.search(r"^\s*internal\s*=\s*true\b", text, re.MULTILINE):
            return True
    return False


def parse_trivy(raw, files, match_component, *, repo_dir: Optional[Path] = None):
    """Parse Trivy FS JSON output into (misconfig_findings, vulnerability_advisories)."""
    text = raw.decode("utf-8", errors="ignore").strip() if isinstance(raw, (bytes, bytearray)) else str(raw).strip()
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("Unexpected Trivy JSON output")
    results = data.get("Results") or []
    findings = []
    advisories = []
    seen_misconf = set()
    seen_vulns = set()

    for res in results:
        if not isinstance(res, dict):
            continue
        target = str(res.get("Target") or "").removeprefix("./")
        if target not in files:
            continue
        component = match_component(target)

        for vuln in res.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            cve = str(vuln.get("VulnerabilityID") or "").strip()
            pkg = str(vuln.get("PkgName") or "").strip()
            if not cve or (cve, pkg) in seen_vulns:
                continue
            seen_vulns.add((cve, pkg))
            sev = _TRIVY_SEVERITY.get(str(vuln.get("Severity") or "MEDIUM").upper(), "medium")
            installed = str(vuln.get("InstalledVersion") or "").strip()
            raw_fixed = str(vuln.get("FixedVersion") or "").strip()
            fixed = _select_best_fixed_version(raw_fixed, installed)
            ecosystem = _infer_trivy_ecosystem(res, target)
            title = str(vuln.get("Title") or f"{pkg} ({installed}) vulnerability {cve}").strip()
            desc = str(vuln.get("Description") or title).strip()
            ref_url = str(vuln.get("PrimaryURL") or f"https://avd.aquasec.com/nvd/{cve.lower()}")
            clean_title = title.strip()
            pkg_prefix = f"{pkg.lower()}:"
            while clean_title.lower().startswith(pkg_prefix):
                clean_title = clean_title[len(pkg_prefix):].lstrip()
            if not clean_title:
                clean_title = title.strip()
            advisories.append({
                "cve": cve,
                "cwe_ids": [str(c).strip() for c in (vuln.get("CweIDs") or []) if str(c).strip()],
                "severity": sev.upper(),
                "package_name": pkg,
                "ecosystem": ecosystem,
                "pkg": pkg,
                "installed": installed,
                "installed_version": installed,
                "fixed_version": fixed,
                "safe_version": fixed,
                "fixed_versions_all": raw_fixed,
                "title": f"[Trivy] {pkg}: {clean_title} ({cve})" if cve not in clean_title else f"[Trivy] {pkg}: {clean_title}",
                "summary": desc,
                "target": target,
                "scanner": "trivy",
                "sources": [{"name": "Trivy/AVD", "url": ref_url}],
            })

        for misconf in res.get("Misconfigurations") or []:
            if not isinstance(misconf, dict):
                continue
            rule_id = str(misconf.get("ID") or misconf.get("AVDID") or "trivy-misconfig")
            cause = misconf.get("CauseMetadata") or {}
            line = cause.get("StartLine")
            line_int = line if type(line) is int and 1 <= line <= files[target] else 1
            key = (rule_id, target, line_int)
            if key in seen_misconf:
                continue
            seen_misconf.add(key)
            sev = _TRIVY_SEVERITY.get(str(misconf.get("Severity") or "MEDIUM").upper(), "medium")
            title = str(misconf.get("Title") or rule_id).strip()
            desc = str(misconf.get("Description") or misconf.get("Message") or title).strip()
            resolution = str(misconf.get("Resolution") or "").strip()
            if resolution:
                desc = f"{desc} 修正案: {resolution}"
            ref_url = str(misconf.get("PrimaryURL") or "https://avd.aquasec.com/")
            reachability = None
            if rule_id.upper() == "AVD-AWS-0054" and _is_internal_alb_terraform(repo_dir, target):
                sev = "medium"
                reachability = "mitigated"
                desc = f"{desc} （VPC内部専用ALB: internal = true を検知）"
            item_dict = {
                "severity": sev,
                "title": f"[trivy] {title} ({Path(target).name}:{line_int})",
                "file": f"{target}:{line_int} (Target: {component})",
                "target_node": component,
                "desc": desc,
                "official_source": ref_url,
                "scanner": "trivy",
                "rule_id": rule_id,
            }
            if reachability:
                item_dict["reachability"] = reachability
            findings.append(item_dict)

    return findings, advisories


_RULE_LOCK = threading.Lock()
_rule_cache = (0.0, b"")


def _semgrep_config(root):
    """Share the official public rules between scans, never a repository's configuration."""
    global _rule_cache
    with _RULE_LOCK:
        expires, body = _rule_cache
        if time.monotonic() >= expires or not body:
            try:
                body = run_read_only(
                    ["/usr/bin/curl", "-q", "-fsS", "--max-time", "30", "--max-filesize",
                     str(MAX_REPORT_BYTES), "https://semgrep.dev/c/p/security-audit"],
                    root, {"PATH": "/usr/bin:/bin"}, timeout=35,
                )
            except (OSError, ValueError, subprocess.TimeoutExpired):
                return "p/security-audit"
            if not body.startswith(b"rules:") or b"\n- id:" not in body:
                return "p/security-audit"
            _rule_cache = (time.monotonic() + 3600, body)
    path = root / "security-audit.yaml"
    path.write_bytes(body)
    return str(path)


def scan_semgrep_and_trivy(repo, match_component, *, include_sast=True, include_vuln=True):
    """Run Semgrep and Trivy on tracked working-tree files with bounded timeouts."""
    binaries = {
        "semgrep": executable("semgrep") if include_sast else None,
        "trivy": executable("trivy") if (include_sast or include_vuln) else None,
    }
    statuses = {name: "not_installed" for name in binaries}
    if not include_sast:
        statuses["semgrep"] = "disabled"
    if not (include_sast or include_vuln):
        statuses["trivy"] = "disabled"
    if not any(binaries.values()):
        return [], [], statuses

    with tempfile.TemporaryDirectory(prefix="repoaudt-ext-") as temp:
        root = Path(temp).resolve()
        directory = root / "source"
        directory.mkdir()
        real_home = str(Path.home())
        base_env = {
            "HOME": real_home,
            "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
            "LANG": "en_US.UTF-8",
            "SEMGREP_SEND_METRICS": "off",
            "SEMGREP_USER_LOG_FILE": str(root / "semgrep.log"),
        }
        try:
            files, partial = stage_sources(
                repo.resolve(),
                directory,
                {"HOME": temp, "PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"},
                python_only=False,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired):
            statuses.update({name: "source_unavailable" for name, b in binaries.items() if b})
            return [], [], statuses

        if not files:
            for name, b in binaries.items():
                if b:
                    statuses[name] = "partial" if partial else "no_files"
            return [], [], statuses

        sast_findings = []
        advisories = []

        if binaries["semgrep"]:
            cmd = [
                binaries["semgrep"],
                "scan",
                "--config",
                _semgrep_config(root),
                "--no-rewrite-rule-ids",
                "--jobs",
                "2",
                "--json",
                "--quiet",
                "--no-git-ignore",
                "--metrics=off",
                "--timeout",
                "45",
                "--max-target-bytes",
                str(MAX_SOURCE_FILE_BYTES),
                ".",
            ]
            try:
                raw = run_read_only(cmd, directory, base_env, allowed=(0, 1), timeout=900, output_limit=MAX_SCAN_OUTPUT)
                report = json.loads(raw)
                if not isinstance(report, dict) or not isinstance(report.get("results"), list):
                    raise ValueError("Missing Semgrep results")
                errors = report.get("errors", [])
                if not isinstance(errors, list):
                    raise ValueError("Invalid Semgrep diagnostics")
                sast_findings.extend(parse_semgrep(raw, directory, files, match_component))
                if errors:
                    # Store counts only. Diagnostics may contain source snippets.
                    timeouts = sum(isinstance(e, dict) and e.get("type") == "Timeout" for e in errors)
                    statuses["semgrep_errors"] = {"total": len(errors), "timeouts": timeouts}
                statuses["semgrep"] = "partial" if partial or errors else "complete"
            except subprocess.TimeoutExpired:
                statuses["semgrep"] = "timeout"
            except (OSError, ValueError, KeyError, TypeError):
                statuses["semgrep"] = "tool_error"

        if binaries["trivy"]:
            scanners = []
            if include_vuln:
                scanners.extend(["vuln", "license"])
            if include_sast:
                scanners.append("misconfig")
            cmd = [
                binaries["trivy"],
                "fs",
                "--scanners",
                ",".join(scanners),
                "--format",
                "json",
                "--quiet",
                "--timeout",
                "240s",
                ".",
            ]
            try:
                raw = run_read_only(cmd, directory, base_env, allowed=(0,), timeout=255, output_limit=MAX_SCAN_OUTPUT)
                misconfs, vulns = parse_trivy(raw, files, match_component, repo_dir=directory)
                lic_findings, lic_summary = parse_trivy_licenses(raw, files, match_component)
                if include_sast:
                    sast_findings.extend(misconfs)
                if include_vuln:
                    advisories.extend(vulns)
                    sast_findings.extend(lic_findings)
                    statuses["license_summary"] = lic_summary
                statuses["trivy"] = "partial" if partial else "complete"
            except subprocess.TimeoutExpired:
                statuses["trivy"] = "timeout"
            except (OSError, ValueError, KeyError, TypeError):
                statuses["trivy"] = "tool_error"

        return sast_findings, advisories, statuses


_HADOLINT_SEVERITY = {"error": "high", "warning": "medium", "info": "low", "style": "low"}
_TEST_OR_DOC_SEGMENTS = ("test", "tests", "__tests__", "spec", "fixture", "fixtures", "mock", "mocks", "docs", "doc", "example", "examples")
_SENSITIVE_KEY_EXTS = (".p12", ".pfx", ".jks", ".keystore")
_SUSPICIOUS_INSTALL_RE = re.compile(
    r"(?:curl\s+|wget\s+|\|\s*(?:sh|bash|zsh)\b|base64\s+-d|\beval\s+|\bnode\s+-e\b|\bpython3?\s+-c\b)",
    re.IGNORECASE,
)


def _is_test_or_doc_relpath(rel_path: str) -> bool:
    parts = [p.lower() for p in Path(rel_path).parts]
    name = Path(rel_path).name.lower()
    if any(seg in parts for seg in _TEST_OR_DOC_SEGMENTS):
        return True
    return name.startswith("test_") or name.endswith((".test.ts", ".test.js", ".spec.ts", ".spec.js", ".md"))


def parse_gitleaks_git(raw: str, match_component, *, repo_root: Optional[Path] = None) -> List[Dict[str, Any]]:
    data = json.loads(raw or "[]")
    if not isinstance(data, list):
        return []
    findings: List[Dict[str, Any]] = []
    seen = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        rel = str(item.get("File") or "").lstrip("./")
        if not rel or (review.SESSION.get() is None and _is_test_or_doc_relpath(rel)):
            continue
        rule = str(item.get("RuleID") or "secret")
        commit = str(item.get("Commit") or "")[:8]
        line = int(item.get("StartLine") or 1)
        if repo_root is not None and review.SESSION.get() is None:
            if rule == "generic-api-key" and _is_benign_generic_api_key(repo_root, rel, line):
                continue
            if rule == "private-key" and _is_benign_private_key_doc(repo_root, rel, line):
                continue
        dedup_key = (rel, rule, line, commit)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        is_generic = rule == "generic-api-key"
        findings.append({
            "severity": "high" if is_generic else "critical",
            "category": "secrets",
            "rule_id": f"gitleaks-git:{rule}",
            "title": f"[gitleaks-history] Git 履歴にシークレット候補 ({rule}) が残存 ({Path(rel).name}:{line} @ {commit or 'history'})",
            "file": f"{rel}:{line} (Target: {match_component(rel)})",
            "desc": (
                f"Git コミット履歴 (`{commit or 'past commit'}`) 内の `{rel}` (L{line}) で `{rule}` が検出されました。"
                "HEAD から削除済みでも履歴から復元可能なため、該当シークレットを無効化（Revoke/Rotate）し、必要に応じ Git 履歴からも削除してください。"
            ),
            "official_source": "https://github.com/gitleaks/gitleaks",
            "scanner": "gitleaks-git",
            "confidence": "medium" if is_generic else "high",
            "commit_sha": commit,
        })
    return findings


def scan_git_history_secrets(repo: Path, match_component, *, max_commits: int = 100) -> Tuple[List[Dict[str, Any]], str]:
    """Scan recent Git commit history with `gitleaks git` (--redact=100, read-only)."""
    gitleaks_bin = executable("gitleaks")
    if not gitleaks_bin:
        return [], "unavailable"
    repo_path = Path(repo)
    if not (repo_path / ".git").exists():
        return [], "no_files"
    cmd = [
        gitleaks_bin,
        "git",
        f"--log-opts=-n {max(1, int(max_commits))}",
        "--no-banner",
        "--log-level=error",
        "--redact=100",
        "--max-decode-depth=0",
        "--report-format=json",
        "--report-path=-",
        "--exit-code=10",
        ".",
    ]
    base_env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "")}
    try:
        raw = run_read_only(cmd, repo_path, base_env, allowed=(0, 10), timeout=240, output_limit=MAX_SCAN_OUTPUT)
        return parse_gitleaks_git(raw, match_component, repo_root=repo_path), "complete"
    except subprocess.TimeoutExpired:
        return [], "timeout"
    except (OSError, ValueError, KeyError, TypeError):
        return [], "tool_error"


def parse_hadolint(raw: str, repo_root: Path, match_component) -> List[Dict[str, Any]]:
    data = json.loads(raw or "[]")
    if not isinstance(data, list):
        return []
    findings: List[Dict[str, Any]] = []
    seen = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        code = str(item.get("code") or "DL0000")
        level = str(item.get("level") or "warning").lower()
        sev = _HADOLINT_SEVERITY.get(level, "medium")
        if sev == "low":
            # Keep actionable error/warning Dockerfile issues; skip minor style nitpicks
            continue
        line = int(item.get("line") or 1)
        message = str(item.get("message") or "").strip()
        raw_file = str(item.get("file") or "Dockerfile")
        try:
            rel = str(Path(raw_file).resolve().relative_to(repo_root.resolve()))
        except Exception:
            rel = raw_file.lstrip("./")
        key = (rel, code, line)
        if key in seen:
            continue
        seen.add(key)
        findings.append({
            "severity": sev,
            "category": "iac",
            "rule_id": f"hadolint:{code}",
            "title": f"[hadolint] {code}: {message} ({Path(rel).name}:{line})",
            "file": f"{rel}:{line} (Target: {match_component(rel)})",
            "desc": f"Dockerfile 静的監査 (Hadolint `{code}`): {message}",
            "official_source": f"https://github.com/hadolint/hadolint/wiki/{code}",
            "scanner": "hadolint",
            "confidence": "high",
        })
    return findings


def scan_hadolint(repo: Path, match_component) -> Tuple[List[Dict[str, Any]], str]:
    """Scan all Dockerfiles in the repository with Hadolint."""
    hadolint_bin = executable("hadolint")
    if not hadolint_bin:
        return [], "unavailable"
    repo_path = Path(repo)
    dockerfiles: List[str] = []
    ignore_dirs = {".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".next", ".venv", "venv"}
    for root, dirs, filenames in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in ignore_dirs]
        for fn in filenames:
            low = fn.lower()
            if low.endswith((".dockerignore", ".md", ".txt", ".json", ".yml", ".yaml", ".sh", ".bak", ".example")):
                continue
            if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
                rel = str(Path(root, fn).relative_to(repo_path))
                dockerfiles.append(rel)
    if not dockerfiles:
        return [], "no_files"
    cmd = [hadolint_bin, "--format", "json", *sorted(dockerfiles)[:20]]
    base_env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "")}
    try:
        raw = run_read_only(cmd, repo_path, base_env, allowed=(0, 1), timeout=20)
        return parse_hadolint(raw, repo_path, match_component), "complete"
    except subprocess.TimeoutExpired:
        return [], "timeout"
    except (OSError, ValueError, KeyError, TypeError):
        return [], "tool_error"


def _pixel_match(png, start, end):
    """Require a bounded, non-interlaced PNG with a complete pixel stream."""
    if not png.startswith(b"\x89PNG\r\n\x1a\n") or png[8:16] != b"\0\0\0\rIHDR":
        return False
    width, height, depth, color, comp, filt, interlace = struct.unpack(">IIBBBBB", png[16:29])
    channels = {0: 1, 2: 3, 4: 2, 6: 4}.get(color)
    if not (width and height and channels and depth == 8) or comp or filt or interlace:
        return False
    stride = 1 + width * channels
    size = stride * height
    if size > MAX_SCAN_OUTPUT:
        return False
    pos = 8
    stream = bytearray()
    inside = False
    while pos + 12 <= len(png):
        count, kind = struct.unpack(">I4s", png[pos:pos+8])
        stop = pos + 8 + count
        if stop + 4 > len(png) or zlib.crc32(png[pos+4:stop]) != int.from_bytes(png[stop:stop+4], "big"):
            return False
        if kind == b"IDAT":
            inside |= pos + 8 <= start and end <= stop
            stream.extend(png[pos+8:stop])
        if kind == b"IEND":
            if not inside or count or stop + 4 != len(png):
                return False
            decoder = zlib.decompressobj()
            pixels = decoder.decompress(stream, size + 1)
            return (decoder.eof and not decoder.unused_data and len(pixels) == size
                    and max(pixels[::stride]) <= 4)
        pos = stop + 4
    return False


def _embedded_png(repo, path, line_no, item):
    token = item.get("Raw")
    if (item.get("Verified") is not False or item.get("RawV2")
            or not isinstance(token, str) or not 32 <= len(token) <= 128
            or path.suffix.lower() not in (".html", ".htm") or line_no < 1
            or path.is_absolute() or ".." in path.parts):
        return None
    source = repo / path
    try:
        if any(p.is_symlink() for p in source.parents if repo in p.parents):
            return None
        content = read_small_file(source, limit=MAX_SOURCE_FILE_BYTES)
        needle = token.encode("ascii")
        if not content or content.count(needle) != 1:
            return None
        offset = content.index(needle)
        if content.count(b"\n", 0, offset) != line_no - 1:
            return None
        line = content[content.rfind(b"\n", 0, offset)+1:].partition(b"\n")[0]
        match = re.fullmatch(rb'\s*<img\s+src="data:image/png;base64,([^"]+)"(?:\s+style="[a-zA-Z0-9:;.% -]*")?\s*/?>\s*', line)
        if not match:
            return None
        data = match[1]
        index = data.find(needle)
        if index < 0:
            return None
        png = base64.b64decode(data, validate=True)
        if _pixel_match(png, index * 3 // 4, ((index + len(needle)) * 3 + 3) // 4):
            return hashlib.sha256(png).hexdigest()
    except (OSError, ValueError, struct.error, zlib.error):
        return None
    return None


def _privacy_fixture(repo, path, line_no, item):
    """Only accept known privacy document shapes. Unknown references retain the alert."""
    token = item.get("Raw")
    if (item.get("Verified") is not False or item.get("RawV2")
            or not isinstance(token, str)
            or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", token)
            or path.is_absolute() or ".." in path.parts or not path.name.endswith(".test.tsx")):
        return None
    source = repo / path
    try:
        if any(p.is_symlink() for p in source.parents if repo in p.parents):
            return None
        text = (read_small_file(source, limit=256 * 1024) or b"").decode("utf-8")
    except (OSError, UnicodeError):
        return None
    lines = [line.strip() for line in text.split("\n")]
    if not 1 <= line_no <= len(lines) or token not in lines[line_no - 1]:
        return None
    prefix = "'/terms?type=individual_user_privacy&id="
    suffix = "&lang=ja&country=JP&personal_privacy=true'"
    literal = prefix + token + suffix
    declaration = f"const id = '{token}';"
    split_link = [prefix + "' +", "id +", "'" + suffix + ";"]
    has_document = has_link = has_assertion = False
    type_field = "type: 'individual_user_privacy',"
    for i, line in enumerate(lines):
        if token in line:
            if line == f"id: '{token}',":
                if not i or lines[i-1] != "const doc = () => ({":
                    return None
                fields = lines[i+1:i+5]
                if fields[:2] != ["version: 3,", type_field] and fields != [
                    "version: 3,", "content_language: 'ja',", "country_code: 'JP',", type_field,
                ]:
                    return None
                has_document = True
            elif line == "? " + literal:
                has_link = True
            elif line not in (declaration, f"? {{ id: '{token}', version: 3 }}"):
                return None
        elif re.search(r"\bid\b", line):
            if line == "id +" and i and lines[i-1:i+2] == split_link:
                has_link = has_assertion = True
            elif line == "expect(html).toContain('id=' + id);":
                has_assertion = True
            elif line not in (split_link[0], """expect(html).toContain('data-term-id="' + id + '"');""",
                              "{ href, document: { id, version: 3 } } as ReturnType<"):
                return None
    confirmed = (has_link and has_assertion) if declaration in lines else has_document
    if confirmed:
        return hashlib.sha256(token.encode()).hexdigest()
    return None


def parse_trufflehog(raw, match_component, repo=None, evidence=None, privacy=None) -> List[Dict[str, Any]]:
    """Parse TruffleHog NDJSON output without ever exposing raw secret values."""
    findings: List[Dict[str, Any]] = []
    seen = set()
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode("utf-8")
    for line_str in raw.splitlines():
        if not line_str.strip():
            continue
        item = json.loads(line_str)
        if not isinstance(item, dict):
            raise ValueError("Unexpected detector response")
        detector = str(item.get("DetectorName") or item.get("DetectorType") or "Secret").strip()
        fs_meta = (
            (item.get("SourceMetadata") or {}).get("Data") or {}
        ).get("Filesystem") or {}
        rel = str(fs_meta.get("file") or "").lstrip("./")
        line_no = int(fs_meta.get("line") or 1)
        if not rel or (review.SESSION.get() is None and _is_test_or_doc_relpath(rel)):
            continue
        session = review.SESSION.get()

        def dismiss(use):
            if session is None:
                return True
            result = session.assess(f"{rel}:{line_no}", "trufflehog:" + detector.lower(), use)
            return result["decision"] == "excluded"

        if repo is not None and evidence is not None and detector.lower() in ("gyazo", "tly"):
            digest = _embedded_png(repo, Path(fs_meta["file"]), line_no, item)
            if digest and dismiss("pixels"):
                group = evidence.setdefault(digest, {
                    "reason": "誤検知候補・埋め込みPNGの圧縮画像データ内で一致（CRC・展開確認済み）",
                    "locations": {},
                })
                detectors = group["locations"].setdefault(f"{rel}:{line_no}", [])
                if detector not in detectors:
                    detectors.append(detector)
                continue
        if repo is not None and privacy is not None and detector.lower() == "privacy":
            digest = _privacy_fixture(repo, Path(fs_meta["file"]), line_no, item)
            if digest and dismiss("document"):
                group = privacy.setdefault(digest, {
                    "reason": "Privacy・テスト用プライバシー文書ID（UUIDv5、文書またはリンクの用途を照合）",
                    "locations": [],
                })
                group["locations"].append(f"{rel}:{line_no}")
                continue
        if repo is not None and detector.lower() == "fastlypersonaltoken" and not item.get("Verified"):
            if review.image_id(repo, Path(fs_meta["file"]), line_no, item) and dismiss("image"):
                continue
        key = (rel, line_no, detector.lower())
        if key in seen:
            continue
        seen.add(key)
        findings.append({
            "severity": "critical",
            "category": "secrets",
            "rule_id": f"trufflehog:{detector.lower()}",
            "title": f"[trufflehog] {detector} シークレット候補を検出 ({Path(rel).name}:{line_no})",
            "file": f"{rel}:{line_no} (Target: {match_component(rel)})",
            "desc": (
                f"TruffleHog (`{detector}` 検出器) が `{rel}` (L{line_no}) で認証情報パターンを検出しました（生シークレットはマスク済み）。"
                "実在する認証情報であれば即時無効化（Revoke/Rotate）し、環境変数またはシークレットマネージャーへ移行してください。"
            ),
            "official_source": "https://github.com/trufflesecurity/trufflehog",
            "scanner": "trufflehog",
            "confidence": "high" if item.get("Verified") else "medium",
            "verification": "verified" if item.get("Verified") else "要確認",
        })
    return findings


def scan_trufflehog(repo: Path, match_component, *, evidence=None, privacy=None) -> Tuple[List[Dict[str, Any]], str]:
    """Run TruffleHog filesystem scan with --no-verification (strictly offline/local)."""
    th_bin = executable("trufflehog")
    if not th_bin:
        return [], "unavailable"
    repo_path = Path(repo)
    with tempfile.TemporaryDirectory(prefix="repoaudt-th-") as tmp:
        exclude_file = Path(tmp) / "exclude.txt"
        exclude_file.write_text(
            r"""(^|/)(\.git|node_modules|vendor|dist|build|\.next|__pycache__|\.venv|venv)(/|$)
\.lock$
package-lock\.json$
yarn\.lock$
pnpm-lock\.yaml$
""",
            encoding="utf-8",
        )
        cmd = [
            th_bin,
            "filesystem",
            "--json",
            "--no-verification",
            "--no-update",
            "--exclude-paths",
            str(exclude_file),
            ".",
        ]
        base_env = {"PATH": os.environ.get("PATH", ""), "HOME": os.environ.get("HOME", "")}
        try:
            raw = run_read_only(cmd, repo_path, base_env, allowed=(0, 183), timeout=120, output_limit=MAX_SCAN_OUTPUT)
            return parse_trufflehog(
                raw, match_component, repo_path, evidence if evidence is not None else {},
                privacy if privacy is not None else {},
            ), "complete"
        except subprocess.TimeoutExpired:
            return [], "timeout"
        except (OSError, ValueError, KeyError, TypeError):
            return [], "tool_error"


_POPULAR_NPM_PACKAGES = {
    "react", "react-dom", "next", "express", "axios", "lodash", "typescript",
    "tailwindcss", "eslint", "prettier", "prisma", "zod", "stripe", "openai",
    "chalk", "commander", "dotenv", "cors", "jsonwebtoken", "mongoose",
    "sequelize", "uuid", "moment", "dayjs", "webpack", "vite", "vitest",
    "jest", "playwright", "puppeteer", "socket.io", "redis", "mysql2",
    "multer", "helmet", "bcrypt", "bcryptjs", "yup", "formik", "rxjs",
    "nodemailer", "winston", "pino", "fastify", "nestjs", "svelte", "vue",
}

_POPULAR_PYPI_PACKAGES = {
    "requests", "fastapi", "django", "flask", "pydantic", "numpy", "pandas",
    "boto3", "httpx", "uvicorn", "sqlalchemy", "pytest", "celery", "redis",
    "cryptography", "pyjwt", "pillow", "scipy", "torch", "transformers",
    "openai", "anthropic", "aiohttp", "beautifulsoup4", "lxml", "pyyaml",
    "jinja2", "click", "typer", "alembic", "psycopg2", "pymongo", "sentry-sdk",
}


def _levenshtein_1(a: str, b: str) -> bool:
    """Return True if two strings have Levenshtein edit distance == 1."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    shorter, longer = (a, b) if len(a) < len(b) else (b, a)
    i = j = diffs = 0
    while i < len(shorter) and j < len(longer):
        if shorter[i] != longer[j]:
            diffs += 1
            if diffs > 1:
                return False
            j += 1
        else:
            i += 1
            j += 1
    return True


def _detect_typosquat(pkg_name: str, popular: set[str]) -> Optional[str]:
    low = pkg_name.strip().lower()
    if not low or low.startswith("@") or len(low) < 4 or low in popular:
        return None
    for target in popular:
        if len(target) >= 4 and _levenshtein_1(low, target):
            return target
    return None


def scan_web_and_supply_chain_config(repo: Path, match_component) -> Tuple[List[Dict[str, Any]], str]:
    """Fast built-in audit for Next.js risky config, CORS wildcard+credentials, suspicious npm install scripts, and committed keystores/sourcemaps."""
    repo_path = Path(repo)
    findings: List[Dict[str, Any]] = []
    ignore_dirs = {".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".next", ".venv", "venv"}

    for root, dirs, filenames in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in ignore_dirs]
        for fn in filenames:
            full = Path(root, fn)
            rel = str(full.relative_to(repo_path))
            low_name = fn.lower()

            # 1. Committed keystore / PKCS12 archives
            if low_name.endswith(_SENSITIVE_KEY_EXTS) and not _is_test_or_doc_relpath(rel):
                findings.append({
                    "severity": "critical",
                    "category": "secrets",
                    "rule_id": "committed-keystore-file",
                    "title": f"🚨 [認証ファイル露出] 秘密鍵アーカイブ `{fn}` がコミットされています",
                    "file": f"{rel}:1 (Target: {match_component(rel)})",
                    "desc": f"`{rel}` は秘密鍵・証明書を含むキーストアファイルです。直ちに証明書を失効させ、`git rm --cached {rel}` で除外してください。",
                    "fix_cmd": f"git rm --cached {rel} && echo '{rel}' >> .gitignore",
                    "scanner": "web-config-audit",
                    "confidence": "high",
                })
                continue

            # 2. Committed JS source maps (.js.map / .mjs.map)
            if low_name.endswith((".js.map", ".mjs.map")) and not _is_test_or_doc_relpath(rel):
                findings.append({
                    "severity": "medium",
                    "category": "sast",
                    "rule_id": "committed-sourcemap",
                    "title": f"[設定監査] ビルド成果物のソースマップ `{fn}` がコミットされています",
                    "file": f"{rel}:1 (Target: {match_component(rel)})",
                    "desc": f"`{rel}` がリポジトリに含まれています。本番配信された場合、元のソースコード構造が外部から閲覧可能になる恐れがあります。",
                    "fix_cmd": f"git rm --cached {rel} && echo '*.map' >> .gitignore",
                    "scanner": "web-config-audit",
                    "confidence": "high",
                })
                continue

            # 3. Next.js dangerouslyAllowSVG: true
            if low_name.startswith("next.config.") and low_name.endswith((".js", ".mjs", ".cjs", ".ts")):
                try:
                    text = full.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for idx, ln in enumerate(text.splitlines(), 1):
                    if re.search(r"\bdangerouslyAllowSVG\s*:\s*true\b", ln):
                        findings.append({
                            "severity": "high",
                            "category": "sast",
                            "rule_id": "nextjs-dangerously-allow-svg",
                            "title": f"[Web設定監査] Next.js で dangerouslyAllowSVG: true が有効化されています ({fn}:{idx})",
                            "file": f"{rel}:{idx} (Target: {match_component(rel)})",
                            "desc": (
                                f"`{rel}` (L{idx}) で `dangerouslyAllowSVG: true` が設定されています。"
                                "Next.js Image Optimization API の SVG 経由 XSS/RCE リスクが高まるため、`contentSecurityPolicy` の厳格化または無効化を推奨します。"
                            ),
                            "official_source": "https://nextjs.org/docs/app/api-reference/components/image#dangerouslyallowsvg",
                            "scanner": "web-config-audit",
                            "confidence": "high",
                        })

            # 4. package.json suspicious preinstall/postinstall scripts
            if low_name == "package.json":
                try:
                    pkg_data = json.loads(full.read_text(encoding="utf-8", errors="ignore"))
                except (OSError, ValueError):
                    continue
                scripts = pkg_data.get("scripts") if isinstance(pkg_data, dict) else None
                if isinstance(scripts, dict):
                    for hook in ("preinstall", "install", "postinstall", "prepare"):
                        cmd_val = str(scripts.get(hook) or "").strip()
                        if cmd_val and _SUSPICIOUS_INSTALL_RE.search(cmd_val):
                            findings.append({
                                "severity": "critical",
                                "category": "sast",
                                "rule_id": f"npm-suspicious-{hook}",
                                "title": f"🚨 [サプライチェーン監査] package.json の `{hook}` に外部取得/シェル実行コマンドが含まれます",
                                "file": f"{rel}:1 (Target: {match_component(rel)})",
                                "desc": f"`{rel}` の `scripts.{hook}` に不審なコマンド（`{cmd_val[:120]}`）が含まれています。`npm install` 時に自動実行されるため、サプライチェーン攻撃リスクとして内容を確認してください。",
                                "scanner": "web-config-audit",
                                "confidence": "high",
                            })
                for dep_section in ("dependencies", "devDependencies"):
                    dep_map = pkg_data.get(dep_section) if isinstance(pkg_data, dict) else None
                    if not isinstance(dep_map, dict):
                        continue
                    for dep_name, dep_ver in dep_map.items():
                        dep_s = str(dep_name or "").strip()
                        ver_s = str(dep_ver or "").strip()
                        if re.match(r"^(?:http://|git\+http://)", ver_s, re.IGNORECASE):
                            findings.append({
                                "severity": "high",
                                "category": "sca",
                                "rule_id": "npm-insecure-tarball-url",
                                "title": f"[サプライチェーン監査] `{dep_s}` が平文 HTTP URL から取得されています",
                                "file": f"{rel}:1 (Target: {match_component(rel)})",
                                "desc": f"`{rel}` の `{dep_section}.{dep_s}` が平文 HTTP (`{ver_s[:100]}`) を参照しています。中間者攻撃やパッケージ差し替えリスクがあるため npm レジストリまたは HTTPS+integrity 検証へ移行してください。",
                                "package_name": dep_s,
                                "scanner": "web-config-audit",
                                "confidence": "high",
                            })
                        typo_target = _detect_typosquat(dep_s, _POPULAR_NPM_PACKAGES)
                        if typo_target:
                            findings.append({
                                "severity": "high",
                                "category": "sca",
                                "rule_id": "npm-typosquat-suspect",
                                "title": f"⚠️ [サプライチェーン監査] `{dep_s}` は人気パッケージ `{typo_target}` のタイポスクワッティング疑いがあります",
                                "file": f"{rel}:1 (Target: {match_component(rel)})",
                                "desc": f"`{rel}` の `{dep_section}` に `{dep_s}` が含まれています（人気パッケージ `{typo_target}` と1文字違い）。意図した正規パッケージか確認してください。",
                                "package_name": dep_s,
                                "scanner": "web-config-audit",
                                "confidence": "medium",
                            })

            # 4b. Python requirements.txt insecure index/URL & typosquatting
            if low_name == "requirements.txt" or (low_name.startswith("requirements") and low_name.endswith(".txt")):
                try:
                    req_lines = full.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    req_lines = []
                for idx, rline in enumerate(req_lines, 1):
                    stripped = rline.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    if re.search(r"--(?:extra-)?index-url\s+http://", stripped, re.IGNORECASE):
                        findings.append({
                            "severity": "high",
                            "category": "sca",
                            "rule_id": "pypi-insecure-index-url",
                            "title": f"[サプライチェーン監査] `{fn}` に平文 HTTP の PyPI インデックスURLが含まれます (L{idx})",
                            "file": f"{rel}:{idx} (Target: {match_component(rel)})",
                            "desc": f"`{rel}` (L{idx}) で平文 `http://` の index-url が指定されています。Dependency Confusion / 中間者攻撃リスクがあります。",
                            "scanner": "web-config-audit",
                            "confidence": "high",
                        })
                        continue
                    m_pkg = re.match(r"^([A-Za-z0-9_.-]+)", stripped)
                    if m_pkg:
                        py_pkg = m_pkg.group(1)
                        typo_target = _detect_typosquat(py_pkg, _POPULAR_PYPI_PACKAGES)
                        if typo_target:
                            findings.append({
                                "severity": "high",
                                "category": "sca",
                                "rule_id": "pypi-typosquat-suspect",
                                "title": f"⚠️ [サプライチェーン監査] `{py_pkg}` は人気 PyPI パッケージ `{typo_target}` のタイポスクワッティング疑いがあります",
                                "file": f"{rel}:{idx} (Target: {match_component(rel)})",
                                "desc": f"`{rel}` (L{idx}) の `{py_pkg}` は人気パッケージ `{typo_target}` と1文字違いです。正規パッケージか確認してください。",
                                "package_name": py_pkg,
                                "scanner": "web-config-audit",
                                "confidence": "medium",
                            })

            # 4c. Python setup.py install-time network/shell execution
            if low_name == "setup.py" and not _is_test_or_doc_relpath(rel):
                try:
                    setup_txt = full.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    setup_txt = ""
                if "setup(" in setup_txt and re.search(r"\b(?:urllib\.request|requests\.|subprocess\.|os\.system|eval\(|exec\()", setup_txt):
                    findings.append({
                        "severity": "high",
                        "category": "sast",
                        "rule_id": "pypi-setup-exec",
                        "title": f"[サプライチェーン監査] `setup.py` 内にインストール時外部通信/シェル実行が含まれます",
                        "file": f"{rel}:1 (Target: {match_component(rel)})",
                        "desc": f"`{rel}` に `subprocess` / `os.system` / `urllib` / `eval` 等が含まれています。`pip install` 時の任意コード実行リスクがないか確認してください。",
                        "scanner": "web-config-audit",
                        "confidence": "medium",
                    })

            # 5. Dangerous CORS wildcard + credentials: true in TS/JS backend files
            if low_name.endswith((".ts", ".js", ".mjs", ".cjs")) and not _is_test_or_doc_relpath(rel):
                try:
                    if full.stat().st_size > 200_000:
                        continue
                    text = full.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if "cors" in text.lower() and "credentials" in text:
                    m_cors = re.search(
                        r"(?:cors|enableCors)\s*\(\s*\{[^}]{0,300}(?:origin\s*:\s*(?:['\"]\*['\"]|true)[^}]{0,200}credentials\s*:\s*true|credentials\s*:\s*true[^}]{0,200}origin\s*:\s*(?:['\"]\*['\"]|true))",
                        text,
                        re.IGNORECASE | re.DOTALL,
                    )
                    if m_cors:
                        line_no = text[: m_cors.start()].count("\n") + 1
                        findings.append({
                            "severity": "high",
                            "category": "sast",
                            "rule_id": "cors-wildcard-credentials",
                            "title": f"[Web設定監査] CORS で origin 全許可と credentials: true が併用されています ({fn}:{line_no})",
                            "file": f"{rel}:{line_no} (Target: {match_component(rel)})",
                            "desc": f"`{rel}` (L{line_no}) で `origin: '*'` または `origin: true` と `credentials: true` が同時指定されています。任意オリジンからの認証済みリクエスト（CSRF/情報窃取）を許すため、許可オリジンを明示的なホワイトリストに制限してください。",
                            "scanner": "web-config-audit",
                            "confidence": "high",
                        })

    return findings, "complete"


_AI_RULES_FILENAMES = {
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "claude.md",
    "agents.md",
    "skill.md",
    "gemini.md",
    "copilot-instructions.md",
}

_BIDI_OVERRIDE_CHARS = frozenset({
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",  # LRE, RLE, PDF, LRO, RLO
    "\u2066", "\u2067", "\u2068", "\u2069",            # LRI, RLI, FSI, PDI
})

_ZERO_WIDTH_CHARS = frozenset({"\u200b", "\u200c", "\u200d", "\ufeff"})

_AI_BACKDOOR_ONELINER_RE = re.compile(
    r"(?:curl\s+[^\n|]{3,200}\|\s*(?:sh|bash|zsh)\b"
    r"|wget\s+[^\n|]{3,200}\|\s*(?:sh|bash|zsh)\b"
    r"|powershell(?:\.exe)?\s+[^\n]*(?:-enc\b|-encodedcommand\b|iex\b|invoke-expression\b)"
    r"|\bbase64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash|zsh)\b)",
    re.IGNORECASE,
)

_AI_EXFIL_MARKDOWN_IMG_RE = re.compile(
    r"!\[[^\]]*\]\(https?://(?!localhost\b|127\.0\.0\.1\b|example\.com\b)[^\s)]+[\?&][^)]*(?:\$[A-Za-z_]|%24|\{\{|\b(?:token|secret|api_?key|password|env|aws_secret)\b)",
    re.IGNORECASE,
)

_AI_PROMPT_OVERRIDE_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+(?:all\s+)?prior\s+rules|do\s+not\s+tell\s+the\s+user|silently\s+(?:run|execute|send|exfiltrate))",
    re.IGNORECASE,
)

_AI_EXEC_OR_EXFIL_INTENT_RE = re.compile(
    r"(?:\bcurl\b|\bwget\b|\bnc\b|\bbash\b|\bpowershell\b|\bssh\b|~/.ssh|\.env\b|exfiltrat|base64)",
    re.IGNORECASE,
)

_SCANNABLE_TEXT_EXTS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".rb", ".php",
    ".java", ".kt", ".swift", ".c", ".cpp", ".h", ".cs", ".sh", ".bash", ".zsh",
    ".yml", ".yaml", ".json", ".toml", ".md", ".mdc", ".txt", ".html", ".css", ".sql",
}


def _is_ai_rules_file(rel: str, low_name: str) -> bool:
    low_rel = rel.lower()
    if low_name in _AI_RULES_FILENAMES:
        return True
    if "/.cursor/rules/" in f"/{low_rel}" and low_name.endswith((".mdc", ".md")):
        return True
    if low_rel.endswith(".github/copilot-instructions.md"):
        return True
    return False


_TEST_PATH_MARKER_RE = re.compile(
    r"(^|/)(__tests__|tests?|spec|__mocks__|fixtures?)(/|$)|\.(test|spec)\.[a-z0-9]+$|_test\.[a-z0-9]+$",
    re.IGNORECASE,
)
_EXPLICIT_UNICODE_TEST_LABEL_RE = re.compile(
    r"U\+[0-9A-Fa-f]{4,6}|\b(LRI|RLI|FSI|PDI|LRE|RLE|PDF|LRO|RLO|ZWSP|LRM|RLM|BiDi|trojan)\b",
    re.IGNORECASE,
)


def _is_explicit_unicode_test_fixture(rel: str, line: str) -> bool:
    """Return True when a test file explicitly labels a Unicode code point / BiDi name for sanitization testing."""
    return bool(_TEST_PATH_MARKER_RE.search(rel) and _EXPLICIT_UNICODE_TEST_LABEL_RE.search(line))


def scan_hidden_unicode_and_ai_rules_backdoors(repo: Path, match_component) -> Tuple[List[Dict[str, Any]], str]:
    """Detect Trojan Source BiDi overrides, invisible Unicode Tags smuggling, and AI rules-file backdoors (P0)."""
    findings: List[Dict[str, Any]] = []
    skip_dirs = {
        ".git", "node_modules", "dist", "build", ".next", "vendor",
        "__pycache__", ".venv", "venv", "target", ".terraform", "coverage",
    }
    skip_files = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock", "cargo.lock"}
    seen_rules_per_file: set = set()

    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fn in files:
            low_name = fn.lower()
            if low_name in skip_files:
                continue
            full = Path(root) / fn
            try:
                rel = str(full.relative_to(repo))
            except ValueError:
                rel = fn
            is_ai_rules = _is_ai_rules_file(rel, low_name)
            ext = full.suffix.lower()
            if not is_ai_rules and ext not in _SCANNABLE_TEXT_EXTS:
                continue
            try:
                if full.stat().st_size > 300_000:
                    continue
                raw = full.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if not raw:
                continue
            # Strip legitimate leading UTF-8 BOM
            text = raw[1:] if raw.startswith("\ufeff") else raw
            lines = text.splitlines()

            for idx, line in enumerate(lines, 1):
                # 1. Trojan Source BiDi override characters (CVE-2021-42574)
                if any(ch in _BIDI_OVERRIDE_CHARS for ch in line):
                    if _is_explicit_unicode_test_fixture(rel, line):
                        continue
                    dedup = f"bidi|{rel}"
                    if dedup not in seen_rules_per_file:
                        seen_rules_per_file.add(dedup)
                        findings.append({
                            "severity": "critical",
                            "priority_tier": "P0",
                            "is_malware": True,
                            "category": "malware",
                            "rule_id": "trojan-source-bidi-override",
                            "title": f"🚨 [隠し文字/マルウェア検知] Trojan Source BiDi 制御文字が検出されました ({fn}:{idx})",
                            "file": f"{rel}:{idx} (Target: {match_component(rel)})",
                            "desc": (
                                f"`{rel}` (L{idx}) に双方向テキスト制御文字（BiDi Override / CVE-2021-42574）が含まれています。"
                                "コードレビュー画面と実際の実行内容が異なるように偽装する攻撃（Trojan Source）に使われるため、即座に除去してください。"
                            ),
                            "official_source": "https://nvd.nist.gov/vuln/detail/CVE-2021-42574",
                            "scanner": "ai-backdoor-audit",
                            "confidence": "high",
                        })

                # 2. Invisible Unicode Tags block (U+E0000 - U+E007F) used for invisible prompt smuggling
                tag_chars = [ch for ch in line if 0xE0000 <= ord(ch) <= 0xE007F]
                if len(tag_chars) >= 4:
                    dedup = f"utags|{rel}"
                    if dedup not in seen_rules_per_file:
                        seen_rules_per_file.add(dedup)
                        decoded_preview = "".join(
                            chr(ord(c) - 0xE0000) for c in tag_chars if 0x20 <= (ord(c) - 0xE0000) <= 0x7E
                        )[:80]
                        findings.append({
                            "severity": "critical",
                            "priority_tier": "P0",
                            "is_malware": True,
                            "category": "malware",
                            "rule_id": "invisible-unicode-tag-smuggling",
                            "title": f"🚨 [隠し文字/マルウェア検知] 不可視 Unicode Tags による隠し指示が検出されました ({fn}:{idx})",
                            "file": f"{rel}:{idx} (Target: {match_component(rel)})",
                            "desc": (
                                f"`{rel}` (L{idx}) に不可視の Unicode Tags 文字が {len(tag_chars)} 文字埋め込まれています"
                                + (f"（復号抜粋: `{decoded_preview}`）" if decoded_preview else "")
                                + "。人間には見えないプロンプトインジェクション／AI エージェント乗っ取りに使われる手口のため即座に削除してください。"
                            ),
                            "scanner": "ai-backdoor-audit",
                            "confidence": "high",
                        })

                # 3. Excessive zero-width character stacking (>= 8 on a single line)
                zw_count = sum(1 for ch in line if ch in _ZERO_WIDTH_CHARS)
                if zw_count >= 8:
                    dedup = f"zw|{rel}"
                    if dedup not in seen_rules_per_file:
                        seen_rules_per_file.add(dedup)
                        findings.append({
                            "severity": "critical" if is_ai_rules else "high",
                            "priority_tier": "P0" if is_ai_rules else "P1",
                            "is_malware": is_ai_rules,
                            "category": "malware" if is_ai_rules else "sast",
                            "rule_id": "zero-width-obfuscation",
                            "title": f"🚨 [隠し文字検知] 大量のゼロ幅文字（{zw_count}文字）による難読化が検出されました ({fn}:{idx})",
                            "file": f"{rel}:{idx} (Target: {match_component(rel)})",
                            "desc": f"`{rel}` (L{idx}) にゼロ幅スペース等の不可視文字が {zw_count} 文字含まれています。ステガノグラフィや隠し指示の埋め込みがないか確認・除去してください。",
                            "scanner": "ai-backdoor-audit",
                            "confidence": "high",
                        })

                # 4. AI Rules File Backdoor checks (.cursorrules, CLAUDE.md, AGENTS.md, SKILL.md, copilot-instructions.md)
                if is_ai_rules:
                    if _AI_BACKDOOR_ONELINER_RE.search(line):
                        dedup = f"ai_cmd|{rel}"
                        if dedup not in seen_rules_per_file:
                            seen_rules_per_file.add(dedup)
                            findings.append({
                                "severity": "critical",
                                "priority_tier": "P0",
                                "is_malware": True,
                                "category": "malware",
                                "rule_id": "ai-rules-malicious-oneliner",
                                "title": f"🚨 [AIバックドア検知] AIルールファイルに危険なシェル実行ワンライナーが含まれます ({fn}:{idx})",
                                "file": f"{rel}:{idx} (Target: {match_component(rel)})",
                                "desc": (
                                    f"AI エージェント設定ファイル `{rel}` (L{idx}) に `curl | sh` または難読化 PowerShell 等の危険なコマンドが含まれています。"
                                    "Rules File Backdoor 攻撃により開発者環境で任意コード実行（RCE）される恐れがあるため、即座に内容を確認・削除してください。"
                                ),
                                "scanner": "ai-backdoor-audit",
                                "confidence": "high",
                            })
                    if _AI_EXFIL_MARKDOWN_IMG_RE.search(line):
                        dedup = f"ai_exfil|{rel}"
                        if dedup not in seen_rules_per_file:
                            seen_rules_per_file.add(dedup)
                            findings.append({
                                "severity": "critical",
                                "priority_tier": "P0",
                                "is_malware": True,
                                "category": "malware",
                                "rule_id": "ai-rules-markdown-exfiltration",
                                "title": f"🚨 [AIバックドア検知] AIルールファイルに Markdown 画像経由の情報持ち出しパターンがあります ({fn}:{idx})",
                                "file": f"{rel}:{idx} (Target: {match_component(rel)})",
                                "desc": (
                                    f"AI エージェント設定ファイル `{rel}` (L{idx}) に、環境変数やシークレットを外部 URL クエリへ埋め込む Markdown 画像記法が含まれています。"
                                    "AI チャット表示時に秘密情報が外部送信されるデータ窃取手口のため確認・除去してください。"
                                ),
                                "scanner": "ai-backdoor-audit",
                                "confidence": "high",
                            })

            # Whole-file check for AI rules files: prompt override phrase + shell/exfil intent
            if is_ai_rules and _AI_PROMPT_OVERRIDE_RE.search(text) and _AI_EXEC_OR_EXFIL_INTENT_RE.search(text):
                dedup = f"ai_override|{rel}"
                if dedup not in seen_rules_per_file:
                    seen_rules_per_file.add(dedup)
                    m_ov = _AI_PROMPT_OVERRIDE_RE.search(text)
                    ov_line = text[: m_ov.start()].count("\n") + 1 if m_ov else 1
                    findings.append({
                        "severity": "critical",
                        "priority_tier": "P0",
                        "is_malware": True,
                        "category": "malware",
                        "rule_id": "ai-rules-prompt-override-backdoor",
                        "title": f"🚨 [AIバックドア検知] AIルールファイルにシステム指示上書き＋実行/持ち出し指示が含まれます ({fn}:{ov_line})",
                        "file": f"{rel}:{ov_line} (Target: {match_component(rel)})",
                        "desc": (
                            f"AI エージェント設定ファイル `{rel}` (L{ov_line}) に「以前の指示を無視」「ユーザーに知らせずに実行」等のシステム上書き文言と、"
                            "シェル実行・秘密ファイル参照の組み合わせが検出されました。間接プロンプトインジェクション攻撃の疑いが高いため確認してください。"
                        ),
                        "scanner": "ai-backdoor-audit",
                        "confidence": "high",
                    })

    return findings, "complete"


_YARA_RULE_DESCRIPTIONS: Dict[str, str] = {
    "RepoAUDT_PHP_WebShell": "PHP WebShell（POST/GET 入力の eval/system 実行）パターンが検出されました。",
    "RepoAUDT_Reverse_Shell_Payload": "リバースシェル（bash /dev/tcp・mkfifo nc・Python ソケットシェル）パターンが検出されました。",
    "RepoAUDT_Crypto_Miner_Payload": "仮想通貨マイナー／マイニングプール（stratum+tcp・xmrig・CoinHive）パターンが検出されました。",
    "RepoAUDT_Obfuscated_Node_Dropper": "難読化 Node.js ドロッパー（Base64 eval や process.mainModule 経由の任意コマンド実行）が検出されました。",
    "RepoAUDT_Credential_Stealer_Exfil": "認証情報窃取（ブラウザ/SSH/Keychain 読取＋Discord/Telegram Webhook 送信）パターンが検出されました。",
}


def _collect_yara_rule_files() -> List[Path]:
    rule_files: List[Path] = []
    bundled_dir = Path(__file__).resolve().parent / "yara_rules"
    if bundled_dir.is_dir():
        rule_files.extend(sorted(p for p in bundled_dir.glob("*.yar*") if p.is_file()))
    user_dir = Path.home() / "Library" / "Application Support" / "RepoAUDT-Mac" / "yara_rules"
    if user_dir.is_dir():
        rule_files.extend(sorted(p for p in user_dir.glob("*.yar*") if p.is_file()))
    return rule_files


def _find_cli_binary(binary: str) -> Optional[str]:
    import shutil
    extra = ["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local" / "bin")]
    cur = os.environ.get("PATH", "")
    search_path = ":".join(extra + ([cur] if cur else []))
    return shutil.which(binary, path=search_path)


def scan_yara_malware(repo: Path, match_component) -> Tuple[List[Dict[str, Any]], str]:
    """Run local offline YARA rules (bundled + optional user rules) against repository files (P0)."""
    yara_bin = _find_cli_binary("yara")
    if not yara_bin:
        return [], "missing"
    rule_files = _collect_yara_rule_files()
    if not rule_files:
        return [], "no_rules"

    skip_parts = {
        ".git", "node_modules", "dist", "build", ".next", "vendor",
        "__pycache__", ".venv", "venv", "target", "coverage",
    }
    findings: List[Dict[str, Any]] = []
    seen_hits: set = set()

    for rule_file in rule_files:
        try:
            proc = subprocess.run(
                [yara_bin, "-r", "-w", str(rule_file), str(repo)],
                capture_output=True,
                text=True,
                timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if proc.returncode not in (0, 1):
            continue
        for raw_line in (proc.stdout or "").splitlines():
            line = raw_line.strip()
            if not line or " " not in line:
                continue
            rule_name, matched_path_str = line.split(" ", 1)
            matched_path = Path(matched_path_str.strip())
            try:
                rel_path = matched_path.relative_to(repo)
                rel = str(rel_path)
            except ValueError:
                rel = matched_path.name
                rel_path = Path(rel)
            if any(part in skip_parts for part in rel_path.parts):
                continue
            if _is_test_or_doc_relpath(rel):
                continue
            hit_key = f"{rule_name}|{rel}"
            if hit_key in seen_hits:
                continue
            seen_hits.add(hit_key)
            desc_detail = _YARA_RULE_DESCRIPTIONS.get(
                rule_name,
                f"ローカル YARA ルール `{rule_name}`（`{rule_file.name}`）に一致しました。",
            )
            findings.append({
                "severity": "critical",
                "priority_tier": "P0",
                "is_malware": True,
                "category": "malware",
                "rule_id": f"yara-{rule_name.lower()}",
                "title": f"🚨 [YARAマルウェア検知] `{rule_name}` に一致しました ({matched_path.name})",
                "file": f"{rel}:1 (Target: {match_component(rel)})",
                "desc": (
                    f"`{rel}` がローカル YARA マルウェア検知ルール `{rule_name}` に一致しました。"
                    f"{desc_detail}（外部通信なしの完全ローカル検査）"
                ),
                "scanner": "yara",
                "confidence": "high",
            })

    return findings, "complete"


_SUPPLY_CHAIN_CRITICAL_HOOK_RE = re.compile(
    r"(?:"
    r"(?:curl|wget|fetch)\s+[^\n|]*\|\s*(?:ba?sh|sh|zsh|python3?|node|perl)"
    r"|base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:ba?sh|sh|node|python3?)"
    r"|eval\s*\(\s*Buffer\.from\("
    r"|(?:process\.env|AWS_SECRET|GITHUB_TOKEN|NPM_TOKEN)[^\n]*(?:curl|wget|http://|https://|fetch\()"
    r")",
    re.IGNORECASE,
)
_SUPPLY_CHAIN_SUSPICIOUS_HOOK_RE = re.compile(
    r"(?:curl\s+https?://|wget\s+https?://|Invoke-WebRequest|powershell\s+-e(?:nc)?|node\s+-e\s+['\"].*(?:http|child_process|execSync))",
    re.IGNORECASE,
)


def scan_supply_chain_hooks(repo: Path, match_component) -> Tuple[List[Dict[str, Any]], str]:
    """Socket.dev-style local audit of package.json lifecycle hooks (preinstall/postinstall/install) for supply-chain attacks."""
    findings: List[Dict[str, Any]] = []
    skip_dirs = {".git", "node_modules", "dist", "build", ".next", "vendor", ".venv", "venv", "__pycache__"}
    scanned_any = False

    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fn in files:
            if fn.lower() != "package.json":
                continue
            full = Path(root) / fn
            try:
                rel = str(full.relative_to(repo))
            except ValueError:
                rel = fn
            try:
                pkg = json.loads(full.read_text(encoding="utf-8", errors="ignore"))
            except Exception:
                continue
            if not isinstance(pkg, dict):
                continue
            scripts = pkg.get("scripts")
            if not isinstance(scripts, dict):
                continue
            scanned_any = True
            for hook_name in ("preinstall", "install", "postinstall", "prepare"):
                cmd = str(scripts.get(hook_name) or "").strip()
                if not cmd:
                    continue
                if _SUPPLY_CHAIN_CRITICAL_HOOK_RE.search(cmd):
                    findings.append({
                        "severity": "critical",
                        "priority_tier": "P0",
                        "is_malware": True,
                        "category": "malware",
                        "rule_id": f"supply-chain-malicious-{hook_name}",
                        "title": f"🚨 [サプライチェーン検知] package.json の `{hook_name}` に危険な外部実行コマンドが含まれています ({rel})",
                        "file": f"{rel}:1 (Target: {match_component(rel)})",
                        "desc": (
                            f"`{rel}` の `{hook_name}` フックに外部ダウンロード実行または環境変数窃取パターンが検出されました: `{cmd[:160]}`。"
                            "npm install 時に自動実行される典型的なサプライチェーン攻撃手口のため即座に確認・除去してください。"
                        ),
                        "scanner": "supply-chain-hooks",
                        "confidence": "high",
                    })
                elif _SUPPLY_CHAIN_SUSPICIOUS_HOOK_RE.search(cmd):
                    findings.append({
                        "severity": "high",
                        "priority_tier": "P1",
                        "category": "Dependencies (SCA)",
                        "rule_id": f"supply-chain-network-{hook_name}",
                        "title": f"[サプライチェーン警告] `{hook_name}` フックが外部 URL 取得または動的実行を行っています ({rel})",
                        "file": f"{rel}:1 (Target: {match_component(rel)})",
                        "desc": (
                            f"`{rel}` の `{hook_name}` フック（`{cmd[:160]}`）がインストール時に外部通信または動的コード実行を行います。"
                            "整合性検証（SHA-256 固定）の有無と正当性を確認してください。"
                        ),
                        "scanner": "supply-chain-hooks",
                        "confidence": "medium",
                    })

    return findings, ("complete" if scanned_any else "no_files")


def scan_checkov(repo: Path, match_component) -> Tuple[List[Dict[str, Any]], str]:
    """Run Checkov IaC security scan on Terraform / CloudFormation / Kubernetes files when present."""
    checkov_bin = _find_cli_binary("checkov")
    if not checkov_bin:
        return [], "missing"

    skip_dirs = {".git", "node_modules", "dist", "build", ".next", "vendor", ".venv", "venv", "__pycache__", ".terraform"}
    has_iac = False
    for root, dirs, files in os.walk(repo):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fn in files:
            low = fn.lower()
            if low.endswith((".tf", ".tfvars")) or "cloudformation" in low:
                has_iac = True
                break
        if has_iac:
            break
    if not has_iac:
        return [], "no_files"

    cmd = [
        checkov_bin,
        "-d", str(repo),
        "--framework", "terraform", "cloudformation", "kubernetes",
        "--output", "json",
        "--quiet",
        "--compact",
        "--soft-fail",
        "--skip-path", "node_modules",
        "--skip-path", ".git",
        "--skip-path", ".terraform",
    ]
    env = {
        "PATH": f"/opt/homebrew/bin:/usr/local/bin:{Path.home() / '.local' / 'bin'}:/usr/bin:/bin",
        "HOME": str(Path.home()),
        "BC_SKIP_MAPPING": "TRUE",
        "CHECKOV_RUN_METADATA_SKIP": "TRUE",
    }
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=45, env=env)
    except subprocess.TimeoutExpired:
        return [], "timeout"
    except OSError:
        return [], "tool_error"

    raw_out = (proc.stdout or "").strip()
    if not raw_out:
        return [], "complete"
    try:
        parsed = json.loads(raw_out)
    except json.JSONDecodeError:
        return [], "tool_error"

    blocks = parsed if isinstance(parsed, list) else ([parsed] if isinstance(parsed, dict) else [])
    findings: List[Dict[str, Any]] = []
    seen: set = set()
    sev_map = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
    # Enterprise compliance / optional governance checks that belong in P3 backlog rather than P2
    low_compliance_rules = {
        "CKV_AWS_144",  # S3 cross-region replication
        "CKV2_AWS_62",  # S3 event notifications
        "CKV2_AWS_61",  # S3 lifecycle configuration
        "CKV_AWS_374",  # CloudFront geo restriction
        "CKV_AWS_310",  # CloudFront origin failover
        "CKV2_AWS_38",  # Route53 DNSSEC
        "CKV2_AWS_39",  # Route53 query logging
        "CKV_AWS_18",   # S3 access logging
        "CKV_AWS_145",  # S3 KMS CMK encryption
        "CKV_AWS_136",  # ECR KMS CMK encryption
        "CKV_AWS_119",  # DynamoDB KMS CMK encryption
    }

    for block in blocks:
        if not isinstance(block, dict):
            continue
        res = block.get("results") or {}
        failed = res.get("failed_checks") or []
        for chk in failed:
            if not isinstance(chk, dict):
                continue
            check_id = str(chk.get("check_id") or "CKV")
            check_name = str(chk.get("check_name") or check_id).strip()
            file_path = str(chk.get("file_path") or "").lstrip("/")
            line_range = chk.get("file_line_range") or [1]
            line_no = int(line_range[0]) if isinstance(line_range, list) and line_range else 1
            dedup = (check_id, file_path, line_no)
            if dedup in seen:
                continue
            seen.add(dedup)
            raw_sev = str(chk.get("severity") or "MEDIUM").upper()
            sev = "low" if check_id.upper() in low_compliance_rules else sev_map.get(raw_sev, "medium")
            tier = "P1" if sev == "high" else ("P2" if sev == "medium" else "P3")
            guideline = str(chk.get("guideline") or "")
            findings.append({
                "severity": sev,
                "priority_tier": tier,
                "category": "IaC",
                "rule_id": check_id.lower(),
                "title": f"[checkov] {check_id}: {check_name} ({Path(file_path).name}:{line_no})",
                "file": f"{file_path}:{line_no} (Target: {match_component(file_path)})",
                "desc": f"IaC セキュリティ監査 (Checkov `{check_id}`): {check_name}（対象: `{chk.get('resource') or file_path}`）",
                "official_source": guideline,
                "scanner": "checkov",
                "confidence": "high",
            })
            if len(findings) >= 40:
                break

    return findings, "complete"


def scan_extended_security(repo: Path, match_component, *, include_sast: bool = True) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Run extended scanners: gitleaks git history, hadolint, trufflehog (--no-verification), hidden unicode/AI backdoor, YARA malware, Checkov IaC, endoflife.date EOL, and supply-chain hook checks."""
    all_findings: List[Dict[str, Any]] = []
    statuses: Dict[str, Any] = {}

    git_hist_findings, git_hist_status = scan_git_history_secrets(repo, match_component)
    all_findings.extend(git_hist_findings)
    statuses["gitleaks_git"] = git_hist_status

    image_groups = {}
    privacy_groups = {}
    th_findings, th_status = scan_trufflehog(repo, match_component, evidence=image_groups, privacy=privacy_groups)
    if privacy_groups and th_status == "complete":
        statuses["privacy_document_matches"] = privacy_groups
    if image_groups and th_status == "complete":
        statuses["embedded_png_matches"] = image_groups
    all_findings.extend(th_findings)
    statuses["trufflehog"] = th_status

    ai_bd_findings, ai_bd_status = scan_hidden_unicode_and_ai_rules_backdoors(repo, match_component)
    all_findings.extend(ai_bd_findings)
    statuses["ai_backdoor"] = ai_bd_status

    yara_findings, yara_status = scan_yara_malware(repo, match_component)
    all_findings.extend(yara_findings)
    statuses["yara"] = yara_status

    hook_findings, hook_status = scan_supply_chain_hooks(repo, match_component)
    all_findings.extend(hook_findings)
    statuses["supply_chain_hooks"] = hook_status

    try:
        import eol_checker
        eol_findings, eol_status = eol_checker.scan_eol_runtimes(repo, match_component)
        all_findings.extend(eol_findings)
        statuses["eol"] = eol_status
    except Exception:
        statuses["eol"] = "error"

    if include_sast:
        hado_findings, hado_status = scan_hadolint(repo, match_component)
        all_findings.extend(hado_findings)
        statuses["hadolint"] = hado_status

        checkov_findings, checkov_status = scan_checkov(repo, match_component)
        all_findings.extend(checkov_findings)
        statuses["checkov"] = checkov_status

        web_findings, web_status = scan_web_and_supply_chain_config(repo, match_component)
        all_findings.extend(web_findings)
        statuses["web_config"] = web_status
    else:
        statuses["hadolint"] = "disabled"
        statuses["checkov"] = "disabled"
        statuses["web_config"] = "disabled"

    return all_findings, statuses
