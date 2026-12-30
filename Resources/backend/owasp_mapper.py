"""Deterministic offline OWASP Top 10:2025 mapper, aggregator, and GitHub catalog tracker."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any, Callable, Dict, Iterable, List, Optional
import urllib.request

BUILTIN_OWASP_VERSION = "2025"
OWASP_CATALOG_TTL_SEC = 30 * 86400  # 30 days
OWASP_GITHUB_CONTENTS_URL = "https://api.github.com/repos/OWASP/Top10/contents/"
DEFAULT_CACHE_PATH = (
    Path.home()
    / "Library"
    / "Application Support"
    / "RepoAUDT Mac"
    / "owasp_catalog_cache.json"
)

OWASP_TOP10_2025: List[Dict[str, str]] = [
    {
        "id": "A01",
        "name_ja": "アクセス制御の不備",
        "name_en": "Broken Access Control",
        "desc_ja": "パストラバーサル、認可バイパス、IDOR、SSRF（2025でA01へ統合）等",
        "desc_en": "Path traversal, authorization bypass, IDOR, SSRF (merged into A01 in 2025), etc.",
    },
    {
        "id": "A02",
        "name_ja": "セキュリティの設定ミス",
        "name_en": "Security Misconfiguration",
        "desc_ja": "IaC/Checkov/Docker/K8s/CORS/ワークフロー過剰権限・artipacked 等",
        "desc_en": "IaC/Checkov/Docker/K8s/CORS/over-permissive workflows & artipacked, etc.",
    },
    {
        "id": "A03",
        "name_ja": "ソフトウェアサプライチェーンの失敗",
        "name_en": "Software Supply Chain Failures",
        "desc_ja": "OSV/Trivy CVE、EOL ランタイム、悪性パッケージ、Action 未ピン留め・archived-uses 等",
        "desc_en": "OSV/Trivy CVEs, EOL runtimes, malicious packages, unpinned Actions & archived-uses, etc.",
    },
    {
        "id": "A04",
        "name_ja": "暗号化の失敗",
        "name_en": "Cryptographic Failures",
        "desc_ja": "シークレット/APIキー/秘密鍵漏洩、弱い暗号/insecure-randomness/平文通信等",
        "desc_en": "Secret/API key/private key leaks, weak crypto, insecure-randomness, cleartext transport, etc.",
    },
    {
        "id": "A05",
        "name_ja": "インジェクション",
        "name_en": "Injection",
        "desc_ja": "XSS、SQLi、OSコマンドインジェクション、GitHub Actions ${{ ... }} 注入等",
        "desc_en": "XSS, SQLi, OS command injection, GitHub Actions ${{ ... }} shell/JS injection, etc.",
    },
    {
        "id": "A06",
        "name_ja": "安全でない設計",
        "name_en": "Insecure Design",
        "desc_ja": "missing-rate-limiting、設計上の保護不足等",
        "desc_en": "Missing rate limiting, insufficient design-level safeguards, etc.",
    },
    {
        "id": "A07",
        "name_ja": "認証の失敗",
        "name_en": "Authentication Failures",
        "desc_ja": "認証バイパス、JWT/セッション管理不備等",
        "desc_en": "Authentication bypass, broken JWT/session management, etc.",
    },
    {
        "id": "A08",
        "name_ja": "ソフトウェア・データ整合性の不具合",
        "name_en": "Software or Data Integrity Failures",
        "desc_ja": "署名・整合性検証不足、安全でないデシリアライズ等",
        "desc_en": "Missing signature/integrity verification, insecure deserialization, etc.",
    },
    {
        "id": "A09",
        "name_ja": "セキュリティログ・アラートの不備",
        "name_en": "Security Logging and Alerting Failures",
        "desc_ja": "CloudTrail/Log Group/監査ログ・アラート設定不足等",
        "desc_en": "Missing CloudTrail, Log Group, audit logging & alerting configurations, etc.",
    },
    {
        "id": "A10",
        "name_ja": "例外処理の不備",
        "name_en": "Mishandling of Exceptional Conditions",
        "desc_ja": "stack-trace-exposure、エラー時の情報露出・フェイルオープン・例外握りつぶし等",
        "desc_en": "Stack trace exposure, error info leakage, fail-open behavior, swallowed exceptions, etc.",
    },
]

# Backward-compatible alias
OWASP_TOP10_2021 = OWASP_TOP10_2025
OWASP_BY_ID: Dict[str, Dict[str, str]] = {row["id"]: row for row in OWASP_TOP10_2025}

# Official CWE -> OWASP Top 10:2025 mapping
CWE_TO_OWASP: Dict[str, str] = {}
for _owasp_id, _cwes in (
    ("A01", (
        # Broken Access Control + SSRF (CWE-918 merged into A01 in 2025)
        22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377,
        402, 425, 441, 497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706,
        862, 863, 913, 918, 922, 1275,
    )),
    ("A02", (
        # Security Misconfiguration
        2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756,
        776, 942, 1004, 1032, 1174,
    )),
    ("A03", (
        # Software Supply Chain Failures
        829, 830, 937, 1035, 1104, 1357,
    )),
    ("A04", (
        # Cryptographic Failures (including hardcoded credentials/secrets)
        261, 296, 310, 311, 312, 319, 321, 322, 323, 324, 325, 326, 327, 328,
        329, 330, 331, 335, 336, 337, 338, 340, 347, 523, 720, 757, 759, 760,
        780, 798, 818, 916,
    )),
    ("A05", (
        # Injection
        20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97,
        98, 99, 113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917, 1336,
    )),
    ("A06", (
        # Insecure Design
        73, 183, 213, 235, 256, 257, 266, 269, 280, 313, 316, 419, 430, 434,
        444, 451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653,
        656, 657, 799, 807, 840, 841, 927, 1021, 1173,
    )),
    ("A07", (
        # Authentication Failures
        255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346,
        384, 521, 613, 620, 640, 940, 1216,
    )),
    ("A08", (
        # Software or Data Integrity Failures
        345, 353, 426, 494, 502, 565, 784, 915,
    )),
    ("A09", (
        # Security Logging and Alerting Failures
        117, 223, 532, 778,
    )),
    ("A10", (
        # Mishandling of Exceptional Conditions
        209, 248, 252, 388, 390, 391, 392, 396, 397, 460, 636, 703, 754, 755,
    )),
):
    for _cwe in _cwes:
        CWE_TO_OWASP[f"CWE-{_cwe}"] = _owasp_id

_CWE_RE = re.compile(r"\bCWE-(\d+)\b", re.IGNORECASE)
_RUFF_CODE_RE = re.compile(r"\b([A-Z]{1,4}\d{3,4})\b")
_YEAR_DIR_RE = re.compile(r"^(20\d{2})$")
_CAT_FILE_RE = re.compile(r"^(A(?:0[1-9]|10))[_-](?:20\d{2}[_-])?([A-Za-z0-9_-]+)\.md$", re.IGNORECASE)


def _read_cached_catalog(cache_path: Path = DEFAULT_CACHE_PATH) -> Optional[Dict[str, Any]]:
    try:
        if not cache_path.is_file():
            return None
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _write_cached_catalog(payload: Dict[str, Any], cache_path: Path = DEFAULT_CACHE_PATH) -> None:
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(cache_path)
    except Exception:
        pass


def get_owasp_catalog_status(cache_path: Path = DEFAULT_CACHE_PATH) -> Dict[str, Any]:
    """Return current OWASP catalog status without making network calls."""
    cached = _read_cached_catalog(cache_path)
    if cached:
        active_ver = str(cached.get("active_version") or BUILTIN_OWASP_VERSION)
        upstream_ver = str(cached.get("upstream_latest_version") or active_ver)
        try:
            upd = int(upstream_ver) > int(BUILTIN_OWASP_VERSION)
        except ValueError:
            upd = bool(cached.get("update_available", False))
        return {
            "active_version": active_ver,
            "upstream_latest_version": upstream_ver,
            "checked_at": str(cached.get("checked_at") or ""),
            "update_available": upd,
            "source": str(cached.get("source") or "github_cache"),
        }
    return {
        "active_version": BUILTIN_OWASP_VERSION,
        "upstream_latest_version": BUILTIN_OWASP_VERSION,
        "checked_at": "",
        "update_available": False,
        "source": "builtin",
    }


def get_active_standard_version(cache_path: Path = DEFAULT_CACHE_PATH) -> str:
    """Return active OWASP Top 10 standard year string (currently '2025')."""
    status = get_owasp_catalog_status(cache_path)
    ver = str(status.get("active_version") or BUILTIN_OWASP_VERSION).strip()
    return ver if _YEAR_DIR_RE.fullmatch(ver) else BUILTIN_OWASP_VERSION


def _active_categories(cache_path: Path = DEFAULT_CACHE_PATH) -> List[Dict[str, str]]:
    cached = _read_cached_catalog(cache_path)
    if cached and isinstance(cached.get("categories"), list) and len(cached["categories"]) == 10:
        ids = [str(c.get("id") or "") for c in cached["categories"] if isinstance(c, dict)]
        expected = [row["id"] for row in OWASP_TOP10_2025]
        if ids == expected:
            return cached["categories"]
    return OWASP_TOP10_2025


def _default_json_fetcher(url: str, timeout: float = 6.0) -> Any:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "RepoAUDT-Mac/1.2",
        },
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def refresh_owasp_catalog(
    force: bool = False,
    *,
    cache_path: Path = DEFAULT_CACHE_PATH,
    fetcher: Optional[Callable[[str], Any]] = None,
) -> Dict[str, Any]:
    """Check https://github.com/OWASP/Top10 for latest year directory and cache parsed metadata."""
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()

    cached = _read_cached_catalog(cache_path)
    if not force and cached and cached.get("checked_at"):
        try:
            checked_dt = datetime.fromisoformat(str(cached["checked_at"]).replace("Z", "+00:00"))
            if (now_dt - checked_dt).total_seconds() < OWASP_CATALOG_TTL_SEC:
                return get_owasp_catalog_status(cache_path)
        except Exception:
            pass

    fetch = fetcher or _default_json_fetcher
    try:
        root_entries = fetch(OWASP_GITHUB_CONTENTS_URL)
        if not isinstance(root_entries, list):
            raise ValueError("Unexpected GitHub contents payload")
        years: List[str] = []
        for entry in root_entries:
            if not isinstance(entry, dict) or entry.get("type") != "dir":
                continue
            name = str(entry.get("name") or "").strip()
            if _YEAR_DIR_RE.fullmatch(name):
                years.append(name)
        if not years:
            raise ValueError("No OWASP Top 10 year directories found")
        upstream_latest = max(years, key=lambda y: int(y))
        update_available = int(upstream_latest) > int(BUILTIN_OWASP_VERSION)

        # Attempt to parse A01..A10 English category titles from {upstream_latest}/docs/en (or /docs)
        parsed_en: Dict[str, str] = {}
        for subpath in (f"{upstream_latest}/docs/en", f"{upstream_latest}/docs"):
            try:
                doc_entries = fetch(f"{OWASP_GITHUB_CONTENTS_URL}{subpath}")
                if not isinstance(doc_entries, list):
                    continue
                for de in doc_entries:
                    if not isinstance(de, dict):
                        continue
                    fname = str(de.get("name") or "")
                    m = _CAT_FILE_RE.match(fname)
                    if m:
                        cid = m.group(1).upper()
                        raw_title = m.group(2).replace("_", " ").replace("-", " ").strip()
                        if raw_title:
                            parsed_en[cid] = raw_title
                if len(parsed_en) == 10:
                    break
            except Exception:
                continue

        categories_out: List[Dict[str, str]] = []
        for base in OWASP_TOP10_2025:
            row = dict(base)
            if len(parsed_en) == 10 and row["id"] in parsed_en:
                row["name_en"] = parsed_en[row["id"]]
            categories_out.append(row)

        active_version = upstream_latest if (update_available and len(parsed_en) == 10) else BUILTIN_OWASP_VERSION
        payload = {
            "active_version": active_version,
            "upstream_latest_version": upstream_latest,
            "checked_at": now_iso,
            "update_available": update_available,
            "source": "github_cache",
            "categories": categories_out,
        }
        _write_cached_catalog(payload, cache_path)
        return {
            "active_version": active_version,
            "upstream_latest_version": upstream_latest,
            "checked_at": now_iso,
            "update_available": update_available,
            "source": "github_cache",
        }
    except Exception:
        # Offline or parse failure: fall back safely to built-in 2025 catalog without corrupting cache
        if cached:
            return get_owasp_catalog_status(cache_path)
        return {
            "active_version": BUILTIN_OWASP_VERSION,
            "upstream_latest_version": BUILTIN_OWASP_VERSION,
            "checked_at": "",
            "update_available": False,
            "source": "builtin",
        }


def _extract_cwe_ids(item: Dict[str, Any]) -> List[str]:
    found: List[str] = []
    seen = set()

    def _add(raw_val: Any) -> None:
        if raw_val is None:
            return
        if isinstance(raw_val, (list, tuple, set)):
            for elem in raw_val:
                _add(elem)
            return
        text = str(raw_val)
        for m in _CWE_RE.finditer(text):
            cid = f"CWE-{int(m.group(1))}"
            if cid not in seen:
                seen.add(cid)
                found.append(cid)

    _add(item.get("cwe"))
    _add(item.get("cwe_id"))
    _add(item.get("cwe_ids"))
    _add(item.get("rule_id"))
    _add(item.get("title"))
    _add(item.get("description"))
    _add(item.get("desc"))
    _add(item.get("detail"))
    return found


def _is_non_security_lint(item: Dict[str, Any], combined_lower: str) -> bool:
    """Return True for pure code-quality / formatting / style lints excluded from OWASP."""
    scanner = str(item.get("scanner") or item.get("tool") or "").strip().lower()
    rule_id = str(item.get("rule_id") or "").strip()
    title = str(item.get("title") or "")
    title_l = title.lower()
    queue = str(item.get("remediation_queue") or "").strip().lower()

    if queue == "code_quality_lint":
        return True

    # Ruff: only S-prefixed (Bandit security) rules are security findings
    if scanner == "ruff" or "[ruff]" in title_l:
        codes = _RUFF_CODE_RE.findall(f"{rule_id} {title}")
        if codes and not any(c.startswith("S") and c[1:].isdigit() for c in codes):
            return True
        if not codes and not any(
            k in combined_lower
            for k in ("password", "secret", "sql", "exec", "eval", "shell", "pickle", "yaml.load", "xss")
        ):
            return True

    non_sec_markers = (
        "肥大化モジュール",
        "責務分離",
        "テスト容易性",
        "非同期 fetch 通信のタイムアウト制御",
        "abortsignal",
        "unused import",
        "unused variable",
        "line too long",
        "cyclomatic complexity",
        "dead code",
    )
    if any(m in combined_lower for m in non_sec_markers):
        return True

    if scanner == "eslint" and not any(
        k in combined_lower
        for k in ("security", "xss", "inject", "eval", "csrf", "ssrf", "prototype", "secret")
    ):
        return True

    return False


def _owasp_payload(owasp_id: str, *, cache_path: Path = DEFAULT_CACHE_PATH) -> Dict[str, str]:
    cats = _active_categories(cache_path)
    row = next((c for c in cats if c["id"] == owasp_id), OWASP_BY_ID[owasp_id])
    return {
        "id": row["id"],
        "name_ja": row["name_ja"],
        "name_en": row["name_en"],
        "desc_ja": row["desc_ja"],
        "desc_en": row["desc_en"],
        "version": get_active_standard_version(cache_path),
    }


def classify_owasp_top10(
    item: Dict[str, Any],
    *,
    cache_path: Path = DEFAULT_CACHE_PATH,
) -> Optional[Dict[str, str]]:
    """Classify a RepoAUDT finding dict into OWASP Top 10:2025 (A01-A10), or None for non-security lint."""
    if not isinstance(item, dict):
        return None

    title = str(item.get("title") or "")
    rule_id = str(item.get("rule_id") or "")
    scanner = str(item.get("scanner") or item.get("tool") or "")
    category = str(item.get("category") or "")
    desc = str(item.get("description") or item.get("desc") or item.get("detail") or "")
    file_loc = str(item.get("file") or "")
    combined = f"{scanner} {rule_id} {category} {title} {desc}"
    combined_l = combined.lower()

    # 0. Exclude pure non-security code quality / style lints first (unless explicit security CWE)
    cwe_ids = _extract_cwe_ids(item)
    if not cwe_ids and _is_non_security_lint(item, combined_l):
        return None

    # 1. Official CWE -> OWASP Top 10:2025 mapping takes priority
    for cid in cwe_ids:
        mapped = CWE_TO_OWASP.get(cid)
        if mapped:
            return _owasp_payload(mapped, cache_path=cache_path)

    # 2. Deterministic scanner / rule_id / keyword rules (OWASP Top 10:2025)
    scanner_l = scanner.strip().lower()
    rule_l = rule_id.strip().lower()
    title_l = title.lower()
    file_l = file_loc.lower()

    # A10: Mishandling of Exceptional Conditions (stack-trace-exposure, fail-open, swallowed exceptions)
    if any(k in combined_l for k in (
        "stack-trace-exposure",
        "stack trace exposure",
        "stack trace",
        "スタックトレース",
        "fail-open",
        "fail open",
        "フェイルオープン",
        "unhandled exception",
        "empty catch",
        "swallowed exception",
        "例外処理",
        "例外握りつぶし",
        "error-message-exposure",
        "information exposure through an error message",
    )):
        return _owasp_payload("A10", cache_path=cache_path)

    # A01: Broken Access Control (including SSRF merged into A01 in 2025)
    if any(k in combined_l for k in (
        "request-forgery",
        "ssrf",
        "server-side request forgery",
        "server side request forgery",
        "path-injection",
        "path-traversal",
        "path traversal",
        "directory traversal",
        "zip-slip",
        "idor",
        "access-control",
        "access control",
        "authorization",
        "認可バイパス",
        "open-redirect",
        "open redirect",
        "csrf",
        "cross-site request forgery",
        "prototype-pollution",
        "privilege-escalation",
    )):
        return _owasp_payload("A01", cache_path=cache_path)

    # A04: Cryptographic Failures (secrets, API keys, private keys, weak crypto/randomness/TLS)
    if (
        scanner_l in ("gitleaks", "trufflehog", "secret", "secrets")
        or "[gitleaks]" in title_l
        or "[trufflehog]" in title_l
        or "シークレット漏洩" in title
        or any(k in combined_l for k in (
            "exposed credential",
            "hardcoded secret",
            "hardcoded password",
            "api key",
            "api-key",
            "private key",
            "private-key",
            "平文でハードコード",
            "secret key",
            "insecure-randomness",
            "weak-random",
            "weak-hash",
            "weak crypto",
            "md5",
            "sha1",
            "insecure-tls",
            "tls verify",
            "cleartext",
            "http://",
        ))
    ):
        return _owasp_payload("A04", cache_path=cache_path)

    # A05: Injection (XSS, SQLi, command injection, GitHub Actions ${{ ... }} injection)
    if any(k in combined_l for k in (
        "js/xss",
        "xss",
        "cross-site scripting",
        "dangerouslysetinnerhtml",
        "innerhtml",
        "sql-injection",
        "sqli",
        "sql injection",
        "command-injection",
        "shell injection",
        "シェルインジェクション",
        "template-injection",
        "code-injection",
        "ldap-injection",
        "nosql-injection",
        "xpath-injection",
        "eval-with-expression",
        "os-command",
        "subprocess-shell",
        "script-injection",
    )) or ("${{" in title and ("github actions" in combined_l or ".github/workflows" in file_l)):
        return _owasp_payload("A05", cache_path=cache_path)

    # A03: Software Supply Chain Failures (OSV, Trivy CVE/SCA, EOL, MAL-*, YARA, unpinned Actions, archived-uses)
    if (
        scanner_l in ("osv", "osv-scanner", "eol", "endoflife", "npm-audit", "pip-audit", "yara", "malware")
        or (scanner_l == "trivy" and "iac" not in category.lower() and "misconfig" not in category.lower())
        or "[osv" in title_l
        or "[eol" in title_l
        or "eol" in rule_l
        or "cve-" in title_l
        or "ghsa-" in title_l
        or "依存関係" in title
        or "依存パッケージ" in title
        or "サポート終了" in title
        or "dependencies (sca)" in category.lower()
        or any(k in combined_l for k in (
            "unpinned",
            "archived-uses",
            "impostor-commit",
            "supply-chain",
            "supply chain",
            "postinstall",
            "mal-",
            "outdated component",
            "vulnerable dependency",
            "github-actions-unpinned",
            "ピン留め",
        ))
    ):
        return _owasp_payload("A03", cache_path=cache_path)

    # A07: Authentication Failures (JWT, auth bypass, session, OAuth)
    if any(k in combined_l for k in (
        "authentication",
        "broken-auth",
        "jwt",
        "session-fixation",
        "session fixation",
        "weak-password",
        "brute-force",
        "credential-stuffing",
        "oauth",
        "認証バイパス",
        "認証不備",
        "auth-bypass",
        "missing-auth",
        "password-hash",
    )):
        return _owasp_payload("A07", cache_path=cache_path)

    # A08: Software or Data Integrity Failures (deserialization, unsigned/integrity checks)
    if any(k in combined_l for k in (
        "deserialization",
        "pickle",
        "yaml.load",
        "integrity",
        "code signing",
        "unsigned",
        "デシリアライズ",
        "整合性検証",
    )):
        return _owasp_payload("A08", cache_path=cache_path)

    # A09: Security Logging and Alerting Failures (CloudTrail, Log Group, audit logging/alerting)
    if any(k in combined_l for k in (
        "cloudtrail",
        "log group",
        "log-group",
        "log_group",
        "logging",
        "audit log",
        "audit-log",
        "flow log",
        "access log",
        "monitoring",
        "alerting",
        "log retention",
        "log encryption",
        "log-injection",
        "ログ",
    )) and any(k in combined_l for k in ("checkov", "ckv_", "cloudtrail", "log", "monitoring", "alert", "audit", "retention", "kms", "encrypt")):
        return _owasp_payload("A09", cache_path=cache_path)

    # A06: Insecure Design (missing-rate-limiting, ReDoS, design-level safeguards)
    if any(k in combined_l for k in (
        "missing-rate-limiting",
        "rate-limit",
        "rate limit",
        "レート制限",
        "insecure-design",
        "insecure design",
        "unbounded",
        "denial-of-service",
        "redos",
        "polynomial-redos",
    )):
        return _owasp_payload("A06", cache_path=cache_path)

    # A02: Security Misconfiguration (Checkov, IaC, Docker, K8s, CORS, zizmor/workflow permissions, artipacked)
    if (
        scanner_l in ("checkov", "hadolint", "zizmor", "actionlint", "trivy")
        or rule_l.startswith("ckv_")
        or "[checkov" in title_l
        or "[zizmor" in title_l
        or "[hadolint" in title_l
        or "[github actions" in title_l
        or any(k in combined_l for k in (
            "artipacked",
            "excessive-permissions",
            "dangerous-triggers",
            "misconfig",
            "cors",
            "security-headers",
            "debug-mode",
            "dockerfile",
            "kubernetes",
            "terraform",
            "s3 bucket",
            "public-read",
            "iac",
            "ワークフロー",
            "過剰権限",
            "設定ミス",
        ))
    ):
        return _owasp_payload("A02", cache_path=cache_path)

    return None


def annotate_owasp(
    item: Dict[str, Any],
    *,
    cache_path: Path = DEFAULT_CACHE_PATH,
) -> Dict[str, Any]:
    """Attach owasp_id, owasp_label_ja, owasp_label_en, owasp_version to a finding dict."""
    if not isinstance(item, dict):
        return item
    active_ver = get_active_standard_version(cache_path)
    res = classify_owasp_top10(item, cache_path=cache_path)
    if res:
        item["owasp_id"] = res["id"]
        item["owasp_label_ja"] = res["name_ja"]
        item["owasp_label_en"] = res["name_en"]
        item["owasp_version"] = active_ver
    else:
        item.pop("owasp_id", None)
        item.pop("owasp_label_ja", None)
        item.pop("owasp_label_en", None)
        item["owasp_version"] = active_ver
    return item


def summarize_owasp_top10(
    findings: Iterable[Dict[str, Any]],
    *,
    cache_path: Path = DEFAULT_CACHE_PATH,
) -> List[Dict[str, Any]]:
    """Aggregate findings into all 10 fixed-order OWASP Top 10:2025 summary rows (A01-A10)."""
    active_ver = get_active_standard_version(cache_path)
    cats = _active_categories(cache_path)
    buckets: Dict[str, Dict[str, Any]] = {}
    for spec in cats:
        buckets[spec["id"]] = {
            "id": spec["id"],
            "name_ja": spec["name_ja"],
            "name_en": spec["name_en"],
            "desc_ja": spec["desc_ja"],
            "desc_en": spec["desc_en"],
            "p0": 0,
            "p1": 0,
            "p2": 0,
            "p3": 0,
            "total": 0,
            "status": "clean",
        }

    for raw in findings or ():
        if not isinstance(raw, dict):
            continue
        if raw.get("suppressed") is True:
            continue
        raw_ver = str(raw.get("owasp_version") or "").strip()
        owasp_id = str(raw.get("owasp_id") or "").strip().upper()
        # Re-classify automatically if saved item has stale/missing owasp_version (e.g. legacy 2021)
        if raw_ver != active_ver or owasp_id not in buckets:
            classified = classify_owasp_top10(raw, cache_path=cache_path)
            if not classified:
                continue
            owasp_id = classified["id"]
        row = buckets[owasp_id]
        tier = str(raw.get("priority_tier") or "").strip().upper()
        if tier not in ("P0", "P1", "P2", "P3"):
            sev = str(raw.get("customer_severity") or raw.get("severity") or "medium").strip().lower()
            tier = {"critical": "P0", "high": "P1", "medium": "P2", "warning": "P2"}.get(sev, "P3")
        row[tier.lower()] += 1
        row["total"] += 1

    ordered: List[Dict[str, Any]] = []
    for spec in cats:
        row = buckets[spec["id"]]
        if row["p0"] > 0:
            row["status"] = "critical"
        elif row["p1"] > 0:
            row["status"] = "high"
        elif row["p2"] + row["p3"] > 0:
            row["status"] = "advisory"
        else:
            row["status"] = "clean"
        ordered.append(row)
    return ordered
