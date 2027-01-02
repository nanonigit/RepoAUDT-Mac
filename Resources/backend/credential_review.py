"""Secret triage. Model inputs are closed-vocabulary attributes, never source or identifiers."""

import hashlib
import http.client
import json
import logging
import re
import subprocess
import threading
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from workflow_audit import read_small_file

LOCAL_ONLY = ContextVar("local_review", default=False)
SESSION = ContextVar("credential_review", default=None)
LOCK = threading.Lock()
OPTIONS = ("credential", "benign", "unknown")
PROMPT = (
    "Classify how the matched data is used. Return exactly one word: credential, benign, unknown. "
    "A validated image asset ID, PNG pixel data, document fixture ID or browser storage namespace "
    "is benign. A credential assignment or authentication header is credential even in tests. "
    "An ambiguous value is unknown. Never infer validity from presence."
)
USES = {
    "image": "公開画像のファイル名",
    "pixels": "PNG圧縮データ",
    "document": "テスト文書ID",
    "storage": "ブラウザ保存領域の名前",
    "auth": "認証設定・ヘッダーへの参照",
    "assignment": "認証情報の代入候補",
    "history": "履歴のみ・現行の用途不明",
    "unknown": "用途未確定",
}


FACTS = {
    "image": "Match occurs only inside the filename of a public news image CDN URL, dimensions and extension validated. Not an authentication parameter.",
    "document": "UUID fixture identified as a privacy document ID for a mocked terms page. All references checked; no authorization use.",
    "pixels": "Match lies entirely within the compressed pixel stream of a validated PNG embedded in an HTML image. No authentication use.",
    "storage": "Dotted browser sessionStorage namespace used exclusively as a storage lookup key, not the stored value.",
    "assignment": "Detector match in an assignment to an API key, password or secret configuration variable. Validity is not known.",
    "auth": "Match is on an authentication header line or the assigned symbol is referenced by authentication code.",
    "history": "Historical Git match. Current use is unknown.",
    "unknown": "Insufficient evidence about the purpose of this value.",
}


def primary(features):
    import security_audit_engine as engine

    selected = engine.choose_active_llm(engine.load_settings())
    if not selected or selected[0] == "local":
        return None
    return engine.call_llm_provider(*selected, PROMPT, json.dumps(features))


def _ollama(path, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", 11434, timeout=45)
    try:
        conn.request(
            "POST" if body else "GET",
            path,
            json.dumps(body) if body else None,
            {"Content-Type": "application/json"},
        )
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("Local inference unavailable")
        return json.loads(response.read(262144))
    finally:
        conn.close()


def local(features):
    import security_audit_engine as engine

    settings = engine.load_settings()
    configured = settings.get("models", {}).get("local", "")
    base = settings.get("local_base_url", "").rstrip("/")
    if (
        configured
        and re.fullmatch(r"http://(?:localhost|127\.0\.0\.1):[0-9]+(?:/v1)?", base)
        and base not in ("http://localhost:11434/v1", "http://127.0.0.1:11434/v1")
    ):
        try:
            answer = engine.call_llm_provider(
                "local",
                settings.get("keys", {}).get("local", ""),
                configured,
                PROMPT,
                json.dumps(features),
            )
            if answer.strip().lower() in OPTIONS:
                return answer
        except Exception:  # noqa: BLE001 - provider errors vary by SDK
            logging.getLogger(__name__).debug("Trying local Ollama")
    with LOCK:
        names = [
            m["name"]
            for m in _ollama("/api/tags")["models"]
            if "cloud" not in m["name"].lower()
            and not m.get("remote_host")
            and "embed" not in m["name"].lower()
        ]
        model = next((m for m in [configured, "qwen3:4b", *names] if m in names), None)
        if not model:
            raise ValueError("No installed local model")
        data = _ollama(
            "/api/chat",
            {
                "model": model,
                "stream": False,
                "think": False,
                "messages": [
                    {
                        "role": "system",
                        "content": "Reply in JSON. Classify usage as benign for validated non-authentication data, credential for authentication settings, unknown if insufficient. Provide a short reason then use.",
                    },
                    {
                        "role": "user",
                        "content": features["evidence"]
                        + " Classify: credential, benign or unknown?",
                    },
                ],
                "format": {
                    "type": "object",
                    "properties": {
                        "reason": {"type": "string"},
                        "use": {"type": "string", "enum": list(OPTIONS)},
                    },
                    "required": ["reason", "use"],
                },
                "options": {"temperature": 0, "num_predict": 384},
            },
        )
        return json.loads(data["message"]["content"])["use"]


def secondary(features):
    import security_audit_engine as engine

    settings = engine.load_settings()
    sec_provider = str(settings.get("secondary_provider") or "").strip().lower()
    if not sec_provider or sec_provider in ("none", "local"):
        return None
    primary_spec = engine.choose_active_llm(settings)
    if primary_spec and primary_spec[0] == sec_provider:
        return None
    key = (settings.get("keys") or {}).get(sec_provider, "")
    model = (settings.get("secondary_model") or (settings.get("models") or {}).get(sec_provider) or "").strip()
    if not key and sec_provider not in ("copilot", "gemini_cli"):
        return None
    return engine.call_llm_provider(sec_provider, key, model, PROMPT, json.dumps(features))


def check_local_llm_health():
    """Inspect local Ollama installation, running service, installed models, and available memory."""
    import shutil

    installed = bool(shutil.which("ollama") or Path("/opt/homebrew/bin/ollama").is_file() or Path("/usr/local/bin/ollama").is_file())
    running = False
    models = []
    mem_gb = 0.0
    try:
        out = subprocess.check_output(["/usr/sbin/sysctl", "-n", "hw.memsize"], text=True, timeout=3).strip()
        mem_gb = round(int(out) / (1024 ** 3), 1)
    except Exception:
        mem_gb = 0.0
    try:
        tags = _ollama("/api/tags")
        running = True
        models = [
            m["name"]
            for m in (tags.get("models") or [])
            if isinstance(m, dict)
            and m.get("name")
            and "cloud" not in m["name"].lower()
            and not m.get("remote_host")
            and "embed" not in m["name"].lower()
        ]
    except Exception:
        running = False
    return {
        "installed": installed,
        "running": running,
        "models": models,
        "has_model": bool(models),
        "memory_gb": mem_gb,
        "ready": bool(running and models),
    }


def _classify_ai_error(exc):
    msg = str(exc or "").lower()
    if "429" in msg or "rate limit" in msg or "quota" in msg or "resource_exhausted" in msg:
        return "quota_or_rate_limit"
    if "token" in msg or "context length" in msg or "max_tokens" in msg:
        return "token_limit"
    if "timeout" in msg or "timed out" in msg:
        return "timeout"
    if "401" in msg or "403" in msg or "auth" in msg or "api key" in msg or "unauthorized" in msg:
        return "auth_error"
    if "model" in msg and ("not found" in msg or "unavailable" in msg or "404" in msg):
        return "model_unavailable"
    if "json" in msg or "parse" in msg or "format" in msg:
        return "invalid_format"
    return "api_error"


def decide(features):
    features = {
        "evidence": FACTS[features.get("use", "unknown")],
        "test_file": bool(features.get("test_file")),
        "verified": bool(features.get("verified")),
    }
    providers = (
        (("local", local),)
        if LOCAL_ONLY.get()
        else (("primary", primary), ("secondary", secondary), ("local", local))
    )
    for name, provider in providers:
        try:
            result = provider(features)
            if isinstance(result, str) and result.strip().lower() in OPTIONS:
                return result.strip().lower(), name
        except Exception as exc:  # noqa: BLE001 - provider errors vary by SDK
            logging.getLogger(__name__).debug("AI provider %s unavailable (%s)", name, _classify_ai_error(exc))
            continue
    return "unknown", "unavailable"


def classify(use, verdict, verified):
    if verified:
        return "urgent"
    if use in ("image", "document", "pixels", "storage") and verdict == "benign":
        return "excluded"
    if use in ("assignment", "auth") and verdict == "credential":
        return "likely"
    return "review"


def _auth_reference(root, name):
    """Search tracked source for authentication uses of a variable, never its value."""
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{3,63}", name):
        return False
    pattern = (
        r"(authorization|bearer|api[_-]?key|authenticate)[^[:cntrl:]]{0,60}\b"
        + name
        + r"\b"
    )
    try:
        return (
            subprocess.run(
                [
                    "/usr/bin/git",
                    "grep",
                    "--quiet",
                    "-iE",
                    "-e",
                    pattern,
                    "--",
                    "*.ts",
                    "*.tsx",
                    "*.js",
                    "*.py",
                    "*.go",
                    "*.java",
                    "*.swift",
                ],
                cwd=root,
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=4,
            ).returncode
            != 1
        )
    except (OSError, subprocess.TimeoutExpired):
        return True


def feature_use(root, location, history=False):
    if history:
        return "history"
    path, _, line = location.rpartition(":")
    if not line.isdigit() or not path:
        return "unknown"
    try:
        source = (Path(root) / path).resolve()
        if not source.is_relative_to(Path(root).resolve()):
            return "unknown"
        data = read_small_file(source, limit=2**20)
        if not data:
            return "unknown"
        text = data.decode("utf-8")
        lines = text.splitlines()
        if not 0 < int(line) <= len(lines):
            return "unknown"
        value = lines[int(line) - 1]
        match = re.fullmatch(
            r"""\s*const storageKey = '([a-z0-9]+(?:\.[a-z0-9]+)+)'\s*;?""", value
        )
        if match:
            refs = [
                l.strip() for l in text.splitlines() if "storageKey" in l and l != value
            ]
            if (
                refs
                and not _auth_reference(root, "storageKey")
                and all(
                    re.search(
                        r"window\.(?:session|local)Storage\.(?:getItem|setItem|removeItem)\(storageKey[,)]",
                        l,
                    )
                    and l.count("storageKey") == 1
                    for l in refs
                )
            ):
                return "storage"
        if re.search(r"(?i)authorization\s*[:=]|bearer\s+", value):
            return "auth"
        identifier = re.search(r"([\w$]+)['\"]?\s*[:=]", value)
        if identifier:
            name = identifier[1]
            if re.search(r"(?i)password|secret|token|api_?key|private_?key", name):
                return "assignment"
            if _auth_reference(root, name) or re.search(
                r"(?i)(authorization|bearer|api[_-]?key)[^\n]{0,60}\b"
                + re.escape(name)
                + r"\b",
                text,
            ):
                return "auth"
    except (OSError, ValueError, RuntimeError):
        pass
    return "unknown"


@contextmanager
def session(root):
    review = Review(root)
    token = SESSION.set(review)
    try:
        yield review
    finally:
        SESSION.reset(token)


def link_prior_reviews(current, previous):
    prior = {
        r["context_id"]
        for r in previous
        if r.get("decision") == "excluded" and r.get("context_id")
    }
    for row in current:
        if row.get("context_id") in prior:
            row["previously_excluded"] = True


class Review:
    def __init__(self, root):
        self.root = root
        self.log = []
        self.cache = {}
        self.answers = {}

    def assess(self, location, rule, use, verified=False):
        key = (location, rule, use, verified)
        if key not in self.cache:
            # Identical sanitized prompts share one decision within this checkout only.
            test = (
                ".test." in location
                or "/tests/" in location
                or "__tests__/" in location
            )
            group = (use, verified, test)
            if group not in self.answers:
                self.answers[group] = decide(
                    {"use": use, "verified": verified, "test_file": test}
                )
            verdict, provider = self.answers[group]
            # Rule and context identity are safe to persist; never hash or store a secret.
            fingerprint = hashlib.sha256(json.dumps(key).encode()).hexdigest()
            record = {
                "context_id": fingerprint,
                "use": use,
                "verdict": verdict,
                "provider": provider,
                "decision": classify(use, verdict, verified),
                "reason": USES[use],
            }
            self.cache[key] = record
            self.log.append(dict(record, location=location, rule=rule))
        return self.cache[key]

    def apply(self, items):
        kept = []
        for item in items:
            scanner = str(item.get("scanner") or "").lower()
            if item.get("credential_review"):
                restore(item)
                kept.append(item)
                continue
            if not (
                scanner in ("trufflehog", "gitleaks", "gitleaks-git", "secret-scan")
                or str(item.get("category")).lower() == "secrets"
                or item.get("rule_id")
                in (
                    "aws-access-token",
                    "openai-api-key",
                    "github-pat",
                    "private-key",
                    "slack-access-token",
                )
                or "シークレット" in str(item.get("title", ""))
                or "exposed credential" in str(item.get("title", "")).lower()
            ):
                kept.append(item)
                continue
            loc = str(item.get("file") or "").split(" (", 1)[0]
            rule = item.get("rule_id") or scanner or "secret"
            use = feature_use(self.root, loc, scanner == "gitleaks-git")
            if use == "storage" and (
                rule != "generic-api-key" or len(item.get("detected_by") or []) > 1
            ):
                use = "unknown"
            live = item.get("secret_liveness")
            verified = (
                scanner == "trufflehog" and item.get("verification") == "verified"
            ) or (isinstance(live, dict) and live.get("status") == "active")
            record = self.assess(loc, rule, use, verified)
            if record["decision"] == "excluded":
                continue
            item["credential_review"] = record
            restore(item)
            kept.append(item)
        return kept


_PROVIDER_SECRET_TOKENS = (
    "openai",
    "elevenlabs",
    "ipinfo",
    "aws-access-token",
    "aws_access",
    "private-key",
    "privatekey",
    "github-pat",
    "github_pat",
    "slack-access-token",
    "slack",
    "stripe",
    "anthropic",
    "sendgrid",
    "twilio",
    "google-api-key",
    "gcp",
    "azure",
    "database-url",
)


def _is_provider_specific_secret(item):
    """Return True for high-signal provider-specific credentials (not generic-api-key or CDN tokens)."""
    rules = " ".join(
        str(item.get(k) or "").lower() for k in ("rule_id", "gitleaks_rule_id")
    )
    if "generic-api-key" in rules or "fastly" in rules:
        return False
    if any(tok in rules for tok in _PROVIDER_SECRET_TOKENS):
        return True
    loc = str(item.get("file") or "").split(" (", 1)[0].split(":", 1)[0].lower()
    if loc.endswith(".pem") or loc.endswith(".env.production") or loc == ".env.production":
        return True
    return False


def restore(item):
    record = item.get("credential_review") or {}
    if not record:
        return
    if item.get("revocation_status") == "revoked_confirmed":
        item.update(
            priority_tier="P3",
            priority_reason="失効確認済み・履歴を確認",
            confidence="high",
        )
        return
    if record.get("decision") not in ("urgent", "likely", "review"):
        return
    status = record["decision"]
    provider_secret = (
        record.get("use") in ("assignment", "auth")
        and _is_provider_specific_secret(item)
    )
    tier = "P0" if (status == "urgent" or provider_secret) else "P1"
    state = {
        "urgent": "有効性確認済み・緊急対応",
        "likely": "認証用途の可能性あり・有効性未確認",
        "review": "要確認・認証情報か未確定",
    }[status]
    if provider_secret and status != "urgent":
        state = "プロバイダ固有シークレット検出・即時確認/失効推奨"
    label = {"unavailable": "AI検証未完了", "primary": "設定AI", "local": "ローカルAI"}[
        record["provider"]
    ]
    reason = f"{state}（{label}・{record['reason']}）"
    if tier == "P1":
        item["desc"] = (
            reason
            + "。検出のみで漏洩や有効性は確定しません。用途と権限を確認してください。"
        )
        if "漏洩" in item.get("title", ""):
            item["title"] = "認証情報候補・要確認"
    elif item.get("title") == "認証情報候補・要確認":
        rules = " ".join(
            str(item.get(k) or "").lower() for k in ("rule_id", "gitleaks_rule_id")
        )
        if "openai" in rules:
            loc_short = str(item.get("file") or "").split(" (", 1)[0].split("/")[-1]
            item["title"] = f"🚨 [シークレット漏洩検知] OpenAI API Key が平文でハードコードされています ({loc_short})"
    item.setdefault("original_priority", item.get("priority_tier") or "P0")
    item.update(
        priority_tier=tier,
        priority_reason=reason,
        confidence="high" if tier == "P0" else "medium",
        verification_status="credential_" + ("urgent" if tier == "P0" else status),
        verification_evidence=[reason, "AI: " + record["verdict"]],
        reachability_status="verified" if status == "urgent" else "unconfirmed",
        remediation_queue="security_p0_secret" if tier == "P0" else "credential_review",
        next_verification_step="権限者が失効対応"
        if tier == "P0"
        else "用途と有効性を確認。未検証のまま失効・履歴削除しない",
    )


def image_id(root, path, line, item):
    """A CDN hostname on its own does not establish that a match is a public ID."""
    if (
        item.get("Verified") is not False
        or item.get("RawV2")
        or path.is_absolute()
        or ".." in path.parts
    ):
        return False
    try:
        source = root / path
        if not source.resolve().is_relative_to(root.resolve()):
            return False
        text = (read_small_file(source, limit=2**20) or b"").decode()
        lines = text.splitlines()
        if not 1 <= line <= len(lines):
            return False
        match = re.fullmatch(
            r'\s*image:\s*"https://prcdn\.freetls\.fastly\.net/release_image/(\d+)/(\d+)/'
            r'\1-\2-([0-9a-f]{32})-\d+x\d+\.(?:jpg|png)",?\s*',
            lines[line - 1],
        )
        return bool(match and match[3] == item.get("Raw") and text.count(match[3]) == 1)
    except (OSError, ValueError, RuntimeError):
        return False
