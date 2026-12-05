"""Presentation-only draft from a saved, single-repository static audit."""
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
from html import escape
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import uuid

from finding_verification import build_unified_findings_snapshot, redact_secret_values

TIERS = ("P0", "P1", "P2", "P3")
PAGE_SIZE = 6
MAX_DETAILS = 120
SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", re.I)
SAFE_PATH = re.compile(r"[\w.@+/-]+(?::[0-9]+(?::[0-9]+)?)?", re.UNICODE)
ADVISORY = re.compile(r"CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.I)
OPAQUE_SEGMENT = re.compile(r"[A-Za-z0-9_-]{30,}")
STATES = {
    "lock_version_matched": ("保存ロックファイルと版が一致", "Version matches saved lockfile"),
    "lock_version_differs_fixed": ("監査時のロックファイルでは修正版", "Fixed version in audited lockfile"),
    "workflow_mitigated": ("保存結果に緩和策の記録あり", "Mitigation recorded"),
    "dev_only_scope": ("開発環境の可能性", "Possible development-only scope"),
    "sample_or_disabled_scope": ("サンプル・無効設定の可能性", "Possible sample or disabled configuration"),
    "test_fixture_candidate": ("テストデータの可能性", "Possible test fixture"),
}
REVIEW = ("追加確認が必要", "Further review needed")

REPORT_SCHEMA = 1
REPORT_STORE = "client_report_drafts.json"
REPORT_STORE_LOCK = threading.RLock()
REVIEW_STATUSES = {"pending", "confirmed", "needs_review", "not_applicable", "out_of_scope"}
CUSTOMER_SEVERITIES = {"unset", "critical", "high", "medium", "low", "informational"}
PREFLIGHT_KEYS = ("scope_confirmed", "counts_checked", "no_sensitive_data", "delivery_route_confirmed")
DEFAULT_METHODS = "保存済みリポジトリの指定コミットに対する静的レビュー"
DEFAULT_LIMITATIONS = "本番・検証環境へのアクセス、攻撃テスト、実行時の影響確認は行っていません。"
REPORT_FIELDS = {
    "client_name": 160,
    "document_id": 80,
    "version": 24,
    "recipient": 160,
    "handling_classification": 80,
    "review_period": 80,
    "author": 100,
    "reviewer": 100,
    "executive_conclusion": 2400,
    "scope": 1600,
    "methods": 1000,
    "limitations": 1600,
}
FINDING_FIELDS = {
    "customer_severity": 24,
    "review_status": 24,
    "evidence_id": 80,
    "impact": 1600,
    "remediation": 1600,
    "completion_criteria": 1200,
    "owner": 120,
    "due_date": 32,
    "decision_reason": 1000,
}
STATUS_LABELS = {
    "pending": ("未評価", "Not reviewed"),
    "confirmed": ("人が根拠を確認", "Human verified"),
    "needs_review": ("要確認", "Needs review"),
    "not_applicable": ("非該当", "Not applicable"),
    "out_of_scope": ("対象外", "Out of scope"),
}
SEVERITY_LABELS = {
    "unset": ("未設定", "Not set"),
    "critical": ("重大", "Critical"),
    "high": ("高", "High"),
    "medium": ("中", "Medium"),
    "low": ("低", "Low"),
    "informational": ("情報", "Informational"),
}

def select_diagram(diagrams, query):
    query = query.strip().casefold()
    if not query:
        return None
    matches = [
        d for d in diagrams if isinstance(d, dict) and not d.get("is_root")
        and query in {str(d.get(k) or "").strip().casefold() for k in ("id", "repo", "repo_slug")}
    ]
    return matches[0] if len(matches) == 1 else None


def _safe_text(value, limit):
    value = redact_secret_values(str(value or "").replace("\x00", "")).strip()
    value = re.sub(r"https?://\S+|\b(?:localhost|127\.0\.0\.1)(?::\d+)?\b", "(URL omitted)", value, flags=re.I)
    value = re.sub(r"/(?:Users|home|private|var)/[^\s<>]+", "(path omitted)", value, flags=re.I)
    return value[:limit]


def _safe_user_text(value, limit):
    cleaned = _safe_text(value, limit + 1)
    if len(cleaned) > limit:
        raise ValueError(f"Text exceeds the {limit}-character limit.")
    return cleaned


def _candidate_fingerprint(row):
    raw = str(row.get("fingerprint") or "").strip()
    if not raw:
        raw = "|".join(str(row.get(k) or "") for k in ("title", "file", "cve", "package_name"))
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()


def create_client_report_draft(diagram, *, report_id=None, now=None):
    """Create a customer-editable, locally saved-report candidate from one pinned audit."""
    if not isinstance(diagram, dict) or diagram.get("is_root"):
        raise ValueError("Select one saved repository.")
    rev = diagram.get("source_revision") if isinstance(diagram.get("source_revision"), dict) else {}
    sha = str(rev.get("commit_sha") or diagram.get("commit_hash") or "").strip()
    if not SHA.fullmatch(sha):
        raise ValueError("A full 40- or 64-character audit commit SHA is required.")
    if not any(isinstance(diagram.get(key), dict) and diagram.get(key) for key in ("coderabbit", "deps")):
        raise ValueError("No saved audit exists for this repository.")

    snapshot = build_unified_findings_snapshot([diagram], include_suppressed=False)
    rows = sorted(
        snapshot["findings"],
        key=lambda row: (
            TIERS.index(row["priority_tier"]),
            str(row.get("category") or ""),
            str(row.get("file") or ""),
            _candidate_fingerprint(row),
        ),
    )
    findings = []
    for index, row in enumerate(rows, 1):
        advisory = str(row.get("cve") or "").strip().upper()
        if not ADVISORY.fullmatch(advisory):
            advisory = ""
        findings.append({
            "finding_id": f"F-{index:02d}",
            "fingerprint": _candidate_fingerprint(row),
            "title": _safe_text(row.get("title") or "監査指摘候補", 240),
            "location": _safe_location(row.get("file")),
            "machine_priority": row.get("priority_tier") if row.get("priority_tier") in TIERS else "P2",
            "advisory": advisory,
            "customer_severity": "unset",
            "review_status": "pending",
            "evidence_id": "",
            "impact": "",
            "remediation": "",
            "completion_criteria": "",
            "owner": "",
            "due_date": "",
            "decision_reason": "",
        })

    timestamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "report_schema": REPORT_SCHEMA,
        "id": str(report_id or uuid.uuid4()),
        "repo_id": _safe_text(diagram.get("id") or diagram.get("repo_slug") or diagram.get("repo") or "", 120),
        "repo": _safe_text(diagram.get("repo") or diagram.get("repo_slug") or "", 200),
        "audit_sha": sha,
        "branch_ref": _safe_text(diagram.get("branch") or rev.get("branch") or "", 160),
        "analysis_updated_at": _safe_text(diagram.get("analyzed_at") or "", 64),
        "candidate_accounting": snapshot.get("accounting") or {},
        "client_name": "",
        "document_id": "",
        "version": "1.0",
        "report_state": "draft",
        "recipient": "",
        "handling_classification": "",
        "review_period": "",
        "author": "",
        "reviewer": "",
        "executive_conclusion": "",
        "scope": "",
        "methods": DEFAULT_METHODS,
        "limitations": DEFAULT_LIMITATIONS,
        "preflight": {key: False for key in PREFLIGHT_KEYS},
        "findings": findings,
        "created_at": timestamp,
        "updated_at": timestamp,
    }


def _load_report_store(data_dir):
    path = Path(data_dir) / REPORT_STORE
    if not path.is_file():
        return {"drafts": []}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("The local client-report draft store cannot be read.") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("drafts"), list):
        raise ValueError("The local client-report draft store has an invalid format.")
    return payload


def _save_report_store(data_dir, payload):
    path = Path(data_dir) / REPORT_STORE
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    if len(encoded) > 8 * 1024 * 1024:
        raise ValueError("The local report draft store is too large to save.")
    temp_path = path.with_name(path.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(temp_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise


def get_client_report_draft(diagrams, query, data_dir):
    """Return a matching stored draft or a fresh draft from the exact saved repo."""
    diagram = select_diagram(diagrams, str(query or ""))
    if diagram is None:
        raise ValueError("Select exactly one saved repository.")
    fresh = create_client_report_draft(diagram)
    with REPORT_STORE_LOCK:
        store = _load_report_store(data_dir)
    matches = [
        draft for draft in store["drafts"]
        if isinstance(draft, dict)
        and draft.get("repo_id") == fresh["repo_id"]
        and draft.get("audit_sha") == fresh["audit_sha"]
    ]
    if matches:
        return deepcopy(max(matches, key=lambda item: str(item.get("updated_at") or "")))
    return fresh


def get_stored_client_report(report_id, data_dir):
    try:
        report_id = str(uuid.UUID(str(report_id or "")))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("A valid report ID is required.") from exc
    with REPORT_STORE_LOCK:
        store = _load_report_store(data_dir)
    return next((deepcopy(d) for d in store["drafts"] if isinstance(d, dict) and d.get("id") == report_id), None)


def _merge_editable_fields(base, submitted):
    if not isinstance(submitted, dict):
        raise ValueError("Report draft must be an object.")
    merged = deepcopy(base)
    for field, limit in REPORT_FIELDS.items():
        if field in submitted:
            merged[field] = _safe_user_text(submitted[field], limit)
    preflight = submitted.get("preflight")
    if isinstance(preflight, dict):
        merged["preflight"] = {key: preflight.get(key) is True for key in PREFLIGHT_KEYS}

    submitted_findings = submitted.get("findings")
    if not isinstance(submitted_findings, list):
        raise ValueError("Report findings must be a list.")
    incoming_by_id = {str(row.get("finding_id") or ""): row for row in submitted_findings if isinstance(row, dict)}
    valid_ids = {row["finding_id"] for row in merged["findings"]}
    if set(incoming_by_id) != valid_ids:
        raise ValueError("Finding IDs changed. Reopen the draft from the pinned audit.")
    for row in merged["findings"]:
        incoming = incoming_by_id[row["finding_id"]]
        for field, limit in FINDING_FIELDS.items():
            if field not in incoming:
                continue
            value = _safe_user_text(incoming[field], limit)
            if field == "review_status" and value not in REVIEW_STATUSES:
                raise ValueError("Unknown human review status.")
            if field == "customer_severity" and value not in CUSTOMER_SEVERITIES:
                raise ValueError("Unknown customer severity.")
            if field == "due_date" and value:
                if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                    try:
                        datetime.strptime(value, "%Y-%m-%d")
                    except ValueError as exc:
                        raise ValueError("Due date must be a valid YYYY-MM-DD date.") from exc
                elif value.casefold() not in {"未定", "tbd"}:
                    raise ValueError("Due date must use YYYY-MM-DD, 未定, or TBD.")
            row[field] = value
    merged["report_state"] = "draft"
    merged["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return merged


def save_client_report_draft(diagrams, submitted, data_dir):
    """Save only editable fields while preserving the server-created immutable audit snapshot."""
    if not isinstance(submitted, dict):
        raise ValueError("Report draft must be an object.")
    try:
        report_id = str(uuid.UUID(str(submitted.get("id") or "")))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("A valid report ID is required.") from exc

    with REPORT_STORE_LOCK:
        store = _load_report_store(data_dir)
        index = next((i for i, item in enumerate(store["drafts"]) if isinstance(item, dict) and item.get("id") == report_id), None)
        if index is not None:
            base = store["drafts"][index]
            merged = _merge_editable_fields(base, submitted)
            store["drafts"][index] = merged
        else:
            query = str(submitted.get("repo_id") or submitted.get("repo") or "")
            diagram = select_diagram(diagrams, query)
            if diagram is None:
                raise ValueError("Select exactly one saved repository.")
            fresh = create_client_report_draft(diagram, report_id=report_id)
            if str(submitted.get("audit_sha") or "") != fresh["audit_sha"]:
                raise ValueError("The saved repository has a different audit commit. Reopen the report draft.")
            merged = _merge_editable_fields(fresh, submitted)
            merged["created_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            store["drafts"].append(merged)
        _save_report_store(data_dir, store)
    return deepcopy(merged)


def report_readiness(draft, lang="ja"):
    """Return human-readable blockers before a report may be labelled for distribution."""
    en = lang == "en"
    field_names = {
        "client_name": ("顧客名", "client name"),
        "document_id": ("文書ID", "document ID"), "version": ("版", "version"),
        "recipient": ("提出先", "recipient"), "handling_classification": ("取扱区分", "handling classification"),
        "review_period": ("確認期間", "review period"), "author": ("作成者", "author"),
        "reviewer": ("確認者", "reviewer"), "executive_conclusion": ("結論", "executive conclusion"),
        "scope": ("対象範囲", "scope"), "methods": ("確認方法", "methods"),
        "limitations": ("制約・対象外", "limitations"),
    }
    errors = []
    if not SHA.fullmatch(str(draft.get("audit_sha") or "")):
        errors.append("Full audit commit SHA is missing." if en else "完全な監査コミットSHAがありません。")
    for field in field_names:
        if not str(draft.get(field) or "").strip():
            errors.append(f"{field_names[field][int(en)]} is required." if en else f"{field_names[field][int(en)]} が未入力です。")
        elif re.search(r"\[[^\]]{1,100}\]", str(draft.get(field) or "")):
            errors.append(f"{field_names[field][int(en)]}: remove the remaining placeholder." if en else f"{field_names[field][int(en)]}：記入欄が残っています。")
    findings = draft.get("findings") if isinstance(draft.get("findings"), list) else []
    for row in findings:
        finding_id = str(row.get("finding_id") or "指摘")
        status = str(row.get("review_status") or "pending")
        if status not in REVIEW_STATUSES or status == "pending":
            errors.append(f"{finding_id}: review is incomplete." if en else f"{finding_id}：判定が未完了です。")
        elif status == "confirmed":
            required = ("customer_severity", "evidence_id", "impact", "remediation", "completion_criteria", "owner", "due_date")
            for field in required:
                value = str(row.get(field) or "").strip()
                if not value or (field == "customer_severity" and value == "unset"):
                    errors.append(f"{finding_id}: {field.replace('_', ' ')} is required." if en else f"{finding_id}：{field} が未入力です。")
                elif re.search(r"\[[^\]]{1,100}\]", value):
                    errors.append(f"{finding_id}: remove the remaining placeholder." if en else f"{finding_id}：記入欄が残っています。")
        elif status in {"needs_review", "not_applicable", "out_of_scope"} and not str(row.get("decision_reason") or "").strip():
            errors.append(f"{finding_id}: add the decision reason." if en else f"{finding_id}：判定理由を入力してください。")
    preflight = draft.get("preflight") if isinstance(draft.get("preflight"), dict) else {}
    for key in PREFLIGHT_KEYS:
        if preflight.get(key) is not True:
            labels = {
                "scope_confirmed": ("対象とSHA", "repository and SHA"),
                "counts_checked": ("集計と明細", "counts and details"),
                "no_sensitive_data": ("秘密情報と内部URL", "secrets and internal URLs"),
                "delivery_route_confirmed": ("提出経路", "delivery route"),
            }
            errors.append(f"Preflight is incomplete: {labels[key][int(en)]}." if en else f"提出前チェックが未完了です: {labels[key][int(en)]}")
    return {"ready": not errors, "errors": errors}

def _safe_location(value):
    value = str(value or "").strip()
    if (not SAFE_PATH.fullmatch(value) or len(value) > 125
        or value.startswith(("/", "-", "~")) or ".." in value.split("/")
        or OPAQUE_SEGMENT.search(value) or redact_secret_values(value) != value):
        return ""
    return value

def _label(row):
    scanner = str(row.get("scanner") or "").casefold()
    category = str(row.get("category") or "").casefold()
    queue = str(row.get("remediation_queue") or "")
    advisory = str(row.get("cve") or "").strip()
    advisory = advisory.upper() if ADVISORY.fullmatch(advisory) else ""
    if scanner in {"gitleaks","trufflehog"} or "secret" in category or "secret" in queue:
        return ("秘密情報の混入候補", "Possible secret exposure", "値は掲載していません。所有者が取り扱いと失効状況を確認してください。", "Values are omitted. Ask the owner to verify handling and revocation.", "", "")
    location = _safe_location(row.get("file"))
    if advisory or "dep" in category or "dep" in queue or row.get("package_name"):
        return ("依存ライブラリの確認", "Dependency review", "確定版を公式勧告と照合し、必要な更新を検討してください。", "Compare the resolved version with the vendor advisory and plan any required update.", location, advisory)
    if "cicd" in queue or scanner == "zizmor":
        return ("CI設定の確認", "CI configuration review", "設定と実運用の権限を確認し、必要最小限に見直してください。", "Review configured and effective permissions and apply least privilege.", location, "")
    return ("ソース・構成の指摘候補", "Source or configuration finding", "対象箇所を確認し、影響と修正の必要性を判断してください。", "Review the indicated area to determine impact and whether a fix is needed.", location, "")

def _document(title, body, footer, lang):
    return f"""<!doctype html><html lang="{lang}"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{escape(title)}</title><style>
html{{background:#fff;color:#18252d}}body{{font:11px/1.32 -apple-system,'Hiragino Sans',sans-serif;margin:26px 38px;width:519px;overflow-wrap:anywhere}}
*{{box-sizing:border-box}}h1{{font-size:22px;line-height:1.2;margin:.25em 0 .5em}}h2{{font-size:14px;margin:12px 0 5px}}p{{margin:4px 0}}.brand,footer{{color:#315f63;font-weight:700}}.chip{{background:#e8f1f0;border-radius:3px;padding:2px 6px}}.scope,.callout{{padding:8px;background:#eff5f4;overflow-wrap:anywhere}}.sha{{font:10px monospace;overflow-wrap:anywhere}}ul{{padding-left:18px}}li{{margin:4px 0}}table{{width:100%;border-collapse:collapse;font-size:10px;table-layout:fixed}}th,td{{border-bottom:1px solid #d4e0df;padding:4px 5px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}th{{font-weight:700;color:#38585a}}.meta th{{width:30%}}.counts th{{width:72%}}.row{{padding:5px 0;border-top:1px solid #bbcecb;min-height:45px;overflow-wrap:anywhere}}.row p{{font-size:10px;margin:2px 0}}.loc{{font:10px monospace}}footer{{border-top:1px solid #bbcecb;margin-top:12px;padding-top:6px;font-size:9px}}@page{{size:A4;margin:0}}
</style><body><div class="brand">CODE SECURITY REVIEW</div><main>{body}</main><footer>{escape(footer)}</footer></body></html>"""

def build_client_report_pages(diagram, lang="ja", *, now=None):
    """No scanner, git, network or AI calls. Never render scanner narrative or evidence."""
    en = lang == "en"
    t = lambda ja, english: english if en else ja
    rev = diagram.get("source_revision") or {}
    sha = str(rev.get("commit_sha") or diagram.get("commit_hash") or "")
    if not SHA.fullmatch(sha):
        raise ValueError(t("対象コミットが確定していないため出力できません。", "The audited commit is not pinned."))
    if not any(isinstance(diagram.get(key), dict) and diagram.get(key) for key in ("coderabbit", "deps")):
        raise ValueError(t("このリポジトリの監査結果が保存されていません。", "No saved audit exists for this repository."))
    snapshot = build_unified_findings_snapshot([diagram], include_suppressed=False)
    findings = sorted(snapshot["findings"], key=lambda row: (TIERS.index(row["priority_tier"]), str(row.get("category", "")), str(row.get("file", "")), str(row.get("fingerprint", ""))))
    details = findings[:MAX_DETAILS]
    counts = Counter(row["priority_tier"] for row in findings)
    account = snapshot["accounting"]
    title = t("セキュリティレビュー報告書", "Code Security Review")
    repo = _safe_location(diagram.get("repo") or diagram.get("repo_slug") or "") or t("選択したリポジトリ", "Selected repository")
    today = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    n = len(findings)
    total_pages = 1 + (len(details) + PAGE_SIZE - 1) // PAGE_SIZE
    footer = lambda i: t("提出前の確認用", "Review before distribution") + f"  |  {i}/{total_pages}"
    chips = " · ".join(f"{p}: {counts[p]}" for p in TIERS)
    report = [
        f'<p class="chip">{t("提出前確認用の下書き", "Draft for review")}</p><h1>{title}</h1>',
        f'<div class="scope"><b>{escape(repo)}</b><p>{t("対象コミット", "Audited commit")}: <span class="sha">{escape(sha)}</span></p><p>{t("生成日時", "Generated")}: {today}</p></div>',
        f'<h2>{t("結果の要約", "Executive summary")}</h2><p>{t("保存済みの静的分析に基づく指摘候補", "Candidates from saved static analysis")}: <b>{n}</b></p><p>{chips}</p>',
        f'<p>{t("抑制除外", "Suppressed excluded")}: {account["suppressed_excluded"]} ／ {t("重複除外", "Duplicates excluded")}: {account["duplicate_excluded"]}</p>',
        f'<p>{t("明細として掲載", "Detail rows shown")}: {len(details)} / {n}</p>',
        f'<h2>{t("この報告書の範囲", "Scope and limitations")}</h2>',
        '<ul><li>' + t("選択したリポジトリの、指定コミットに保存されている監査結果のみ。", "Only the saved audit for the selected repository and commit.") + '</li>',
        '<li>' + t("本番・検証環境へのアクセス、攻撃テスト、実行時の影響確認は行っていません。", "No production or staging access, attack testing, or runtime impact validation.") + '</li>',
        '<li>' + t("P0〜P3は保存済みの優先度です。検出は脆弱性の確定、ゼロ件は安全性の保証ではありません。", "P0–P3 are saved priorities, not independently confirmed severity. No findings does not establish safety.") + '</li>',
        '<li>' + t("秘密値、コード断片、実行コマンド、内部URL、診断ツールの生出力は掲載していません。", "Secret values, source excerpts, commands, internal URLs, and raw scanner output are omitted.") + '</li></ul>',
        f'<h2>{t("次にすること", "Recommended next step")}</h2><p>{t("優先度の高い候補から、人が根拠・影響・対応方針を確認して提出内容を確定してください。", "Have a reviewer verify the high-priority candidates, impact, and remediation before distributing.")}</p>',
    ]
    pages = [_document(title, "".join(report), footer(1), "en" if en else "ja")]
    for start in range(0, len(details), PAGE_SIZE):
        page_rows = [f'<h1>{t("優先度別の指摘候補", "Findings by priority")}</h1>']
        for j, row in enumerate(details[start:start+PAGE_SIZE], start+1):
            ja, eng, next_ja, next_en, location, advisory = _label(row)
            state = STATES.get(row.get("verification_status"), REVIEW)[int(en)]
            location_text = (" · " + escape(location)) if location else ""
            advisory_text = (" · " + escape(advisory)) if advisory else ""
            page_rows.append(f'<div class="row"><b>R-{j:03d} · {row["priority_tier"]} · {t(ja,eng)}</b><p>{escape(state)}{advisory_text}<span class="loc">{location_text}</span></p><p>{t(next_ja,next_en)}</p></div>')
        pages.append(_document(title, "".join(page_rows), footer(len(pages)+1), "en" if en else "ja"))
    return pages


def _report_text(value, limit=2400):
    return escape(_safe_text(value, limit)).replace("\n", "<br>")


def _text_chunks(value, size=600):
    text = str(value or "").strip()
    if not text:
        return []
    return [text[index:index + size] for index in range(0, len(text), size)]


def _advisory_url(advisory):
    advisory = str(advisory or "").upper()
    if advisory.startswith("CVE-") and ADVISORY.fullmatch(advisory):
        return f"https://nvd.nist.gov/vuln/detail/{advisory}"
    if advisory.startswith("GHSA-") and ADVISORY.fullmatch(advisory):
        return f"https://github.com/advisories/{advisory}"
    return ""


def _build_review_pages(draft, lang="ja", *, final=False, now=None):
    """Render the 01 + 02 customer report from a saved human-edited draft."""
    en = lang == "en"
    t = lambda ja, english: english if en else ja
    if not isinstance(draft, dict) or draft.get("report_schema") != REPORT_SCHEMA:
        raise ValueError(t("レポート下書きの形式が不正です。", "Invalid report draft."))
    if not SHA.fullmatch(str(draft.get("audit_sha") or "")):
        raise ValueError(t("対象コミットが確定していません。", "The audited commit is not pinned."))

    findings = [row for row in (draft.get("findings") or []) if isinstance(row, dict)]
    states = Counter(str(row.get("review_status") or "pending") for row in findings)
    machine = Counter(str(row.get("machine_priority") or "P2") for row in findings)
    confirmed = [row for row in findings if row.get("review_status") == "confirmed"]
    confirmed.sort(key=lambda row: (TIERS.index(row.get("machine_priority") if row.get("machine_priority") in TIERS else "P2"), row.get("finding_id", "")))
    timestamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    title = t("公開前セキュリティレビュー報告書", "Pre-release Security Review")
    state_label = t("提出版", "Ready for distribution") if final else t("提出前確認用の下書き", "Draft for review")
    repo = _report_text(draft.get("repo") or t("選択したリポジトリ", "Selected repository"), 200)
    sha = escape(str(draft.get("audit_sha") or ""))
    branch = _report_text(draft.get("branch_ref") or "—", 160)
    report_id = escape(str(draft.get("id") or ""))
    pages = []

    metadata_rows = [
        (t("レポートID", "Report ID"), report_id),
        (t("顧客名", "Client name"), draft.get("client_name")),
        (t("提出先", "Recipient"), draft.get("recipient")),
        (t("取扱区分", "Handling"), draft.get("handling_classification")),
        (t("文書ID・版", "Document / version"), f"{draft.get('document_id') or '—'} / {draft.get('version') or '—'}"),
        (t("確認期間", "Review period"), draft.get("review_period")),
        (t("作成者 / 確認者", "Author / reviewer"), f"{draft.get('author') or '—'} / {draft.get('reviewer') or '—'}"),
    ]
    meta = "".join(f"<tr><th>{escape(label)}</th><td>{_report_text(value, 240)}</td></tr>" for label, value in metadata_rows)
    counts = "".join(
        f"<tr><th>{escape(t(STATUS_LABELS[key][0], STATUS_LABELS[key][1]))}</th><td>{states.get(key, 0)}</td></tr>"
        for key in ("confirmed", "needs_review", "not_applicable", "out_of_scope", "pending")
    )
    priority_counts = " · ".join(f"{tier}: {machine.get(tier, 0)}" for tier in TIERS)
    summary_rows = []
    for row in confirmed[:5]:
        ja_severity, en_severity = SEVERITY_LABELS.get(row.get("customer_severity"), SEVERITY_LABELS["unset"])
        summary_rows.append(
            f"<tr><td>{escape(str(row.get('finding_id') or ''))}</td>"
            f"<td>{escape(str(row.get('machine_priority') or 'P2'))}</td>"
            f"<td>{escape(t(ja_severity, en_severity))}</td>"
            f"<td>{_report_text(row.get('title'), 120)}</td>"
            f"<td>{_report_text(row.get('owner') or '—', 120)} / {_report_text(row.get('due_date') or '—', 32)}</td></tr>"
        )
    summary_table = "".join(summary_rows) or f"<tr><td colspan=5>{escape(t('人が確認済みの指摘はありません。未評価候補数は判定集計に分けて表示しています。', 'No human-verified findings. Unreviewed candidates are counted separately.'))}</td></tr>"
    conclusion_chunks = _text_chunks(draft.get("executive_conclusion"), 650) or [""]
    accounting = draft.get("candidate_accounting") if isinstance(draft.get("candidate_accounting"), dict) else {}
    exclusion_note = t(
        f"保存結果から重複 {accounting.get('duplicate_excluded', 0)} 件、非表示 {accounting.get('suppressed_excluded', 0)} 件を除外。",
        f"Saved-result accounting: {accounting.get('duplicate_excluded', 0)} duplicates and {accounting.get('suppressed_excluded', 0)} suppressed items excluded.",
    )
    summary_body = "".join([
        f'<div class="kicker">{escape(state_label)} · 01 / 02</div><h1>{escape(title)}</h1>',
        f'<table class="meta">{meta}</table>',
        f'<h2>{escape(t("1　結論と先に決めること", "1. Conclusion and decisions"))}</h2><div class="callout">{_report_text(conclusion_chunks[0], 650)}</div>',
        f'<h2>{escape(t("2　判定の内訳", "2. Review status"))}</h2><p>{escape(t("保存済み候補", "Saved candidates"))}: <b>{len(findings)}</b>　·　{escape(t("人が確認済み", "Human verified"))}: <b>{len(confirmed)}</b></p>',
        f'<table class="counts">{counts}</table><p class="muted">{escape(exclusion_note)}</p>',
        f'<h2>{escape(t("3　人が確認した指摘の概要", "3. Human-verified findings"))}</h2><table class="actions"><thead><tr><th>ID</th><th>{escape(t("内部優先度", "Internal priority"))}</th><th>{escape(t("顧客向け重要度", "Customer severity"))}</th><th>{escape(t("確認した項目", "Verified finding"))}</th><th>{escape(t("担当 / 期限", "Owner / due"))}</th></tr></thead><tbody>{summary_table}</tbody></table>',
        f'<p class="muted">{escape(t("内部優先度 P0–P3 と顧客向け重要度は別の判定です。P0–P3から重要度を自動変換していません。", "RepoAUDT internal P0–P3 and customer severity are separate judgments; no automatic mapping is used."))}<br>{escape(priority_counts)}</p>',
    ])
    conclusion_pages = [
        f'<div class="kicker">{escape(state_label)} · 01 / 02</div><h1>{escape(t("結論の続き", "Conclusion (continued)"))}</h1><div class="callout">{_report_text(part, 650)}</div>'
        for part in conclusion_chunks[1:]
    ]
    scope_sections = [
        (t("対象リポジトリ", "Repository"), f"{draft.get('repo') or ''}\n{t('対象コミット（完全SHA）', 'Audited commit (full SHA)')}: {draft.get('audit_sha') or ''}\n{t('参考ブランチ', 'Reference branch')}: {draft.get('branch_ref') or '—'}"),
        (t("対象範囲", "Scope"), draft.get("scope")),
        (t("確認方法", "Methods"), draft.get("methods")),
        (t("制約・対象外", "Limitations / out of scope"), draft.get("limitations")),
        (t("レビューの位置付け", "Review context"), t(
            "本報告は指定コミット・提供資料に基づく時点の静的レビューです。実機・本番環境の影響、到達性、認証情報の失効は別の証跡がない限り未確認です。検出の有無は安全性の保証や第三者認証を意味しません。",
            "This is a point-in-time static review of the pinned commit and supplied materials. Runtime or production impact, reachability, and credential revocation remain unverified without separate evidence. Findings do not certify security or provide third-party assurance."
        )),
    ]
    scope_blocks = [(label, part) for label, value in scope_sections for part in (_text_chunks(value, 650) or [""])]
    scope_pages = []
    for index in range(0, len(scope_blocks), 2):
        blocks = scope_blocks[index:index + 2]
        content = "".join(f'<h2>{escape(label)}</h2><div class="scope">{_report_text(part, 700)}</div>' for label, part in blocks)
        heading = t("01 / 対象・方法・制約", "01 / Scope, methods, and limitations")
        scope_pages.append(f'<div class="kicker">{escape(state_label)} · 01 / 02</div><h1>{escape(heading)}</h1>{content}')

    finding_pages = []
    ordered_findings = sorted(
        findings,
        key=lambda row: (TIERS.index(row.get("machine_priority") if row.get("machine_priority") in TIERS else "P2"), str(row.get("finding_id") or "")),
    )
    pending_findings = []
    for row in ordered_findings:
        status = str(row.get("review_status") or "pending")
        if status == "pending":
            pending_findings.append(row)
            continue
        status_labels = STATUS_LABELS.get(status, STATUS_LABELS["pending"])
        status_html = escape(t(status_labels[0], status_labels[1]))
        machine_priority = row.get("machine_priority") if row.get("machine_priority") in TIERS else "P2"
        ja_severity, en_severity = SEVERITY_LABELS.get(row.get("customer_severity"), SEVERITY_LABELS["unset"])
        severity = t(ja_severity, en_severity)
        title_html = _report_text(row.get("title"), 240)
        location = _report_text(row.get("location"), 125) or escape(t("位置情報なし", "Location omitted"))
        evidence = _report_text(row.get("evidence_id"), 80) or "—"
        intro = "".join([
            f'<h2>{escape(str(row.get("finding_id") or ""))} · {title_html}</h2>',
            f'<table class="detail"><tr><th>{escape(t("人による判定", "Human decision"))}</th><td>{status_html}</td></tr>',
            f'<tr><th>{escape(t("顧客向け重要度", "Customer severity"))}</th><td>{escape(severity)}</td></tr>',
            f'<tr><th>{escape(t("内部優先度（参考）", "Internal priority (reference)"))}</th><td>{escape(machine_priority)}</td></tr>',
            f'<tr><th>{escape(t("根拠ID / 対象", "Evidence ID / location"))}</th><td>{evidence} · <code>{location}</code></td></tr></table>',
        ])
        if status == "confirmed":
            fields = [
                (t("想定される影響", "Potential impact"), row.get("impact")),
                (t("修正提案", "Remediation"), row.get("remediation")),
                (t("完了条件", "Completion criteria"), row.get("completion_criteria")),
                (t("担当 / 期限", "Owner / due"), f"{row.get('owner') or ''} / {row.get('due_date') or ''}"),
            ]
            advisory = str(row.get("advisory") or "")
            advisory_url = _advisory_url(advisory)
            if advisory_url:
                fields.append((t("公開勧告", "Public advisory"), f'<a href="{escape(advisory_url, quote=True)}">{escape(advisory)}</a>'))
        else:
            reason = row.get("decision_reason") or t(
                "人による確認が完了していません。根拠を確認してから判定してください。",
                "Human review is incomplete. Verify the evidence before making a decision.",
            )
            fields = [(t("判定理由・次の確認", "Decision reason / next check"), reason)]

        content_blocks = []
        for label, value in fields:
            if label == t("公開勧告", "Public advisory"):
                content_blocks.append((label, value, True))
                continue
            for part in _text_chunks(value, 600) or [""]:
                content_blocks.append((label, part, False))
        chunks, current, current_chars = [], [], 0
        for block in content_blocks:
            size = len(block[1])
            if current and current_chars + size > 1150:
                chunks.append(current)
                current, current_chars = [], 0
            current.append(block)
            current_chars += size
        if current:
            chunks.append(current)
        if not chunks:
            chunks = [[]]
        for chunk_index, chunk in enumerate(chunks):
            body = f'<div class="kicker">{escape(state_label)} · 02 / 02 · {escape(str(row.get("finding_id") or ""))}</div>'
            if chunk_index == 0:
                body += intro
            else:
                body += f'<h2>{escape(str(row.get("finding_id") or ""))} · {escape(t("技術明細の続き", "Finding details (continued)"))}</h2>'
            for label, value, is_html in chunk:
                rendered = value if is_html else _report_text(value, 700)
                body += f'<p><b>{escape(label)}</b><br>{rendered}</p>'
            finding_pages.append(body)
    for start in range(0, len(pending_findings), 8):
        rows = []
        for row in pending_findings[start:start + 8]:
            rows.append(
                f'<tr><td>{escape(str(row.get("finding_id") or ""))}</td>'
                f'<td>{escape(str(row.get("machine_priority") or "P2"))}</td>'
                f'<td>{_report_text(row.get("title"), 120)}</td>'
                f'<td>{escape(t(STATUS_LABELS["pending"][0], STATUS_LABELS["pending"][1]))}</td></tr>'
            )
        pending_body = (
            f'<div class="kicker">{escape(state_label)} · 02 / 02 · {escape(t("未評価候補", "Unreviewed candidates"))}</div>'
            f'<h1>{escape(t("人による確認が必要な候補", "Candidates awaiting human review"))}</h1>'
            f'<table class="detail"><thead><tr><th>ID</th><th>{escape(t("内部優先度", "Internal priority"))}</th>'
            f'<th>{escape(t("指摘候補", "Candidate"))}</th><th>{escape(t("判定", "Decision"))}</th></tr></thead><tbody>{"".join(rows)}</tbody></table>'
            f'<p>{escape(t("この一覧は保存済みスキャナー候補です。人が根拠を確認するまでは脆弱性の確定とは扱いません。", "These are saved scanner candidates. They are not confirmed vulnerabilities until a human verifies the evidence."))}</p>'
        )
        finding_pages.append(pending_body)
    if not finding_pages:
        finding_pages.append(
            f'<div class="kicker">{escape(state_label)} · 02 / 02</div><h1>{escape(t("技術明細と修正計画", "Technical findings and remediation plan"))}</h1>'
            f'<p>{escape(t("保存済みの指摘候補はありません。ゼロ件は安全性の保証を意味しません。", "No saved candidates. Zero findings does not establish safety."))}</p>'
        )

    total_pages = 1 + len(conclusion_pages) + len(scope_pages) + len(finding_pages)
    footer = lambda i: f'{report_id} · {escape(repo)} · {escape(state_label)} · {i}/{total_pages} · {timestamp}'
    pages.append(_document(title, summary_body, footer(1), "en" if en else "ja"))
    for body in conclusion_pages:
        pages.append(_document(title, body, footer(len(pages) + 1), "en" if en else "ja"))
    for body in scope_pages:
        pages.append(_document(title, body, footer(len(pages) + 1), "en" if en else "ja"))
    for body in finding_pages:
        pages.append(_document(title, body, footer(len(pages) + 1), "en" if en else "ja"))
    return pages
