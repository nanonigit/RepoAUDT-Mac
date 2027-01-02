"""Snyk Platform-inspired ASPM engine: coverage matrix, criticality risk score, release gate, and portfolio builder."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

CRITICALITY_WEIGHTS: Dict[str, float] = {
    "tier1_prod": 1.5,
    "tier2_internal": 1.0,
    "tier3_demo": 0.5,
}

DEFAULT_ASPM_POLICY: Dict[str, bool] = {
    "block_on_p0": True,
    "block_on_tier1_kev": True,
    "warn_on_p1": True,
}


def normalize_criticality(value: Any) -> str:
    raw = str(value or "").strip().lower()
    if raw in CRITICALITY_WEIGHTS:
        return raw
    return "tier2_internal"


def _collect_active_findings(diagram: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Collect deduplicated non-suppressed findings for a diagram."""
    cr = diagram.get("coderabbit") if isinstance(diagram.get("coderabbit"), dict) else {}
    raw_items: List[Dict[str, Any]] = []
    if cr:
        raw_items.extend(
            it for it in (list(cr.get("action_items") or []) + list(cr.get("findings") or []))
            if isinstance(it, dict)
        )
    if not raw_items:
        deps = diagram.get("deps") if isinstance(diagram.get("deps"), dict) else {}
        raw_items.extend(it for it in (deps.get("security_advisories") or []) if isinstance(it, dict))
        raw_items.extend(it for it in (deps.get("sast_findings") or []) if isinstance(it, dict))

    seen = set()
    active: List[Dict[str, Any]] = []
    for it in raw_items:
        if it.get("suppressed"):
            continue
        file_short = str(it.get("file") or "").split(" (Target:", 1)[0].strip()
        fp = str(it.get("fingerprint") or "").strip()
        key = f"{fp}|{file_short}" if fp else f"{it.get('title', '')}|{file_short}|{it.get('cve', '')}"
        if key in seen:
            continue
        seen.add(key)
        active.append(it)
    return active


def _infer_tier(item: Dict[str, Any]) -> str:
    tier = str(item.get("priority_tier") or "").upper()
    if tier in ("P0", "P1", "P2", "P3"):
        return tier
    sev = str(item.get("severity") or "").lower()
    cat = str(item.get("category") or "").lower()
    if cat in ("secrets", "malware"):
        return "P0"
    if sev in ("critical", "high") or item.get("in_cisa_kev"):
        return "P1"
    if sev == "medium":
        return "P2"
    return "P3"


def _infer_category(item: Dict[str, Any]) -> str:
    cat = str(item.get("category") or "").lower()
    if cat in ("secrets", "sca", "sast", "cicd", "iac", "license", "malware"):
        return cat
    title = str(item.get("title") or "").lower()
    if "シークレット" in title or "secret" in title:
        return "secrets"
    if item.get("cve") or item.get("pkg"):
        return "sca"
    if "zizmor" in title or ".github/workflows" in str(item.get("file") or ""):
        return "cicd"
    if "terraform" in title or "dockerfile" in title or "iac" in title:
        return "iac"
    return "sast"


def compute_coverage_matrix(diagram: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Evaluate scan coverage across 6 security domains for a repository."""
    deps = diagram.get("deps") if isinstance(diagram.get("deps"), dict) else {}
    report = diagram.get("coderabbit")
    report = report if isinstance(report, dict) else {}
    def scan(key):
        value = report.get(key, deps.get(key))
        return value if isinstance(value, dict) else {}
    src_scan, wf_scan = scan("source_scan"), scan("workflow_scan")
    posture = diagram.get("github_posture") if isinstance(diagram.get("github_posture"), dict) else {}
    active = _collect_active_findings(diagram)

    cat_counts: Dict[str, int] = {"secrets": 0, "sca": 0, "sast": 0, "cicd": 0, "iac": 0}
    for it in active:
        c = _infer_category(it)
        if c == "malware":
            cat_counts["sca"] += 1
        elif c in cat_counts:
            cat_counts[c] += 1

    def cell(domain, primary, *others):
        values = [str(v or "").lower() for v in (primary, *others) if v is not None]
        if any(v in ("error", "failed", "timeout", "tool_error", "timed_out") for v in values):
            execution = "failed"
        elif "partial" in values:
            execution = "partial"
        elif not primary or any(v not in ("complete", "no_files", "no_workflows") for v in values):
            execution = "unscanned"
        elif "complete" in values:
            execution = "complete"
        else:
            execution = "not_applicable"
        count = cat_counts[domain]
        status = "issues" if count else ("clean" if execution == "complete" else execution)
        return dict(status=status, execution=execution, count=count)

    vis = str(posture.get("visibility") or "").upper()
    protected = posture.get("default_branch_protected")
    known = vis in ("PUBLIC", "PRIVATE", "INTERNAL") and isinstance(protected, bool)
    cat_counts["posture"] = int(protected is False) + int(vis == "PUBLIC" and cat_counts["secrets"] > 0)
    return {
        "secrets": cell("secrets", src_scan.get("gitleaks"), src_scan.get("gitleaks_git"), src_scan.get("trufflehog"), src_scan.get("credential_ai")),
        "sca": cell("sca", src_scan.get("trivy")),
        "sast": cell("sast", src_scan.get("semgrep"), src_scan.get("ruff")),
        "cicd": cell("cicd", wf_scan.get("status"), wf_scan.get("zizmor"), wf_scan.get("actionlint_status")),
        "iac": cell("iac", src_scan.get("trivy"), src_scan.get("checkov"), src_scan.get("hadolint")),
        "posture": cell("posture", "error" if posture.get("error") else "complete" if known else None),
    }


def evidence_gaps(diagram):
    gaps = [key for key, item in compute_coverage_matrix(diagram).items()
            if item["execution"] not in ("complete", "not_applicable")]
    revision = diagram.get("source_revision")
    sha = str((revision.get("commit_sha") if isinstance(revision, dict) else None) or diagram.get("commit_hash") or "")
    if len(sha) not in (40, 64) or any(c not in "0123456789abcdefABCDEF" for c in sha):
        gaps.append("SHA")
    if diagram.get("sync_status", "ok") != "ok" or diagram.get("error") or not (diagram.get("analyzed_at") or diagram.get("analyzed_at_utc")):
        gaps.append("sync")
    return gaps


def compute_risk_score(diagram: Dict[str, Any]) -> Dict[str, Any]:
    """Compute a 0-100 Risk Score weighted by Business Criticality, P0-P3, KEV, and visibility."""
    criticality = normalize_criticality(diagram.get("criticality"))
    weight = CRITICALITY_WEIGHTS[criticality]
    active = _collect_active_findings(diagram)

    counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "kev": 0, "new": 0}
    for it in active:
        tier = _infer_tier(it)
        counts[tier] += 1
        if it.get("in_cisa_kev") or it.get("is_kev"):
            counts["kev"] += 1
        if it.get("is_new"):
            counts["new"] += 1

    # Tier-budgeted scoring so P2/P3 volume cannot saturate the 0-100 cap and hide P0/P1 fixes.
    p0_pts = min(50, counts["P0"] * 22)
    p1_pts = min(30, counts["P1"] * 7)
    p2_pts = min(15, int(round(counts["P2"] * 0.6)))
    p3_pts = min(5, int(round(counts["P3"] * 0.25)))
    kev_pts = min(15, counts["kev"] * 15)
    raw_points = p0_pts + p1_pts + p2_pts + p3_pts + kev_pts
    weighted = raw_points * weight

    posture = diagram.get("github_posture") if isinstance(diagram.get("github_posture"), dict) else {}
    visibility = str(posture.get("visibility") or "unknown").upper()
    if visibility == "PUBLIC" and (counts["P0"] > 0 or counts["P1"] > 0):
        weighted += 15

    score = min(100, max(0, int(round(weighted))))
    return {
        "risk_score": score,
        "criticality": criticality,
        "weight": weight,
        "counts": counts,
    }


def evaluate_release_gate(
    diagram: Dict[str, Any],
    policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Evaluate PASS / WARN / BLOCK release guardrail for a repository."""
    pol = {**DEFAULT_ASPM_POLICY, **(policy or {})}
    risk = compute_risk_score(diagram)
    counts = risk["counts"]
    criticality = risk["criticality"]

    block_reasons: List[str] = []
    warn_reasons: List[str] = []

    if pol.get("block_on_p0", True) and counts["P0"] > 0:
        block_reasons.append(f"未解決の P0（実シークレット/マルウェア等）が {counts['P0']} 件あります")
    if pol.get("block_on_tier1_kev", True) and criticality == "tier1_prod" and counts["kev"] > 0:
        block_reasons.append(f"Tier 1 本番資産に CISA KEV 該当 CVE が {counts['kev']} 件あります")

    if pol.get("warn_on_p1", True) and counts["P1"] > 0:
        warn_reasons.append(f"高リスク P1 指摘が {counts['P1']} 件残っています")

    gaps = evidence_gaps(diagram)
    if block_reasons:
        gate = "BLOCK"
        reasons = block_reasons + warn_reasons
    elif warn_reasons:
        gate = "WARN"
        reasons = warn_reasons
    elif gaps:
        gate = "UNKNOWN"
        reasons = []
    else:
        gate = "PASS"
        reasons = ["P0 / P1 の未対応指摘はありません"]

    return {
        "gate": gate,
        "reasons": reasons + (["要確認 / Incomplete: " + ", ".join(gaps)] if gaps else []),
        "counts": counts,
    }


def build_aspm_portfolio(
    diagrams: List[Dict[str, Any]],
    *,
    policy: Optional[Dict[str, Any]] = None,
    history: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build organization-wide ASPM portfolio sorted by risk_score descending."""
    pol = {**DEFAULT_ASPM_POLICY, **(policy or {})}
    repos: List[Dict[str, Any]] = []
    for d in diagrams:
        if not isinstance(d, dict) or d.get("is_root"):
            continue
        risk = compute_risk_score(d)
        gate_info = evaluate_release_gate(d, pol)
        coverage = compute_coverage_matrix(d)
        report = d.get("coderabbit") or {}
        revision = d.get("source_revision")
        engines = report.get("source_scan") if isinstance(report, dict) else None
        repos.append(
            {
                "id": str(d.get("id") or ""),
                "repo": str(d.get("repo") or d.get("github_url") or "Repository"),
                "criticality": risk["criticality"],
                "weight": risk["weight"],
                "risk_score": risk["risk_score"],
                "counts": risk["counts"],
                "release_gate": gate_info["gate"],
                "gate_reasons": gate_info["reasons"],
                "coverage": coverage,
                "engines": {key: engines.get(key) for key in ("gitleaks", "semgrep", "trivy", "ruff", "checkov", "trufflehog")
                            if isinstance(engines, dict) and isinstance(engines.get(key), str)},
                "incomplete": bool(evidence_gaps(d)),
                "audit_sha": (revision.get("commit_sha") if isinstance(revision, dict) else None) or d.get("commit_hash") or "",
                "sync_failed": bool(d.get("error") or d.get("sync_status", "ok") != "ok"),
            }
        )

    tier_rank = {"tier1_prod": 3, "tier2_internal": 2, "tier3_demo": 1}
    repos.sort(key=lambda r: (r["risk_score"], tier_rank.get(r["criticality"], 0)), reverse=True)

    return {
        "repos": repos,
        "policy": pol,
        "history": [{k: v for k, v in row.items() if k != "identity_hashes"}
                    for row in list(history or [])[-2000:] if isinstance(row, dict)],
    }
