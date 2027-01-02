"""Lightweight, local-first Audit Orchestration & Task Management pipeline for RepoAUDT Mac.

Stages (strictly enforced state machine with human approval gate):
  triage -> verifying -> awaiting_approval -> in_progress -> verified_closed
                      -> false_positive (AI consensus FP or human dismissal)

Safety invariants:
  - Zero raw secrets ever stored or emitted in drafts/logs.
  - Human approval is required before dispatching external GitHub Issues / remediation.
  - Auto-closing to `verified_closed` only happens when the latest scan succeeded
    with complete evidence (`sync_status == "ok"` and `not evidence_gaps(diagram)`).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

DEFAULT_TASKS_PATH = (
    Path.home()
    / "Library"
    / "Application Support"
    / "RepoAUDT Mac"
    / "orchestration_tasks.json"
)

VALID_STAGES = (
    "triage",
    "verifying",
    "awaiting_approval",
    "in_progress",
    "verified_closed",
    "false_positive",
)

_TASKS_LOCK = threading.RLock()
_VERIFIER_LOCK = threading.Lock()
_VERIFIER_STATE: Dict[str, Any] = {
    "running": False,
    "total": 0,
    "completed": 0,
    "current_task_id": "",
    "last_finished_at": "",
    "last_error": "",
}

_SECRET_REDACT_RE = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{20,}|xox[baprs]-[A-Za-z0-9-]{12,}|-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----)"
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact_secrets(text: str) -> str:
    if not text:
        return ""
    return _SECRET_REDACT_RE.sub("[REDACTED_SECRET]", str(text))


def _norm_file(val: Any) -> str:
    return str(val or "").split(" (Target:", 1)[0].strip()


def _slugify(text: str, max_len: int = 36) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", str(text or "").lower()).strip("-")
    return (s[:max_len].strip("-") or "finding")


def _load_store(tasks_path: Path = DEFAULT_TASKS_PATH) -> Dict[str, Any]:
    with _TASKS_LOCK:
        try:
            if tasks_path.is_file():
                data = json.loads(tasks_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("tasks"), dict):
                    return data
        except Exception:
            pass
        return {"version": 1, "tasks": {}, "updated_at": ""}


def _save_store(store: Dict[str, Any], tasks_path: Path = DEFAULT_TASKS_PATH) -> None:
    with _TASKS_LOCK:
        try:
            store["updated_at"] = _now_iso()
            tasks_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = tasks_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(store, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(tasks_path)
        except Exception:
            pass


def _append_event(task: Dict[str, Any], actor: str, action: str, detail: str = "") -> None:
    history = task.setdefault("history", [])
    if not isinstance(history, list):
        history = []
        task["history"] = history
    history.append({
        "at": _now_iso(),
        "actor": actor,
        "action": action,
        "detail": _redact_secrets(detail)[:300],
    })
    if len(history) > 40:
        del history[:-40]


def build_remediation_draft(task: Dict[str, Any]) -> Dict[str, Any]:
    """Deterministically build a secret-safe remediation plan and PR/Issue draft."""
    repo = str(task.get("repo") or "repository")
    tier = str(task.get("priority_tier") or "P1").upper()
    title = _redact_secrets(str(task.get("title") or "Security Finding"))
    file_loc = _norm_file(task.get("file"))
    owasp_id = str(task.get("owasp_id") or "")
    owasp_ja = str(task.get("owasp_label_ja") or "")
    owasp_en = str(task.get("owasp_label_en") or "")
    owasp_ver = str(task.get("owasp_version") or "2025")
    fix_cmd = _redact_secrets(str(task.get("fix_command") or ""))
    verifier = task.get("verifier_result") if isinstance(task.get("verifier_result"), dict) else {}
    v_label = str(verifier.get("consensus_label") or "")
    v_summary = _redact_secrets(str(verifier.get("summary") or ""))
    v_action = _redact_secrets(str(verifier.get("action") or ""))

    combined_l = f"{title} {file_loc} {owasp_id}".lower()
    if any(k in combined_l for k in ("gitleaks", "trufflehog", "secret", "api-key", "api key", "private key", "シークレット", "credential")):
        checklist = [
            "該当シークレット／APIキーを直ちに失効・ローテーションする",
            "ソースコードから平文の秘密値を除去し、環境変数またはシークレットマネージャへ移行する",
            "Git 履歴に秘密値が残っている場合は履歴書き換え（git-filter-repo 等）を実施する",
        ]
    elif any(k in combined_l for k in ("osv", "cve-", "ghsa-", "trivy", "eol", "依存", "dependency")):
        checklist = [
            "影響パッケージを修正済みバージョンへ更新し、ロックファイルを再生成する",
            "既存ユニットテスト・ビルドを実行して互換性回帰がないことを確認する",
            "再スキャンで該当 CVE/GHSA が解消されたことを確認する",
        ]
    elif any(k in combined_l for k in ("xss", "dangerouslysetinnerhtml", "sql", "inject", "シェルインジェクション", "${{")):
        checklist = [
            "外部入力の直接埋め込みを廃止し、パラメータ化・エスケープ・サニタイズ（DOMPurify 等）を適用する",
            "GitHub Actions の場合は `${{ ... }}` を直接 `run:` に展開せず `env:` 経由で安全に参照する",
            "悪性入力に対する回帰テストを追加して再発を防止する",
        ]
    elif any(k in combined_l for k in ("request-forgery", "ssrf", "path-injection", "path-traversal")):
        checklist = [
            "送信先 URL / ファイルパスに対して厳格な許可リスト（Allowlist）および正規化チェックを導入する",
            "内部ネットワーク（169.254.169.254 / 127.0.0.1 / プライベート IP）や親ディレクトリ参照（`..`）を拒否する",
            "境界条件テストを追加してバイパス不可を検証する",
        ]
    else:
        checklist = [
            "対象ファイル・行のコードを確認し、最小権限・安全なデフォルト設定へ修正する",
            "関連テストを実行し、動作影響がないことを確認する",
            "修正コミット後に RepoAUDT の再スキャンで解消を確認する",
        ]

    if v_action and v_action not in checklist:
        checklist.insert(0, v_action)

    short_slug = _slugify(f"{tier}-{owasp_id or 'sec'}-{Path(file_loc.split(':')[0]).stem if file_loc else title}")
    branch_name = f"fix/audit-{short_slug}"
    pr_title = f"fix(security): [{tier}] {title[:90]}"
    owasp_line = f"- **OWASP Top 10:{owasp_ver}**: {owasp_id} ({owasp_ja} / {owasp_en})" if owasp_id else ""

    body_lines = [
        f"## Security Remediation Draft ({tier})",
        "",
        f"- **Repository**: `{repo}`",
        f"- **Target**: `{file_loc or 'N/A'}`",
        f"- **Finding**: {title}",
    ]
    if owasp_line:
        body_lines.append(owasp_line)
    if v_label or v_summary:
        body_lines.append(f"- **AI Verification**: {v_label} — {v_summary}".strip(" —"))
    body_lines.extend(["", "### Action Checklist"])
    for step in checklist[:5]:
        body_lines.append(f"- [ ] {step}")
    if fix_cmd:
        body_lines.extend(["", "### Suggested Command", f"```bash\n{fix_cmd}\n```"])
    body_lines.extend([
        "",
        "### Verification",
        "- [ ] Run unit tests & build",
        "- [ ] Re-scan with RepoAUDT Mac to confirm zero regression and auto-close task",
        "",
        "_Note: Generated locally by RepoAUDT Audit Orchestrator (raw secret values are redacted)._",
    ])

    return {
        "branch_name": branch_name,
        "pr_title": pr_title,
        "pr_body": "\n".join(body_lines),
        "checklist": checklist[:5],
        "generated_at": _now_iso(),
    }


def _read_redacted_code_context(local_path: str, file_loc: str, radius: int = 18) -> str:
    """Read a small redacted source excerpt around the finding line if local checkout exists."""
    if not local_path or not file_loc:
        return ""
    try:
        base = Path(local_path).resolve()
        if not base.is_dir():
            return ""
        clean = _norm_file(file_loc)
        parts = clean.split(":")
        rel = parts[0].strip().lstrip("/")
        line_no = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 1
        target = (base / rel).resolve()
        if not str(target).startswith(str(base)) or not target.is_file():
            return ""
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(0, line_no - 1 - radius)
        end = min(len(lines), line_no + radius)
        excerpt = "\n".join(f"{i + 1}: {lines[i]}" for i in range(start, end))
        return _redact_secrets(excerpt)[:2400]
    except Exception:
        return ""


def sync_tasks_from_state(
    state: Dict[str, Any],
    *,
    tasks_path: Path = DEFAULT_TASKS_PATH,
    tiers: Tuple[str, ...] = ("P0", "P1"),
) -> Dict[str, Any]:
    """Ingest active P0/P1 findings into task board and auto-close fixed tasks on complete scans."""
    from aspm_engine import _collect_active_findings, evidence_gaps

    with _TASKS_LOCK:
        store = _load_store(tasks_path)
        tasks: Dict[str, Dict[str, Any]] = store.setdefault("tasks", {})
        diagrams = state.get("diagrams") if isinstance(state, dict) else []
        if not isinstance(diagrams, list):
            diagrams = []

        active_fps: Dict[str, Dict[str, Any]] = {}
        repo_complete_sha: Dict[str, str] = {}
        repo_incomplete_reasons: Dict[str, List[str]] = {}
        repo_local_paths: Dict[str, str] = {}

        for d in diagrams:
            if not isinstance(d, dict) or d.get("is_root"):
                continue
            repo_name = str(d.get("repo") or "").strip()
            if not repo_name:
                continue
            local_p = str(d.get("local_path") or "").strip()
            if local_p:
                repo_local_paths[repo_name] = local_p

            sync_ok = str(d.get("sync_status") or "ok").lower() == "ok" and not d.get("error")
            gaps = evidence_gaps(d) if sync_ok else ["sync_error"]
            rev = d.get("source_revision") if isinstance(d.get("source_revision"), dict) else {}
            sha = str(rev.get("commit_sha") or d.get("commit_hash") or "").strip()[:12]
            if sync_ok and not gaps:
                repo_complete_sha[repo_name] = sha
            else:
                repo_incomplete_reasons[repo_name] = list(gaps)

            for it in _collect_active_findings(d):
                fp = str(it.get("fingerprint") or "").strip()
                if not fp:
                    continue
                tier = str(it.get("priority_tier") or "P2").upper()
                active_fps[fp] = {
                    "diagram_id": str(d.get("id") or ""),
                    "repo": repo_name,
                    "commit_sha": sha,
                    "local_path": local_p,
                    "item": it,
                    "tier": tier,
                }

        changed = False
        now_iso = _now_iso()

        # 1. Ingest new P0/P1 findings and refresh metadata on existing active tasks
        for fp, meta in active_fps.items():
            it = meta["item"]
            tier = meta["tier"]
            existing = tasks.get(fp)
            if existing is None:
                if tier not in tiers:
                    continue
                task_obj: Dict[str, Any] = {
                    "id": fp,
                    "fingerprint": fp,
                    "diagram_id": meta["diagram_id"],
                    "repo": meta["repo"],
                    "local_path": meta["local_path"],
                    "priority_tier": tier,
                    "severity": str(it.get("severity") or ("critical" if tier == "P0" else "high")),
                    "title": _redact_secrets(str(it.get("title") or "")),
                    "file": _norm_file(it.get("file")),
                    "reason": _redact_secrets(str(it.get("priority_reason") or "")),
                    "description": _redact_secrets(str(it.get("desc") or it.get("description") or ""))[:1200],
                    "fix_command": _redact_secrets(str(it.get("fix_cmd") or it.get("fix_command") or ""))[:400],
                    "owasp_id": str(it.get("owasp_id") or ""),
                    "owasp_label_ja": str(it.get("owasp_label_ja") or ""),
                    "owasp_label_en": str(it.get("owasp_label_en") or ""),
                    "owasp_version": str(it.get("owasp_version") or "2025"),
                    "detected_commit": meta["commit_sha"],
                    "stage": "triage",
                    "verifier_result": None,
                    "remediation_draft": None,
                    "approved_at": None,
                    "issue_url": None,
                    "closed_at": None,
                    "closed_commit": None,
                    "incomplete_scan_note": "",
                    "created_at": now_iso,
                    "updated_at": now_iso,
                    "history": [],
                }
                _append_event(task_obj, "scanner", "created", f"Ingested {tier} finding at {meta['commit_sha'] or 'HEAD'}")
                tasks[fp] = task_obj
                changed = True
            else:
                # Update mutable metadata
                existing["priority_tier"] = tier
                existing["owasp_id"] = str(it.get("owasp_id") or existing.get("owasp_id") or "")
                existing["owasp_label_ja"] = str(it.get("owasp_label_ja") or existing.get("owasp_label_ja") or "")
                existing["owasp_label_en"] = str(it.get("owasp_label_en") or existing.get("owasp_label_en") or "")
                existing["owasp_version"] = str(it.get("owasp_version") or existing.get("owasp_version") or "2025")
                if meta["local_path"]:
                    existing["local_path"] = meta["local_path"]
                existing["incomplete_scan_note"] = ""
                # Reopen if a previously verified_closed finding reappeared
                if existing.get("stage") == "verified_closed":
                    existing["stage"] = "triage"
                    existing["closed_at"] = None
                    existing["closed_commit"] = None
                    existing["updated_at"] = now_iso
                    _append_event(existing, "auditor", "reopened", f"Finding reappeared at {meta['commit_sha'] or 'HEAD'}")
                    changed = True

        # 2. Reconcile tasks whose fingerprint is no longer in active_fps
        for fp, task in list(tasks.items()):
            if fp in active_fps:
                continue
            stage = str(task.get("stage") or "triage")
            if stage in ("verified_closed", "false_positive", "verifying"):
                continue
            repo_name = str(task.get("repo") or "").strip()
            if repo_name in repo_complete_sha:
                # Complete scan with zero evidence_gaps -> safe to auto-close!
                sha = repo_complete_sha[repo_name]
                task["stage"] = "verified_closed"
                task["closed_at"] = now_iso
                task["closed_commit"] = sha
                task["incomplete_scan_note"] = ""
                task["updated_at"] = now_iso
                _append_event(task, "auditor", "auto_closed", f"Verified absent in complete scan ({sha or 'HEAD'})")
                changed = True
            elif repo_name in repo_incomplete_reasons:
                # Incomplete scan -> NEVER auto-close (respect fbec03a invariant)
                reasons = ", ".join(repo_incomplete_reasons[repo_name][:3])
                note = f"最新スキャンに未完了領域があるため自動クローズ保留 ({reasons})"
                if task.get("incomplete_scan_note") != note:
                    task["incomplete_scan_note"] = note
                    task["updated_at"] = now_iso
                    _append_event(task, "auditor", "close_deferred", note)
                    changed = True

        if changed:
            _save_store(store, tasks_path)
        return _build_board_response(store)


def _summarize_tasks(tasks: Dict[str, Dict[str, Any]]) -> Dict[str, int]:
    counts = {s: 0 for s in VALID_STAGES}
    counts["total"] = 0
    for t in tasks.values():
        if not isinstance(t, dict):
            continue
        st = str(t.get("stage") or "triage")
        if st in counts:
            counts[st] += 1
        counts["total"] += 1
    return counts


def _build_board_response(store: Dict[str, Any]) -> Dict[str, Any]:
    tasks_map = store.get("tasks") if isinstance(store.get("tasks"), dict) else {}
    stage_order = {
        "awaiting_approval": 0,
        "verifying": 1,
        "triage": 2,
        "in_progress": 3,
        "verified_closed": 4,
        "false_positive": 5,
    }
    tier_order = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
    ordered = sorted(
        [t for t in tasks_map.values() if isinstance(t, dict)],
        key=lambda t: (
            stage_order.get(str(t.get("stage") or "triage"), 9),
            tier_order.get(str(t.get("priority_tier") or "P2"), 9),
            str(t.get("repo") or ""),
            str(t.get("file") or ""),
        ),
    )
    with _VERIFIER_LOCK:
        v_state = dict(_VERIFIER_STATE)
    return {
        "ok": True,
        "tasks": ordered,
        "summary": _summarize_tasks(tasks_map),
        "verifier": v_state,
        "updated_at": store.get("updated_at") or "",
    }


def list_tasks(*, tasks_path: Path = DEFAULT_TASKS_PATH) -> Dict[str, Any]:
    with _TASKS_LOCK:
        store = _load_store(tasks_path)
        return _build_board_response(store)


def verify_tasks_sync(
    task_ids: Optional[List[str]] = None,
    *,
    limit: int = 10,
    tasks_path: Path = DEFAULT_TASKS_PATH,
    cross_check_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Run Verifier Agent (AI Cross-Check) + Fixer Draft Agent on target/triage tasks."""
    if cross_check_fn is None:
        import security_audit_engine
        cross_check_fn = security_audit_engine.cross_check_finding

    with _TASKS_LOCK:
        store = _load_store(tasks_path)
        tasks_map = store.setdefault("tasks", {})
        if task_ids:
            targets = [tid for tid in task_ids if tid in tasks_map]
        else:
            targets = [
                tid for tid, t in tasks_map.items()
                if isinstance(t, dict) and t.get("stage") == "triage"
            ]
            # Prioritize P0 before P1
            targets.sort(key=lambda tid: (0 if tasks_map[tid].get("priority_tier") == "P0" else 1, str(tasks_map[tid].get("repo") or "")))
            targets = targets[: max(1, min(int(limit or 10), 30))]

        for tid in targets:
            tasks_map[tid]["stage"] = "verifying"
            tasks_map[tid]["updated_at"] = _now_iso()
            _append_event(tasks_map[tid], "verifier", "started", "Running AI cross-check verification")
        if targets:
            _save_store(store, tasks_path)

    with _VERIFIER_LOCK:
        _VERIFIER_STATE.update({
            "running": True,
            "total": len(targets),
            "completed": 0,
            "current_task_id": targets[0] if targets else "",
            "last_error": "",
        })

    def _process_one(tid: str) -> None:
        with _TASKS_LOCK:
            cur_store = _load_store(tasks_path)
            task = cur_store.get("tasks", {}).get(tid)
            if not isinstance(task, dict):
                return
            repo = str(task.get("repo") or "")
            local_path = str(task.get("local_path") or "")
            finding_payload = {
                "title": task.get("title") or "",
                "file": task.get("file") or "",
                "priority_tier": task.get("priority_tier") or "P1",
                "priority_reason": task.get("reason") or "",
                "desc": task.get("description") or "",
            }
            code_ctx = _read_redacted_code_context(local_path, str(task.get("file") or ""))

        try:
            res = cross_check_fn(repo, finding_payload, code_context=code_ctx)
        except Exception as exc:
            res = {
                "ok": False,
                "mode": "error",
                "consensus": "error",
                "consensus_label": "検証エラー（目視確認を推奨）",
                "primary": {"summary": str(exc)[:240], "action": ""},
            }

        consensus = str(res.get("consensus") or "needs_review")
        prim = res.get("primary") if isinstance(res.get("primary"), dict) else {}
        sec = res.get("secondary") if isinstance(res.get("secondary"), dict) else {}
        summary_text = _redact_secrets(str(prim.get("summary") or sec.get("summary") or res.get("note") or ""))[:400]
        action_text = _redact_secrets(str(prim.get("action") or sec.get("action") or ""))[:300]

        verifier_record = {
            "mode": str(res.get("mode") or "static_only"),
            "consensus": consensus,
            "consensus_label": str(res.get("consensus_label") or consensus),
            "summary": summary_text,
            "action": action_text,
            "checked_at": _now_iso(),
        }

        with _TASKS_LOCK:
            cur_store = _load_store(tasks_path)
            task = cur_store.get("tasks", {}).get(tid)
            if not isinstance(task, dict):
                return
            task["verifier_result"] = verifier_record
            task["updated_at"] = _now_iso()
            if consensus == "agreed_false_positive":
                task["stage"] = "false_positive"
                task["ai_suggested_fp"] = True
                _append_event(task, "verifier", "marked_false_positive", verifier_record["consensus_label"])
            else:
                task["stage"] = "awaiting_approval"
                task["ai_suggested_fp"] = False
                task["remediation_draft"] = build_remediation_draft(task)
                _append_event(task, "verifier", "ready_for_approval", verifier_record["consensus_label"])
                _append_event(task, "fixer", "draft_generated", task["remediation_draft"]["pr_title"])
            _save_store(cur_store, tasks_path)

    try:
        if targets:
            with ThreadPoolExecutor(max_workers=min(3, len(targets))) as pool:
                futures = [(tid, pool.submit(_process_one, tid)) for tid in targets]
                for idx, (tid, fut) in enumerate(futures, 1):
                    with _VERIFIER_LOCK:
                        _VERIFIER_STATE["current_task_id"] = tid
                    try:
                        fut.result()
                    except Exception as exc:
                        with _VERIFIER_LOCK:
                            _VERIFIER_STATE["last_error"] = str(exc)[:240]
                    with _VERIFIER_LOCK:
                        _VERIFIER_STATE["completed"] = idx
    finally:
        with _VERIFIER_LOCK:
            _VERIFIER_STATE["running"] = False
            _VERIFIER_STATE["current_task_id"] = ""
            _VERIFIER_STATE["last_finished_at"] = _now_iso()

    return list_tasks(tasks_path=tasks_path)


def trigger_verify_async(
    task_ids: Optional[List[str]] = None,
    *,
    limit: int = 10,
    tasks_path: Path = DEFAULT_TASKS_PATH,
) -> Dict[str, Any]:
    with _VERIFIER_LOCK:
        if _VERIFIER_STATE.get("running"):
            return {"ok": True, "already_running": True, "verifier": dict(_VERIFIER_STATE)}
    th = threading.Thread(
        target=verify_tasks_sync,
        kwargs={"task_ids": task_ids, "limit": limit, "tasks_path": tasks_path},
        daemon=True,
    )
    th.start()
    return {"ok": True, "started": True}


def approve_task(
    task_id: str,
    *,
    create_issue: bool = False,
    assign_copilot: bool = True,
    note: str = "",
    tasks_path: Path = DEFAULT_TASKS_PATH,
    issue_creator: Optional[Callable[..., Dict[str, Any]]] = None,
    remediation_marker: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Human Approval Gate: approve remediation draft, optionally create GitHub Issue, move to in_progress."""
    with _TASKS_LOCK:
        store = _load_store(tasks_path)
        task = store.get("tasks", {}).get(task_id)
        if not isinstance(task, dict):
            raise KeyError(f"Task not found: {task_id}")
        if not isinstance(task.get("remediation_draft"), dict):
            task["remediation_draft"] = build_remediation_draft(task)
        draft = task["remediation_draft"]
        repo = str(task.get("repo") or "")

    issue_url = str(task.get("issue_url") or "")
    issue_error = ""
    if create_issue and "/" in repo:
        try:
            creator = issue_creator
            if creator is None:
                import copilot_bridge
                creator = copilot_bridge.create_copilot_issue
            res = creator(
                repo=repo,
                title=draft["pr_title"],
                body=draft["pr_body"],
                assign_copilot=assign_copilot,
            )
            issue_url = str(res.get("url") or res.get("html_url") or "")
        except Exception as exc:
            issue_error = str(exc)[:240]

    with _TASKS_LOCK:
        store = _load_store(tasks_path)
        task = store.get("tasks", {}).get(task_id)
        if not isinstance(task, dict):
            raise KeyError(f"Task not found: {task_id}")
        now_iso = _now_iso()
        task["stage"] = "in_progress"
        task["approved_at"] = now_iso
        task["approval_note"] = _redact_secrets(note)[:240]
        if issue_url:
            task["issue_url"] = issue_url
        task["updated_at"] = now_iso
        detail = f"Approved by human" + (f" · Issue: {issue_url}" if issue_url else "") + (f" · Issue error: {issue_error}" if issue_error else "")
        _append_event(task, "human", "approved", detail)
        _save_store(store, tasks_path)

        if remediation_marker is not None:
            try:
                remediation_marker(task)
            except Exception:
                pass

        resp = _build_board_response(store)
        resp["approved_task"] = task
        if issue_error:
            resp["issue_error"] = issue_error
        return resp


def dismiss_task(
    task_id: str,
    *,
    note: str = "",
    tasks_path: Path = DEFAULT_TASKS_PATH,
    suppressor: Optional[Callable[[Dict[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Human gate: mark task as false positive and optionally suppress finding."""
    with _TASKS_LOCK:
        store = _load_store(tasks_path)
        task = store.get("tasks", {}).get(task_id)
        if not isinstance(task, dict):
            raise KeyError(f"Task not found: {task_id}")
        now_iso = _now_iso()
        task["stage"] = "false_positive"
        task["dismissed_at"] = now_iso
        task["dismissal_note"] = _redact_secrets(note)[:240]
        task["updated_at"] = now_iso
        _append_event(task, "human", "dismissed_false_positive", note or "Dismissed as false positive")
        _save_store(store, tasks_path)

        if suppressor is not None:
            try:
                suppressor(task)
            except Exception:
                pass

        resp = _build_board_response(store)
        resp["dismissed_task"] = task
        return resp


def reopen_task(
    task_id: str,
    *,
    tasks_path: Path = DEFAULT_TASKS_PATH,
) -> Dict[str, Any]:
    """Move a dismissed or closed task back to triage for re-evaluation."""
    with _TASKS_LOCK:
        store = _load_store(tasks_path)
        task = store.get("tasks", {}).get(task_id)
        if not isinstance(task, dict):
            raise KeyError(f"Task not found: {task_id}")
        now_iso = _now_iso()
        task["stage"] = "triage"
        task["closed_at"] = None
        task["closed_commit"] = None
        task["updated_at"] = now_iso
        _append_event(task, "human", "reopened", "Reopened to triage")
        _save_store(store, tasks_path)
        return _build_board_response(store)
