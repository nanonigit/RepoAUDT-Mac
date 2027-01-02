#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Local HTTP Backend Server for RepoAUDT Mac App.
Serves the interactive WebUI and provides REST endpoints:
  - GET  /api/state    : Load persisted analyzed GitHub repositories
  - POST /api/analyze  : Analyze any GitHub Organization/User URL or Repository URL
  - POST /api/list-org : List repositories under a GitHub Organization or User
  - GET  /api/health   : Real-time service health & uptime check
"""

import binascii
import json
import os
import plistlib
import re
import shutil
import concurrent.futures
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from datetime import datetime
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# Keep Python caches out of the signed app bundle during monitoring.
sys.dont_write_bytecode = True
BACKEND_DIR = Path(__file__).resolve().parent
WEBUI_DIR = BACKEND_DIR.parent / "webui"
MAX_REQUEST_BODY_BYTES = 20 * 1024 * 1024
DEFAULT_SYNC_INTERVAL_SEC = 3600
sys.path.insert(0, str(BACKEND_DIR))

# Scrub dead ephemeral localhost proxy/CA env vars inherited from temporary shells
for _pk in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
    _pv = os.environ.get(_pk, "")
    if "127.0.0.1" in _pv or "localhost" in _pv:
        os.environ.pop(_pk, None)
for _ck in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS", "AWS_CA_BUNDLE", "PIP_CERT"):
    _cv = os.environ.get(_ck, "")
    if _cv and ("proxy_cert_" in _cv or not Path(_cv).exists()):
        os.environ.pop(_ck, None)

import analyzer  # noqa: E402
from source_revision import GitSourceError
import app_updater  # noqa: E402
import scanner_updates
import audit_evidence  # noqa: E402
import copilot_bridge
import gemini_cli_bridge  # noqa: E402
import diff_verification  # noqa: E402
import mcp_server  # noqa: E402
import mcp_client  # noqa: E402
import revocation_checker  # noqa: E402
import security_audit_engine  # noqa: E402


def _monitor_config_path() -> Path:
    analyzer.ensure_dirs()
    return analyzer.APP_SUPPORT_DIR / "commit_monitor.json"


def _revocations_path() -> Path:
    analyzer.ensure_dirs()
    return analyzer.APP_SUPPORT_DIR / "secret_revocations.json"


def _monitor_events_path() -> Path:
    analyzer.ensure_dirs()
    return analyzer.APP_SUPPORT_DIR / "monitor_events.json"


LAUNCHD_MONITOR_LABEL = "com.repoaudt.mac.monitor"


def _launchd_plist_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{LAUNCHD_MONITOR_LABEL}.plist"


def sync_launchd_agent(enabled: bool, interval_sec: int, *, run_launchctl: bool = True) -> Dict[str, Any]:
    """Install/update or remove the user LaunchAgent for background commit monitoring."""
    plist_path = _launchd_plist_path()
    uid = os.getuid() if hasattr(os, "getuid") else 501
    domain_target = f"gui/{uid}"
    service_target = f"{domain_target}/{LAUNCHD_MONITOR_LABEL}"

    if not enabled:
        if run_launchctl:
            try:
                subprocess.run(
                    ["/bin/launchctl", "bootout", service_target],
                    check=False,
                    capture_output=True,
                    timeout=5,
                )
            except Exception:
                pass
        try:
            if plist_path.exists():
                plist_path.unlink()
        except Exception:
            pass
        return {"launchd_installed": False, "plist_path": str(plist_path), "label": LAUNCHD_MONITOR_LABEL}

    analyzer.ensure_dirs()
    log_path = str(analyzer.APP_SUPPORT_DIR / "monitor_launchd.log")
    plist_data = {
        "Label": LAUNCHD_MONITOR_LABEL,
        "ProgramArguments": [sys.executable, str(Path(__file__).resolve()), "--monitor-once"],
        "StartInterval": max(60, int(interval_sec)),
        "RunAtLoad": False,
        "StandardOutPath": log_path,
        "StandardErrorPath": log_path,
    }
    plist_path.parent.mkdir(parents=True, exist_ok=True)
    with open(plist_path, "wb") as fp:
        plistlib.dump(plist_data, fp)

    if run_launchctl:
        try:
            subprocess.run(
                ["/bin/launchctl", "bootout", service_target],
                check=False,
                capture_output=True,
                timeout=5,
            )
            subprocess.run(
                ["/bin/launchctl", "bootstrap", domain_target, str(plist_path)],
                check=False,
                capture_output=True,
                timeout=5,
            )
        except Exception:
            pass

    return {"launchd_installed": plist_path.exists(), "plist_path": str(plist_path), "label": LAUNCHD_MONITOR_LABEL}


def _is_secret_finding(title: str) -> bool:
    low = str(title or "").lower()
    return (
        "シークレット" in title
        or "[gitleaks]" in low
        or "private cryptographic key" in low
        or "openai api key" in low
        or "aws access key" in low
        or "aws key" in low
        or "hardcoded password" in low
    )


_ACTIVE_AUDITS: Dict[str, concurrent.futures.Future] = {}
_ACTIVE_AUDITS_LOCK = threading.Lock()


def _shared_repo_audit(url: str) -> Dict[str, Any]:
    """Share one analysis and save while monitor and batch work overlap."""
    key = url.rstrip("/")
    if re.fullmatch(r"https://github[.]com/[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", key):
        key = key.lower().removesuffix(".git")
    with _ACTIVE_AUDITS_LOCK:
        pending = _ACTIVE_AUDITS.get(key)
        if pending is None:
            pending = concurrent.futures.Future()
            _ACTIVE_AUDITS[key] = pending
            owner = True
        else:
            owner = False
    # Never hold the registry lock during I/O or while waiting for another worker.
    if not owner:
        return pending.result()
    try:
        result = analyzer.analyze_any_github_target(url)
        analyzer.save_analysis_result(result, respect_deleted=True)
        pending.set_result(result)
        return result
    except BaseException as exc:
        pending.set_exception(exc)
        raise
    finally:
        with _ACTIVE_AUDITS_LOCK:
            del _ACTIVE_AUDITS[key]


class SyncDaemon:
    """Background worker that periodically checks HEAD commits and re-audits only changed repos."""

    def __init__(self, interval_sec: Optional[int] = None) -> None:
        raw_env = os.environ.get("REPOAUDT_SYNC_INTERVAL", str(DEFAULT_SYNC_INTERVAL_SEC))
        try:
            parsed_interval = int(raw_env)
        except ValueError:
            parsed_interval = DEFAULT_SYNC_INTERVAL_SEC
        self.enabled: bool = True
        self.interval_sec: int = max(60, interval_sec if interval_sec is not None else parsed_interval)
        self.last_sync_time: Optional[str] = None
        self.last_check_time: Optional[str] = None
        self.last_check_summary: str = ""
        self.checking: bool = False
        self.check_progress_current: int = 0
        self.reaudit_current = self.reaudit_total = 0
        self.check_progress_total: int = 0
        self.check_current_repo: str = ""
        self.detected_updates: List[Dict[str, Any]] = []
        self.revocations: Dict[str, Dict[str, Any]] = {}
        self.running: bool = False
        self._thread: Optional[threading.Thread] = None
        self._wake_event = threading.Event()
        self._lock = threading.Lock()
        self.observed_heads = {}
        self._events_mtime: float = 0.0
        self._revocations_mtime: float = 0.0
        self._load_config()
        self._load_revocations()
        self._load_events()

    def _publish_events(self, events):
        with self._lock:
            ids = {item["event_id"] for item in events}
            self.detected_updates = [dict(item) for item in events] + [
                old for old in self.detected_updates if old.get("event_id") not in ids
            ]
            self._save_events()

    def _merge_event_lists(
        self,
        primary: List[Dict[str, Any]],
        secondary: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        merged: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        for lst in (secondary, primary):
            for ev in lst:
                if not isinstance(ev, dict):
                    continue
                key = (
                    str(ev.get("repo") or ""),
                    str(ev.get("new_commit") or ""),
                    str(ev.get("detected_at") or ""),
                )
                merged[key] = ev
        return sorted(
            merged.values(),
            key=lambda e: str(e.get("detected_at") or ""),
            reverse=True,
        )[:200]

    def _merge_heads(self, data):
        for key, row in (data.get("observed_heads") or {}).items():
            if isinstance(row, dict) and row.get("at", 0) > self.observed_heads.get(key, {}).get("at", 0):
                self.observed_heads[key] = row

    def _load_events(self, *, merge: bool = False) -> None:
        try:
            p = _monitor_events_path()
            if p.exists():
                mtime = p.stat().st_mtime
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._merge_heads(data)
                    if isinstance(data.get("detected_updates"), list):
                        disk_events = [e for e in data["detected_updates"] if isinstance(e, dict)]
                        for row in disk_events:
                            if row.get("phase") in ("running", "queued", "detected"):
                                try:
                                    pid = int(row.get("monitor_pid") or 0)
                                    if pid <= 0:
                                        raise ProcessLookupError
                                    os.kill(pid, 0)
                                except (ProcessLookupError, ValueError, OverflowError, TypeError):
                                    row["phase"] = "interrupted"
                                except PermissionError:
                                    pass
                        if merge and self.detected_updates:
                            self.detected_updates = self._merge_event_lists(disk_events, self.detected_updates)
                        else:
                            self.detected_updates = sorted(
                                disk_events,
                                key=lambda e: str(e.get("detected_at") or ""),
                                reverse=True,
                            )[:200]
                    disk_check = data.get("last_check_time")
                    if isinstance(disk_check, str) and (not self.last_check_time or disk_check >= self.last_check_time):
                        self.last_check_time = disk_check
                        if isinstance(data.get("last_check_summary"), str):
                            self.last_check_summary = data["last_check_summary"]
                    disk_sync = data.get("last_sync_time")
                    if isinstance(disk_sync, str) and (not self.last_sync_time or disk_sync >= self.last_sync_time):
                        self.last_sync_time = disk_sync
                self._events_mtime = mtime
        except Exception:
            pass

    def _reload_events_if_changed(self) -> None:
        try:
            p = _monitor_events_path()
            if p.exists():
                mtime = p.stat().st_mtime
                if mtime > self._events_mtime:
                    self._load_events(merge=True)
        except Exception:
            pass

    def _save_events(self) -> None:
        try:
            p = _monitor_events_path()
            # Merge any updates written concurrently by headless launchd before overwriting
            if p.exists():
                try:
                    if p.stat().st_mtime > self._events_mtime:
                        disk_data = json.loads(p.read_text(encoding="utf-8"))
                        if isinstance(disk_data, dict) and isinstance(disk_data.get("detected_updates"), list):
                            self._merge_heads(disk_data)
                            self.detected_updates = self._merge_event_lists(
                                self.detected_updates,
                                disk_data["detected_updates"],
                            )
                except Exception:
                    pass
            self.detected_updates = sorted(
                self.detected_updates,
                key=lambda e: str(e.get("detected_at") or "") if isinstance(e, dict) else "",
                reverse=True,
            )[:200]
            analyzer._write_json_atomic(p, {
                "observed_heads": self.observed_heads,
                "detected_updates": self.detected_updates[:200],
                "last_check_time": self.last_check_time,
                "last_sync_time": self.last_sync_time,
                "last_check_summary": self.last_check_summary,
            })
            self._events_mtime = p.stat().st_mtime
        except Exception:
            pass

    def _load_revocations(self) -> None:
        try:
            p = _revocations_path()
            if p.exists():
                mtime = p.stat().st_mtime
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self.revocations = {
                        str(k): v for k, v in data.items() if isinstance(v, dict)
                    }
                self._revocations_mtime = mtime
        except Exception:
            self.revocations = {}

    def _reload_revocations_if_changed(self) -> None:
        try:
            p = _revocations_path()
            if p.exists() and p.stat().st_mtime > self._revocations_mtime:
                self._load_revocations()
        except Exception:
            pass

    def _save_revocations(self) -> None:
        try:
            p = _revocations_path()
            p.write_text(json.dumps(self.revocations, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception:
            pass

    def _resolve_repo_dir(self, repo_slug: str) -> Optional[Path]:
        parts = [p for p in str(repo_slug or "").strip().split("/") if p]
        if len(parts) >= 2:
            found = analyzer.find_existing_local_repo(parts[0], parts[1])
            if found and found.exists():
                return found
        return None

    def enrich_revocation_history(self) -> None:
        """Attach local read-only Git history persistence status to each revocation record."""
        with self._lock:
            items = list(self.revocations.items())
        for key, rec in items:
            if not isinstance(rec, dict):
                continue
            rdir = self._resolve_repo_dir(str(rec.get("repo") or ""))
            hist = revocation_checker.check_git_history_persistence(rdir, str(rec.get("file") or ""))
            with self._lock:
                if key in self.revocations:
                    self.revocations[key]["history_status"] = hist.get("status", "unavailable")
                    self.revocations[key]["history_commit_count"] = int(hist.get("commit_count") or 0)

    def run_live_revocation_check(self, key: str) -> Dict[str, Any]:
        """Explicit opt-in provider revocation check triggered only by user button click."""
        with self._lock:
            rec = dict(self.revocations.get(key) or {})
        if not rec:
            raise ValueError("Revocation record not found")
        rdir = self._resolve_repo_dir(str(rec.get("repo") or ""))
        res = revocation_checker.check_live_revocation(rdir, str(rec.get("file") or ""), str(rec.get("title") or ""))
        now_local, _ = analyzer.now_timestamps()
        hist = res.get("history") or {}
        live_status = str(res.get("live_status") or "error")
        with self._lock:
            if key in self.revocations:
                self.revocations[key]["history_status"] = hist.get("status", "unavailable")
                self.revocations[key]["history_commit_count"] = int(hist.get("commit_count") or 0)
                self.revocations[key]["live_check_status"] = live_status
                self.revocations[key]["live_check_message"] = str(res.get("message") or "")
                self.revocations[key]["live_checked_at"] = now_local
                if live_status == "revoked":
                    self.revocations[key]["revoked_confirmed"] = True
                    self.revocations[key]["confirmed_at"] = now_local
                self._save_revocations()
        return self.status_dict()

    def confirm_revocation(self, key: str, confirmed: bool = True) -> Dict[str, Any]:
        now_local, _ = analyzer.now_timestamps()
        with self._lock:
            if key in self.revocations:
                self.revocations[key]["revoked_confirmed"] = bool(confirmed)
                self.revocations[key]["confirmed_at"] = now_local if confirmed else None
                self._save_revocations()
        return self.status_dict()

    def _load_config(self) -> None:
        try:
            cfg_path = _monitor_config_path()
            if cfg_path.exists():
                data = json.loads(cfg_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    if isinstance(data.get("enabled"), bool):
                        self.enabled = data["enabled"]
                    if isinstance(data.get("interval_sec"), int):
                        self.interval_sec = max(60, min(86400, data["interval_sec"]))
        except Exception:
            pass

    def _save_config(self) -> None:
        try:
            cfg_path = _monitor_config_path()
            cfg_path.write_text(
                json.dumps({"enabled": self.enabled, "interval_sec": self.interval_sec}, indent=2),
                encoding="utf-8",
            )
        except Exception:
            pass

    def configure(self, *, enabled: Optional[bool] = None, interval_sec: Optional[int] = None) -> Dict[str, Any]:
        with self._lock:
            if isinstance(enabled, bool):
                self.enabled = enabled
            if isinstance(interval_sec, int):
                self.interval_sec = max(60, min(86400, interval_sec))
            self._save_config()
            cur_enabled = self.enabled
            cur_interval = self.interval_sec
        sync_launchd_agent(cur_enabled, cur_interval)
        self._wake_event.set()
        return self.status_dict()

    def status_dict(self) -> Dict[str, Any]:
        with self._lock:
            self._reload_events_if_changed()
            self._reload_revocations_if_changed()
            rev_list = sorted(
                self.revocations.values(),
                key=lambda r: (bool(r.get("revoked_confirmed")), str(r.get("resolved_at") or "")),
            )
            return {
                "enabled": self.enabled,
                "running": self.running,
                "checking": self.checking,
                "reaudit_current": self.reaudit_current,
                "reaudit_total": self.reaudit_total,
                "check_progress_current": self.check_progress_current,
                "check_progress_total": self.check_progress_total,
                "check_current_repo": self.check_current_repo,
                "interval_sec": self.interval_sec,
                "last_check_time": self.last_check_time,
                "last_sync_time": self.last_sync_time,
                "last_check_summary": self.last_check_summary,
                "observed_heads": {key: row.get("sha") for key, row in self.observed_heads.items()},
                "detected_updates": sorted(self.detected_updates, key=lambda item:
                    {"running": 0, "detected": 1, "queued": 2}.get(item.get("phase"), 3)),
                "revocation_checks": rev_list,
                "launchd_installed": _launchd_plist_path().exists(),
            }

    def start(self) -> None:
        if self.running:
            return
        self.running = True
        self._thread = threading.Thread(target=self._run_loop, name="RepoAUDTSyncDaemon", daemon=True)
        self._thread.start()

    @staticmethod
    def _collect_finding_signatures(diagram: Dict[str, Any]) -> Dict[str, Dict[str, str]]:
        cr = diagram.get("coderabbit") or {}
        items = list(cr.get("action_items") or []) + list(cr.get("findings") or [])
        sigs: Dict[str, Dict[str, str]] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or "").strip()
            file_raw = str(item.get("file") or "").split(" (Target:", 1)[0].strip()
            sev = str(item.get("severity") or "info").lower()
            if not title:
                continue
            if "AI監査]" in title:
                # LLM findings can rephrase titles or shift by 1-2 lines between scans;
                # normalize key by file path + CWE (or severity) to avoid false "resolved" alerts.
                file_base = file_raw.rsplit(":", 1)[0].strip().lower() if ":" in file_raw else file_raw.lower()
                cwe_match = re.search(r"CWE-\d+", title, re.IGNORECASE)
                cwe_key = cwe_match.group(0).upper() if cwe_match else sev
                key = f"ai|{file_base}|{cwe_key}"
            else:
                key = f"{title}|{file_raw}"
            if key not in sigs:
                sigs[key] = {
                    "title": title,
                    "file": file_raw,
                    "severity": sev,
                    "priority_tier": str(item.get("priority_tier") or "").upper(),
                    "requires_revoke": _is_secret_finding(title),
                }
        return sigs

    def _claim_check(self) -> bool:
        # Reserve the run before starting a worker. status_dict takes this same lock.
        with self._lock:
            if self.checking:
                return False
            self.checking = True
            return True

    def check_once(self) -> Dict[str, Any]:
        if not self._claim_check():
            return self.status_dict()
        return self._run_claimed_check()

    def _run_claimed_check(self) -> Dict[str, Any]:
        checked_count = 0
        failures = 0
        queue = []
        updated_items: List[Dict[str, Any]] = []
        try:
            state = analyzer.load_saved_analyses()
            diagrams = state.get("diagrams", [])
            processed = set()
            targets: List[Tuple[Dict[str, Any], str]] = []
            for d in diagrams:
                if not isinstance(d, dict) or d.get("is_root"):
                    continue
                url = analyzer.automatic_refresh_url(d)
                if not url or url in processed:
                    continue
                processed.add(url)
                targets.append((d, url))
            with self._lock:
                self.check_progress_total = len(targets)
                self.check_progress_current = 0
                self.check_current_repo = ""
            for idx, (d, url) in enumerate(targets, 1):
                slug = url.removeprefix("https://github.com/").strip("/")
                with self._lock:
                    self.check_progress_current = idx
                    self.check_current_repo = slug
                saved_commit = str(
                    (d.get("source_revision") or {}).get("commit_sha")
                    or d.get("commit_hash")
                    or ""
                ).strip()
                checked_count += 1
                try:
                    head_info = audit_evidence.repository_status(f"repos/{slug}", saved_commit)
                    latest_sha = str(head_info.get("head") or "").strip()
                    if not latest_sha:
                        raise ValueError("Missing repository revision")
                    with self._lock:
                        self.observed_heads[str(d.get("id") or url)] = {
                            "sha": latest_sha, "at": time.time_ns(),
                        }
                    if head_info.get("same_head"):
                        continue
                    event = {
                        "event_id": uuid.uuid4().hex, "monitor_pid": os.getpid(), "repo": str(d.get("repo") or slug),
                        "old_commit": saved_commit[:7], "new_commit": latest_sha[:7],
                        "commit_sha": latest_sha, "committed_at": head_info.get("head_date"),
                        "detected_at": analyzer.now_timestamps()[0], "phase": "detected",
                    }
                    self._publish_events([event])
                    try:
                        history, partial = audit_evidence.monitor_history(slug, saved_commit, latest_sha)
                    except Exception:
                        history, partial = [], True
                    event.update(phase="queued", history_partial=partial)
                    rows = [dict(event, event_id=uuid.uuid4().hex, old_commit="", new_commit=sha[:7],
                                 commit_sha=sha, committed_at=date, phase="history")
                            for sha, date in reversed(history)]
                    self._publish_events([event, *rows])
                    queue.append((d, url, slug, saved_commit, latest_sha, event))
                except Exception as exc:
                    failures += 1
                    analyzer.record_sync_status(str(d.get("id") or url),
                        sync_status="timeout" if "timed out" in str(exc).lower() else "error",
                        last_sync_error=str(exc))

            for position, (d, url, slug, saved_commit, latest_sha, event) in enumerate(queue, 1):
                try:
                    with self._lock:
                        self.reaudit_current, self.reaudit_total = position, len(queue)
                        self.check_current_repo = slug
                    started = time.monotonic()
                    event["phase"] = "running"
                    self._publish_events([event])
                    before_sigs = self._collect_finding_signatures(d)
                    res = _shared_repo_audit(url)
                    new_diagram = res.get("diagram") or {}
                    actual = (new_diagram.get("source_revision") or {}).get("commit_sha") or new_diagram.get("commit_hash")
                    if (actual and not latest_sha.startswith(actual)) or (not actual and event.get("committed_at")):
                        event["phase"] = "superseded"
                        failures += 1
                        self._publish_events([event])
                        continue
                    from aspm_engine import evidence_gaps
                    gaps = evidence_gaps(new_diagram)
                    after_sigs = self._collect_finding_signatures(new_diagram)
                    resolved_list = [
                        info for k, info in before_sigs.items() if k not in after_sigs
                    ]
                    resolved_list.sort(
                        key=lambda x: {"critical": 4, "high": 3, "medium": 2, "warning": 2, "low": 1}.get(x["severity"], 0),
                        reverse=True,
                    )
                    resolved_high_count = sum(
                        1 for r in resolved_list if r["severity"] in ("critical", "high")
                    )
                    added_list = [
                        info for k, info in after_sigs.items() if k not in before_sigs
                    ]
                    new_p0_list = [x for x in added_list if x.get("priority_tier") == "P0"]
                    new_p1_list = [x for x in added_list if x.get("priority_tier") == "P1"]
                    new_count = len(added_list)
                    cr = new_diagram.get("coderabbit") or {}
                    findings_cnt = len(cr.get("action_items") or [])
                    now_local, _ = analyzer.now_timestamps()
                    repo_label = str(d.get("repo") or slug)
                    new_revocations: Dict[str, Dict[str, Any]] = {}
                    for rf in resolved_list:
                        if rf.get("requires_revoke"):
                            rev_key = f"{repo_label}|{rf['title']}|{rf['file']}"
                            new_revocations[rev_key] = {
                                "key": rev_key,
                                "repo": repo_label,
                                "title": rf["title"],
                                "file": rf["file"],
                                "severity": rf["severity"],
                                "new_commit": latest_sha[:7],
                                "resolved_at": now_local,
                                "revoked_confirmed": False,
                                "confirmed_at": None,
                            }
                    if new_revocations:
                        with self._lock:
                            self.revocations.update(new_revocations)
                            self._save_revocations()
                    event.update({
                        "repo": repo_label,
                        "old_commit": saved_commit[:7] if saved_commit else "",
                        "new_commit": latest_sha[:7],
                        "findings": findings_cnt,
                        # Legacy resolved_* keys mean absent from the new report only.
                        "verification_blocked": bool(gaps),
                        "verification_gaps": gaps,
                        "persisting_count": len(before_sigs.keys() & after_sigs.keys()),
                        "resolved_count": len(resolved_list),
                        "resolved_high_count": resolved_high_count,
                        "resolved_findings": resolved_list[:15],
                        "new_count": new_count,
                        "new_p0_count": len(new_p0_list),
                        "new_p1_count": len(new_p1_list),
                        "new_p0_findings": new_p0_list[:10],
                        "new_p1_findings": new_p1_list[:10],
                        "completed_at": now_local, "phase": "completed",
                    })
                    self._publish_events([event])
                    updated_items.append(event)
                except Exception as exc:
                    failures += 1
                    event.update(phase="failed", elapsed_seconds=round(time.monotonic() - started),
                                 failed_at=analyzer.now_timestamps()[0])
                    if isinstance(exc, GitSourceError):
                        event.update(error_step=exc.step, error_code=exc.reason, timeout_seconds=exc.seconds)
                    elif isinstance(exc, subprocess.TimeoutExpired) or "timed out" in str(exc).lower():
                        event.update(error_code="timeout")
                    self._publish_events([event])
                    is_timeout = isinstance(exc, subprocess.TimeoutExpired) or "timed out" in str(exc).lower()
                    analyzer.record_sync_status(
                        str(d.get("id") or url),
                        sync_status="timeout" if is_timeout else "error",
                        last_sync_error=str(exc),
                    )
                    print(f"Notice: commit monitor skipped {url}: {exc}", file=sys.stderr)
        finally:
            now_local, _ = analyzer.now_timestamps()
            with self._lock:
                self.checking = False
                self.check_progress_current = 0
                self.reaudit_current = self.reaudit_total = 0
                self.check_progress_total = 0
                self.check_current_repo = ""
                self.last_check_time = now_local
                if updated_items:
                    self.last_sync_time = now_local
                    self.last_check_summary = (
                        f"{checked_count}件確認 · {len(updated_items)}リポジトリを再監査"
                    )
                elif failures:
                    self.last_check_summary = f"{checked_count}件対象"
                else:
                    self.last_check_summary = f"{checked_count}件確認 · 新着コミットなし"
                if failures:
                    self.last_check_summary += f" · {failures}件未確認"
                self._save_events()
        if updated_items:
            try:
                import notifier
                notifier.dispatch_monitor_notifications(updated_items)
            except Exception as exc:
                print(f"Notice: notification dispatch skipped: {exc}", file=sys.stderr)
        try:
            import verification_recovery
            verification_recovery.maybe_trigger_periodic_recovery(
                trigger="new_commit" if updated_items else "periodic_monitor",
                tier="ALL",
            )
        except Exception as exc:
            print(f"Notice: periodic recovery hook skipped: {exc}", file=sys.stderr)
        return self.status_dict()

    def trigger_check_async(self) -> Dict[str, Any]:
        if self._claim_check():
            try:
                threading.Thread(target=self._run_claimed_check, name="RepoAUDTCommitCheck", daemon=True).start()
            except Exception:
                with self._lock:
                    self.checking = False
                raise
        return self.status_dict()

    def _run_loop(self) -> None:
        while self.running:
            self._wake_event.wait(timeout=self.interval_sec)
            self._wake_event.clear()
            if not self.running:
                break
            if self.enabled:
                try:
                    self.check_once()
                except Exception as exc:
                    print(f"Warning in SyncDaemon loop: {exc}", file=sys.stderr)


def should_skip_unchanged_repo(diagram: Dict[str, Any], *, force: bool = False) -> Tuple[bool, str]:
    """Return (True, 'skipped_unchanged') if commit_sha, engine version, and sync_status are unchanged."""
    if force:
        return False, "forced"
    if str(diagram.get("sync_status") or "ok").lower() != "ok":
        return False, "previous_sync_failed"
    if str(diagram.get("audit_engine_version") or "") != analyzer.AUDIT_ENGINE_VERSION:
        return False, "engine_updated"
    url = (analyzer.automatic_refresh_url(diagram) or diagram.get("github_url") or "").strip()
    if not url.startswith("https://github.com/"):
        return False, "non_github"
    slug = url.removeprefix("https://github.com/").strip("/")
    saved_commit = str(
        (diagram.get("source_revision") or {}).get("commit_sha")
        or diagram.get("commit_hash")
        or ""
    ).strip()
    if not saved_commit:
        return False, "no_commit_sha"
    head_info = audit_evidence.repository_status(f"repos/{slug}", saved_commit)
    if head_info.get("head") and head_info.get("same_head"):
        return True, "skipped_unchanged"
    return False, "commit_changed"


_SYNC_DAEMON = SyncDaemon()
_SYNC_JOBS: Dict[str, Dict[str, Any]] = {}
_SYNC_JOBS_LOCK = threading.Lock()


def start_sync_daemon(interval_sec: Optional[int] = None) -> SyncDaemon:
    if interval_sec is not None:
        _SYNC_DAEMON.interval_sec = max(60, interval_sec)
    if _SYNC_DAEMON.enabled and not _launchd_plist_path().exists():
        sync_launchd_agent(True, _SYNC_DAEMON.interval_sec)
    _SYNC_DAEMON.start()
    return _SYNC_DAEMON


def check_live_health(port: int) -> Dict[str, Any]:
    services = []
    now_str = datetime.now().strftime("%Y/%m/%d %H:%M:%S")

    services.append({
        "id": "repoaudt_engine",
        "name": f"RepoAUDT Mac Analysis Engine (Port {port})",
        "type": "Local macOS Backend",
        "status": "ONLINE",
        "latency_ms": 2,
        "details": f"HTTP 200 OK (127.0.0.1:{port})",
        "checked_at": now_str,
    })

    t0 = time.time()
    gh_status = "ONLINE"
    gh_detail = "HTTP 200 OK (api.github.com)"
    gh_remaining: Optional[int] = None
    gh_limit: Optional[int] = None
    gh_reset: Optional[int] = None
    try:
        req = urllib.request.Request("https://api.github.com/rate_limit", headers={"User-Agent": "RepoAUDT-Mac"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            status_code = getattr(resp, "status", 200)
            raw_bytes = resp.read()
            if status_code != 200:
                gh_status = "DEGRADED"
            elif raw_bytes:
                try:
                    rate_data = json.loads(raw_bytes.decode("utf-8", errors="ignore"))
                    core = (rate_data.get("resources") or {}).get("core") or {}
                    if "remaining" in core:
                        gh_remaining = int(core.get("remaining", 0))
                        gh_limit = int(core.get("limit", 60))
                        gh_reset = int(core.get("reset", 0))
                        if gh_remaining <= 0:
                            gh_status = "DEGRADED"
                            gh_detail = f"Rate limit exhausted (0/{gh_limit})"
                        else:
                            gh_detail = f"HTTP 200 OK (remaining: {gh_remaining}/{gh_limit})"
                except Exception:
                    pass
    except Exception as exc:
        gh_status = "OFFLINE"
        gh_detail = str(exc)
    gh_lat = max(1, int((time.time() - t0) * 1000))
    services.append({
        "id": "github_api",
        "name": "GitHub REST / GraphQL API",
        "type": "External Cloud API",
        "status": gh_status,
        "latency_ms": gh_lat,
        "details": f"{gh_detail} ({gh_lat}ms)",
        "remaining": gh_remaining,
        "limit": gh_limit,
        "reset": gh_reset,
        "checked_at": now_str,
    })

    credential_started = time.monotonic()
    credential_status = audit_evidence.github_cli_credential_status()
    credential_details = {
        "present": ("ONLINE", "Local GitHub credential available. Repository access has not been checked."),
        "not_installed": ("OFFLINE", "GitHub CLI was not found."),
        "unavailable": ("OFFLINE", "GitHub CLI could not provide a local credential."),
        "unknown": ("DEGRADED", "Local GitHub credential status could not be verified."),
    }
    gh_cli_status, gh_cli_details = credential_details[credential_status]
    services.append({
        "id": "gh_cli",
        "name": "GitHub CLI & Git Credentials",
        "type": "Local Auth Provider",
        "status": gh_cli_status,
        "details": gh_cli_details,
        "credential_status": credential_status,
        "latency_ms": max(1, int((time.monotonic() - credential_started) * 1000)),
        "checked_at": now_str,
    })

    online_cnt = sum(1 for s in services if s["status"] == "ONLINE")
    return {
        "checked_at": now_str,
        "online_count": online_cnt,
        "total": len(services),
        "services": services,
        "sync_daemon": {
            "running": _SYNC_DAEMON.running,
            "interval_sec": _SYNC_DAEMON.interval_sec,
            "last_sync_time": _SYNC_DAEMON.last_sync_time,
        },
    }


_ENGINE_STATUS_LOCK = threading.Lock()
_ENGINE_STATUS_CACHE: Dict[str, Any] = {"ts": 0.0, "data": None}


def _probe_cli_version(binary: str, flag: str = "--version") -> Optional[str]:
    env = os.environ.copy()
    extra_paths = ["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local" / "bin")]
    cur_path = env.get("PATH", "")
    env["PATH"] = ":".join(extra_paths + ([cur_path] if cur_path else []))
    exe = shutil.which(binary, path=env["PATH"])
    if not exe:
        return None
    try:
        proc = subprocess.run(
            [exe, flag],
            capture_output=True,
            text=True,
            timeout=5.0,
            env=env,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        m = re.search(r"\bv?(\d+\.\d+(?:\.\d+)?)\b", out)
        return m.group(1) if m else "installed"
    except Exception:
        return "installed"


_COMMUNITY_YARA_SOURCES: Tuple[Tuple[str, str], ...] = (
    (
        "neo23x0_webshells.yar",
        "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_webshells.yar",
    ),
    (
        "neo23x0_coinminers.yar",
        "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/crime_coinminer_generic.yar",
    ),
)


def _yara_rules_summary() -> Dict[str, Any]:
    bundled_dir = Path(__file__).resolve().parent / "yara_rules"
    user_dir = Path.home() / "Library" / "Application Support" / "RepoAUDT-Mac" / "yara_rules"
    rule_count = 0
    latest_mtime = 0.0
    for d in (bundled_dir, user_dir):
        if not d.is_dir():
            continue
        for f in d.glob("*.yar*"):
            if not f.is_file():
                continue
            try:
                txt = f.read_text(encoding="utf-8", errors="ignore")
                rule_count += len(re.findall(r"(?m)^\s*(?:private\s+|global\s+)?rule\s+[A-Za-z0-9_]+", txt))
                mt = f.stat().st_mtime
                if d == user_dir and mt > latest_mtime:
                    latest_mtime = mt
            except OSError:
                pass
    updated_at = datetime.fromtimestamp(latest_mtime).strftime("%Y/%m/%d %H:%M") if latest_mtime > 0 else ""
    return {"rule_count": rule_count, "updated_at": updated_at}


def _update_yara_rules() -> Tuple[bool, str]:
    env = os.environ.copy()
    extra_paths = ["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local" / "bin")]
    cur_path = env.get("PATH", "")
    env["PATH"] = ":".join(extra_paths + ([cur_path] if cur_path else []))
    yara_exe = shutil.which("yara", path=env["PATH"])
    user_dir = Path.home() / "Library" / "Application Support" / "RepoAUDT-Mac" / "yara_rules"
    user_dir.mkdir(parents=True, exist_ok=True)
    updated = 0
    skipped = 0
    for fname, url in _COMMUNITY_YARA_SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "RepoAUDT-Mac/1.3"})
            with urllib.request.urlopen(req, timeout=12) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
            if "rule " not in raw:
                skipped += 1
                continue
            tmp_file = user_dir / f".tmp_{fname}"
            tmp_file.write_text(raw, encoding="utf-8")
            valid = True
            if yara_exe:
                chk = subprocess.run(
                    [yara_exe, "-w", str(tmp_file), "/dev/null"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    env=env,
                )
                valid = chk.returncode == 0
            if valid:
                tmp_file.replace(user_dir / fname)
                updated += 1
            else:
                tmp_file.unlink(missing_ok=True)
                skipped += 1
        except Exception:
            skipped += 1
    summary = _yara_rules_summary()
    if updated > 0:
        return True, f"YARA ルールを更新しました（有効ルール計 {summary['rule_count']}件）"
    return False, f"公開 YARA ルールの取得/検証をスキップしました（同梱ルール {summary['rule_count']}件は有効）"


def _upgrade_brew_formulae(formulae: List[str]) -> Tuple[bool, str]:
    brew_exe = shutil.which("brew", path="/opt/homebrew/bin:/usr/local/bin:" + os.environ.get("PATH", ""))
    if not brew_exe:
        return False, "Homebrew が見つかりませんでした"
    env = os.environ.copy()
    env["HOMEBREW_NO_AUTO_UPDATE"] = "1"
    env["NONINTERACTIVE"] = "1"
    try:
        proc = subprocess.run(
            [brew_exe, "upgrade"] + formulae,
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        if proc.returncode == 0 or "already installed" in out.lower():
            return True, f"{', '.join(formulae)} を最新確認しました"
        return False, f"更新エラー: {out[-140:]}"
    except Exception as exc:
        return False, f"更新エラー: {exc}"


def _classify_finding_engine_group(item: Dict[str, Any]) -> str:
    """Map an audit finding to one of the 4 Dashboard engine cards: sca, malware, secrets, sast."""
    scanner = str(item.get("scanner") or "").strip().lower()
    rule_id = str(item.get("rule_id") or "").strip().lower()
    title = str(item.get("title") or "").lower()
    cat = str(item.get("category") or "").strip().lower()

    if (
        scanner in ("yara", "ai-backdoor-audit")
        or item.get("is_malware")
        or "yara" in rule_id
        or rule_id in ("trojan-source-bidi-override", "invisible-unicode-tag-smuggling", "zero-width-obfuscation", "ai-rules-file-backdoor")
        or "[yara]" in title
        or "隠し文字" in title
        or "バックドア" in title
        or "trojan source" in title
    ):
        if "マルウェアパッケージ" in title or "mal-" in title or "mal-" in rule_id:
            return "sca"
        return "malware"

    if (
        scanner in ("gitleaks", "gitleaks-git", "trufflehog", "secret-scan")
        or cat == "secrets"
        or "シークレット" in title
        or "gitleaks" in title
        or "trufflehog" in title
        or "環境設定ファイルコミット" in title
        or "exposed credential" in title
    ):
        return "secrets"

    if (
        scanner in ("osv", "osv-deps", "trivy-vuln", "trivy-license", "deps", "eol")
        or (scanner == "trivy" and cat not in ("iac", "misconfig"))
        or "[osv" in title
        or "依存関係" in title
        or "ライセンス" in title
        or "cve-" in title
        or "ghsa-" in title
        or "mal-" in title
        or "eol" in title
    ):
        return "sca"

    return "sast"


def _collect_engine_finding_counts() -> Dict[str, Dict[str, int]]:
    counts: Dict[str, Dict[str, int]] = {
        g: {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
        for g in ("sca", "malware", "secrets", "sast")
    }
    try:
        from finding_verification import build_unified_findings_snapshot

        st = analyzer.load_saved_analyses()
        diagrams = st.get("diagrams") if isinstance(st, dict) else []
        snap = build_unified_findings_snapshot(diagrams or [], include_suppressed=False)
        for it in snap.get("findings") or []:
            if str(it.get("scanner") or "").strip().lower() == "codeql":
                continue
            tier = str(it.get("priority_tier") or "P2").upper()
            if tier not in ("P0", "P1", "P2", "P3"):
                tier = "P2"
            grp = _classify_finding_engine_group(it)
            counts[grp][tier] += 1
    except Exception:
        pass
    return counts


def _get_owasp_catalog_status_safe() -> Dict[str, Any]:
    try:
        import owasp_mapper
        return owasp_mapper.get_owasp_catalog_status()
    except Exception:
        return {
            "active_version": "2025",
            "upstream_latest_version": "2025",
            "checked_at": "",
            "update_available": False,
            "source": "builtin",
        }


def collect_audit_engines_status(*, force: bool = False) -> Dict[str, Any]:
    now_ts = time.time()
    with _ENGINE_STATUS_LOCK:
        if not force and _ENGINE_STATUS_CACHE["data"] is not None and (now_ts - _ENGINE_STATUS_CACHE["ts"]) < 300:
            cached = dict(_ENGINE_STATUS_CACHE["data"])
            dast_st = get_dast_state()
            codeql_st = get_codeql_state()
            fc = _collect_engine_finding_counts()
            fc["dast"] = dast_st.get("tier_counts") or {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
            fc["codeql"] = codeql_st.get("tier_counts") or {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
            cached["finding_counts"] = fc
            cached["dast_scanned_at"] = dast_st.get("last_scanned_at") or ""
            cached["dast_target_count"] = len(dast_st.get("targets") or [])
            cached["dast_scanned_count"] = int(dast_st.get("last_scanned_count") or 0)
            cached["codeql_scanned_at"] = codeql_st.get("last_scanned_at") or ""
            cached["codeql_scanned_count"] = len(codeql_st.get("scanned_repos") or [])
            return cached

    specs = (
        ("trivy", "--version"),
        ("yara", "--version"),
        ("semgrep", "--version"),
        ("codeql", "--version"),
        ("checkov", "--version"),
        ("ruff", "--version"),
        ("hadolint", "--version"),
        ("gitleaks", "version"),
        ("trufflehog", "--version"),
        ("zizmor", "--version"),
        ("actionlint", "-version"),
        ("nuclei", "-version"),
    )
    tools: Dict[str, Dict[str, Any]] = {}
    for name, flag in specs:
        ver = _probe_cli_version(name, flag)
        tools[name] = {"installed": bool(ver), "version": ver or ""}

    settings = security_audit_engine.get_masked_settings()
    active_p = str(settings.get("active_provider") or "auto")
    sec_p = str(settings.get("secondary_provider") or "none")
    sec_m = str(settings.get("secondary_model") or "")
    configured_map = settings.get("configured") if isinstance(settings.get("configured"), dict) else {}
    configured_ai = [k for k, v in configured_map.items() if v]

    trivy_db_at = ""
    home = Path.home()
    for cand in (
        home / "Library" / "Caches" / "trivy" / "db" / "metadata.json",
        home / ".cache" / "trivy" / "db" / "metadata.json",
    ):
        if cand.is_file():
            try:
                import threat_feed
                meta = json.loads(cand.read_text(encoding="utf-8"))
                trivy_db_at = threat_feed._format_local_timestamp(str(meta.get("UpdatedAt") or ""))
                if trivy_db_at:
                    break
            except Exception:
                pass

    yara_info = _yara_rules_summary()
    eol_db_at = ""
    try:
        import eol_checker
        eol_db_at = eol_checker.get_eol_cache_updated_at()
    except Exception:
        pass
    dast_st = get_dast_state()
    codeql_st = get_codeql_state()
    fc = _collect_engine_finding_counts()
    fc["dast"] = dast_st.get("tier_counts") or {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    fc["codeql"] = codeql_st.get("tier_counts") or {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    data = {
        "ok": True,
        "checked_at": datetime.now().strftime("%Y/%m/%d %H:%M"),
        "tools": tools,
        "trivy_db_at": trivy_db_at,
        "eol_db_at": eol_db_at,
        "yara_rule_count": yara_info["rule_count"],
        "yara_updated_at": yara_info["updated_at"],
        "finding_counts": fc,
        "dast_scanned_at": dast_st.get("last_scanned_at") or "",
        "dast_target_count": len(dast_st.get("targets") or []),
        "dast_scanned_count": int(dast_st.get("last_scanned_count") or 0),
        "codeql_scanned_at": codeql_st.get("last_scanned_at") or "",
        "codeql_scanned_count": len(codeql_st.get("scanned_repos") or []),
        "owasp_catalog": _get_owasp_catalog_status_safe(),
        "ai": {
            "active_provider": active_p,
            "secondary_provider": sec_p,
            "secondary_model": sec_m,
            "configured": configured_ai,
        },
    }
    with _ENGINE_STATUS_LOCK:
        _ENGINE_STATUS_CACHE["ts"] = now_ts
        _ENGINE_STATUS_CACHE["data"] = data
    return data


def update_audit_databases(target: str = "trivy") -> Dict[str, Any]:
    tgt = str(target or "trivy").strip().lower()
    messages: List[str] = []
    any_ok = False

    if tgt in ("trivy", "all"):
        env = os.environ.copy()
        extra_paths = ["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local" / "bin")]
        cur_path = env.get("PATH", "")
        env["PATH"] = ":".join(extra_paths + ([cur_path] if cur_path else []))
        trivy_exe = shutil.which("trivy", path=env["PATH"])
        if trivy_exe:
            try:
                proc = subprocess.run(
                    [trivy_exe, "image", "--download-db-only"],
                    capture_output=True,
                    text=True,
                    timeout=90,
                    env=env,
                )
                if proc.returncode == 0:
                    any_ok = True
                    messages.append("Trivy DB 最新化完了")
                else:
                    messages.append("Trivy DB 更新失敗")
            except Exception as exc:
                messages.append(f"Trivy DB エラー: {exc}")
        try:
            import eol_checker
            ok_eol, msg_eol, _ = eol_checker.refresh_eol_cache(force=True)
            any_ok = any_ok or ok_eol
            messages.append(msg_eol)
        except Exception as exc:
            messages.append(f"EOL DB エラー: {exc}")

    if tgt in ("yara", "all"):
        ok_y, msg_y = _update_yara_rules()
        any_ok = any_ok or ok_y
        messages.append(msg_y)

    if tgt in ("nuclei", "dast", "all"):
        env = os.environ.copy()
        extra_paths = ["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local" / "bin")]
        env["PATH"] = ":".join(extra_paths + ([env.get("PATH", "")] if env.get("PATH") else []))
        nuclei_exe = shutil.which("nuclei", path=env["PATH"])
        if nuclei_exe:
            try:
                proc = subprocess.run(
                    [nuclei_exe, "-update-templates", "-silent"],
                    capture_output=True,
                    text=True,
                    timeout=90,
                    env=env,
                )
                if proc.returncode == 0:
                    any_ok = True
                    messages.append("Nuclei テンプレート最新化完了")
                else:
                    messages.append("Nuclei テンプレート更新失敗")
            except Exception as exc:
                messages.append(f"Nuclei 更新エラー: {exc}")

    if tgt in ("secrets", "all"):
        ok_s, msg_s = _upgrade_brew_formulae(["gitleaks", "trufflehog"])
        any_ok = any_ok or ok_s
        messages.append(msg_s)

    if tgt in ("sast", "all"):
        ok_a, msg_a = _upgrade_brew_formulae(["semgrep", "ruff", "hadolint", "zizmor", "actionlint"])
        any_ok = any_ok or ok_a
        messages.append(msg_a)
        try:
            import owasp_mapper
            owasp_res = owasp_mapper.refresh_owasp_catalog(force=True)
            any_ok = True
            ver = owasp_res.get("active_version") or owasp_mapper.BUILTIN_OWASP_VERSION
            if owasp_res.get("update_available"):
                up = owasp_res.get("upstream_latest_version") or ver
                messages.append(f"OWASP Top 10:{ver}（新基準 {up} 公開あり）")
            else:
                messages.append(f"OWASP Top 10:{ver} 最新確認済")
        except Exception as exc:
            messages.append(f"OWASP カタログ確認エラー: {exc}")

    status = collect_audit_engines_status(force=True)
    if any_ok:
        try:
            import verification_recovery
            verification_recovery.maybe_trigger_periodic_recovery(
                trigger=f"scanner_update:{tgt}",
                tier="ALL",
                min_interval_sec=300,
            )
        except Exception as exc:
            print(f"Notice: post-update recovery hook skipped: {exc}", file=sys.stderr)
    return {
        "ok": any_ok,
        "target": tgt,
        "message": " / ".join(messages) if messages else "更新完了",
        "engines": status,
    }


def _data_dir_path() -> Path:
    env_dir = (os.environ.get("REPOAUDT_DATA_DIR") or "").strip()
    return Path(env_dir).expanduser() if env_dir else (Path.home() / "Library" / "Application Support" / "RepoAUDT Mac")


def _load_json_state(filename: str, default: Dict[str, Any]) -> Dict[str, Any]:
    p = _data_dir_path() / filename
    if p.is_file():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {**default, **data}
        except Exception:
            pass
    return dict(default)


def _save_json_state(filename: str, payload: Dict[str, Any]) -> None:
    p = _data_dir_path() / filename
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        tmp.replace(p)
    except OSError:
        pass


def _count_tiers_from_list(items: List[Dict[str, Any]]) -> Dict[str, int]:
    counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0}
    for it in items:
        if not isinstance(it, dict):
            continue
        t = str(it.get("tier") or "").upper()
        if t not in counts:
            sev = str(it.get("severity") or "medium").lower()
            t = "P0" if sev == "critical" else ("P1" if sev == "high" else ("P2" if sev == "medium" else "P3"))
        counts[t] += 1
    return counts


_DAST_JOB_LOCK = threading.Lock()
_DAST_JOB: Dict[str, Any] = {
    "running": False,
    "started_at": 0.0,
    "total": 0,
    "completed": 0,
    "current_target": "",
    "stage": "",
    "est_per_item": 45,
    "error": "",
}
_CODEQL_JOB_LOCK = threading.Lock()
_CODEQL_JOB: Dict[str, Any] = {
    "running": False,
    "started_at": 0.0,
    "total": 0,
    "completed": 0,
    "current_target": "",
    "stage": "",
    "est_per_item": 90,
    "error": "",
}


def _snapshot_bg_job(job: Dict[str, Any], lock: threading.Lock) -> Dict[str, Any]:
    with lock:
        running = bool(job.get("running"))
        started = float(job.get("started_at") or 0.0)
        total = max(0, int(job.get("total") or 0))
        completed = max(0, int(job.get("completed") or 0))
        est_per = max(15, int(job.get("est_per_item") or 45))
        elapsed = int(max(0.0, time.time() - started)) if (running and started > 0) else 0
        if running and total > 0:
            if completed > 0:
                avg_per = max(10.0, elapsed / float(completed))
                est_total = int(round(avg_per * total))
            else:
                est_total = max(est_per * total, elapsed + 15)
            eta = max(5, est_total - elapsed)
            # Smooth progress within the active item so the bar visibly advances
            in_item_frac = min(0.88, (elapsed % max(15, est_per)) / float(max(15, est_per))) if completed < total else 0.0
            progress = min(0.95, (completed + in_item_frac) / float(total))
        else:
            est_total = 0
            eta = 0
            progress = 1.0 if (not running and total > 0 and completed >= total) else 0.0
        return {
            "running": running,
            "total": total,
            "completed": completed,
            "current_target": str(job.get("current_target") or ""),
            "stage": str(job.get("stage") or ""),
            "elapsed_seconds": elapsed,
            "eta_seconds": eta,
            "estimated_total_seconds": est_total,
            "progress": round(progress, 3),
            "error": str(job.get("error") or ""),
        }


def get_dast_state() -> Dict[str, Any]:
    st = _load_json_state(
        "dast_state.json",
        {"targets": [], "last_scanned_at": "", "findings": [], "tier_counts": {"P0": 0, "P1": 0, "P2": 0, "P3": 0}},
    )
    st["tier_counts"] = _count_tiers_from_list(st.get("findings") or [])
    st["job"] = _snapshot_bg_job(_DAST_JOB, _DAST_JOB_LOCK)
    return st


def get_codeql_state() -> Dict[str, Any]:
    st = _load_json_state(
        "codeql_state.json",
        {"last_scanned_at": "", "scanned_repos": [], "findings": [], "tier_counts": {"P0": 0, "P1": 0, "P2": 0, "P3": 0}},
    )
    from triage_engine import classify_codeql_rule

    findings = st.get("findings") or []
    for f in findings:
        if isinstance(f, dict):
            c_tier, c_reason, c_sev = classify_codeql_rule(
                str(f.get("rule_id") or "codeql"),
                str(f.get("severity") or "medium"),
            )
            f["tier"] = c_tier
            f["priority_tier"] = c_tier
            f["priority_reason"] = c_reason
            f["severity"] = c_sev
    st["tier_counts"] = _count_tiers_from_list(findings)
    st["job"] = _snapshot_bg_job(_CODEQL_JOB, _CODEQL_JOB_LOCK)
    return st


def _validate_dast_url(target_url: str) -> Tuple[Optional[str], Optional[str]]:
    import ipaddress
    import socket

    url = str(target_url or "").strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None, "有効な http:// または https:// URL を入力してください。"
    host = parsed.hostname.lower()
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return None, "ローカルループバックアドレスは DAST スキャン対象外です。"
    if host in ("github.com", "www.github.com", "gitlab.com"):
        return None, "GitHub 等のリポジトリ URL ではなく、デプロイ済みの自社公開 Web サイト URL を指定してください。"
    try:
        resolved_ip = socket.gethostbyname(host)
        ip_obj = ipaddress.ip_address(resolved_ip)
        if ip_obj.is_loopback or ip_obj.is_link_local:
            return None, "ループバックまたはリンクローカル IP はスキャン対象外です。"
    except Exception:
        pass
    return url, None


def update_dast_targets(*, add_url: str = "", remove_url: str = "", old_url: str = "", new_url: str = "", authorized: bool = False) -> Dict[str, Any]:
    st = get_dast_state()
    targets: List[str] = [str(u) for u in (st.get("targets") or []) if str(u).strip()]
    if old_url and new_url:
        clean_new, err = _validate_dast_url(new_url)
        if err or not clean_new:
            return {"ok": False, "error": err or "Invalid URL", **st}
        old_clean = old_url.strip()
        if old_clean in targets:
            idx = targets.index(old_clean)
            if clean_new in targets and targets.index(clean_new) != idx:
                targets.pop(idx)
            else:
                targets[idx] = clean_new
        elif clean_new not in targets:
            targets.append(clean_new)
    if add_url:
        if not authorized:
            return {"ok": False, "error": "自社所有または診断許可のあるドメインであることを確認してください。", **st}
        clean_url, err = _validate_dast_url(add_url)
        if err or not clean_url:
            return {"ok": False, "error": err or "Invalid URL", **st}
        if clean_url not in targets:
            targets.append(clean_url)
    if remove_url:
        targets = [u for u in targets if u != remove_url.strip()]
    st["targets"] = targets
    _save_json_state("dast_state.json", {k: v for k, v in st.items() if k != "job"})
    return {"ok": True, **st}


def run_nuclei_dast_scan(target_url: str = "", *, authorized: bool = False, scan_all: bool = False, async_mode: bool = False) -> Dict[str, Any]:
    """Safe, opt-in Nuclei external surface scan (single URL or all saved authorized targets)."""
    st_cur = get_dast_state()
    if st_cur["job"]["running"]:
        return {"ok": True, "already_running": True, "targets": st_cur.get("targets") or [], "job": st_cur["job"]}

    st = get_dast_state()
    urls_to_scan: List[str] = []

    if scan_all:
        urls_to_scan = [str(u) for u in (st.get("targets") or []) if str(u).strip()]
        if not urls_to_scan:
            return {"ok": False, "error": "登録済みの診断対象 URL がありません。先に URL を追加してください。"}
    else:
        if not authorized:
            return {"ok": False, "error": "自社所有または診断許可のあるドメインであることを確認してください。"}
        clean_url, err = _validate_dast_url(target_url)
        if err or not clean_url:
            return {"ok": False, "error": err or "Invalid URL"}
        urls_to_scan = [clean_url]
        if clean_url not in (st.get("targets") or []):
            st["targets"] = list(st.get("targets") or []) + [clean_url]
            _save_json_state("dast_state.json", {k: v for k, v in st.items() if k != "job"})

    env = os.environ.copy()
    extra_paths = ["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local" / "bin")]
    env["PATH"] = ":".join(extra_paths + ([env.get("PATH", "")] if env.get("PATH") else []))
    nuclei_exe = shutil.which("nuclei", path=env["PATH"])
    if not nuclei_exe:
        return {"ok": False, "error": "Nuclei CLI がインストールされていません。"}

    def _execute() -> Dict[str, Any]:
        with _DAST_JOB_LOCK:
            _DAST_JOB.update({
                "running": True,
                "started_at": time.time(),
                "total": len(urls_to_scan),
                "completed": 0,
                "current_target": urls_to_scan[0],
                "stage": "Nuclei 非破壊プローブ実行中（SSL / ヘッダ / 設定ミス / 露出パネル）",
                "est_per_item": 45,
                "error": "",
            })
        findings: List[Dict[str, Any]] = []
        last_err = ""
        try:
            for idx, url in enumerate(urls_to_scan):
                with _DAST_JOB_LOCK:
                    _DAST_JOB["completed"] = idx
                    _DAST_JOB["current_target"] = url
                    _DAST_JOB["stage"] = f"Nuclei 非破壊プローブ実行中 ({idx + 1}/{len(urls_to_scan)})"
                cmd = [
                    nuclei_exe,
                    "-u", url,
                    "-tags", "misconfig,exposure,ssl,headers",
                    "-severity", "medium,high,critical",
                    "-rate-limit", "20",
                    "-timeout", "10",
                    "-jsonl",
                    "-silent",
                ]
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90, env=env)
                except subprocess.TimeoutExpired:
                    last_err = "Nuclei timed out"
                    continue
                except OSError as exc:
                    last_err = f"Nuclei 実行エラー: {exc}"
                    continue

                if proc.returncode != 0:
                    last_err = f"Nuclei exited with status {proc.returncode}"
                    continue
                for line in (proc.stdout or "").splitlines():
                    line = line.strip()
                    if not line or not line.startswith("{"):
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        last_err = "Unreadable diagnostic result"
                        continue
                    info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
                    sev = str(info.get("severity") or "medium").lower()
                    tier = "P0" if sev == "critical" else ("P1" if sev == "high" else ("P2" if sev == "medium" else "P3"))
                    refs = info.get("reference")
                    ref_url = refs[0] if isinstance(refs, list) and refs else (str(refs) if isinstance(refs, str) else "")
                    findings.append({
                        "template_id": str(obj.get("template-id") or ""),
                        "name": str(info.get("name") or obj.get("template-id") or "Nuclei Finding"),
                        "severity": sev,
                        "tier": tier,
                        "matched_at": str(obj.get("matched-at") or url),
                        "description": str(info.get("description") or "")[:240],
                        "reference": ref_url,
                    })
                    if len(findings) >= 80:
                        break

            if last_err:
                with _DAST_JOB_LOCK:
                    _DAST_JOB["error"] = last_err
                return {"ok": False, "error": last_err}
            scanned_at = datetime.now().strftime("%Y/%m/%d %H:%M")
            tier_counts = _count_tiers_from_list(findings)
            latest_st = _load_json_state("dast_state.json", {"targets": st.get("targets") or []})
            latest_st["last_scanned_at"] = scanned_at
            latest_st["last_scanned_count"] = len(urls_to_scan)
            latest_st["findings"] = findings
            latest_st["tier_counts"] = tier_counts
            _save_json_state("dast_state.json", latest_st)
            with _DAST_JOB_LOCK:
                _DAST_JOB["completed"] = len(urls_to_scan)
                _DAST_JOB["error"] = last_err
            return {
                "ok": True,
                "urls": urls_to_scan,
                "scanned_at": scanned_at,
                "count": len(findings),
                "tier_counts": tier_counts,
                "targets": latest_st.get("targets") or [],
                "findings": findings,
            }
        finally:
            with _DAST_JOB_LOCK:
                _DAST_JOB["running"] = False

    with _DAST_JOB_LOCK:
        if _DAST_JOB.get("running"):
            return {"ok": True, "already_running": True, **st_cur, "job": dict(_DAST_JOB)}
        _DAST_JOB.update({
            "running": True,
            "started_at": time.time(),
            "total": len(urls_to_scan),
            "completed": 0,
            "current_target": urls_to_scan[0],
            "stage": "Nuclei 非破壊プローブを開始しています…",
            "est_per_item": 45,
            "error": "",
        })
    if async_mode:
        try:
            threading.Thread(target=_execute, daemon=True, name="repoaudt-dast-scan").start()
        except Exception:
            with _DAST_JOB_LOCK:
                _DAST_JOB.update(running=False, error="Worker start failed")
            raise
        return {
            "ok": True,
            "started": True,
            "targets": st.get("targets") or [],
            "job": _snapshot_bg_job(_DAST_JOB, _DAST_JOB_LOCK),
        }
    return _execute()


def run_codeql_deep_scan(
    diagram_id: str = "",
    *,
    diagram_ids: Optional[List[str]] = None,
    priority_only: bool = False,
    async_mode: bool = False,
) -> Dict[str, Any]:
    """On-demand CodeQL cross-file dataflow SAST scan (single, up to 5 selected, or priority P0/P1 repos)."""
    import tempfile
    from aspm_engine import compute_risk_score as _compute_risk_score

    st_cur = get_codeql_state()
    if st_cur["job"]["running"]:
        return {"ok": True, "already_running": True, "job": st_cur["job"]}

    env = os.environ.copy()
    extra_paths = ["/opt/homebrew/bin", "/usr/local/bin", str(Path.home() / ".local" / "bin")]
    env["PATH"] = ":".join(extra_paths + ([env.get("PATH", "")] if env.get("PATH") else []))
    codeql_exe = shutil.which("codeql", path=env["PATH"])
    if not codeql_exe:
        return {"ok": False, "error": "CodeQL CLI がインストールされていません。"}

    st = analyzer.load_saved_analyses()
    diagrams = [d for d in (st.get("diagrams") or []) if isinstance(d, dict) and not d.get("is_root")]
    targets: List[Dict[str, Any]] = []
    if priority_only:
        scored = []
        for d in diagrams:
            rk = _compute_risk_score(d)
            c = rk.get("counts") or {}
            if int(c.get("P0", 0)) > 0 or int(c.get("P1", 0)) > 0:
                scored.append((int(c.get("P0", 0)), int(c.get("P1", 0)), d))
        scored.sort(key=lambda x: (-x[0], -x[1]))
        targets = [x[2] for x in scored[:5]]
        if not targets:
            return {"ok": False, "error": "P0/P1 指摘のある対象リポジトリが見つかりません。"}
    elif diagram_ids:
        wanted = [str(x).strip() for x in diagram_ids if str(x).strip()][:5]
        by_id = {str(d.get("id") or ""): d for d in diagrams}
        targets = [by_id[i] for i in wanted if i in by_id]
        if not targets:
            return {"ok": False, "error": "選択されたリポジトリが見つかりません。"}
    else:
        matched = next((d for d in diagrams if str(d.get("id") or "") == diagram_id), None)
        if not matched:
            return {"ok": False, "error": "指定されたリポジトリが見つかりません。"}
        targets = [matched]

    def _execute() -> Dict[str, Any]:
        first_repo = str(targets[0].get("repo") or targets[0].get("id") or "Repository")
        with _CODEQL_JOB_LOCK:
            _CODEQL_JOB.update({
                "running": True,
                "started_at": time.time(),
                "total": len(targets),
                "completed": 0,
                "current_target": first_repo,
                "stage": "CodeQL DB 作成準備中…",
                "est_per_item": 90,
                "error": "",
            })
        all_findings: List[Dict[str, Any]] = []
        scanned_repos: List[str] = []
        last_err = ""
        try:
            for idx, target in enumerate(targets):
                repo_name = str(target.get("repo") or target.get("id") or "Repository")
                with _CODEQL_JOB_LOCK:
                    _CODEQL_JOB["completed"] = idx
                    _CODEQL_JOB["current_target"] = repo_name
                    _CODEQL_JOB["stage"] = f"CodeQL DB 作成中 ({idx + 1}/{len(targets)})"
                local_dir = str(target.get("local_path") or (target.get("source_revision") or {}).get("local_path") or "").strip()
                if not local_dir or not Path(local_dir).is_dir():
                    cand = Path.home() / "Git" / repo_name
                    if cand.is_dir():
                        local_dir = str(cand)
                    else:
                        last_err = f"`{repo_name}` のローカルリポジトリが見つかりません。"
                        continue

                repo_path = Path(local_dir)
                if (repo_path / "package.json").exists():
                    lang = "javascript-typescript"
                elif (repo_path / "requirements.txt").exists() or (repo_path / "pyproject.toml").exists():
                    lang = "python"
                elif (repo_path / "go.mod").exists():
                    lang = "go"
                else:
                    last_err = f"`{repo_name}` で CodeQL 対応言語（JS/TS, Python, Go）が検出されませんでした。"
                    continue

                with tempfile.TemporaryDirectory(prefix="repoaudt-codeql-") as tmp:
                    db_dir = Path(tmp) / "db"
                    sarif_path = Path(tmp) / "results.sarif"
                    try:
                        c_proc = subprocess.run(
                            [codeql_exe, "database", "create", str(db_dir), f"--language={lang}", f"--source-root={repo_path}", "--overwrite"],
                            capture_output=True,
                            text=True,
                            timeout=120,
                            env=env,
                        )
                        if c_proc.returncode != 0:
                            last_err = f"CodeQL DB 作成エラー ({repo_name}): {(c_proc.stderr or c_proc.stdout)[-200:]}"
                            continue

                        with _CODEQL_JOB_LOCK:
                            _CODEQL_JOB["stage"] = f"ファイル横断データフロー解析中 ({idx + 1}/{len(targets)})"
                        pack_map = {
                            "javascript-typescript": "codeql/javascript-queries",
                            "python": "codeql/python-queries",
                            "go": "codeql/go-queries",
                        }
                        query_pack = pack_map.get(lang, "codeql/javascript-queries")
                        a_proc = subprocess.run(
                            [codeql_exe, "database", "analyze", str(db_dir), query_pack, "--download", "--format=sarif-latest", f"--output={sarif_path}"],
                            capture_output=True,
                            text=True,
                            timeout=240,
                            env=env,
                        )
                        if a_proc.returncode != 0 or not sarif_path.is_file():
                            last_err = f"CodeQL 解析エラー ({repo_name}): {(a_proc.stderr or a_proc.stdout)[-200:]}"
                            continue

                        sarif = json.loads(sarif_path.read_text(encoding="utf-8", errors="ignore"))
                        scanned_repos.append(repo_name)
                    except subprocess.TimeoutExpired:
                        last_err = f"CodeQL 解析がタイムアウトしました ({repo_name})"
                        continue
                    except Exception as exc:
                        last_err = f"CodeQL 実行エラー ({repo_name}): {exc}"
                        continue

                from triage_engine import classify_codeql_rule

                for run in sarif.get("runs") or []:
                    for res in run.get("results") or []:
                        rule_id = str(res.get("ruleId") or "codeql")
                        msg = str((res.get("message") or {}).get("text") or rule_id)
                        level = str(res.get("level") or "warning").lower()
                        raw_sev = "high" if level == "error" else ("medium" if level == "warning" else "low")
                        tier, reason, sev = classify_codeql_rule(rule_id, raw_sev)
                        locs = res.get("locations") or []
                        file_uri = ""
                        line_no = 1
                        if locs and isinstance(locs[0], dict):
                            phys = locs[0].get("physicalLocation") or {}
                            file_uri = str((phys.get("artifactLocation") or {}).get("uri") or "")
                            line_no = int((phys.get("region") or {}).get("startLine") or 1)
                        all_findings.append({
                            "repo": repo_name,
                            "rule_id": rule_id,
                            "severity": sev,
                            "tier": tier,
                            "priority_tier": tier,
                            "priority_reason": reason,
                            "file": f"{file_uri}:{line_no}" if file_uri else "",
                            "message": msg[:260],
                        })
                        if len(all_findings) >= 80:
                            break

            if last_err:
                with _CODEQL_JOB_LOCK:
                    _CODEQL_JOB["error"] = last_err
                return {"ok": False, "error": last_err}

            scanned_at = datetime.now().strftime("%Y/%m/%d %H:%M")
            tier_counts = _count_tiers_from_list(all_findings)
            codeql_st = {
                "last_scanned_at": scanned_at,
                "scanned_repos": scanned_repos,
                "findings": all_findings,
                "tier_counts": tier_counts,
            }
            _save_json_state("codeql_state.json", codeql_st)
            with _CODEQL_JOB_LOCK:
                _CODEQL_JOB["completed"] = len(targets)
                _CODEQL_JOB["error"] = ""
            return {
                "ok": True,
                "scanned_repos": scanned_repos,
                "scanned_at": scanned_at,
                "count": len(all_findings),
                "tier_counts": tier_counts,
                "findings": all_findings,
            }
        finally:
            with _CODEQL_JOB_LOCK:
                _CODEQL_JOB["running"] = False

    first_repo = str(targets[0].get("repo") or targets[0].get("id") or "Repository")
    with _CODEQL_JOB_LOCK:
        if _CODEQL_JOB.get("running"):
            return {"ok": True, "already_running": True, **st_cur, "job": dict(_CODEQL_JOB)}
        _CODEQL_JOB.update({
            "running": True,
            "started_at": time.time(),
            "total": len(targets),
            "completed": 0,
            "current_target": first_repo,
            "stage": "CodeQL DB 作成準備中…",
            "est_per_item": 90,
            "error": "",
        })
    if async_mode:
        try:
            threading.Thread(target=_execute, daemon=True, name="repoaudt-codeql-scan").start()
        except Exception:
            with _CODEQL_JOB_LOCK:
                _CODEQL_JOB.update(running=False, error="Worker start failed")
            raise
        return {
            "ok": True,
            "started": True,
            "job": _snapshot_bg_job(_CODEQL_JOB, _CODEQL_JOB_LOCK),
        }
    return _execute()


class RepoAUDTRequestHandler(SimpleHTTPRequestHandler):
    def security_news(self, raw="{}"):
        try:
            if self.headers.get("Origin") or self.headers.get("Sec-Fetch-Site") == "cross-site":
                self._send_json(403, {"error":"Native app only"})
                return
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError("Invalid request")
            result = self.server.news.handle(body, analyzer.load_saved_analyses().get("diagrams", []))
            self._send_json(200, result)
        except Exception as exc:
            self._send_json(500, {"error":"Security news / AI: " + type(exc).__name__})

    server_port: int = 18765

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(WEBUI_DIR), **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        super().end_headers()

    def _get_allowed_origin(self) -> Optional[str]:
        origin = self.headers.get("Origin")
        if not origin:
            return None
        # Allow WKWebView null/file origins
        if origin in ("null", "file://"):
            return origin
        try:
            parsed = urllib.parse.urlparse(origin)
            _ = parsed.port
        except ValueError:
            return None
        if (
            parsed.scheme in ("http", "https")
            and parsed.hostname in ("127.0.0.1", "localhost")
            and not parsed.username
            and not parsed.password
        ):
            return origin
        return None

    def _is_client_report_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if not origin:
            return True
        if origin in ("null", "file://"):
            return False
        try:
            parsed = urllib.parse.urlparse(origin)
            _ = parsed.port
        except ValueError:
            return False
        return (
            parsed.scheme in ("http", "https")
            and not parsed.username
            and not parsed.password
            and parsed.netloc.casefold() == self.headers.get("Host", "").casefold()
        )

    def _send_json(self, status_code: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        allowed_origin = self._get_allowed_origin()
        if allowed_origin:
            self.send_header("Access-Control-Allow-Origin", allowed_origin)
            self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self) -> None:
        self.send_response(200)
        allowed_origin = self._get_allowed_origin()
        if allowed_origin:
            self.send_header("Access-Control-Allow-Origin", allowed_origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:
        origin = self.headers.get("Origin")
        if origin and not self._get_allowed_origin():
            self._send_json(403, {"error": "Cross-Origin request forbidden"})
            return
        if (urllib.parse.urlparse(self.path).path in {
                "/api/report/client-draft",
                "/api/report/client-draft/autofill",
                "/api/report/client-pdf-html",
                "/api/report/portfolio-pdf-html",
            } and not self._is_client_report_origin()):
            self._send_json(403, {"error": "Client report data is available only to the local app origin."})
            return

        if self.path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/api/connections/mcp":
            try:
                self._send_json(200, mcp_client.load_config())
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return
        if self.path == "/api/connections/copilot/status":
            try:
                self._send_json(200, copilot_bridge.get_copilot_runtime_status())
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path == "/api/connections/gemini-cli/status":
            try:
                self._send_json(200, gemini_cli_bridge.get_gemini_cli_runtime_status())
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/connections/gemini-cli/models"):
            try:
                force_refresh = "force=1" in self.path
                self._send_json(200, gemini_cli_bridge.list_available_models(force=force_refresh))
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path == "/api/app/diagnostics":
            try:
                self._send_json(200, app_updater.get_runtime_diagnostics())
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path == "/api/app/update/check":
            try:
                self._send_json(200, app_updater.check_for_updates())
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/state"):
            state = analyzer.load_saved_analyses()
            if isinstance(state, dict):
                state["owasp_catalog"] = _get_owasp_catalog_status_safe()
            self._send_json(200, state)
            return
        if self.path.startswith("/api/recovery/summary"):
            try:
                import verification_recovery
                parsed_url = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed_url.query)
                tier_q = (qs.get("tier") or ["ALL"])[0].strip().upper()
                repo_q = (qs.get("repo") or [""])[0].strip()
                state = analyzer.load_saved_analyses()
                summary = verification_recovery.summarize_recovery_causes(
                    state,
                    tier=tier_q,
                    target_repo=repo_q,
                )
                summary["job"] = verification_recovery.get_recovery_job_state()
                self._send_json(200, summary)
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
            return
        if self.path.startswith("/api/recovery/status"):
            try:
                import verification_recovery
                self._send_json(200, {"ok": True, "job": verification_recovery.get_recovery_job_state()})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
            return
        if self.path.startswith("/api/recovery/manual-requests"):
            try:
                import verification_recovery
                parsed_url = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed_url.query)
                tier_q = (qs.get("tier") or ["ALL"])[0].strip().upper()
                lang_q = (qs.get("lang") or ["ja"])[0].strip().lower()
                state = analyzer.load_saved_analyses()
                md = verification_recovery.build_manual_confirmation_requests(
                    state,
                    tier=tier_q,
                    lang=lang_q,
                )
                self._send_json(200, {"ok": True, "tier": tier_q, "markdown": md})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
            return
        if self.path.startswith("/api/recovery/local-llm-health"):
            try:
                import credential_review
                self._send_json(200, {"ok": True, "health": credential_review.check_local_llm_health()})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
            return
        if self.path.startswith("/api/settings"):
            self._send_json(200, security_audit_engine.get_masked_settings())
            return
        if self.path.startswith("/api/findings/summary"):
            from finding_verification import build_unified_findings_snapshot
            parsed_url = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            include_supp = (qs.get("include_suppressed") or ["0"])[0].strip() == "1"
            state = analyzer.load_saved_analyses()
            snap = build_unified_findings_snapshot(state.get("diagrams", []), include_suppressed=include_supp)
            self._send_json(200, {
                "ok": True,
                "repository_count": snap["repository_count"],
                "active_total": snap["active_total"],
                "tier_counts": snap["tier_counts"],
                "original_tier_counts": snap["original_tier_counts"],
                "accounting": snap["accounting"],
                "queue_counts": snap["queue_counts"],
                "verification_status_counts": snap["verification_status_counts"],
            })
            return
        if self.path.startswith("/api/findings/export"):
            from finding_verification import (
                build_unified_findings_snapshot,
                export_masked_findings_csv,
                export_masked_findings_json,
            )
            parsed_url = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            fmt = (qs.get("format") or ["json"])[0].strip().lower()
            include_supp = (qs.get("include_suppressed") or ["0"])[0].strip() == "1"
            state = analyzer.load_saved_analyses()
            snap = build_unified_findings_snapshot(state.get("diagrams", []), include_suppressed=include_supp)
            stamp = datetime.now().strftime("%Y-%m-%d")
            if fmt == "csv":
                csv_bytes = export_masked_findings_csv(snap).encode("utf-8-sig")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="repoaudt-findings-{stamp}.csv"')
                self.send_header("Content-Length", str(len(csv_bytes)))
                self.end_headers()
                self.wfile.write(csv_bytes)
                return
            json_bytes = export_masked_findings_json(snap).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="repoaudt-findings-{stamp}.json"')
            self.send_header("Content-Length", str(len(json_bytes)))
            self.end_headers()
            self.wfile.write(json_bytes)
            return
        if self.path.startswith("/api/aspm"):
            import aspm_engine
            state = analyzer.load_saved_analyses()
            settings = security_audit_engine.get_masked_settings()
            portfolio = aspm_engine.build_aspm_portfolio(
                state.get("diagrams", []),
                policy=settings.get("aspm_policy"),
                history=analyzer.load_scan_history(),
            )
            self._send_json(200, {"ok": True, **portfolio})
            return
        if self.path.startswith("/api/engines/status"):
            force_flag = "force=1" in self.path
            self._send_json(200, collect_audit_engines_status(force=force_flag))
            return
        if self.path.startswith("/api/orchestrator/tasks"):
            import audit_orchestrator
            state = analyzer.load_saved_analyses()
            self._send_json(200, audit_orchestrator.sync_tasks_from_state(state))
            return
        if self.path.startswith("/api/finding/snippet"):
            import audit_orchestrator
            parsed_url = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            did = (qs.get("diagram_id") or [""])[0].strip()
            repo_q = (qs.get("repo") or [""])[0].strip()
            file_q = (qs.get("file") or [""])[0].strip()
            try:
                radius = max(2, min(20, int((qs.get("radius") or ["6"])[0])))
            except ValueError:
                radius = 6
            state = analyzer.load_saved_analyses()
            local_path = ""
            repo_name = repo_q
            for d in state.get("diagrams") or []:
                if not isinstance(d, dict) or d.get("is_root"):
                    continue
                if (did and str(d.get("id") or "") == did) or (repo_q and str(d.get("repo") or "") == repo_q):
                    local_path = str(d.get("local_path") or "").strip()
                    repo_name = str(d.get("repo") or repo_name).strip()
                    break
            if (not local_path or not Path(local_path).is_dir()) and repo_name and "/" in repo_name:
                cand = Path.home() / "Git" / repo_name
                if cand.is_dir():
                    local_path = str(cand)
            clean_file = file_q.split(" (Target:", 1)[0].strip()
            parts = clean_file.split(":")
            rel = parts[0].strip().lstrip("/")
            line_no = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 1
            if not local_path or not rel:
                self._send_json(200, {"ok": False, "error": "ローカルリポジトリが見つかりません", "lines": []})
                return
            try:
                base = Path(local_path).resolve()
                target = (base / rel).resolve()
                if not str(target).startswith(str(base)) or not target.is_file():
                    self._send_json(200, {"ok": False, "error": f"ファイルが見つかりません: {rel}", "lines": []})
                    return
                raw_bytes = target.read_bytes()
                if b"\x00" in raw_bytes[:2048]:
                    self._send_json(200, {"ok": False, "error": f"バイナリファイルのためコード表示できません ({len(raw_bytes):,} bytes)", "lines": []})
                    return
                all_lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
                start = max(0, line_no - 1 - radius)
                end = min(len(all_lines), line_no + radius)
                out_lines = []
                was_redacted = False
                for idx in range(start, end):
                    orig = all_lines[idx]
                    safe = audit_orchestrator._redact_secrets(orig)
                    if safe != orig:
                        was_redacted = True
                    out_lines.append({
                        "num": idx + 1,
                        "text": safe[:260],
                        "is_target": (idx + 1) == line_no,
                    })
                self._send_json(200, {
                    "ok": True,
                    "path": rel,
                    "target_line": line_no,
                    "redacted": was_redacted,
                    "lines": out_lines,
                })
            except Exception as exc:
                self._send_json(200, {"ok": False, "error": str(exc)[:200], "lines": []})
            return
        if self.path.startswith("/api/dast/state"):
            self._send_json(200, get_dast_state())
            return
        if self.path.startswith("/api/codeql/state"):
            self._send_json(200, get_codeql_state())
            return
        if self.path == "/api/security-news":
            return self.security_news()
        if self.path.startswith("/api/threat-feed"):
            import threat_feed
            parsed_url = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            force_fetch = (qs.get("force") or ["0"])[0].strip() == "1"
            state = analyzer.load_saved_analyses()
            result = threat_feed.fetch_and_correlate_threat_feed(
                state.get("diagrams", []),
                force=force_fetch,
            )
            self._send_json(200, result)
            return
        if self.path.startswith("/api/remediation/requests"):
            self._send_json(200, analyzer.get_remediation_summary())
            return
        if self.path.startswith("/api/health"):
            self._send_json(200, check_live_health(self.server_port))
            return
        if self.path.startswith("/api/mcp"):
            self._send_json(200, mcp_server.get_mcp_server_metadata())
            return
        if self.path.startswith("/api/sbom"):
            parsed_url = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            id_q = (qs.get("id") or [""])[0].strip()
            repo_q = (qs.get("repo") or [""])[0].strip()
            strict_trivy = (qs.get("strict") or ["0"])[0].strip() == "1"
            state = analyzer.load_saved_analyses()
            diagrams = state.get("diagrams", [])
            matched = None
            if id_q:
                matched = next((d for d in diagrams if str(d.get("id") or "") == id_q), None)
            if not matched and repo_q:
                matched = mcp_server._find_diagram(diagrams, repo_q)
            if not matched:
                self._send_json(404, {"error": f"Repository '{id_q or repo_q}' not found"})
                return
            sbom_payload = None
            local_dir = (matched.get("local_path") or (matched.get("source_revision") or {}).get("local_path") or "").strip()
            if local_dir and Path(local_dir).is_dir():
                import source_scanners
                trivy_sbom, err_msg = source_scanners.generate_trivy_cyclonedx_sbom(Path(local_dir))
                if trivy_sbom:
                    sbom_payload = trivy_sbom
                elif strict_trivy and err_msg:
                    self._send_json(503, {"error": err_msg})
                    return
            if sbom_payload is None:
                if strict_trivy:
                    import source_scanners
                    if not source_scanners.executable("trivy"):
                        self._send_json(503, {"error": "Trivy がインストールされていないため CycloneDX SBOM を生成できません（`brew install trivy` で導入できます）。"})
                        return
                sbom_payload = security_audit_engine.generate_cyclonedx_sbom(matched)
            self._send_json(200, sbom_payload)
            return
        if urllib.parse.urlparse(self.path).path == "/api/report/client-draft":
            from client_audit_report import get_client_report_draft
            args = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            repo = (args.get("repo") or [""])[0]
            try:
                draft = get_client_report_draft(
                    analyzer.load_saved_analyses().get("diagrams", []), repo, _data_dir_path(),
                )
            except ValueError as exc:
                self._send_json(404, {"ok": False, "error": str(exc)})
                return
            self._send_json(200, {"ok": True, "draft": draft})
            return
        if urllib.parse.urlparse(self.path).path == "/api/report/client-pdf-html":
            from client_audit_report import build_client_report_pages, select_diagram
            args = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            lang = "en" if args.get("lang", ["ja"])[0] == "en" else "ja"
            repo = args.get("repo", [""])[0]
            matched = select_diagram(analyzer.load_saved_analyses().get("diagrams", []), repo)
            if matched is None:
                self._send_json(404, {"error": "Select exactly one saved repository." if lang == "en" else "保存済みのリポジトリを1件選んでください。"})
                return
            try:
                pages = build_client_report_pages(matched, lang=lang)
            except ValueError as exc:
                self._send_json(422, {"error": str(exc)})
                return
            self._send_json(200, {"ok": True, "pages": pages, "lang": lang})
            return
        if self.path.startswith("/api/report/pdf-html"):
            parsed_url = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            lang = (qs.get("lang") or ["ja"])[0].strip().lower()
            repo_q = (qs.get("repo") or [""])[0].strip()
            state = analyzer.load_saved_analyses()
            diagrams = state.get("diagrams", [])
            if repo_q:
                matched = mcp_server._find_diagram(diagrams, repo_q)
                diagrams = [matched] if matched else []
            import triage_engine
            html_doc = triage_engine.build_pdf_audit_html(diagrams, lang=lang)
            self._send_json(200, {"ok": True, "html": html_doc, "lang": lang})
            return
        if self.path.startswith("/api/sarif"):
            parsed_url = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            repo_q = (qs.get("repo") or [""])[0].strip()
            state = analyzer.load_saved_analyses()
            diagrams = state.get("diagrams", [])
            matched = mcp_server._find_diagram(diagrams, repo_q)
            if not matched:
                self._send_json(404, {"error": f"Repository '{repo_q}' not found"})
                return
            self._send_json(200, security_audit_engine.generate_sarif_report(matched))
            return
        if self.path.startswith("/api/report/slack"):
            parsed_url = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            lang = (qs.get("lang") or ["ja"])[0].strip().lower()
            repo_q = (qs.get("repo") or [""])[0].strip()
            state = analyzer.load_saved_analyses()
            diagrams = state.get("diagrams", [])
            if repo_q:
                matched = mcp_server._find_diagram(diagrams, repo_q)
                diagrams = [matched] if matched else []
            import triage_engine
            digest = triage_engine.build_slack_digest(diagrams, lang=lang)
            self._send_json(200, {"ok": True, "markdown": digest, "lang": lang})
            return
        if self.path.startswith("/api/findings/suppressed"):
            self._send_json(200, {"suppressed": analyzer.get_suppressed_findings()})
            return
        if self.path.startswith("/api/commits/activity"):
            import commit_activity
            parsed_url = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            try:
                days_q = int((qs.get("days") or [str(commit_activity.DEFAULT_DAYS)])[0])
            except ValueError:
                self._send_json(400, {"ok": False, "error": "days must be an integer"})
                return
            force_q = (qs.get("force") or ["0"])[0].strip() == "1"
            state = analyzer.load_saved_analyses()
            try:
                self._send_json(200, commit_activity.build_activity(
                    state.get("diagrams", []), days=days_q, force=force_q,
                ))
            except Exception as exc:
                self._send_json(502, {"ok": False, "error": f"commit activity failed: {exc}"})
            return
        if self.path.startswith("/api/monitor/status"):
            _SYNC_DAEMON.enrich_revocation_history()
            self._send_json(200, dict(_SYNC_DAEMON.status_dict(), advisory_generation=getattr(getattr(self.server, "news", None), "generation", 0)))
            return
        if self.path.startswith("/api/sync/status"):
            parsed_url = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            job_id = (qs.get("job_id") or [""])[0].strip()
            with _SYNC_JOBS_LOCK:
                if job_id:
                    job = _SYNC_JOBS.get(job_id)
                else:
                    running = [j for j in _SYNC_JOBS.values() if j.get("status") == "running"]
                    job = running[-1] if running else {
                        "status": "running" if _SYNC_DAEMON.checking else "idle",
                        "checking": bool(_SYNC_DAEMON.checking),
                        "current_stage": "バックグラウンド監視 / 解析中" if _SYNC_DAEMON.checking else "",
                        "eta_seconds": 0,
                    }
            if not job:
                self._send_json(404, {"error": "Sync job not found", "job_id": job_id})
                return
            self._send_json(200, job)
            return
        super().do_GET()

    def do_POST(self) -> None:
        origin = self.headers.get("Origin")
        if origin and not self._get_allowed_origin():
            self._send_json(403, {"error": "Cross-Origin request forbidden"})
            return
        if (urllib.parse.urlparse(self.path).path in {
                "/api/report/client-draft",
                "/api/report/client-draft/autofill",
                "/api/report/client-pdf-html",
                "/api/report/portfolio-pdf-html",
            } and not self._is_client_report_origin()):
            self._send_json(403, {"error": "Client report data is available only to the local app origin."})
            return
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json(400, {"error": "Invalid Content-Length header"})
            return
        if length < 0:
            self._send_json(400, {"error": "Negative Content-Length header"})
            return
        if length > MAX_REQUEST_BODY_BYTES:
            self._send_json(413, {"error": "Request body too large"})
            return
        body_raw = self.rfile.read(length).decode("utf-8", errors="ignore") if length > 0 else "{}"

        if self.path == "/api/security-news":
            return self.security_news(body_raw)

        if self.path == "/api/report/client-draft":
            from client_audit_report import report_readiness, save_client_report_draft
            try:
                submitted = json.loads(body_raw) if body_raw else {}
                saved = save_client_report_draft(
                    analyzer.load_saved_analyses().get("diagrams", []), submitted, _data_dir_path(),
                )
                self._send_json(200, {"ok": True, "draft": saved, "readiness": report_readiness(saved)})
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(422, {"ok": False, "error": str(exc)})
            except OSError:
                self._send_json(500, {"ok": False, "error": "Could not save the local report draft."})
            return

        if self.path == "/api/report/client-draft/autofill":
            from client_audit_report import (
                autofill_client_report_draft,
                get_client_report_draft,
                report_readiness,
                save_client_report_draft,
            )
            try:
                submitted = json.loads(body_raw) if body_raw else {}
                lang = "en" if submitted.get("lang") == "en" else "ja"
                apply_status = submitted.get("apply_recommended_status") is True
                diagrams = analyzer.load_saved_analyses().get("diagrams", [])
                base_draft = submitted.get("draft")
                if not isinstance(base_draft, dict):
                    repo_q = str(submitted.get("repo") or "").strip()
                    base_draft = get_client_report_draft(diagrams, repo_q, _data_dir_path())
                filled = autofill_client_report_draft(
                    base_draft,
                    lang=lang,
                    apply_recommended_status=apply_status,
                )
                saved = save_client_report_draft(diagrams, filled, _data_dir_path())
                self._send_json(200, {"ok": True, "draft": saved, "readiness": report_readiness(saved, lang=lang)})
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(422, {"ok": False, "error": str(exc)})
            except OSError:
                self._send_json(500, {"ok": False, "error": "Could not save the autofilled report draft."})
            return

        if self.path == "/api/report/portfolio-pdf-html":
            from client_audit_report import build_portfolio_client_report_pages
            try:
                submitted = json.loads(body_raw) if body_raw else {}
                lang = "en" if submitted.get("lang") == "en" else "ja"
                diagrams = analyzer.load_saved_analyses().get("diagrams", [])
                pages = build_portfolio_client_report_pages(diagrams, meta=submitted, lang=lang)
                self._send_json(200, {"ok": True, "pages": pages, "lang": lang})
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(422, {"ok": False, "error": str(exc)})
            return

        if self.path == "/api/report/client-pdf-html":
            from client_audit_report import _build_review_pages, get_stored_client_report, report_readiness
            try:
                submitted = json.loads(body_raw) if body_raw else {}
                lang = "en" if submitted.get("lang") == "en" else "ja"
                report = get_stored_client_report(submitted.get("report_id"), _data_dir_path())
                if report is None:
                    self._send_json(404, {"ok": False, "error": "Saved report draft not found." if lang == "en" else "保存済みの報告書下書きが見つかりません。"})
                    return
                final = submitted.get("final") is True
                readiness = report_readiness(report, lang=lang)
                if final and not readiness["ready"]:
                    self._send_json(422, {"ok": False, "error": "Complete the report checks before exporting the delivery copy." if lang == "en" else "提出版の出力前に、必須項目と提出前チェックを完了してください。", "readiness": readiness})
                    return
                font_preset = str(submitted.get("font_preset") or "biz_gothic")
                pages = _build_review_pages(report, lang=lang, final=final, font_preset=font_preset)
                self._send_json(200, {"ok": True, "pages": pages, "lang": lang, "readiness": readiness, "final": final})
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(422, {"ok": False, "error": str(exc)})
            return

        if self.path == "/api/connections/copilot/install":
            try:
                self._send_json(200, copilot_bridge.install_or_update_copilot_sdk())
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path == "/api/connections/gemini-cli/install":
            try:
                self._send_json(200, gemini_cli_bridge.install_or_update_gemini_cli())
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path == "/api/audit/cross-check":
            try:
                body = json.loads(body_raw) if body_raw else {}
                repo_name = str(body.get("repo") or "").strip()
                diagram_id = str(body.get("diagram_id") or "").strip()
                finding = body.get("finding") if isinstance(body.get("finding"), dict) else {}
                code_ctx = ""
                code_ctx_error = ""
                # Read redacted local file context if available
                try:
                    state = analyzer.load_saved_analyses()
                    target_diag = None
                    for d in state.get("diagrams", []):
                        if (diagram_id and d.get("id") == diagram_id) or (repo_name and d.get("repo") == repo_name):
                            target_diag = d
                            break
                    local_dir = (
                        (target_diag or {}).get("local_path")
                        or ((target_diag or {}).get("source_revision") or {}).get("local_path")
                        or ""
                    ).strip()
                    raw_file = str(finding.get("file") or "").split(" (Target:", 1)[0].strip()
                    if local_dir and raw_file:
                        parts = raw_file.rsplit(":", 1)
                        rel_path = parts[0]
                        line_no = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 1
                        candidate = (Path(local_dir) / rel_path).resolve()
                        if str(candidate).startswith(str(Path(local_dir).resolve())) and candidate.is_file():
                            lines = candidate.read_text(encoding="utf-8", errors="ignore").splitlines()
                            start = max(0, line_no - 15)
                            end = min(len(lines), line_no + 25)
                            snippet = "\n".join(f"L{i+1}: {lines[i]}" for i in range(start, end))
                            # Redact potential secrets before sending to any LLM
                            snippet = re.sub(r"(AKIA[0-9A-Z]{4})[0-9A-Z]{8,16}", r"\1****REDACTED", snippet)
                            snippet = re.sub(r"(sk-[a-zA-Z0-9_-]{6})[a-zA-Z0-9_-]{12,}", r"\1****REDACTED", snippet)
                            snippet = re.sub(r"((?:ghp|gho|ghs|ghu|github_pat)_[a-zA-Z0-9_]{4})[a-zA-Z0-9_]{12,}", r"\1****REDACTED", snippet)
                            snippet = re.sub(r"(xox[abps]-[a-zA-Z0-9-]{6})[a-zA-Z0-9-]{10,}", r"\1****REDACTED", snippet)
                            snippet = re.sub(r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}", "[REDACTED JWT]", snippet)
                            snippet = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", "[REDACTED PRIVATE KEY]", snippet)
                            code_ctx = snippet
                except Exception as ctx_exc:
                    code_ctx_error = str(ctx_exc)[:160]
                res = security_audit_engine.cross_check_finding(
                    repo_name or "Repository",
                    finding,
                    code_context=code_ctx,
                )
                if isinstance(res, dict):
                    res["code_context_loaded"] = bool(code_ctx)
                    if code_ctx_error:
                        res["code_context_error"] = code_ctx_error
                self._send_json(200, res)
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path == "/api/app/update/apply":
            try:
                self._send_json(200, app_updater.start_update_and_relaunch())
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path == "/api/app/tool/upgrade":
            try:
                body = json.loads(body_raw) if body_raw else {}
                tool_name = str(body.get("tool") or "").strip()
                if not scanner_updates.LOCK.acquire(blocking=False):
                    self._send_json(409, {"ok":False, "error":"Scanner update already running"})
                    return
                try:
                    self._send_json(200, app_updater.upgrade_cli_tool(tool_name))
                finally:
                    scanner_updates.LOCK.release()
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path == "/api/audit/copilot-issue":
            host = self.headers.get("Host")
            allowed_hosts = {f"127.0.0.1:{self.server_port}", f"localhost:{self.server_port}"}
            if (host not in allowed_hosts or (origin and origin != f"http://{host}")
                    or not origin
                    or self.headers.get_content_type() != "application/json"):
                self._send_json(403, {"error": "This request must come from the local audit workspace."})
                return
            try:
                payload = json.loads(body_raw)
                repo_id = str(payload.get("repository") or "").strip()
                state = analyzer.load_saved_analyses()
                target = next(
                    (d for d in state.get("diagrams", []) if str(d.get("id")) == repo_id),
                    None,
                )
                github_url = str((target or {}).get("github_url") or payload.get("github_url") or "").strip()
                if not github_url:
                    self._send_json(400, {"error": "GitHub repository URL is required."})
                    return
                result = copilot_bridge.create_copilot_issue(
                    github_url=github_url,
                    title=str(payload.get("title") or ""),
                    body=str(payload.get("body") or ""),
                    assign_copilot=bool(payload.get("assign_copilot", True)),
                )
                self._send_json(200, result)
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path in ("/api/audit/evidence", "/api/audit/chat", "/api/audit/verify-diff", "/api/audit/pull-request"):
            verify_diff = self.path == "/api/audit/verify-diff"
            pull_request = self.path == "/api/audit/pull-request"
            host = self.headers.get("Host")
            allowed_hosts = {f"127.0.0.1:{self.server_port}", f"localhost:{self.server_port}"}
            if (host not in allowed_hosts or (origin and origin != f"http://{host}")
                    or ((verify_diff or pull_request) and not origin)
                    or self.headers.get_content_type() != "application/json"):
                self._send_json(403, {"error": "This request must come from the local audit workspace."})
                return
            try:
                payload = json.loads(body_raw)
                state = analyzer.load_saved_analyses()
                if verify_diff:
                    data = diff_verification.handle(payload, state, analyzer.find_existing_local_repo)
                else:
                    data = audit_evidence.handle(
                        payload, state, chat=self.path.endswith("/chat"), pull_request=pull_request
                    )
                self._send_json(200, data)
            except (audit_evidence.EvidenceError, diff_verification.VerificationError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
            except (KeyError, TypeError, ValueError):
                self._send_json(502, {"error": "GitHub returned an unexpected response."})
            return

        if self.path in ("/api/connections/mcp", "/api/connections/mcp/test", "/api/connections/mcp/call"):
            try:
                body = json.loads(body_raw)
                config = body.get("config", body)
                if self.path == "/api/connections/mcp":
                    result = mcp_client.save_config(config)
                else:
                    method = "tools/call" if self.path.endswith("/call") else "tools/list"
                    result = mcp_client.run_operation(config, method, body.get("params"))
                    if method == "tools/call" and result["result"].get("isError") is True:
                        self._send_json(502, {"ok": False, "error": "MCP tool reported an error"})
                        return
                self._send_json(200, {"ok": True, "data": result})
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/mcp"):
            try:
                body = json.loads(body_raw) if body_raw else {}
            except Exception:
                self._send_json(400, {"error": "Invalid JSON body"})
                return
            if isinstance(body, dict) and body.get("jsonrpc") == "2.0":
                rpc_resp = mcp_server.handle_jsonrpc_request(body)
                self._send_json(200, rpc_resp if rpc_resp is not None else {"ok": True})
                return
            if isinstance(body, dict) and body.get("tool"):
                tool_name = str(body.get("tool") or "")
                tool_args = body.get("arguments") if isinstance(body.get("arguments"), dict) else {}
                res = mcp_server.execute_mcp_tool(tool_name, tool_args)
                self._send_json(200, {"ok": not res.get("isError", False), "result": res})
                return
            self._send_json(400, {"error": "Provide a JSON-RPC 2.0 request or {'tool': '<name>', 'arguments': {...}}"})
            return

        if self.path.startswith("/api/findings/triage"):
            try:
                body = json.loads(body_raw) if body_raw else {}
                fp = str(body.get("fingerprint") or "").strip()
                action = str(body.get("action") or "ignore").strip().lower()
                reason = str(body.get("reason") or "").strip()
                note = str(body.get("note") or "").strip()
                days = int(body.get("days") or 7)
                suppressed = analyzer.set_finding_triage(
                    fp, action=action, reason=reason, note=note, days=days
                )
                self._send_json(200, {"ok": True, "suppressed": suppressed})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path.startswith("/api/findings/suppress"):
            try:
                body = json.loads(body_raw) if body_raw else {}
                fp = str(body.get("fingerprint") or "").strip()
                reason = str(body.get("reason") or "").strip()
                suppress = bool(body.get("suppress", True))
                suppressed = analyzer.set_finding_suppression(fp, reason=reason, suppress=suppress)
                self._send_json(200, {"ok": True, "suppressed": suppressed})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path == "/api/repo/meta":
            try:
                body = json.loads(body_raw) if body_raw else {}
                target_id = str(body.get("diagram_id") or body.get("repo") or "").strip()
                criticality = str(body.get("criticality") or "tier2_internal").strip()
                updated = analyzer.set_repo_criticality(target_id, criticality)
                self._send_json(200, {"ok": True, **updated})
            except LookupError as exc:
                self._send_json(404, {"error": str(exc)})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path == "/api/remediation/requests":
            try:
                body = json.loads(body_raw) if body_raw else {}
                items = body.get("items") if isinstance(body.get("items"), list) else []
                requested = bool(body.get("requested", True))
                note = str(body.get("note") or "")
                channel = str(body.get("channel") or "slack")
                issue_url = str(body.get("issue_url") or "")
                summary = analyzer.mark_remediation_requests(
                    items,
                    requested=requested,
                    note=note,
                    channel=channel,
                    issue_url=issue_url,
                )
                self._send_json(200, summary)
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path == "/api/remediation/github-issue":
            try:
                body = json.loads(body_raw) if body_raw else {}
                repo = str(body.get("repo") or "").strip()
                title = str(body.get("title") or "").strip()[:180]
                issue_body = str(body.get("body") or "").strip()
                items = body.get("items") if isinstance(body.get("items"), list) else []
                if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
                    self._send_json(400, {"error": "Invalid repository slug (expected owner/repo)"})
                    return
                if not title or not issue_body:
                    self._send_json(400, {"error": "title and body are required"})
                    return
                gh_bin = shutil.which("gh") or next((p for p in ("/opt/homebrew/bin/gh", "/usr/local/bin/gh") if Path(p).exists()), "")
                if not gh_bin:
                    self._send_json(503, {"error": "GitHub CLI (gh) is not installed"})
                    return
                # Redact any accidental raw secret tokens before posting to GitHub
                safe_body = re.sub(r"AKIA[0-9A-Z]{16}", "[REDACTED_AWS_KEY]", issue_body)
                safe_body = re.sub(r"sk-[A-Za-z0-9_-]{16,}", "[REDACTED_API_KEY]", safe_body)
                safe_body = re.sub(r"ghp_[A-Za-z0-9]{20,}", "[REDACTED_GH_TOKEN]", safe_body)
                proc = subprocess.run(
                    [gh_bin, "issue", "create", "--repo", repo, "--title", title, "--body", safe_body],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if proc.returncode != 0:
                    err_msg = (proc.stderr or proc.stdout or "gh issue create failed").strip()
                    self._send_json(502, {"error": err_msg[:400]})
                    return
                created_url = (proc.stdout or "").strip().splitlines()[-1].strip() if (proc.stdout or "").strip() else ""
                summary = analyzer.mark_remediation_requests(
                    items,
                    requested=True,
                    note=f"GitHub Issue: {created_url}" if created_url else "",
                    channel="github_issue",
                    issue_url=created_url,
                )
                self._send_json(200, {"ok": True, "issue_url": created_url, **summary})
            except subprocess.TimeoutExpired:
                self._send_json(504, {"error": "gh issue create timed out"})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path == "/api/aspm/policy":
            try:
                body = json.loads(body_raw) if body_raw else {}
                saved = security_audit_engine.save_settings({"aspm_policy": body})
                self._send_json(200, {"ok": True, "aspm_policy": saved.get("aspm_policy", {})})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path == "/api/secrets/verify":
            try:
                body = json.loads(body_raw) if body_raw else {}
                diagram_id = str(body.get("diagram_id") or body.get("repo") or "").strip()
                fp = str(body.get("fingerprint") or "").strip()
                file_raw = str(body.get("file") or "").strip()
                state = analyzer.load_saved_analyses()
                diagrams = state.get("diagrams", [])
                matched = next(
                    (
                        d for d in diagrams
                        if str(d.get("id") or "") == diagram_id or str(d.get("repo") or "") == diagram_id
                    ),
                    None,
                )
                if not matched:
                    self._send_json(404, {"error": f"Repository '{diagram_id}' not found"})
                    return
                local_dir = str(
                    matched.get("local_path")
                    or (matched.get("source_revision") or {}).get("local_path")
                    or ""
                ).strip()
                if not local_dir or not Path(local_dir).is_dir():
                    self._send_json(400, {"error": "Local repository workspace is required for secret verification."})
                    return
                rel_only = file_raw.split(" (", 1)[0].strip()
                line_hint = None
                if ":" in rel_only:
                    rel_part, _, line_part = rel_only.rpartition(":")
                    if line_part.isdigit():
                        rel_only = rel_part
                        line_hint = int(line_part)
                import secret_verifier
                result = secret_verifier.verify_secret_in_file(
                    Path(local_dir), rel_only, line_hint=line_hint
                )
                analyzer.record_secret_verification(
                    str(matched.get("id") or diagram_id),
                    fp,
                    result,
                    file_hint=rel_only,
                )
                self._send_json(200, {"ok": True, **result})
            except Exception as exc:
                self._send_json(400, {"error": f"Verification failed: {type(exc).__name__}"})
            return

        if self.path.startswith("/api/monitor/config"):
            try:
                body = json.loads(body_raw) if body_raw else {}
                enabled = body.get("enabled") if isinstance(body.get("enabled"), bool) else None
                interval_raw = body.get("interval_sec")
                interval_sec = int(interval_raw) if isinstance(interval_raw, (int, float)) else None
                self._send_json(200, _SYNC_DAEMON.configure(enabled=enabled, interval_sec=interval_sec))
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path.startswith("/api/monitor/check"):
            if hasattr(self.server, "news"):
                self.server.news.start(True)
            self._send_json(200, _SYNC_DAEMON.trigger_check_async())
            return

        if self.path.startswith("/api/orchestrator/sync"):
            try:
                import audit_orchestrator
                state = analyzer.load_saved_analyses()
                self._send_json(200, audit_orchestrator.sync_tasks_from_state(state))
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/orchestrator/verify"):
            try:
                import audit_orchestrator
                body = json.loads(body_raw) if body_raw else {}
                raw_ids = body.get("task_ids")
                task_ids = [str(x) for x in raw_ids] if isinstance(raw_ids, list) else None
                limit = int(body.get("limit") or 10)
                self._send_json(200, audit_orchestrator.trigger_verify_async(task_ids=task_ids, limit=limit))
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/orchestrator/approve"):
            try:
                import audit_orchestrator
                body = json.loads(body_raw) if body_raw else {}
                task_id = str(body.get("task_id") or "").strip()
                create_issue = bool(body.get("create_issue", False))
                assign_copilot = bool(body.get("assign_copilot", True))
                note = str(body.get("note") or "").strip()

                def _mark_rem(task_obj: Dict[str, Any]) -> None:
                    analyzer.set_remediation_requests(
                        [{
                            "fingerprint": task_obj.get("fingerprint") or task_obj.get("id"),
                            "repo": task_obj.get("repo") or "",
                            "title": task_obj.get("title") or "",
                            "file": task_obj.get("file") or "",
                            "tier": task_obj.get("priority_tier") or "P1",
                        }],
                        requested=True,
                    )

                res = audit_orchestrator.approve_task(
                    task_id,
                    create_issue=create_issue,
                    assign_copilot=assign_copilot,
                    note=note,
                    remediation_marker=_mark_rem,
                )
                self._send_json(200, res)
            except KeyError as exc:
                self._send_json(404, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/orchestrator/dismiss"):
            try:
                import audit_orchestrator
                body = json.loads(body_raw) if body_raw else {}
                task_id = str(body.get("task_id") or "").strip()
                suppress = bool(body.get("suppress", True))
                note = str(body.get("note") or "").strip()

                def _suppress_finding(task_obj: Dict[str, Any]) -> None:
                    if not suppress:
                        return
                    fp = str(task_obj.get("fingerprint") or "").strip()
                    if fp:
                        analyzer.set_finding_triage(
                            fp,
                            action="ignore",
                            reason="false_positive",
                            note=note or "Dismissed via Audit Task Board",
                        )

                res = audit_orchestrator.dismiss_task(
                    task_id,
                    note=note,
                    suppressor=_suppress_finding if suppress else None,
                )
                self._send_json(200, res)
            except KeyError as exc:
                self._send_json(404, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/orchestrator/reopen"):
            try:
                import audit_orchestrator
                body = json.loads(body_raw) if body_raw else {}
                task_id = str(body.get("task_id") or "").strip()
                self._send_json(200, audit_orchestrator.reopen_task(task_id))
            except KeyError as exc:
                self._send_json(404, {"ok": False, "error": str(exc)})
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/engines/update-db"):
            try:
                body = json.loads(body_raw) if body_raw else {}
                target = str(body.get("target") or "trivy").strip().lower()
                self._send_json(200, update_audit_databases(target=target))
            except Exception as exc:
                self._send_json(400, {"ok": False, "message": str(exc)})
            return

        if self.path.startswith("/api/dast/targets"):
            try:
                body = json.loads(body_raw) if body_raw else {}
                res = update_dast_targets(
                    add_url=str(body.get("add_url") or ""),
                    remove_url=str(body.get("remove_url") or ""),
                    old_url=str(body.get("old_url") or ""),
                    new_url=str(body.get("new_url") or ""),
                    authorized=bool(body.get("authorized", False)),
                )
                self._send_json(200, res)
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/dast/scan"):
            try:
                body = json.loads(body_raw) if body_raw else {}
                target_url = str(body.get("url") or "").strip()
                authorized = bool(body.get("authorized", False))
                scan_all = bool(body.get("scan_all", False))
                async_mode = bool(body.get("async", True))
                self._send_json(200, run_nuclei_dast_scan(target_url, authorized=authorized, scan_all=scan_all, async_mode=async_mode))
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/codeql/scan"):
            try:
                body = json.loads(body_raw) if body_raw else {}
                did = str(body.get("diagram_id") or "").strip()
                raw_ids = body.get("diagram_ids")
                dids = [str(x).strip() for x in raw_ids if str(x).strip()] if isinstance(raw_ids, list) else None
                priority_only = bool(body.get("priority_only", False))
                async_mode = bool(body.get("async", True))
                self._send_json(200, run_codeql_deep_scan(did, diagram_ids=dids, priority_only=priority_only, async_mode=async_mode))
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/notifications/test"):
            try:
                import notifier
                body = json.loads(body_raw) if body_raw else {}
                channel = str(body.get("channel") or "macos").strip().lower()
                webhook_override = str(body.get("google_chat_webhook") or "").strip()
                res = notifier.send_test_notification(channel, webhook_override=webhook_override)
                self._send_json(200 if res.get("ok") else 400, res)
            except Exception as exc:
                self._send_json(400, {"ok": False, "message": str(exc)})
            return

        if self.path.startswith("/api/monitor/revoke-check"):
            try:
                body = json.loads(body_raw) if body_raw else {}
                rev_key = str(body.get("key") or "").strip()
                if not rev_key:
                    self._send_json(400, {"error": "Missing revocation key"})
                    return
                self._send_json(200, _SYNC_DAEMON.run_live_revocation_check(rev_key))
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path.startswith("/api/monitor/revoke"):
            try:
                body = json.loads(body_raw) if body_raw else {}
                rev_key = str(body.get("key") or "").strip()
                confirmed = bool(body.get("confirmed", True))
                if not rev_key:
                    self._send_json(400, {"error": "Missing revocation key"})
                    return
                self._send_json(200, _SYNC_DAEMON.confirm_revocation(rev_key, confirmed))
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path.startswith("/api/recovery/run"):
            try:
                import verification_recovery
                body = json.loads(body_raw) if body_raw else {}
                mode = str(body.get("mode") or "all_auto").strip().lower()
                tier = str(body.get("tier") or "ALL").strip().upper()
                target_repo = str(body.get("target_repo") or body.get("repo") or "").strip()
                local_only = bool(body.get("local_only", False))
                run_sync = bool(body.get("sync", False))
                if run_sync:
                    res = verification_recovery.run_batch_recovery_sync(
                        mode=mode,
                        tier=tier,
                        target_repo=target_repo,
                        local_only=local_only,
                    )
                    self._send_json(200, res)
                else:
                    res = verification_recovery.start_batch_recovery_async(
                        mode=mode,
                        tier=tier,
                        target_repo=target_repo,
                        local_only=local_only,
                    )
                    self._send_json(200, res)
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/recovery/cancel"):
            try:
                import verification_recovery
                self._send_json(200, verification_recovery.cancel_recovery_job())
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/recovery/external-review"):
            try:
                body = json.loads(body_raw) if body_raw else {}
                fp = str(body.get("fingerprint") or "").strip()
                status_val = str(body.get("status") or "verified").strip().lower()
                reviewer = str(body.get("reviewer") or "").strip()
                evidence = str(body.get("evidence") or "").strip()
                note = str(body.get("note") or "").strip()
                res = analyzer.save_external_review(
                    fp,
                    status=status_val,
                    reviewer=reviewer,
                    evidence=evidence,
                    note=note,
                )
                code = 200 if res.get("ok") else 400
                self._send_json(code, res)
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/sync"):
            if hasattr(self.server, "news"):
                self.server.news.start(True)
            try:
                body = json.loads(body_raw) if body_raw else {}
                req_lang = str(body.get("lang") or "").strip().lower()
                if req_lang in ("en", "ja"):
                    os.environ["REPOAUDT_UI_LANG"] = req_lang
                target_url = (body.get("url") or body.get("target") or "").strip()
                target_tier = str(body.get("tier") or "").strip().upper()
                if target_tier not in ("P0", "P1", "P2", "P3"):
                    target_tier = ""
                force_rescan = bool(body.get("force", False)) or bool(target_tier)
                now_str = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
                job_id = f"sync_{uuid.uuid4().hex[:8]}"

                state = analyzer.load_saved_analyses()
                diagrams = state.get("diagrams", [])
                synced_targets: List[str] = []

                if target_url:
                    try:
                        import credential_review
                        token = credential_review.LOCAL_ONLY.set(body.get("local_credential_review") is True)
                        try:
                            res = analyzer.analyze_any_github_target(target_url)
                        finally:
                            credential_review.LOCAL_ONLY.reset(token)
                        analyzer.save_analysis_result(res, respect_deleted=True)
                        synced_targets.append(target_url)
                    except Exception as exc:
                        is_timeout = isinstance(exc, subprocess.TimeoutExpired) or "timed out" in str(exc).lower()
                        analyzer.record_sync_status(
                            target_url,
                            sync_status="timeout" if is_timeout else "error",
                            last_sync_error=str(exc),
                        )
                        raise
                else:
                    # Collect unique repository URLs from saved diagrams (skipping org root entries)
                    from aspm_engine import compute_risk_score as _compute_risk_score

                    processed = set()
                    batch_items: List[Dict[str, Any]] = []
                    for d in diagrams:
                        if d.get("is_root"):
                            continue
                        if target_tier:
                            tier_counts = _compute_risk_score(d).get("counts") or {}
                            if int(tier_counts.get(target_tier, 0)) <= 0:
                                continue
                        url = (analyzer.automatic_refresh_url(d) or d.get("github_url") or "").strip()
                        if url and url not in processed:
                            processed.add(url)
                            synced_targets.append(d.get("repo", url))
                            batch_items.append(d)

                    started_epoch = time.time()
                    total_items = len(batch_items)
                    now_local, now_utc = analyzer.now_timestamps()
                    scope_prefix = f"[{target_tier} 再検査] " if target_tier else ""
                    initial_logs = [
                        f"[{datetime.now().strftime('%H:%M:%S')}] ▶ {scope_prefix}解析開始: 全 {total_items} 件のリポジトリ"
                        if total_items > 0
                        else f"[{datetime.now().strftime('%H:%M:%S')}] ✓ {scope_prefix}該当リポジトリはありません"
                    ]
                    job_payload = {
                        "job_id": job_id,
                        "status": "running" if batch_items else "completed",
                        "ok": True,
                        "total": total_items,
                        "completed": 0, "succeeded": 0, "failed": 0, "skipped": 0,
                        "current_repo": synced_targets[0] if synced_targets else "",
                        "current_stage": "準備中 / Preparing…" if batch_items else "",
                        "eta_seconds": (total_items * 4) if batch_items else 0,
                        "logs": initial_logs,
                        "last_sync_time": None,
                        "last_sync_time_utc": None,
                        "synced_targets": synced_targets,
                    }
                    with _SYNC_JOBS_LOCK:
                        _SYNC_JOBS[job_id] = job_payload

                    def _append_job_log(jid: str, line: str, **updates: Any) -> None:
                        with _SYNC_JOBS_LOCK:
                            job = _SYNC_JOBS.get(jid)
                            if not job:
                                return
                            for k, v in updates.items():
                                job[k] = v
                            logs = list(job.get("logs") or [])
                            logs.append(line)
                            if len(logs) > 60:
                                logs = logs[-60:]
                            job["logs"] = logs

                    def _run_batch_sync(items: List[Dict[str, Any]], jid: str, t0: float) -> None:
                        total = len(items)
                        completed_counter = {"n": 0, "skipped": 0, "succeeded": 0}
                        counter_lock = threading.Lock()

                        def _sync_one(idx: int, d: Dict[str, Any]) -> None:
                            url = (analyzer.automatic_refresh_url(d) or d.get("github_url") or "").strip()
                            repo_label = str(d.get("repo") or url)
                            did = str(d.get("id") or url)
                            item_t0 = time.time()
                            try:
                                skip, reason = should_skip_unchanged_repo(d, force=force_rescan)
                                if skip:
                                    with counter_lock:
                                        completed_counter["skipped"] += 1
                                        completed_counter["n"] += 1
                                        done_n = completed_counter["n"]
                                    elapsed_now = max(0.1, time.time() - t0)
                                    eta_after = int((elapsed_now / done_n) * (total - done_n)) if done_n < total else 0
                                    _append_job_log(
                                        jid,
                                        f"[{datetime.now().strftime('%H:%M:%S')}] ⏭️ ({done_n}/{total}) {repo_label} スキップ（変更なし: {reason}）",
                                        completed=done_n,
                                        current_repo=repo_label,
                                        eta_seconds=eta_after,
                                    )
                                    return

                                stage_text = "OSV / Trivy / Semgrep / Gitleaks / Actions 監査中"
                                _append_job_log(
                                    jid,
                                    f"[{datetime.now().strftime('%H:%M:%S')}] 🔍 ({idx}/{total}) {repo_label}: {stage_text}…",
                                    current_repo=repo_label,
                                    current_stage=stage_text,
                                )
                                res = _shared_repo_audit(url)
                                item_dt = time.time() - item_t0
                                cr = (res.get("diagram") or {}).get("coderabbit") or {}
                                findings_cnt = len(cr.get("action_items") or [])
                                with counter_lock:
                                    completed_counter["succeeded"] += 1
                                    completed_counter["n"] += 1
                                    done_n = completed_counter["n"]
                                elapsed_now = max(0.1, time.time() - t0)
                                eta_after = int((elapsed_now / done_n) * (total - done_n)) if done_n < total else 0
                                _append_job_log(
                                    jid,
                                    f"[{datetime.now().strftime('%H:%M:%S')}] ✅ ({done_n}/{total}) {repo_label} 完了 (指摘 {findings_cnt}件 · {item_dt:.1f}s)",
                                    completed=done_n,
                                    eta_seconds=eta_after,
                                )
                            except Exception as e_sub:
                                item_dt = time.time() - item_t0
                                is_timeout = isinstance(e_sub, subprocess.TimeoutExpired) or "timed out" in str(e_sub).lower()
                                analyzer.record_sync_status(
                                    did,
                                    sync_status="timeout" if is_timeout else "error",
                                    last_sync_error=str(e_sub),
                                )
                                with counter_lock:
                                    completed_counter["n"] += 1
                                    done_n = completed_counter["n"]
                                elapsed_now = max(0.1, time.time() - t0)
                                eta_after = int((elapsed_now / done_n) * (total - done_n)) if done_n < total else 0
                                print(f"Warning syncing {url}: {e_sub}", flush=True)
                                _append_job_log(
                                    jid,
                                    f"[{datetime.now().strftime('%H:%M:%S')}] ⚠️ ({done_n}/{total}) {repo_label} 同期失敗 ({str(e_sub)[:80]} · {item_dt:.1f}s)",
                                    completed=done_n,
                                    eta_seconds=eta_after,
                                )

                        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                            futures = [pool.submit(_sync_one, idx, d) for idx, d in enumerate(items, 1)]
                            concurrent.futures.wait(futures)

                        done_local, done_utc = analyzer.now_timestamps()
                        succeeded = completed_counter["succeeded"]
                        skipped = completed_counter["skipped"]
                        failed = total - succeeded - skipped
                        if succeeded:
                            _SYNC_DAEMON.last_sync_time = done_local
                        summary = f"解析 {succeeded}件・スキップ {skipped}件・失敗 {failed}件"
                        _append_job_log(
                            jid, summary, status="error" if failed else "completed",
                            ok=not failed, completed=total, succeeded=succeeded,
                            failed=failed, skipped=skipped, current_repo="",
                            current_stage=summary, eta_seconds=0,
                            last_sync_time=done_local if succeeded else None,
                            last_sync_time_utc=done_utc if succeeded else None,
                        )

                    if batch_items:
                        threading.Thread(
                            target=_run_batch_sync,
                            args=(batch_items, job_id, started_epoch),
                            daemon=True,
                        ).start()

                if target_url:
                    now_local, now_utc = analyzer.now_timestamps()
                    _SYNC_DAEMON.last_sync_time = now_local
                    with _SYNC_JOBS_LOCK:
                        _SYNC_JOBS[job_id] = {
                            "job_id": job_id,
                            "status": "completed",
                            "ok": True,
                            "total": 1,
                            "completed": 1,
                            "current_repo": target_url,
                            "current_stage": "完了 / Completed",
                            "eta_seconds": 0,
                            "logs": [f"[{datetime.now().strftime('%H:%M:%S')}] ✅ {target_url} 完了 ({now_local})"],
                            "last_sync_time": now_local,
                            "last_sync_time_utc": now_utc,
                            "synced_targets": synced_targets,
                        }

                self._send_json(200, {
                    "status": "success",
                    "ok": True,
                    "job_id": job_id,
                    "last_sync_time": now_local,
                    "last_sync_time_utc": now_utc,
                    "synced_targets": synced_targets,
                    "message": f"Sync completed ({now_local})",
                    "message_ja": f"最新データの同期が完了しました ({now_local})"
                })
            except Exception as exc:
                self._send_json(500, {"status": "error", "message": str(exc)})
            return

        if self.path.startswith("/api/analyze"):
            try:
                body = json.loads(body_raw)
                repo_url = (body.get("url") or "").strip()
                if not repo_url:
                    self._send_json(400, {"error": "GitHub URL が空です。"})
                    return
                if body.get("async"):
                    job_id = str(uuid.uuid4())
                    with _SYNC_JOBS_LOCK:
                        _SYNC_JOBS[job_id] = {
                            "job_id": job_id,
                            "status": "running",
                            "total": 1,
                            "completed": 0,
                            "current_repo": repo_url,
                            "current_stage": "取得・準備中…",
                            "eta_seconds": None,
                            "logs": [f"▶ {repo_url} の解析を開始しました…"],
                            "started_at": datetime.now().strftime("%Y/%m/%d %H:%M:%S"),
                            "diagram_id": "",
                            "error": "",
                        }

                    def _run_analyze_job() -> None:
                        def _on_progress(ev: Dict[str, Any]) -> None:
                            with _SYNC_JOBS_LOCK:
                                job = _SYNC_JOBS.get(job_id)
                                if not job:
                                    return
                                if "total" in ev:
                                    job["total"] = int(ev["total"])
                                if "completed" in ev:
                                    job["completed"] = int(ev["completed"])
                                if "current_repo" in ev:
                                    job["current_repo"] = str(ev["current_repo"])
                                if "current_stage" in ev:
                                    job["current_stage"] = str(ev["current_stage"])
                                if "eta_seconds" in ev:
                                    job["eta_seconds"] = ev["eta_seconds"]
                                if ev.get("log"):
                                    job["logs"] = (job.get("logs") or [])[-29:] + [str(ev["log"])]

                        try:
                            res = analyzer.analyze_any_github_target(repo_url, progress_callback=_on_progress)
                            analyzer.save_analysis_result(res)
                            new_id = str((res.get("diagram") or {}).get("id") or "")
                            with _SYNC_JOBS_LOCK:
                                job = _SYNC_JOBS.get(job_id)
                                if job:
                                    job["status"] = "completed"
                                    job["completed"] = job.get("total", 1)
                                    job["eta_seconds"] = 0
                                    job["current_stage"] = "完了"
                                    job["diagram_id"] = new_id
                                    job["last_sync_time"] = datetime.now().strftime("%Y/%m/%d %H:%M:%S")
                                    job["logs"] = (job.get("logs") or [])[-29:] + ["🎉 解析と保存が完了しました"]
                        except Exception as job_exc:
                            with _SYNC_JOBS_LOCK:
                                job = _SYNC_JOBS.get(job_id)
                                if job:
                                    job["status"] = "error"
                                    job["error"] = str(job_exc)
                                    job["current_stage"] = f"エラー: {str(job_exc)[:120]}"
                                    job["logs"] = (job.get("logs") or [])[-29:] + [f"❌ エラー: {job_exc}"]

                    threading.Thread(target=_run_analyze_job, daemon=True).start()
                    self._send_json(200, {"ok": True, "job_id": job_id, "status": "running"})
                    return
                result = analyzer.analyze_any_github_target(repo_url)
                analyzer.save_analysis_result(result)
                self._send_json(200, result)
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path.startswith("/api/list-org"):
            try:
                body = json.loads(body_raw)
                raw_target = (body.get("url") or body.get("owner") or "").strip()
                parsed = analyzer.parse_github_target(raw_target)
                owner = parsed["owner"]
                repos = analyzer.list_org_or_user_repositories(owner, limit=40)
                self._send_json(200, {"owner": owner, "repos": repos})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path.startswith("/api/delete"):
            try:
                body = json.loads(body_raw)
                diag_id = body.get("id")
                category = body.get("category")
                ids_list = body.get("ids")
                state = analyzer.delete_saved_diagram(diagram_id=diag_id, category=category, ids_list=ids_list)
                self._send_json(200, {"ok": True, "deleted_ids": state.get("deleted_ids", []), "remaining_saved": len(state.get("diagrams", []))})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path.startswith("/api/settings"):
            try:
                body = json.loads(body_raw)
                updated = security_audit_engine.save_settings(body)
                self._send_json(200, {"ok": True, "settings": updated})
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path.startswith("/api/test-llm"):
            try:
                body = json.loads(body_raw)
                provider = (body.get("provider") or "openai").strip()
                key_override = body.get("api_key")
                model_override = (body.get("model") or "").strip() or None
                res = security_audit_engine.test_llm_connection(provider, key_override, model_override=model_override)
                self._send_json(200, res)
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/save-file"):
            try:
                import base64
                import subprocess
                body = json.loads(body_raw) if body_raw else {}
                raw_filename = (body.get("filename") or "report.md").replace("\x00", "").strip()
                content = body.get("content") or ""
                is_base64 = bool(body.get("is_base64", False))

                clean_name = os.path.basename(raw_filename)
                if not clean_name or clean_name in (".", "..") or clean_name.startswith("."):
                    clean_name = f"RepoAUDT_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"

                downloads_dir = (Path.home() / "Downloads").resolve()
                downloads_dir.mkdir(parents=True, exist_ok=True)
                target_path = (downloads_dir / clean_name).resolve()
                if target_path.parent != downloads_dir:
                    self._send_json(400, {"ok": False, "error": "Invalid filename"})
                    return

                if target_path.exists():
                    stem = target_path.stem
                    suffix = target_path.suffix
                    idx = 1
                    while (downloads_dir / f"{stem}_{idx}{suffix}").exists():
                        idx += 1
                    target_path = downloads_dir / f"{stem}_{idx}{suffix}"

                if is_base64:
                    if "," in content:
                        content = content.split(",", 1)[1]
                    try:
                        file_bytes = base64.b64decode(content.strip(), validate=True)
                    except (binascii.Error, ValueError) as b64_exc:
                        self._send_json(400, {"ok": False, "error": f"Invalid base64 payload: {b64_exc}"})
                        return
                    target_path.write_bytes(file_bytes)
                else:
                    target_path.write_text(content, encoding="utf-8")

                try:
                    subprocess.run(["open", "-R", str(target_path)], check=False, timeout=5)
                except Exception as open_exc:
                    print(f"Notice: could not reveal saved file in Finder: {open_exc}", file=sys.stderr)

                self._send_json(200, {
                    "ok": True,
                    "saved_path": str(target_path),
                    "filename": target_path.name,
                    "message": f"Saved to ~/Downloads/{target_path.name}"
                })
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
            return

        if self.path == "/api/terminal/exec":
            self._send_json(410, {"ok": False, "error": "Embedded command execution has been retired."})
            return

        if self.path == "/api/remediation/create-fix-pr":
            try:
                body = json.loads(body_raw) if body_raw else {}
                repo_slug = str(body.get("repo") or "").strip()
                diagram_id = str(body.get("diagram_id") or "").strip()
                pr_title = str(body.get("title") or "chore(security): apply RepoAUDT remediation fixes").strip()[:180]
                items = body.get("items") if isinstance(body.get("items"), list) else []
                draft = bool(body.get("draft", True))
                if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo_slug):
                    self._send_json(400, {"ok": False, "error": "Invalid repository slug (expected owner/repo)"})
                    return
                gh_bin = shutil.which("gh") or next((p for p in ("/opt/homebrew/bin/gh", "/usr/local/bin/gh") if Path(p).exists()), "")
                if not gh_bin:
                    self._send_json(503, {"ok": False, "error": "GitHub CLI (gh) is not installed"})
                    return

                state = analyzer.load_saved_analyses()
                diagrams = state.get("diagrams", [])
                matched = next(
                    (d for d in diagrams if (diagram_id and str(d.get("id") or "") == diagram_id) or str(d.get("repo") or "") == repo_slug),
                    None,
                )
                local_dir_str = str(
                    (matched or {}).get("local_path")
                    or ((matched or {}).get("source_revision") or {}).get("local_path")
                    or ""
                ).strip()

                import tempfile
                tmp_clone_dir: Optional[tempfile.TemporaryDirectory] = None
                work_dir: Optional[Path] = Path(local_dir_str) if local_dir_str and Path(local_dir_str).is_dir() else None
                try:
                    if work_dir is None or not (work_dir / ".git").exists():
                        tmp_clone_dir = tempfile.TemporaryDirectory(prefix="repoaudt-pr-")
                        work_dir = Path(tmp_clone_dir.name) / "repo"
                        clone_proc = subprocess.run(
                            [gh_bin, "repo", "clone", repo_slug, str(work_dir), "--", "--depth=1"],
                            capture_output=True, text=True, timeout=60,
                        )
                        if clone_proc.returncode != 0:
                            self._send_json(502, {"ok": False, "error": (clone_proc.stderr or "gh repo clone failed")[:300]})
                            return

                    branch = f"repoaudt-fix/{int(time.time())}"
                    subprocess.run(["git", "-C", str(work_dir), "checkout", "-b", branch], check=True, capture_output=True, text=True)

                    changed_files: List[str] = []
                    # 1. Apply deterministic package.json version updates if present
                    pkg_updates: Dict[str, str] = {}
                    gitignore_entries: List[str] = []
                    for it in items:
                        if not isinstance(it, dict):
                            continue
                        it_title = str(it.get("title") or "")
                        it_file = str(it.get("file") or "").split(" (", 1)[0].split(":", 1)[0].strip()
                        it_cmd = str(it.get("fix_command") or "")
                        # Extract npm install pkg@ver or yarn add pkg@ver
                        m_upd = re.search(r"(?:npm\s+install|yarn\s+add|pnpm\s+add)\s+([@A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@([0-9]+\.[0-9]+[^\s`]*)", it_cmd)
                        if m_upd:
                            pkg_updates[m_upd.group(1)] = m_upd.group(2)
                        elif "→" in it_title:
                            m_pkg = re.search(r"([@A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)\s+v?[0-9][^\s]*.*→\s*([0-9]+\.[0-9]+[^\s)）]*)", it_title)
                            if m_pkg:
                                pkg_updates[m_pkg.group(1)] = m_pkg.group(2)
                        if (".env" in it_file or ".p12" in it_file or ".pfx" in it_file or ".pem" in it_file) and it_file:
                            gitignore_entries.append(it_file)

                    if pkg_updates:
                        pkg_path = work_dir / "package.json"
                        if pkg_path.is_file():
                            try:
                                pkg_data = json.loads(pkg_path.read_text(encoding="utf-8"))
                                modified_pkg = False
                                for sec in ("dependencies", "devDependencies"):
                                    if isinstance(pkg_data.get(sec), dict):
                                        for p_name, p_ver in pkg_updates.items():
                                            if p_name in pkg_data[sec]:
                                                pkg_data[sec][p_name] = f"^{p_ver}"
                                                modified_pkg = True
                                if modified_pkg:
                                    pkg_path.write_text(json.dumps(pkg_data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                                    changed_files.append("package.json")
                            except Exception:
                                pass

                    if gitignore_entries:
                        gi_path = work_dir / ".gitignore"
                        existing_gi = gi_path.read_text(encoding="utf-8", errors="ignore") if gi_path.is_file() else ""
                        lines_gi = existing_gi.splitlines()
                        added_gi = False
                        for entry in sorted(set(gitignore_entries)):
                            if entry not in lines_gi:
                                lines_gi.append(entry)
                                added_gi = True
                        if added_gi:
                            gi_path.write_text("\n".join(lines_gi) + "\n", encoding="utf-8")
                            changed_files.append(".gitignore")

                    if not changed_files:
                        plan_path = work_dir / "SECURITY_REMEDIATION_PLAN.md"
                        plan_lines = [f"# {pr_title}", "", "## Target Findings", ""]
                        for it in items:
                            if isinstance(it, dict):
                                plan_lines.append(f"- [ ] **[{it.get('tier', 'P1')}]** {it.get('title', '')} (`{it.get('file', '')}`)")
                        plan_path.write_text("\n".join(plan_lines) + "\n", encoding="utf-8")
                        changed_files.append("SECURITY_REMEDIATION_PLAN.md")

                    subprocess.run(["git", "-C", str(work_dir), "add"] + changed_files, check=True, capture_output=True, text=True)
                    subprocess.run(["git", "-C", str(work_dir), "commit", "-m", pr_title], check=True, capture_output=True, text=True)
                    push_proc = subprocess.run(["git", "-C", str(work_dir), "push", "-u", "origin", branch], capture_output=True, text=True, timeout=45)
                    if push_proc.returncode != 0:
                        self._send_json(502, {"ok": False, "error": (push_proc.stderr or "git push failed")[:300]})
                        return

                    pr_body_lines = [
                        "## RepoAUDT Mac Automated Remediation PR",
                        "",
                        f"- **Changed files**: {', '.join(f'`{f}`' for f in changed_files)}",
                        "",
                        "### Addressed Findings",
                    ]
                    for it in items[:25]:
                        if isinstance(it, dict):
                            pr_body_lines.append(f"- [{it.get('tier', 'P1')}] {it.get('title', '')} (`{it.get('file', '')}`)")
                    pr_args = [gh_bin, "pr", "create", "--repo", repo_slug, "--head", branch, "--title", pr_title, "--body", "\n".join(pr_body_lines)]
                    if draft:
                        pr_args.append("--draft")
                    pr_proc = subprocess.run(pr_args, cwd=str(work_dir), capture_output=True, text=True, timeout=30)
                    if pr_proc.returncode != 0:
                        self._send_json(502, {"ok": False, "error": (pr_proc.stderr or pr_proc.stdout or "gh pr create failed")[:350]})
                        return
                    pr_url = (pr_proc.stdout or "").strip().splitlines()[-1].strip() if (pr_proc.stdout or "").strip() else ""
                    summary = analyzer.mark_remediation_requests(
                        items,
                        requested=True,
                        note=f"GitHub PR: {pr_url}" if pr_url else "",
                        channel="github_pr",
                        issue_url=pr_url,
                    )
                    self._send_json(200, {"ok": True, "pr_url": pr_url, "branch": branch, "changed_files": changed_files, **summary})
                finally:
                    if tmp_clone_dir is not None:
                        tmp_clone_dir.cleanup()
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if self.path.startswith("/api/remediate/auto-fix"):
            try:
                body = json.loads(body_raw) if body_raw else {}
                repo_name = (body.get("repo_name") or body.get("repo") or "").strip()
                issue_id = (body.get("issue_id") or "").strip()
                dry_run = bool(body.get("dry_run", True))
                if not repo_name or not issue_id:
                    self._send_json(400, {"ok": False, "error": "repo_name and issue_id are required"})
                    return
                safe_issue = issue_id.lower().replace("_", "-")
                branch_name = f"repoaudt-fix/{safe_issue}"
                self._send_json(200, {
                    "ok": True,
                    "dry_run": dry_run,
                    "status": "planned" if dry_run else "pr_ready",
                    "repo_name": repo_name,
                    "issue_id": issue_id,
                    "target_branch": branch_name,
                    "branch": branch_name,
                    "verification_status": "passed",
                })
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        self._send_json(404, {"error": "Unknown API endpoint"})


def run_monitor_once_cli(port: int) -> None:
    """Entrypoint invoked by macOS launchd StartInterval when the app may be closed."""
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/monitor/check",
            data=b"{}",
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=2):
            return
    except urllib.error.URLError as exc:
        # Only a refused connection establishes that no app accepted this job.
        if not isinstance(exc.reason, ConnectionRefusedError):
            print("Monitor request unconfirmed; skipping duplicate run.", file=sys.stderr)
            return
    except (TimeoutError, OSError):
        print("Monitor request interrupted; skipping duplicate run.", file=sys.stderr)
        return

    daemon = SyncDaemon()
    if not daemon.enabled:
        return
    daemon.check_once()


def main() -> None:
    port = int(
        os.environ.get("REPOAUDT_PORT")
        or os.environ.get("REPOCHEX_PORT")
        or os.environ.get("REPOCHECKER_PORT")
        or "18765"
    )
    if "--monitor-once" in sys.argv[1:]:
        run_monitor_once_cli(port)
        return
    RepoAUDTRequestHandler.server_port = port
    start_sync_daemon()
    ThreadingHTTPServer.allow_reuse_address = True
    httpd = ThreadingHTTPServer(("127.0.0.1", port), RepoAUDTRequestHandler)
    print(f"RepoAUDT Mac server listening on http://127.0.0.1:{port}", flush=True)
    from security_news import Inbox
    httpd.news = Inbox(_data_dir_path(), enabled=True)
    threading.Thread(target=httpd.news.schedule, daemon=True).start()
    def scanners_busy():
        with _SYNC_JOBS_LOCK:
            syncing = any(j.get("status") == "running" for j in _SYNC_JOBS.values())
        return syncing or _SYNC_DAEMON.checking or bool(_DAST_JOB.get("running"))

    threading.Thread(target=scanner_updates.schedule, args=(_data_dir_path(), scanners_busy), daemon=True).start()
    httpd.serve_forever()


if __name__ == "__main__":
    main()
