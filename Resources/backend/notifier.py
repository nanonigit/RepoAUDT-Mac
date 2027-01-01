"""macOS Desktop & Google Chat Incoming Webhook notification dispatcher for RepoAUDT Mac."""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_NOTIFICATION_SETTINGS: Dict[str, Any] = {
    "macos_enabled": True,
    "google_chat_webhook": "",
    "events": {
        "new_p0": True,
        "new_p1": True,
        "resolved_findings": True,
        "new_commit": True,
    },
}


def normalize_notification_settings(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    src = raw if isinstance(raw, dict) else {}
    raw_events = src.get("events") if isinstance(src.get("events"), dict) else {}
    defaults_events = DEFAULT_NOTIFICATION_SETTINGS["events"]
    events = {
        key: bool(raw_events.get(key, default_val))
        for key, default_val in defaults_events.items()
    }
    return {
        "macos_enabled": bool(src.get("macos_enabled", True)),
        "google_chat_webhook": str(src.get("google_chat_webhook") or "").strip(),
        "events": events,
    }


def mask_webhook_url(url: str) -> str:
    clean = str(url or "").strip()
    if not clean:
        return ""
    try:
        parsed = urllib.parse.urlparse(clean)
        host = parsed.netloc or ""
        path = parsed.path or ""
        if len(path) > 26:
            path = f"{path[:18]}...{path[-6:]}"
        return f"{parsed.scheme}://{host}{path}"
    except Exception:
        return f"{clean[:20]}..."


def _enqueue_app_native_notification(title: str, body: str) -> bool:
    """When RepoAUDT Mac.app is running, enqueue to its native UNUserNotificationCenter queue
    so notifications display the official RepoAUDT Mac app icon instead of Script Editor."""
    try:
        chk = subprocess.run(
            ["/usr/bin/pgrep", "-x", "RepoAUDT Mac"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
        )
        if chk.returncode != 0:
            return False
        queue_dir = Path.home() / ".repoaudt"
        queue_dir.mkdir(parents=True, exist_ok=True)
        queue_file = queue_dir / "macos_notify_queue.jsonl"
        line = json.dumps({"title": str(title), "body": str(body)}, ensure_ascii=False) + "\n"
        with queue_file.open("a", encoding="utf-8") as fh:
            fh.write(line)
        return True
    except Exception:
        return False


def send_macos_notification(title: str, body: str) -> Tuple[bool, str]:
    """Use the running app or its notification-only entry point."""
    if _enqueue_app_native_notification(title, body):
        return True, "macOS 通知をキューに追加しました"
    try:
        result = subprocess.run(
            ["/Applications/RepoAUDT Mac.app/Contents/MacOS/RepoAUDT Mac", "--notify-only"],
            input=json.dumps({"title": str(title), "body": str(body)}),
            text=True, capture_output=True, timeout=12, check=False,
        )
        if result.returncode == 0:
            return True, "macOS 通知を送信しました"
    except (OSError, subprocess.TimeoutExpired):
        pass
    return False, "RepoAUDT Mac のインストールと通知の許可を確認してください"


def send_google_chat_webhook(webhook_url: str, text: str) -> Tuple[bool, str]:
    """POST a plain-text message to a Google Chat Incoming Webhook URL."""
    url = str(webhook_url or "").strip()
    if not url:
        return False, "Google Chat Webhook URL が未設定です"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        return False, "Webhook URL は https:// で始まる有効な URL を指定してください"

    body = json.dumps({"text": str(text or "")}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json; charset=UTF-8"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            code = getattr(resp, "status", 200)
            if 200 <= code < 300:
                return True, f"Google Chat へ送信しました (HTTP {code})"
            return False, f"Google Chat が HTTP {code} を返しました"
    except urllib.error.HTTPError as exc:
        return False, f"Google Chat 送信エラー (HTTP {exc.code})"
    except Exception as exc:
        return False, f"Google Chat 送信エラー: {exc}"


def _build_notification_messages(
    updated_items: List[Dict[str, Any]],
    events: Dict[str, bool],
) -> Optional[Tuple[str, str, str]]:
    """Build (macos_title, macos_body, chat_markdown) if any enabled event matched."""
    matched_lines_chat: List[str] = []
    highest_severity = "commit"
    total_new_p0 = 0
    total_new_p1 = 0
    total_resolved = 0
    blocked_count = 0
    matched_repos: List[str] = []

    for upd in updated_items:
        if not isinstance(upd, dict):
            continue
        repo = str(upd.get("repo") or "Repository")
        sha = str(upd.get("new_commit") or "")
        new_p0 = upd.get("new_p0_findings") if isinstance(upd.get("new_p0_findings"), list) else []
        new_p1 = upd.get("new_p1_findings") if isinstance(upd.get("new_p1_findings"), list) else []
        resolved_cnt = int(upd.get("resolved_count") or 0)
        findings_cnt = int(upd.get("findings") or 0)

        fire_p0 = bool(events.get("new_p0", True) and len(new_p0) > 0)
        fire_p1 = bool(events.get("new_p1", True) and len(new_p1) > 0)
        fire_resolved = bool(events.get("resolved_findings", True) and resolved_cnt > 0)
        fire_commit = bool(events.get("new_commit", True))

        if not (fire_p0 or fire_p1 or fire_resolved or fire_commit):
            continue

        matched_repos.append(repo)
        total_new_p0 += len(new_p0)
        total_new_p1 += len(new_p1)
        total_resolved += resolved_cnt
        blocked = bool(upd.get("verification_blocked"))
        if blocked:
            blocked_count += resolved_cnt

        if fire_p0:
            highest_severity = "p0"
        elif fire_p1 and highest_severity != "p0":
            highest_severity = "p1"
        elif fire_resolved and highest_severity == "commit":
            highest_severity = "resolved"

        parts: List[str] = []
        if len(new_p0) > 0:
            parts.append(f"🚨 新規P0 +{len(new_p0)}件")
        if len(new_p1) > 0:
            parts.append(f"⚠️ 新規P1 +{len(new_p1)}件")
        if resolved_cnt > 0:
            label = "検証不能" if blocked else "再検出なし・要確認"
            parts.append(f"{label} {resolved_cnt}件")
        if not parts:
            parts.append(f"残存指摘 {findings_cnt}件")

        header = f"• *{repo}* (`{sha}`) — " + " / ".join(parts)
        matched_lines_chat.append(header)
        for f in new_p0[:3]:
            matched_lines_chat.append(f"  - [P0] {f.get('title', '')} ({f.get('file', '')})")
        for f in new_p1[:3]:
            matched_lines_chat.append(f"  - [P1] {f.get('title', '')} ({f.get('file', '')})")

    if not matched_lines_chat:
        return None

    review = []
    if blocked_count:
        review.append(f"検証不能 {blocked_count}件")
    if total_resolved > blocked_count:
        review.append(f"再検出なし・要確認 {total_resolved - blocked_count}件")
    if highest_severity == "p0":
        title = f"🚨 RepoAUDT Mac — 新規 P0 検出 (+{total_new_p0}件)"
    elif highest_severity == "p1":
        title = f"⚠️ RepoAUDT Mac — 新規 P1 検出 (+{total_new_p1}件)"
    elif highest_severity == "resolved":
        title = "RepoAUDT Mac — " + " / ".join(review)
    else:
        title = f"🔄 RepoAUDT Mac — 新着コミット検知 ({len(matched_repos)}件)"

    summary_bits: List[str] = []
    if total_new_p0 > 0:
        summary_bits.append(f"新規P0: +{total_new_p0}件")
    if total_new_p1 > 0:
        summary_bits.append(f"新規P1: +{total_new_p1}件")
    if total_resolved > 0:
        summary_bits.extend(review)
    repo_preview = ", ".join(matched_repos[:2]) + (f" 他{len(matched_repos) - 2}件" if len(matched_repos) > 2 else "")
    macos_body = f"{repo_preview}" + (f" — {' / '.join(summary_bits)}" if summary_bits else " を再監査しました")

    chat_text = f"*{title}*\n" + "\n".join(matched_lines_chat[:18])
    return title, macos_body, chat_text


def dispatch_monitor_notifications(
    updated_items: List[Dict[str, Any]],
    raw_settings: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Dispatch notifications for detected commit updates according to saved settings."""
    if not updated_items:
        return {"sent": False, "reason": "no_updates"}

    if raw_settings is None:
        import security_audit_engine
        full_settings = security_audit_engine.load_settings()
        cfg = normalize_notification_settings(full_settings.get("notifications"))
    else:
        cfg = normalize_notification_settings(raw_settings)

    built = _build_notification_messages(updated_items, cfg["events"])
    if not built:
        return {"sent": False, "reason": "filtered_by_event_settings"}

    title, macos_body, chat_text = built
    results: Dict[str, Any] = {"sent": False, "macos": None, "google_chat": None}

    if cfg["macos_enabled"]:
        ok, msg = send_macos_notification(title, macos_body)
        results["macos"] = {"ok": ok, "message": msg}
        if ok:
            results["sent"] = True

    webhook = cfg["google_chat_webhook"]
    if webhook:
        ok, msg = send_google_chat_webhook(webhook, chat_text)
        results["google_chat"] = {"ok": ok, "message": msg}
        if ok:
            results["sent"] = True
        else:
            print(f"Notice: Google Chat notification failed: {msg}", file=sys.stderr)

    return results


def send_test_notification(channel: str, webhook_override: str = "") -> Dict[str, Any]:
    """Send a test notification to 'macos' or 'google_chat'."""
    ch = str(channel or "").strip().lower()
    if ch == "macos":
        ok, msg = send_macos_notification(
            "RepoAUDT Mac — テスト通知",
            "macOS 通知は正常に動作しています（新着コミット・新規 P0/P1 検出時にお知らせします）。",
        )
        return {"ok": ok, "channel": "macos", "message": msg}

    if ch == "google_chat":
        webhook = str(webhook_override or "").strip()
        if not webhook or "..." in webhook:
            import security_audit_engine
            saved = normalize_notification_settings(security_audit_engine.load_settings().get("notifications"))
            webhook = saved["google_chat_webhook"]
        ok, msg = send_google_chat_webhook(
            webhook,
            "*🔔 RepoAUDT Mac — テスト通知*\nGoogle Chat Webhook 連携が正常に設定されました。新着コミットや新規 P0/P1 検出時にこのスペースへ通知されます。",
        )
        return {"ok": ok, "channel": "google_chat", "message": msg}

    return {"ok": False, "channel": ch, "message": f"未対応の通知チャネルです: {ch}"}
