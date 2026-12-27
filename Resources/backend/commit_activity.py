"""Per-day commit counts and the real latest commit across tracked repositories.

Reads commit metadata (sha, author name, committer date, first message line) from the
GitHub REST API through the existing authenticated read transport. Nothing is written
back to GitHub. Results are cached in the app support directory.
"""

from __future__ import annotations

import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import analyzer
from audit_evidence import EvidenceError, github
from source_revision import SLUG

CACHE_FILE_NAME = "commit_activity.json"
CACHE_TTL_SECONDS = 15 * 60
DEFAULT_DAYS = 120
MAX_DAYS = 400
PAGE_SIZE = 100
MAX_PAGES_PER_REPO = 5
MAX_PARALLEL_REPOS = 6
MAX_MESSAGE_CHARS = 120
MAX_AUTHOR_CHARS = 60

_CACHE_LOCK = threading.Lock()
_SHA_RE = re.compile(r"[0-9a-f]{40}")


def _cache_path():
    return analyzer.APP_SUPPORT_DIR / CACHE_FILE_NAME


def _load_cache() -> Dict[str, Any]:
    try:
        data = json.loads(_cache_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"repos": {}}
    if not isinstance(data, dict) or not isinstance(data.get("repos"), dict):
        return {"repos": {}}
    return data


def _save_cache(data: Dict[str, Any]) -> None:
    path = _cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def tracked_repository_slugs(diagrams: List[Dict[str, Any]]) -> List[str]:
    """Return unique owner/repo slugs of saved repository diagrams (org summaries excluded)."""
    slugs: List[str] = []
    for d in diagrams or []:
        if not isinstance(d, dict) or d.get("is_root"):
            continue
        rev = d.get("source_revision") if isinstance(d.get("source_revision"), dict) else {}
        candidate = str(rev.get("repository") or "").strip()
        if not candidate:
            url = str(d.get("github_url") or "").strip()
            prefix = "https://github.com/"
            if url.startswith(prefix):
                candidate = url[len(prefix):].strip("/")
        if candidate and SLUG.fullmatch(candidate) and candidate not in slugs:
            slugs.append(candidate)
    return slugs


def _parse_commit(raw: Dict[str, Any]) -> Optional[Dict[str, str]]:
    sha = str(raw.get("sha") or "")
    commit = raw.get("commit") if isinstance(raw.get("commit"), dict) else {}
    committer = commit.get("committer") if isinstance(commit.get("committer"), dict) else {}
    author = commit.get("author") if isinstance(commit.get("author"), dict) else {}
    date = str(committer.get("date") or author.get("date") or "")
    if not _SHA_RE.fullmatch(sha) or not date:
        return None
    message = str(commit.get("message") or "").strip().split("\n", 1)[0]
    return {
        "sha": sha[:7],
        "date": date,
        "author": str(author.get("name") or committer.get("name") or "")[:MAX_AUTHOR_CHARS],
        "message": message[:MAX_MESSAGE_CHARS],
    }


def fetch_repo_commits(slug: str, since_iso: str) -> List[Dict[str, str]]:
    """Fetch commits on the default branch since the given UTC timestamp (bounded pages)."""
    commits: List[Dict[str, str]] = []
    for page in range(1, MAX_PAGES_PER_REPO + 1):
        endpoint = f"repos/{slug}/commits?since={since_iso}&per_page={PAGE_SIZE}&page={page}"
        batch = github(endpoint)
        if not isinstance(batch, list):
            raise EvidenceError("GitHub returned an unexpected commit list.")
        for raw in batch:
            parsed = _parse_commit(raw) if isinstance(raw, dict) else None
            if parsed:
                commits.append(parsed)
        if len(batch) < PAGE_SIZE:
            break
    return commits


def _refresh_repo(slug: str, since_iso: str) -> Tuple[str, Optional[List[Dict[str, str]]], str]:
    try:
        return slug, fetch_repo_commits(slug, since_iso), ""
    except EvidenceError as exc:
        return slug, None, str(exc)


def _local_day(date_iso: str, tzinfo: Any) -> Optional[str]:
    try:
        dt = datetime.fromisoformat(date_iso.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(tzinfo).strftime("%Y-%m-%d")


def build_activity(
    diagrams: List[Dict[str, Any]],
    *,
    days: int = DEFAULT_DAYS,
    force: bool = False,
) -> Dict[str, Any]:
    """Return per-day commit counts (local time zone) and the real latest commit."""
    window_days = max(1, min(MAX_DAYS, int(days or DEFAULT_DAYS)))
    slugs = tracked_repository_slugs(diagrams)
    now = datetime.now(timezone.utc)
    since_iso = (now - timedelta(days=window_days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    with _CACHE_LOCK:
        cache = _load_cache()
        stale: List[str] = []
        for slug in slugs:
            entry = cache["repos"].get(slug) or {}
            fresh = (
                not force
                and entry.get("window_days", 0) >= window_days
                and time.time() - float(entry.get("fetched_at") or 0) < CACHE_TTL_SECONDS
            )
            if not fresh:
                stale.append(slug)

    errors: Dict[str, str] = {}
    if stale:
        with ThreadPoolExecutor(max_workers=MAX_PARALLEL_REPOS) as pool:
            results = list(pool.map(lambda s: _refresh_repo(s, since_iso), stale))
        with _CACHE_LOCK:
            cache = _load_cache()
            for slug, commits, error in results:
                if commits is None:
                    errors[slug] = error
                    continue
                cache["repos"][slug] = {
                    "fetched_at": time.time(),
                    "window_days": window_days,
                    "commits": commits,
                }
            _save_cache(cache)

    tzinfo = datetime.now().astimezone().tzinfo
    per_day: Dict[str, Dict[str, Any]] = {}
    latest: Optional[Dict[str, Any]] = None
    latest_dt: Optional[datetime] = None
    cutoff = now - timedelta(days=window_days)
    total = 0
    for slug in slugs:
        for c in (cache["repos"].get(slug) or {}).get("commits") or []:
            try:
                dt = datetime.fromisoformat(str(c["date"]).replace("Z", "+00:00"))
            except (KeyError, ValueError):
                continue
            if dt < cutoff:
                continue
            day = _local_day(str(c["date"]), tzinfo)
            if day is None:
                continue
            bucket = per_day.setdefault(day, {"date": day, "count": 0, "repos": {}})
            bucket["count"] += 1
            bucket["repos"][slug] = bucket["repos"].get(slug, 0) + 1
            total += 1
            if latest_dt is None or dt > latest_dt:
                latest_dt = dt
                latest = {
                    "repo": slug,
                    "sha": c.get("sha", ""),
                    "message": c.get("message", ""),
                    "author": c.get("author", ""),
                    "committed_at": dt.astimezone(tzinfo).isoformat(),
                }

    day_rows = []
    for day in sorted(per_day):
        row = per_day[day]
        row["repos"] = [
            {"repo": r, "count": n}
            for r, n in sorted(row["repos"].items(), key=lambda kv: (-kv[1], kv[0]))
        ]
        day_rows.append(row)

    return {
        "ok": True,
        "window_days": window_days,
        "repository_count": len(slugs),
        "total_commits": total,
        "days": day_rows,
        "latest": latest,
        "errors": errors,
        "generated_at": datetime.now().astimezone().isoformat(),
    }
