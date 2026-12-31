"""Compare public advisory data locally. Never send package names or repository data."""
import hashlib
import json
import os
import re
import time
from pathlib import Path

from triage_engine import classify_priority_tier

RECENT = "https://api.github.com/advisories?type=reviewed&sort=updated&per_page=100"
CVE_URL = "https://api.github.com/advisories?type=reviewed&cve_id="
PIN = re.compile(r"(?:0|[1-9]\d{0,7})(?:\.(?:0|[1-9]\d{0,7})){2}")


def lock_packages(root):
    pins = {}
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "vendor", ".venv"}]
        for filename in ("package-lock.json", "composer.lock"):
            path = Path(folder) / filename
            if filename not in files or path.is_symlink():
                continue
            try:
                if path.stat().st_size > 16000000:
                    continue
                data = json.loads(path.read_bytes())
                if filename == "package-lock.json":
                    rows = [(p.get("name") or k.split("node_modules/")[-1], p.get("version"))
                            for k, p in data["packages"].items() if k.startswith("node_modules/")
                            and not p.get("link")]
                    eco = "npm"
                else:
                    rows = [(p["name"], p["version"]) for p in data["packages"] + data.get("packages-dev", [])]
                    eco = "composer"
                for name, v in rows:
                    if (isinstance(name, str) and re.fullmatch(r"(?:@?[a-zA-Z0-9_.-]+/)?[a-zA-Z0-9_.-]+", name)
                            and isinstance(v, str) and re.fullmatch("v?"+PIN.pattern, v)):
                        pins[name, v, eco] = dict(name=name, version=v.lstrip("v"), ecosystem=eco,
                                                  file=str(path.relative_to(root)))
            except (ValueError, OSError, TypeError, KeyError, AttributeError, RecursionError):
                continue
    return list(pins.values())


def packages(d):
    deps = d.get("deps") or {}
    for p in deps.get("packages") or []:
        if isinstance(p, dict):
            yield p
    for a in deps.get("security_advisories") or []:
        if isinstance(a, dict) and a.get("package_name"):
            yield dict(name=a["package_name"], version=a.get("installed"),
                       ecosystem=a.get("ecosystem"), file=a.get("manifest") or "SCA")


def comparable(pin, expression):
    return bool(PIN.fullmatch(str(pin))) and all(
        re.fullmatch(r"\s*(?:>=|<=|<|>|=)?\s*" + PIN.pattern + r"\s*", part)
        for part in str(expression).split(","))


def affected(pin, expression):
    if not PIN.fullmatch(str(pin)):
        return False
    for part in str(expression).split(","):
        m = re.fullmatch(r"\s*(>=|<=|<|>|=)?\s*("+PIN.pattern+r")\s*", part)
        if not m:
            return False
        x, y = [tuple(map(int, v.split("."))) for v in (pin, m[2])]
        if not {">": x > y, "<": x < y, ">=": x >= y, "<=": x <= y, "=": x == y}[m[1] or "="]:
            return False
    return True


def evaluate(d, records, kev):
    from runtime_patches import review_evidence
    report = d.get("coderabbit") or {}
    evidence = (report.get("runtime_patch_scan") or {}).get("evidence") or []
    hits, _ = review_evidence(evidence, lambda _: "Runtime")
    index = {}
    for p in packages(d):
        index.setdefault((str(p.get("ecosystem")).lower(), p.get("name")), []).append(p)
    for a in records:
        gid = str(a.get("ghsa_id"))
        if a.get("withdrawn_at") or a.get("type") != "reviewed" or not re.fullmatch(r"GHSA-(?:[a-z0-9]{4}-){2}[a-z0-9]{4}", gid):
            continue
        for v in a.get("vulnerabilities") or []:
            pkg = v.get("package") or {}
            name = pkg.get("name")
            for p in index.get((str(pkg.get("ecosystem")).lower(), name), []):
                version = p.get("version")
                expr = v.get("vulnerable_version_range")
                if not affected(version, expr):
                    continue
                fix = v.get("first_patched_version")
                summary = " ".join(str(a.get("summary") or "").split())[:220]
                advice = f"修正版 {fix} 以上を確認して更新" if fix else "修正版未公表。公式勧告の回避策を確認"
                hits.append(dict(title=f"[{name} {version}] {a.get('cve_id') or gid}",
                                 cve=a.get("cve_id") or gid, severity=a.get("severity") or "medium",
                                 file=p.get("file") or "SCA", scanner="GHSA", target_node=name,
                                 official_source="https://github.com/advisories/"+gid,
                                 desc=f"{gid} · {summary} · {name} {version} · 影響範囲 {expr}。{advice}。実環境は未確認。",
                                 remediation=advice))
    return hits


def merge(d, hits, kev, suppressed):
    report = d["coderabbit"]
    actions = report.get("action_items") or []
    existing = actions + (report.get("findings") or [])
    added = []
    for h in hits:
        title = h["title"]
        cve = h.get("cve") or (h.get("runtime_patch") or {}).get("id")
        if any(x.get("title") == title or (cve and str(cve).startswith("CVE-")
               and cve == x.get("cve") and x.get("file") == h["file"]) for x in existing):
            continue
        fp = hashlib.sha256(json.dumps([d["id"], title, h["file"]]).encode()).hexdigest()
        tier, reason = classify_priority_tier(h, kev_set=kev)
        h.update(priority_tier=tier, priority_reason=reason, fingerprint=fp,
                 suppressed=fp in suppressed, audit_commit_sha=d.get("commit_hash"),
                 advisory_checked_at=int(time.time()))
        actions.append(h)
        existing.append(h)
        if not h["suppressed"]:
            added.append(h)
    report["action_items"] = actions
    return added


def notify(items):
    import notifier
    import security_audit_engine
    cfg = notifier.normalize_notification_settings(security_audit_engine.load_settings().get("notifications"))
    visible = [i for i in items if cfg["events"].get("new_"+i["priority_tier"].lower(), True)]
    if visible and cfg["macos_enabled"]:
        item = min(visible, key=lambda x:x["priority_tier"])
        notifier.send_macos_notification(f"RepoAUDT · 新規の更新情報 {len(visible)}件",
            f"{item['priority_tier']} {item['title']} · {item.get('remediation') or item['desc']}"[:220])


def revision(d):
    return (d.get("commit_hash"), d.get("analyzed_at_utc"), d.get("analyzed_at"),
            (d.get("source_revision") or {}).get("commit_sha"))


def apply(records, kev, sender=notify):
    import analyzer
    if not analyzer.STATE_FILE.is_file():
        return 0
    with analyzer._STATE_LOCK:
        snapshot = json.loads(analyzer.STATE_FILE.read_bytes())
    withdrawn = {"https://github.com/advisories/"+str(a.get("ghsa_id")) for a in records if a.get("withdrawn_at")}
    batch = {}
    for d in snapshot["diagrams"]:
        if d.get("is_root") or not d.get("id") or not isinstance(d.get("coderabbit"), dict):
            continue
        try:
            hits = evaluate(d, records, kev)
        except (ValueError, TypeError, KeyError, AttributeError, IndexError):
            continue
        if hits or any(h.get("official_source") in withdrawn and h.get("advisory_checked_at")
                       for h in d["coderabbit"].get("action_items") or []):
            batch[d["id"]] = revision(d), hits
    if not batch:
        return 0
    added = []
    dirty = False
    with analyzer._STATE_LOCK:
        state = json.loads(analyzer.STATE_FILE.read_bytes())
        for d in state["diagrams"]:
            result = batch.get(d.get("id"))
            if not result or result[0] != revision(d):
                continue
            report = d["coderabbit"]
            before = len(report.get("action_items") or [])
            if withdrawn:
                report["action_items"] = [h for h in report.get("action_items") or []
                    if not (h.get("advisory_checked_at") and h.get("official_source") in withdrawn)]
            added.extend(merge(d, result[1], kev, state.get("suppressed_findings") or {}))
            if before != len(report["action_items"]) or added:
                dirty = True
                for key in ("critical", "warning", "info"):
                    (report.get("stats") or {}).pop(key, None)
        if dirty:
            analyzer._write_json_atomic(analyzer.STATE_FILE, state)
    if added:
        sender(added)
    return len(added) if added else (-1 if dirty else 0)


def backfill():
    """Reuse local objects or acquire the exact audit revision in isolation."""
    import source_revision
    import analyzer
    import subprocess
    import tempfile
    if not analyzer.STATE_FILE.exists():
        return
    saved = json.loads(analyzer.STATE_FILE.read_bytes())
    changes = {}
    for d in saved["diagrams"]:
        rev = d.get("source_revision") or {}
        sha = rev.get("commit_sha", "")
        repo = d.get("repo", "")
        if ("packages" in (d.get("deps") or {}) or rev.get("kind") != "github_commit"
                or rev.get("repository") != repo or not re.fullmatch("[0-9a-f]{40}", str(sha))
                or not re.fullmatch(r"[\w-]+/[\w-][\w.-]*", repo)):
            continue
        folder = analyzer.find_existing_local_repo(*repo.split("/"))
        if d.get("commit_hash") and d["commit_hash"] != sha:
            continue
        def git(*args):
            return subprocess.check_output(["/usr/bin/git", "--no-replace-objects", *args],
                cwd=folder, env=dict(source_revision.isolated_git_environment(), GIT_NO_LAZY_FETCH="1"),
                timeout=5, stderr=subprocess.DEVNULL)
        try:
            if not folder:
                raise FileNotFoundError()
            if rev.get("tree_sha") and git("rev-parse", "--verify", sha+"^{tree}").decode().strip() != rev["tree_sha"]:
                raise ValueError("Tree mismatch")
            paths = git("ls-tree", "-rz", "--name-only", sha).split(b"\0")
            with tempfile.TemporaryDirectory() as tmp:
                for raw in paths:
                    path = Path(os.fsdecode(raw))
                    if path.name not in ("package-lock.json", "composer.lock") or path.is_absolute() or ".." in path.parts:
                        continue
                    obj = sha + ":" + str(path)
                    if int(git("cat-file", "-s", obj)) <= 16000000:
                        dest = Path(tmp)/path
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_bytes(git("cat-file", "blob", obj))
                changes[d["id"]] = revision(d), lock_packages(tmp)
        except (ValueError, OSError, subprocess.SubprocessError):
            try:
                selected = rev
                if not rev.get("tree_sha"):
                    selected, _ = source_revision.resolve(*repo.split("/"), commit=sha)
                    if selected["repository"].lower() != repo.lower() or selected["commit_sha"] != sha:
                        continue
                with source_revision.checkout(selected) as root:
                    changes[d["id"]] = revision(d), lock_packages(root)
            except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
                # Leave packages absent so the next refresh retries. Never log credentials.
                print("Advisory source unavailable", sha[:10], type(exc).__name__, flush=True)
                continue
    if changes:
        with analyzer._STATE_LOCK:
            saved = json.loads(analyzer.STATE_FILE.read_bytes())
            dirty = False
            for d in saved["diagrams"]:
                update = changes.get(d.get("id"))
                if update and revision(d) == update[0] and "packages" not in (d.get("deps") or {}):
                    d.setdefault("deps", {})["packages"] = update[1]
                    dirty = True
            if dirty:
                analyzer._write_json_atomic(analyzer.STATE_FILE, saved)
