"""Daily opt-in upgrades of installed, unpinned Homebrew scanners only."""
from contextlib import contextmanager
from functools import wraps
import fcntl
import json
import os
import subprocess
import threading
import time
from pathlib import Path

from app_updater import BREW_UPGRADABLE_TOOLS

TOOLS = BREW_UPGRADABLE_TOOLS - {"gh"}
LOCK = threading.Lock()


def brew(*args):
    binary = next(path for path in ("/opt/homebrew/bin/brew", "/usr/local/bin/brew") if Path(path).is_file())
    env = dict(os.environ, HOMEBREW_NO_INSTALL_CLEANUP="1", HOMEBREW_NO_AUTO_UPDATE="1",
               HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK="1", NONINTERACTIVE="1")
    return subprocess.run([binary, *args], stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, check=True, timeout=600, env=env).stdout


def outdated(run):
    payload = json.loads(run("outdated", "--formula", "--json=v2"))
    return {item["name"] for item in payload["formulae"]
            if item.get("name") in TOOLS and not item.get("pinned")}


def tick(folder, busy, run=brew, now=time.time):
    flag = folder / "scanner-auto.enabled"
    status = folder / "scanner-auto.json"
    if not flag.is_file():
        return
    token = flag.read_text()
    if not token:
        return
    try:
        old = json.loads(status.read_text())
        if old.get("token") == token and old.get("next", 0) > now():
            return
    except (OSError, ValueError, AttributeError):
        pass

    def report(ja, en, delay=0, changed=False):
        stamp = time.strftime("%Y-%m-%d %H:%M") + " · "
        data = dict(token=token, ja=stamp+ja, en=stamp+en, changed=changed)
        if delay:
            data.update(next=now()+delay, finished=str(now()))
        tmp = status.with_suffix(".tmp")
        tmp.write_text(json.dumps(data))
        tmp.replace(status)

    def ready():
        if not flag.is_file() or flag.read_text() != token:
            return False
        if busy():
            report("監査終了待ち", "Waiting for audit")
            return False
        return True

    if not ready():
        return
    updated, failed = [], []
    try:
        report("更新を確認中", "Checking for updates")
        run("update")
        pending = outdated(run)
        pinned = set(run("list", "--pinned").split())
        for name in sorted(pending - pinned):
            if not ready():
                return
            report(name+" を更新中", "Updating "+name)
            try:
                with lease(exclusive=True):
                    run("upgrade", "--formula", name)
                updated.append(name)
            except BlockingIOError:
                report("監査終了待ち", "Waiting for audit")
                return
            except (OSError, subprocess.SubprocessError):
                failed.append(name)
        if updated:
            remaining = outdated(run)
            failed.extend(sorted(set(updated) & remaining))
            updated = sorted(set(updated) - remaining)
        done = ", ".join(updated)
        if failed:
            names = ", ".join(failed)
            report("更新失敗・1時間後に再試行 "+names+" "+done, "Failed, retry in 1h: "+names+" "+done, 3600, bool(updated))
        else:
            report("更新済み "+done if done else "対象の更新なし",
                   "Updated "+done if done else "No eligible updates", 86400, bool(updated))
    except (OSError, ValueError, KeyError, StopIteration, subprocess.SubprocessError):
        report("更新確認失敗・1時間後に再試行", "Update check failed, retry in 1h", 3600, bool(updated))


def schedule(folder, busy):
    while True:
        try:
            if LOCK.acquire(blocking=False):
                try:
                    if (folder / "scanner-auto.enabled").exists():
                        tick(folder, busy)
                finally:
                    LOCK.release()
        except Exception as exc:
            print("Scanner update:", type(exc).__name__, flush=True)
        time.sleep(30)


# A shared lease lets normal repository scans overlap, while brew changes are exclusive.


@contextmanager
def lease(exclusive=False):
    folder = Path(os.environ.get("REPOAUDT_DATA_DIR") or (Path.home() / "Library/Application Support/RepoAUDT Mac"))
    folder.mkdir(exist_ok=True, parents=True)
    with (folder / "scanner-update.lock").open("a") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB if exclusive else fcntl.LOCK_SH)
        yield


def during_scan(function):
    @wraps(function)
    def guarded(*args, **kwargs):
        with lease():
            return function(*args, **kwargs)
    return guarded
