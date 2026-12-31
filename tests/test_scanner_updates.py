import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Resources/backend"))
import scanner_updates as u


class UpgradeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.dict(os.environ, REPOAUDT_DATA_DIR=tmp.name)
        env.start()
        self.addCleanup(env.stop)
        self.flag = self.root/"scanner-auto.enabled"
        self.status = self.root/"scanner-auto.json"
        self.calls = []
        self.pending = ["gh", "semgrep", "zizmor", "codeql", "unknown"]
        self.now = 1000

    def run_brew(self, *args):
        self.calls.append(args)
        if args[0] == "outdated":
            return json.dumps({"formulae":[{"name":n} for n in self.pending]})
        if args[0] == "list":
            return "semgrep\n"
        if args[0] == "upgrade":
            self.pending.remove(args[-1])
        return ""

    def tick(self, busy=False):
        u.tick(self.root, lambda:busy, self.run_brew, lambda:self.now)

    def test_daily(self):
        self.tick()
        self.assertEqual(self.calls, [])
        self.flag.write_text("enabled")
        self.tick(True)
        self.assertEqual(self.calls, [])
        self.tick()
        self.assertEqual([x for x in self.calls if x[0]=="upgrade"],[("upgrade","--formula","zizmor")])
        self.assertIn("zizmor",json.loads(self.status.read_text())["en"])
        self.calls.clear()
        self.now += 86399
        self.tick()
        self.assertEqual(self.calls, [])
        self.now += 1
        self.tick()
        self.assertIn(("update",),self.calls)

    def test_audit_lock(self):
        self.flag.write_text("on")
        with u.lease():
            self.tick()
        self.assertFalse(any(c[0]=="upgrade" for c in self.calls))
        self.assertIn("Waiting",json.loads(self.status.read_text())["en"])

    def test_failure(self):
        self.flag.write_text("on")
        def broken(*args):
            raise OSError()
        u.tick(self.root,lambda:False,broken,lambda:1000)
        state=json.loads(self.status.read_text())
        self.assertEqual(state["next"],4600)
        self.assertIn("failed",state["en"])
