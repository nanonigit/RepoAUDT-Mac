import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Resources/backend"))
import analyzer
import advisory_review as review
import security_news
import notifier

GH = dict(type="reviewed", ghsa_id="GHSA-xxxx-yyyy-zzzz", cve_id="CVE-2026-12345",
          severity="high", vulnerabilities=[dict(package=dict(ecosystem="npm", name="example"),
          vulnerable_version_range=">= 1.0.0, < 1.2.4", first_patched_version="1.2.4")])


class TestReview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root/"package-lock.json").write_text(json.dumps({"packages":{
            "node_modules/example":{"version":"1.2.3"}, "node_modules/unknown":{"version":"1.x"}}}))
        self.d = dict(id="one", repo="example/repo", commit_hash="abc", coderabbit={},
                      deps=dict(packages=review.lock_packages(self.root)))
        self.path = self.root/"state.json"
        self.path.write_text(json.dumps(dict(diagrams=[self.d])))
        p = patch.object(analyzer, "STATE_FILE", self.path)
        p.start()
        self.addCleanup(p.stop)

    def test_pins(self):
        self.assertEqual([(p["name"],p["version"]) for p in self.d["deps"]["packages"]], [("example","1.2.3")])
        self.assertEqual(review.evaluate(self.d, [dict(GH, withdrawn_at="today")], set()), [])
        self.d["deps"]["packages"][0]["ecosystem"] = "composer"
        self.assertEqual(review.evaluate(self.d,[GH],set()), [])

    def test_ranges(self):
        self.assertEqual([review.affected(v, ">= 1.0.0, < 1.2.4") for v in
                          ["1.0.0","1.2.3","1.2.4","1.x","1.2.3-beta"]], [True,True,False,False,False])

    def test_unchanged(self):
        inbox = security_news.Inbox(self.root, enabled=True)
        with patch("notifier.send_macos_notification"), patch("security_audit_engine.load_settings", return_value={}):
            inbox.recheck(lambda url:json.dumps([GH]))
            inbox.recheck(lambda url:json.dumps([GH]))
        d = json.loads(self.path.read_text())["diagrams"][0]
        self.assertEqual((d["commit_hash"],len(d["coderabbit"]["action_items"]),inbox.generation),("abc",1,1))

    def test_race(self):
        def changed(*args):
            self.d["commit_hash"]="def"
            self.path.write_text(json.dumps(dict(diagrams=[self.d])))
            return [dict(title="stale")]
        with patch.object(review,"evaluate",changed):
            self.assertEqual(review.apply([GH],set()),0)

    def test_tiers(self):
        rows = []
        review.apply([GH],{GH["cve_id"]},rows.extend)
        self.assertEqual(rows[0]["priority_tier"],"P1")
        self.assertIn("1.2.4",rows[0]["desc"])

    def test_notify(self):
        with patch.object(notifier,"send_macos_notification") as send, patch("security_audit_engine.load_settings",return_value={}):
            review.apply([GH],set())
            review.apply([GH],set())
            self.assertEqual(send.call_count,1)
            self.assertIn("1.2.4",send.call_args.args[1])

    def test_buttons(self):
        import server
        from unittest.mock import MagicMock
        handler = MagicMock()
        handler.headers = {}
        with patch.object(server._SYNC_DAEMON, "trigger_check_async",return_value={}), \
             patch.object(analyzer,"load_saved_analyses",return_value={"diagrams":[]}), \
             patch.object(server.threading,"Thread"):
            for endpoint in ("/api/monitor/check", "/api/sync"):
                handler.path = endpoint
                handler.server.news.start.reset_mock()
                server.RepoAUDTRequestHandler.do_POST(handler)
                handler.server.news.start.assert_called_once_with(True)

    def test_refresh_dedup(self):
        box = security_news.Inbox(self.root, enabled=True)
        initial = self.path.read_bytes()
        with patch.object(review,"notify") as notify:
            box.recheck(lambda _: json.dumps([GH]))
            self.path.write_bytes(initial)
            security_news.Inbox(self.root, enabled=True).recheck()
            self.assertEqual(notify.call_count, 1)
        review.apply([dict(GH,withdrawn_at="today")],set())
        self.assertFalse(json.loads(self.path.read_text())["diagrams"][0]["coderabbit"]["action_items"])

    def test_missing_commit(self):
        from contextlib import contextmanager
        import source_revision
        self.d["deps"] = {}
        rev = dict(kind="github_commit", repository=self.d["repo"], commit_sha="a"*40, tree_sha="b"*40)
        self.d.update(source_revision=rev, commit_hash=rev["commit_sha"])
        self.path.write_text(json.dumps(dict(diagrams=[self.d])))

        @contextmanager
        def fetched(selected):
            self.assertEqual(selected, rev)
            yield self.root

        with patch.object(analyzer,"find_existing_local_repo",return_value=None), \
             patch.object(source_revision,"checkout",side_effect=ValueError("mismatch")):
            review.backfill()
            self.assertNotIn("packages", json.loads(self.path.read_bytes())["diagrams"][0]["deps"])
        with patch.object(analyzer,"find_existing_local_repo",return_value=self.root), \
             patch.object(source_revision,"checkout",side_effect=fetched) as fetch:
            review.backfill()
            review.backfill()
            fetch.assert_called_once_with(rev)
            self.assertEqual(review.apply([GH],set(),lambda _:None),1)
