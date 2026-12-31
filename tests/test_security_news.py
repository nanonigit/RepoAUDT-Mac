import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Resources/backend"))
import security_news as news
import security_audit_engine as ai

RSS = """<rss><channel><item><title>ExampleApp CVE-2026-12345</title>
<link>https://example.org/post</link><description>Notice</description>
<pubDate>Thu, 31 Dec 2026 02:00:00 GMT</pubDate></item></channel></rss>"""
DATA = [{"repo":"private/example", "deps":{"packages":[{"name":"exampleapp"}]}}]


class InboxTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.box = news.Inbox(self.path)
        with patch.dict(news.SOURCES, {"JVN": "https://jvn.jp/rss/jvn.rdf"}, clear=True):
            self.box.refresh(lambda url: RSS)

    def rows(self):
        return self.box.snapshot(DATA)["items"]

    def test_sources(self):
        self.assertEqual(len(news.SOURCES), 10)
        self.assertEqual(self.rows()[0]["cves"], ["CVE-2026-12345"])
        self.assertEqual(news.parse("Openwall / oss-security", '<a href="2026/12/30/1">Test</a>')[0]["date"], "2026-12-30")
        with self.assertRaises(ValueError):
            news.parse("JVN", RSS.replace("https://example.org/post", "javascript:void(0)"))

    def test_stale(self):
        old = self.rows()
        self.box.refresh(lambda url: "<rss/>")
        self.assertEqual(old, self.rows())
        self.assertTrue(self.box.state["feeds"]["JVN"]["error"])

    def test_hourly(self):
        now = self.box.state["checked"]
        self.assertFalse(self.box.due(now + 3599))
        self.assertTrue(self.box.due(now + 3600))
        self.box.updating = True
        self.assertFalse(self.box.due(now + 3601))

    def test_match(self):
        self.assertEqual(self.rows()[0]["matches"], ["private/example · exampleapp"])
        self.assertFalse(self.box.snapshot([])["items"][0]["matches"])

    def test_dedup(self):
        source = news.parse("JVN", RSS) + news.parse("Ubuntu", RSS.replace("/post", "/patch"))
        result = news.correlate(source, [], {}, 0)
        self.assertEqual(len(result), 1)
        self.assertEqual(len(result[0]["urls"]), 2)
        self.assertTrue(result[0]["patch"])

    def test_save(self):
        self.box.handle({"action":"done","id":self.rows()[0]["id"]}, DATA)
        self.box = news.Inbox(self.path)
        self.assertTrue(self.rows()[0]["done"])
        self.box.state["feeds"]["JVN"]["items"][0]["summary"] = "Correction"
        self.assertFalse(self.rows()[0]["done"])

    def test_ai(self):
        with patch.object(ai, "load_settings", return_value={}), patch.object(
            ai, "choose_active_llm", return_value=("local", "", "test")
        ), patch.object(ai, "call_llm_provider", return_value="要約") as call:
            self.assertEqual(news.summarize(self.rows()[0]), "要約")
            prompt = call.call_args.args[-1]
            self.assertNotIn("private/example", prompt)
            self.assertEqual(json.loads(prompt)["summary"], "Notice")

class ProductEvidenceTest(unittest.TestCase):
    def test_context(self):
        article = news.parse("JVN", RSS.replace("ExampleApp", "SGLang: transfer through endpoints"))
        diagrams = [{"repo":"app", "deps":{"packages":[{"name":"through","version":"1.0.1","ecosystem":"npm"}]}}]
        self.assertFalse(news.correlate(article,diagrams,{},0)[0]["matches"])
        diagrams[0]["deps"]["packages"].append(dict(name="sglang", ecosystem="pip", version="0.5.0", file="uv.lock"))
        vuln = dict(package=dict(ecosystem="pip", name="sglang"), vulnerable_version_range=">= 0.4.0, < 1.0.0", first_patched_version="1.0.0")
        record = dict(cve_id="CVE-2026-12345", type="reviewed", vulnerabilities=[vuln])
        row = news.correlate(article,diagrams,{},0,[record])[0]
        self.assertEqual(row["matches"],["app · sglang"])
        self.assertIn("uv.lock",str(row["evidence"]))
        self.assertIn("1.0.0",str(row["evidence"]))
        diagrams[0]["deps"]["packages"][1]["version"]="1.0.0"
        self.assertFalse(news.correlate(article,diagrams,{},0,[record])[0]["matches"])
        diagrams[0]["deps"]["packages"][1].update(version="0.5.0",ecosystem="npm")
        self.assertFalse(news.correlate(article,diagrams,{},0,[record])[0]["matches"])

    def test_priority_and_scope(self):
        row = news.parse("JVN", RSS)
        pin = dict(name="exampleapp", version="1.0.0", file="package-lock.json", ecosystem="npm")
        finding = dict(title="[exampleapp 1.0.0] CVE-2026-12345", priority_tier="P1", file=pin["file"])
        diagram = dict(repo="org/app", id="xyz", deps=dict(packages=[pin]), coderabbit=dict(action_items=[finding]))
        rule = dict(package=dict(name=pin["name"],ecosystem="npm"), vulnerable_version_range="< 1.1.0",
                    first_patched_version="1.1.0")
        records = [dict(type="reviewed",cve_id="CVE-2026-12345",vulnerabilities=[rule])]
        def check():
            return news.correlate(row,[diagram],{},0,records)[0]["assessments"][0]
        hit = check()
        self.assertEqual((hit["state"],hit["tier"],hit["diagram"],hit["version"],hit["fix"]),
                         ("affected","P1","xyz","1.0.0","1.1.0"))
        finding["suppressed"] = True
        self.assertEqual(check()["tier"], "")
        finding["suppressed"] = False
        pin["version"] = "1.1.0"
        self.assertEqual((check()["state"],check()["tier"]), ("outside",""))
        pin["version"] = "^1"
        self.assertEqual((check()["state"],check()["tier"]), ("unknown",""))

    def test_targeted_recheck(self):
        with tempfile.TemporaryDirectory() as folder:
            box = news.Inbox(Path(folder))
            with patch.dict(news.SOURCES, {"JVN":"https://jvn.jp/rss/jvn.rdf"}, clear=True):
                box.refresh(lambda _: RSS)
                with patch.object(news.review,"backfill"), patch.object(news.review,"apply",return_value=0), \
                     patch.object(news.analyzer,"load_saved_analyses",return_value={"diagrams":[]}), \
                     patch.object(news,"fetch",return_value="[]") as fetch:
                    with patch.object(news.threading,"Thread") as worker:
                        box.handle({"id":"CVE-2026-12345","action":"recheck"},DATA)
                        args = worker.call_args.kwargs
                        args["target"](*args["args"])
                    fetch.assert_called_once_with(news.review.CVE_URL+"CVE-2026-12345")
                    self.assertFalse(box.updating)
