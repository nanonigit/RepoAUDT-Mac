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
