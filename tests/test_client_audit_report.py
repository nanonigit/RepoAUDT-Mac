import contextlib
import json
from http.server import ThreadingHTTPServer
from pathlib import Path
import sys
from threading import Thread
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Resources" / "backend"))

from client_audit_report import (
    _build_review_pages,
    autofill_client_report_draft,
    build_client_report_pages,
    build_portfolio_client_report_pages,
    create_client_report_draft,
    report_readiness,
    select_diagram,
)

SHA = "a" * 40

def repo(findings=None):
    return {"id": "test", "repo": "sample/review", "source_revision": {"commit_sha": SHA},
            "coderabbit": {"findings": findings or []}}

def finding(n, tier="P2", **kw):
    return {"title": f"Synthetic {n}", "file": f"src/file{n}.ts:12", "priority_tier": tier, **kw}

class ReportTest(unittest.TestCase):
    def test_exact_unambiguous_scope(self):
        d = repo()
        self.assertIs(select_diagram([d, {**d, "is_root": True}], "sample/review"), d)
        self.assertIsNone(select_diagram([d], "review"))
        self.assertIsNone(select_diagram([d, dict(d)], "sample/review"))

    def test_missing_audit_or_commit(self):
        with self.assertRaises(ValueError):
            build_client_report_pages({"repo": "sample/review"})
        with self.assertRaises(ValueError):
            build_client_report_pages({"repo": "sample/review", "commit_hash": SHA})

    def test_bilingual_and_not_safety_guarantee(self):
        ja = build_client_report_pages(repo())
        en = build_client_report_pages(repo(), "en")
        self.assertEqual(len(ja), 1)
        self.assertIn(SHA, ja[0])
        self.assertIn("安全性の保証ではありません", ja[0])
        self.assertIn("No findings does not establish safety", en[0])

    def test_paginated_prioritized_and_never_embeds_raw_evidence(self):
        items = [finding(i) for i in range(1, 9)]
        items.append(finding(99, "P0", scanner="gitleaks", desc="CONFIDENTIAL_RAW", verification_evidence=["PRIVATE_EXCERPT"], file="../private-key.txt"))
        items.append(finding(100, "P1", cve="CVE-2026-12345", desc="<script>alert(1)</script>"))
        items.append(finding(101, "P1", suppressed=True))
        items.append(finding(102, "P1", file="/Users/someone/private.ts"))
        pages = build_client_report_pages(repo(items), "en")
        full = "".join(pages)
        self.assertEqual(len(pages), 3)
        self.assertIn("1/3", pages[0])
        self.assertIn("3/3", pages[2])
        self.assertIn("R-001 · P0 · Possible secret exposure", pages[1])
        self.assertIn("CVE-2026-12345", pages[1])
        self.assertIn("Detail rows shown: 11 / 11", pages[0])
        for excluded in ("CONFIDENTIAL_RAW", "PRIVATE_EXCERPT", "<script>", "private-key.txt", "file101.ts", "/Users/someone"):
            self.assertNotIn(excluded, full)

    def test_synthetic_http_routes_preserve_legacy_pdf(self):
        import server
        with patch.object(server.analyzer, "load_saved_analyses", return_value={"diagrams": [repo([finding(1)])]}):
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.RepoAUDTRequestHandler)
            thread = Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{httpd.server_port}"
                with urlopen(base + "/api/report/client-pdf-html?repo=sample%2Freview") as response:
                    data = json.load(response)
                    self.assertEqual(len(data["pages"]), 2)
                with urlopen(base + "/api/report/pdf-html?repo=sample%2Freview") as response:
                    self.assertIn("html", json.load(response))
                with self.assertRaises(HTTPError) as error:
                    urlopen(base + "/api/report/client-pdf-html?repo=review")
                self.assertEqual(error.exception.code, 404)
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join()

    def test_veteran_autofill_and_executive_review_pages(self):
        items = [
            finding(1, "P0", scanner="gitleaks", category="secrets", desc="sk-proj-FAKE1234567890abcdef1234567890"),
            finding(2, "P0", scanner="gitleaks", category="secrets", file="__test__/form.test.tsx:10"),
            finding(3, "P1", cve="GHSA-2464-fhr4-w9xw", package_name="next", installed="15.3.6", fixed_version="15.5.28", lock_versions=["15.5.29"], verification_status="lock_version_differs_fixed"),
            finding(4, "P1", category="sast", verification_status="stored_preview_traced", remediation_queue="security_p1_xss"),
        ]
        draft = create_client_report_draft(repo(items))
        filled = autofill_client_report_draft(draft, lang="ja", apply_recommended_status=True)
        filled["client_name"] = "テスト株式会社"
        filled["recipient"] = "開発本部 御中"
        filled["author"] = "主任監査員"
        filled["reviewer"] = "レビュー責任者"
        filled["preflight"] = {k: True for k in filled["preflight"]}

        readiness = report_readiness(filled, lang="ja")
        self.assertTrue(readiness["ready"], readiness["errors"])

        pages = _build_review_pages(filled, lang="ja", final=True)
        full = "".join(pages)
        self.assertGreaterEqual(len(pages), 5)
        self.assertIn("正式提出版", pages[0])
        self.assertIn("テスト株式会社", pages[0])
        self.assertIn("1. エグゼクティブサマリー", full)
        self.assertIn("2. 監査範囲・手法・前提制約", full)
        self.assertIn("3. 優先度別 修正ロードマップ", full)
        self.assertIn("4. 指摘事項 詳細レポート", full)
        self.assertNotIn("sk-proj-FAKE1234567890abcdef1234567890", full)

    def test_portfolio_client_report_pages(self):
        d1 = repo([finding(1, "P0", scanner="gitleaks", category="secrets", desc="ghp_FAKE1234567890abcdef1234567890")])
        d2 = {**repo([finding(2, "P1", cve="CVE-2026-99999")]), "id": "test2", "repo": "sample/api"}
        pages = build_portfolio_client_report_pages(
            [d1, d2],
            meta={"client_name": "サンプル株式会社", "recipient": "CTO", "final": True},
            lang="ja",
        )
        full = "".join(pages)
        self.assertGreaterEqual(len(pages), 4)
        self.assertIn("全リポジトリ横断 セキュリティ監査報告書", pages[0])
        self.assertIn("サンプル株式会社", pages[0])
        self.assertIn("2. リポジトリ別リスクマトリクス", full)
        self.assertIn("sample/review", full)
        self.assertIn("sample/api", full)
        self.assertNotIn("ghp_FAKE1234567890abcdef1234567890", full)

if __name__ == "__main__":
    unittest.main()
