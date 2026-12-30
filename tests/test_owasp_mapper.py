"""Unit tests for offline deterministic OWASP Top 10:2025 mapper, GitHub refresh, and PDF tables."""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Resources" / "backend"))

from owasp_mapper import (
    BUILTIN_OWASP_VERSION,
    OWASP_TOP10_2025,
    annotate_owasp,
    classify_owasp_top10,
    get_active_standard_version,
    get_owasp_catalog_status,
    refresh_owasp_catalog,
    summarize_owasp_top10,
)
from triage_engine import triage_and_validate_findings
from client_audit_report import (
    build_client_report_pages,
    build_portfolio_client_report_pages,
)

SHA = "b" * 40


class OwaspMapper2025Test(unittest.TestCase):
    def test_all_ten_categories_2025_mapping(self):
        cases = [
            ("A01", {"rule_id": "js/path-injection", "title": "[CodeQL] js/path-injection (download.ts)"}),
            ("A01", {"rule_id": "js/request-forgery", "title": "[CodeQL] js/request-forgery ([...slug].ts)"}),  # SSRF merged into A01 in 2025
            ("A02", {"scanner": "checkov", "rule_id": "CKV_AWS_20", "title": "[Checkov] S3 Bucket has an ACL defined which allows public READ access"}),
            ("A02", {"scanner": "zizmor", "rule_id": "artipacked", "title": "[zizmor] artipacked credential persistence"}),
            ("A03", {"scanner": "osv", "title": "[OSV脆弱性検出] CVE-2025-29927 in next@15.2.0"}),
            ("A03", {"scanner": "eol", "title": "[EOL] Node.js 18 サポート終了"}),
            ("A03", {"scanner": "zizmor", "rule_id": "unpinned-uses", "title": "[zizmor] unpinned GitHub Actions reference"}),
            ("A04", {"scanner": "gitleaks", "title": "[gitleaks] Potential exposed credential (openai-api-key)"}),
            ("A04", {"rule_id": "js/insecure-randomness", "title": "[CodeQL] js/insecure-randomness (token.ts)"}),
            ("A05", {"rule_id": "js/xss", "title": "[Semgrep] dangerouslySetInnerHTML XSS risk"}),
            ("A05", {"title": "[GitHub Actions監査] `${{ ... }}` によるシェルインジェクションリスク", "file": ".github/workflows/ci.yml:31"}),
            ("A06", {"rule_id": "js/missing-rate-limiting", "title": "[CodeQL] js/missing-rate-limiting (auth.ts)"}),
            ("A07", {"title": "[AI監査] JWT signature verification bypassed on admin login (authentication)"}),
            ("A08", {"title": "[Semgrep] Insecure yaml.load deserialization detected"}),
            ("A09", {"scanner": "checkov", "rule_id": "CKV_AWS_35", "title": "[Checkov] Ensure CloudTrail logs are encrypted at rest using KMS"}),
            ("A10", {"rule_id": "js/stack-trace-exposure", "title": "[CodeQL] js/stack-trace-exposure (api.ts)"}),
        ]
        for expected_id, item in cases:
            with self.subTest(expected=expected_id, title=item.get("title")):
                res = classify_owasp_top10(item)
                self.assertIsNotNone(res)
                self.assertEqual(res["id"], expected_id)
                self.assertEqual(res["version"], BUILTIN_OWASP_VERSION)
                self.assertTrue(res["name_ja"])
                self.assertTrue(res["name_en"])

    def test_cwe_priority_2025(self):
        # CWE-918 (SSRF) is A01 in 2025
        res_ssrf = classify_owasp_top10({"title": "Generic network call (CWE-918)", "cwe_ids": ["CWE-918"]})
        self.assertIsNotNone(res_ssrf)
        self.assertEqual(res_ssrf["id"], "A01")

        # CWE-209 (Error message info exposure) is A10 in 2025
        res_err = classify_owasp_top10({"title": "Error response detail", "cwe": "CWE-209"})
        self.assertIsNotNone(res_err)
        self.assertEqual(res_err["id"], "A10")

        # CWE-89 (SQLi) is A05 in 2025
        res_sql = classify_owasp_top10({"title": "Database helper issue", "cwe": "CWE-89"})
        self.assertIsNotNone(res_sql)
        self.assertEqual(res_sql["id"], "A05")

    def test_non_security_lints_return_none_and_are_excluded(self):
        lint_items = [
            {"scanner": "ruff", "rule_id": "F401", "title": "[ruff] F401 `os` imported but unused"},
            {"title": "肥大化モジュール (909行) の責務分離とテスト容易性向上 (auth-context.tsx)"},
            {"title": "非同期 fetch 通信のタイムアウト制御 (AbortSignal) 追加 (auth-context.tsx:123)"},
            {"remediation_queue": "code_quality_lint", "title": "Unused variable warning"},
        ]
        for item in lint_items:
            with self.subTest(title=item.get("title")):
                self.assertIsNone(classify_owasp_top10(item))

        summary = summarize_owasp_top10(lint_items)
        self.assertEqual(len(summary), 10)
        self.assertTrue(all(row["total"] == 0 and row["status"] == "clean" for row in summary))

    def test_legacy_2021_saved_finding_auto_reclassifies_to_2025(self):
        # Saved 2021 item had SSRF as A10 and gitleaks as A02
        legacy_findings = [
            {
                "rule_id": "js/request-forgery",
                "title": "[CodeQL] js/request-forgery",
                "priority_tier": "P1",
                "owasp_id": "A10",
                "owasp_version": "2021",
            },
            {
                "scanner": "gitleaks",
                "title": "[gitleaks] Potential exposed credential",
                "priority_tier": "P0",
                "owasp_id": "A02",
                "owasp_version": "2021",
            },
        ]
        rows = summarize_owasp_top10(legacy_findings)
        by_id = {r["id"]: r for r in rows}
        self.assertEqual(by_id["A01"]["p1"], 1)  # SSRF re-mapped to A01
        self.assertEqual(by_id["A10"]["total"], 0)
        self.assertEqual(by_id["A04"]["p0"], 1)  # Secret re-mapped to A04
        self.assertEqual(by_id["A02"]["total"], 0)

        # Direct annotate_owasp also upgrades owasp_version -> "2025"
        item = dict(legacy_findings[0])
        annotate_owasp(item)
        self.assertEqual(item["owasp_id"], "A01")
        self.assertEqual(item["owasp_version"], "2025")

    def test_refresh_owasp_catalog_detects_new_year_and_falls_back_offline(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_file = Path(tmpdir) / "owasp_catalog_cache.json"

            # 1. Offline fallback returns builtin 2025 cleanly
            def offline_fetch(_url):
                raise OSError("Network unreachable")

            st_off = refresh_owasp_catalog(force=True, cache_path=cache_file, fetcher=offline_fetch)
            self.assertEqual(st_off["active_version"], "2025")
            self.assertEqual(st_off["source"], "builtin")
            self.assertFalse(st_off["update_available"])

            # 2. Mock GitHub upstream publishing 2029 directory
            def mock_fetch(url):
                if url.endswith("/contents/"):
                    return [
                        {"type": "dir", "name": "2021"},
                        {"type": "dir", "name": "2025"},
                        {"type": "dir", "name": "2029"},
                        {"type": "file", "name": "README.md"},
                    ]
                return [
                    {"type": "file", "name": f"A{i:02d}_2029-Category_{i:02d}.md"}
                    for i in range(1, 11)
                ]

            st_new = refresh_owasp_catalog(force=True, cache_path=cache_file, fetcher=mock_fetch)
            self.assertEqual(st_new["upstream_latest_version"], "2029")
            self.assertTrue(st_new["update_available"])
            self.assertEqual(st_new["active_version"], "2029")
            self.assertEqual(st_new["source"], "github_cache")
            self.assertTrue(st_new["checked_at"])
            self.assertEqual(get_active_standard_version(cache_file), "2029")
            self.assertEqual(get_owasp_catalog_status(cache_file)["upstream_latest_version"], "2029")

    def test_triage_engine_attaches_owasp_2025_fields(self):
        triaged = triage_and_validate_findings([
            {"scanner": "gitleaks", "title": "[gitleaks] Potential exposed credential (generic-api-key)", "file": "src/a.ts:1"},
            {"scanner": "ruff", "rule_id": "F401", "title": "[ruff] F401 unused import", "file": "src/b.py:2"},
        ])
        by_file = {it["file"]: it for it in triaged}
        self.assertEqual(by_file["src/a.ts:1"].get("owasp_id"), "A04")
        self.assertEqual(by_file["src/a.ts:1"].get("owasp_version"), "2025")
        self.assertNotIn("owasp_id", by_file["src/b.py:2"])

    def test_client_reports_include_owasp_2025_a01_to_a10_table(self):
        diagram = {
            "id": "repo-1",
            "repo": "sample/owasp-app",
            "source_revision": {"commit_sha": SHA},
            "coderabbit": {
                "findings": [
                    {"title": "[gitleaks] Potential exposed credential", "file": "src/auth.ts:9", "priority_tier": "P0", "scanner": "gitleaks"},
                    {"title": "[CodeQL] js/request-forgery", "file": "src/proxy.ts:40", "priority_tier": "P1", "rule_id": "js/request-forgery"},
                ]
            },
        }
        for lang in ("ja", "en"):
            single_html = "".join(build_client_report_pages(diagram, lang=lang))
            portfolio_html = "".join(build_portfolio_client_report_pages([diagram], lang=lang))
            for html in (single_html, portfolio_html):
                self.assertIn("OWASP Top 10:2025", html)
                for code in ("A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"):
                    self.assertIn(f"<b>{code}</b>", html)


if __name__ == "__main__":
    unittest.main()
