import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Resources/backend"))

import credential_review
import verification_recovery
from finding_verification import (
    annotate_verifiability,
    bind_lock_evidence,
    classify_verifiability,
    recovery_route,
)


class Recovery(unittest.TestCase):
    def test_routes(self):
        for value, kind in [
            ("partial", "retry"),
            ("tool_error", "retry"),
            ("not_installed", "install"),
            ("complete", "inspect"),
        ]:
            self.assertEqual(recovery_route({"category": "SAST"}, {"semgrep": value})[0], kind)
        self.assertEqual(recovery_route({"category": "Secrets"}, {"credential_ai": "partial"}), ("local", "AI"))

    def test_lock(self):
        with TemporaryDirectory() as path:
            root = Path(path)
            (root / "package-lock.json").write_text('{"packages":{"node_modules/example":{"version":"1.2.3"}}}')
            item = {"file": "package-lock.json", "title": "[example 1.2.3] CVE-2025-12345", "cve": "CVE-2025-12345"}
            other = dict(item, title="[example 2.0.0] CVE-2025-12345")
            bind_lock_evidence(root, [item, other])
            self.assertEqual(item["lock_versions"], ["1.2.3"])
            self.assertNotIn("lock_versions", other)

    def test_monorepo_yarn_pnpm_poetry_requirements_and_aggregated_titles(self):
        with TemporaryDirectory() as path:
            root = Path(path)
            front = root / "packages" / "front"
            front.mkdir(parents=True)
            (front / "yarn.lock").write_text(
                'next@^13.1.0:\n  version "13.1.2"\n  resolved "https://registry.yarnpkg.com/next/-/next-13.1.2.tgz"\n',
                encoding="utf-8",
            )
            (root / "pnpm-lock.yaml").write_text(
                "packages:\n  /@babel/traverse@7.22.5:\n    resolution: {integrity: sha512-xxx}\n",
                encoding="utf-8",
            )
            (root / "poetry.lock").write_text(
                '[[package]]\nname = "urllib3"\nversion = "1.26.15"\n',
                encoding="utf-8",
            )
            (root / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")

            f_yarn = {
                "file": "packages/front/yarn.lock",
                "title": "[依存関係脆弱性集約] next v13.1.2 (CVE-2024-34351 等 3件)",
                "category": "SCA",
            }
            f_pnpm = {
                "file": "pnpm-lock.yaml",
                "title": "[Trivy] @babel/traverse: 任意コード実行",
                "package_name": "@babel/traverse",
                "installed_version": "7.22.5",
                "category": "SCA",
            }
            f_poetry = {
                "file": "poetry.lock",
                "title": "[urllib3 1.26.15] CVE-2023-45803",
                "category": "SCA",
            }
            f_req = {
                "file": "requirements.txt",
                "title": "[requests 2.31.0] CVE-2024-35195",
                "category": "SCA",
            }

            bind_lock_evidence(root, [f_yarn, f_pnpm, f_poetry, f_req])
            self.assertEqual(f_yarn.get("lock_versions"), ["13.1.2"])
            self.assertEqual(f_pnpm.get("lock_versions"), ["7.22.5"])
            self.assertEqual(f_poetry.get("lock_versions"), ["1.26.15"])
            self.assertEqual(f_req.get("lock_versions"), ["2.31.0"])

    def test_corrupt_lockfile_marked_parse_error_not_missing(self):
        with TemporaryDirectory() as path:
            root = Path(path)
            (root / "package-lock.json").write_text("{corrupt json", encoding="utf-8")
            item = {"file": "package-lock.json", "title": "[lodash 4.17.20] CVE-2021-23337", "category": "SCA"}
            bind_lock_evidence(root, [item])
            self.assertEqual(item.get("lockfile_status"), "parse_error")
            self.assertTrue(item.get("lockfile_error"))

    def test_granular_verification_states_and_confirmations(self):
        # 1. Dependency lockfile missing
        dep_item = {
            "category": "SCA",
            "verification_status": "manifest_only_unverified",
            "file": "package.json",
            "title": "[next 13.1.2] CVE-2024-34351",
        }
        v_dep = classify_verifiability(dep_item)
        self.assertEqual(v_dep["verification_state"], "dep_version_unconfirmed")
        self.assertEqual(v_dep["verifiability_status"], "temporary_unverifiable")

        # 2. Semgrep partial -> scanner_failed (NOT tool_missing)
        sast_item = {"category": "SAST", "title": "[semgrep] var-in-href"}
        v_sast = classify_verifiability(
            sast_item,
            diagram={"coderabbit": {"source_scan": {"semgrep": "partial"}}},
        )
        self.assertEqual(v_sast["verification_state"], "scanner_failed")

        # 3. Tool not installed -> tool_missing
        v_missing = classify_verifiability(
            sast_item,
            diagram={"coderabbit": {"source_scan": {"semgrep": "not_installed"}}},
        )
        self.assertEqual(v_missing["verification_state"], "tool_missing")

        # 4. AI credential review unavailable -> ai_review_pending
        cred_item = {
            "category": "Secrets",
            "priority_tier": "P0",
            "credential_review": {"provider": "unavailable", "status": "needs_review"},
        }
        v_ai = classify_verifiability(cred_item)
        self.assertEqual(v_ai["verification_state"], "ai_review_pending")

        # 5. GitHub ops unverified -> github_permission_missing, then verified once read-only check succeeds
        gh_item = {
            "category": "CI/CD",
            "verification_status": "workflow_pattern_matched_ops_unverified",
            "file": ".github/workflows/deploy.yml",
        }
        self.assertEqual(classify_verifiability(gh_item)["verification_state"], "github_permission_missing")
        gh_item["github_admin_verification"] = {"verified": True, "checked_at": "2027-01-02T00:00:00Z"}
        self.assertEqual(classify_verifiability(gh_item)["verification_state"], "verified")

        # 6. External system pending -> verified once external_review is recorded
        ext_item = {
            "category": "SAST",
            "verification_status": "stored_preview_traced",
            "file": "src/pages/news.tsx",
        }
        self.assertEqual(classify_verifiability(ext_item)["verification_state"], "external_system_pending")
        ext_item["external_review"] = {"status": "verified", "reviewer": "naoki", "evidence": "CMS sanitizes HTML"}
        self.assertEqual(classify_verifiability(ext_item)["verification_state"], "verified")

    def test_ai_fallback_primary_to_secondary_to_local(self):
        features = {
            "file": "src/config.ts",
            "line": 10,
            "rule_id": "generic-api-key",
            "scanner": "gitleaks",
            "excerpt": "const key = '<REDACTED>';",
        }
        with (
            patch.object(credential_review, "primary", return_value=None) as m_prim,
            patch.object(credential_review, "secondary", return_value=None) as m_sec,
            patch.object(
                credential_review,
                "local",
                return_value="credential",
            ) as m_loc,
        ):
            verdict, provider = credential_review.decide(features)
            self.assertEqual(verdict, "credential")
            self.assertEqual(provider, "local")
            self.assertEqual(m_prim.call_count, 1)
            self.assertEqual(m_sec.call_count, 1)
            self.assertEqual(m_loc.call_count, 1)

    def test_scanner_failure_classification(self):
        self.assertEqual(verification_recovery.classify_scanner_failure("Command timed out after 90s"), "timeout")
        self.assertEqual(verification_recovery.classify_scanner_failure("Killed: 9 out of memory"), "memory")
        self.assertEqual(verification_recovery.classify_scanner_failure("failed to download vulnerability DB"), "db_update")
        self.assertEqual(verification_recovery.classify_scanner_failure("trivy: command not found"), "not_installed")

    def test_reverify_diff_distinguishes_not_detected_from_became_verifiable(self):
        before = {
            "fp1": {"repo": "org/app", "verifiability_status": "temporary_unverifiable", "verification_state": "dep_version_unconfirmed"},
            "fp2": {"repo": "org/app", "verifiability_status": "temporary_unverifiable", "verification_state": "ai_review_pending"},
            "fp3": {"repo": "org/app", "verifiability_status": "temporary_unverifiable", "verification_state": "scanner_failed"},
        }
        after = {
            "fp1": {"repo": "org/app", "verifiability_status": "verifiable", "verification_state": "verified"},
            "fp2": {"repo": "org/app", "verifiability_status": "temporary_unverifiable", "verification_state": "ai_review_pending"},
            # fp3 disappeared (not re-detected) -> MUST NOT be counted as became_verifiable
        }
        diff = verification_recovery.compute_reverify_diff(before, after, failed_steps=0)
        self.assertEqual(diff["before_unverifiable"], 3)
        self.assertEqual(diff["became_verifiable"], 1)
        self.assertEqual(diff["still_unconfirmed"], 1)
        self.assertEqual(diff["not_detected"], 1)
        self.assertEqual(diff["execution_failed"], 0)

    def test_manual_confirmation_requests_generation(self):
        state = {
            "diagrams": [
                {
                    "title": "plusimpact/demo",
                    "url": "https://github.com/plusimpact/demo",
                    "coderabbit": {
                        "action_items": [
                            {
                                "priority_tier": "P1",
                                "title": "[semgrep] dangerouslySetInnerHTML",
                                "file": "src/News.tsx:42",
                                "verifiability_status": "permanent_unverifiable",
                                "verification_state": "external_system_pending",
                                "verifiability_reason_ja": "CMS出力のサニタイズ有無は外部確認が必要",
                            }
                        ]
                    },
                }
            ]
        }
        md = verification_recovery.build_manual_confirmation_requests(state, tier="P1", lang="ja")
        self.assertIn("plusimpact/demo", md)
        self.assertIn("src/News.tsx:42", md)


if __name__ == "__main__":
    unittest.main()
