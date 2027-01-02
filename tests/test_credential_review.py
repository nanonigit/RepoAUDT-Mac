import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Resources/backend"))
import credential_review as cr


class ReviewTests(unittest.TestCase):
    def test_quota(self):
        with (
            patch.object(cr, "primary", side_effect=RuntimeError("quota")),
            patch.object(cr, "local", return_value="benign") as fallback,
        ):
            self.assertEqual(cr.decide({"use": "image"}), ("benign", "local"))
            fallback.assert_called_once()

    def test_offline(self):
        with (
            patch.object(cr, "primary", return_value="invalid"),
            patch.object(cr, "local", side_effect=TimeoutError),
        ):
            self.assertEqual(cr.decide({}), ("unknown", "unavailable"))

    def test_no_ai_only_dismissal(self):
        for verdict in ("benign", "unknown", "credential"):
            self.assertNotEqual(cr.classify("unknown", verdict, False), "excluded")
        self.assertEqual(cr.classify("image", "unknown", False), "review")
        self.assertEqual(cr.classify("image", "benign", True), "urgent")

    def test_provider_input_and_retriage(self):
        from tempfile import TemporaryDirectory

        from finding_verification import enrich_finding_verification
        from triage_engine import triage_and_validate_findings

        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "config.ts").write_text("const apiKey = 'sensitive-DO-NOT-SEND';")
            record = {
                "file": "config.ts:1",
                "scanner": "trufflehog",
                "title": "Secret",
                "category": "secrets",
                "priority_tier": "P0",
                "severity": "critical",
            }
            with (
                patch.object(cr, "primary", return_value="credential") as provider,
                patch.object(cr, "local") as local,
            ):
                reviewed = cr.Review(root).apply([record])
                self.assertNotIn("sensitive", str(provider.call_args))
                self.assertNotIn("config.ts", str(provider.call_args))
                local.assert_not_called()
            checked = triage_and_validate_findings(reviewed, kev_set=set())[0]
            enrich_finding_verification(checked)
            self.assertEqual(checked["priority_tier"], "P1")
            self.assertEqual(checked["verification_status"], "credential_likely")

    def test_cdn_exact_match_and_unavailable(self):
        import json
        import tempfile

        import source_scanners

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            token = "a" * 32
            src = f'image: "https://prcdn.freetls.fastly.net/release_image/1/2/1-2-{token}-10x20.jpg",'
            item = {
                "Raw": token,
                "DetectorName": "FastlyPersonalToken",
                "Verified": False,
                "SourceMetadata": {"Data": {"Filesystem": {"file": "a.ts", "line": 1}}},
            }

            def check(text, verdict, **opts):
                (root / "a.ts").write_text(text)
                with (
                    cr.session(root) as r,
                    patch.object(cr, "decide", return_value=verdict),
                ):
                    values = source_scanners.parse_trufflehog(
                        json.dumps({**item, **opts}), str, root
                    )
                    result = r.apply(values)
                    self.assertNotIn(token, str(r.log))
                    return result

            ok = ("benign", "local")
            self.assertFalse(check(src, ok))
            self.assertTrue(check(src + ' token = "another"', ok))
            self.assertTrue(check(src, ok, Raw="different"))
            self.assertEqual(check(src, ok, Verified=True)[0]["priority_tier"], "P0")
            result = check(src, ("unknown", "unavailable"))[0]
            self.assertEqual(result["verification_status"], "credential_review")
            self.assertIn("AI検証未完了", result["priority_reason"])


class HistoryTests(unittest.TestCase):
    def test_repeat_and_changed_usage(self):
        with patch.object(
            cr,
            "decide",
            side_effect=[
                ("benign", "local"),
                ("unknown", "unavailable"),
                ("credential", "local"),
            ],
        ) as ai:
            before = cr.Review(".")
            before.assess("a:1", "x", "image")
            after = cr.Review(".")
            after.assess("a:1", "x", "image")
            after.assess("a:1", "x", "auth")
            cr.link_prior_reviews(after.log, before.log)
            self.assertTrue(after.log[0]["previously_excluded"])
            self.assertEqual(after.log[0]["decision"], "review")
            self.assertNotIn("previously_excluded", after.log[1])
            self.assertEqual(after.log[1]["decision"], "likely")
            self.assertEqual(ai.call_count, 3)

    def test_provider_specific_secret_stays_p0_when_unverified(self):
        item = {
            "file": "dist/config.js:10",
            "scanner": "gitleaks",
            "rule_id": "openai-api-key",
            "title": "[gitleaks] Potential exposed credential (openai-api-key)",
            "category": "secrets",
            "priority_tier": "P0",
            "credential_review": {
                "use": "assignment",
                "verdict": "unknown",
                "provider": "unavailable",
                "decision": "review",
                "reason": "認証情報の代入候補",
            },
        }
        cr.restore(item)
        self.assertEqual(item["priority_tier"], "P0")
        self.assertEqual(item["remediation_queue"], "security_p0_secret")

        generic = {
            "file": "src/lib/auth.ts:9",
            "scanner": "gitleaks",
            "rule_id": "generic-api-key",
            "title": "[gitleaks] Potential exposed credential (generic-api-key)",
            "category": "secrets",
            "priority_tier": "P0",
            "credential_review": {
                "use": "assignment",
                "verdict": "unknown",
                "provider": "unavailable",
                "decision": "review",
                "reason": "認証情報の代入候補",
            },
        }
        cr.restore(generic)
        self.assertEqual(generic["priority_tier"], "P1")
