"""Unit tests for RepoAUDT Audit Orchestration & Task Management pipeline."""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Resources" / "backend"))

from audit_orchestrator import (
    approve_task,
    build_remediation_draft,
    dismiss_task,
    reopen_task,
    sync_tasks_from_state,
    verify_tasks_sync,
)


def _complete_diagram(repo: str, sha: str, findings: list, *, incomplete: bool = False) -> dict:
    full_sha = (sha + "0" * 40)[:40]
    return {
        "id": f"diag-{repo.replace('/', '-')}",
        "repo": repo,
        "sync_status": "ok",
        "analyzed_at": "2027-01-02T02:00:00+00:00",
        "source_revision": {"commit_sha": full_sha},
        "github_posture": {"visibility": "PRIVATE", "default_branch_protected": True},
        "coderabbit": {"action_items": findings, "findings": findings},
        "deps": {
            "source_scan": {
                "gitleaks": "complete",
                "gitleaks_git": "complete",
                "trufflehog": "complete",
                "trivy": "complete",
                "semgrep": "partial" if incomplete else "complete",
                "ruff": "complete",
                "checkov": "complete",
                "hadolint": "complete",
            },
            "workflow_scan": {
                "status": "complete",
                "zizmor": "complete",
                "actionlint_status": "complete",
            },
        },
    }


class AuditOrchestratorTest(unittest.TestCase):
    def test_full_pipeline_intake_verify_approve_and_complete_scan_autoclose(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tasks_file = Path(tmpdir) / "tasks.json"
            f_p0 = {
                "fingerprint": "fp-secret-1",
                "priority_tier": "P0",
                "severity": "critical",
                "title": "[gitleaks] Potential exposed credential (openai-api-key)",
                "file": "src/config.ts:6",
                "desc": "Found sk-proj-SECRET1234567890abcdef1234567890 in config",
                "owasp_id": "A04",
                "owasp_label_ja": "暗号化の失敗",
                "owasp_label_en": "Cryptographic Failures",
                "owasp_version": "2025",
            }
            f_p1_fp = {
                "fingerprint": "fp-xss-false-pos",
                "priority_tier": "P1",
                "severity": "high",
                "title": "[Semgrep] dangerouslySetInnerHTML XSS risk",
                "file": "src/static.tsx:20",
                "owasp_id": "A05",
                "owasp_version": "2025",
            }
            f_p2_skip = {
                "fingerprint": "fp-p2-ignored",
                "priority_tier": "P2",
                "severity": "medium",
                "title": "[EOL] Node 18",
                "file": "package.json:1",
            }

            # 1. Scanner intake ingests only P0 & P1 and redacts raw secret values
            board = sync_tasks_from_state(
                {"diagrams": [_complete_diagram("org/app", "11111111aaaa", [f_p0, f_p1_fp, f_p2_skip])]},
                tasks_path=tasks_file,
            )
            self.assertEqual(board["summary"]["total"], 2)
            self.assertEqual(board["summary"]["triage"], 2)
            by_id = {t["id"]: t for t in board["tasks"]}
            self.assertNotIn("sk-proj-SECRET1234567890abcdef1234567890", by_id["fp-secret-1"]["description"])
            self.assertIn("[REDACTED_SECRET]", by_id["fp-secret-1"]["description"])

            # 2. Verifier Agent routes confirmed -> awaiting_approval (+ draft), agreed FP -> false_positive
            def mock_cross_check(_repo, finding, code_context=""):
                if "static.tsx" in finding.get("file", ""):
                    return {
                        "ok": True,
                        "mode": "dual_ai",
                        "consensus": "agreed_false_positive",
                        "consensus_label": "2 AI 一致：誤検知・影響なし",
                        "primary": {"summary": "Static literal HTML only.", "action": ""},
                    }
                return {
                    "ok": True,
                    "mode": "dual_ai",
                    "consensus": "agreed_confirmed",
                    "consensus_label": "2 AI 一致：実コードで要対応",
                    "primary": {"summary": "Live OpenAI key committed in source.", "action": "Revoke key and move to env var"},
                }

            verified = verify_tasks_sync(tasks_path=tasks_file, cross_check_fn=mock_cross_check)
            self.assertEqual(verified["summary"]["awaiting_approval"], 1)
            self.assertEqual(verified["summary"]["false_positive"], 1)
            v_by_id = {t["id"]: t for t in verified["tasks"]}
            draft = v_by_id["fp-secret-1"]["remediation_draft"]
            self.assertIsNotNone(draft)
            self.assertTrue(draft["branch_name"].startswith("fix/audit-"))
            self.assertIn("OWASP Top 10:2025", draft["pr_body"])
            self.assertNotIn("sk-proj-SECRET1234567890abcdef1234567890", draft["pr_body"])

            # 3. Human Approval Gate -> in_progress + issue creation + remediation marker
            marked = []
            approved = approve_task(
                "fp-secret-1",
                create_issue=True,
                tasks_path=tasks_file,
                issue_creator=lambda **kw: {"url": "https://github.com/org/app/issues/42"},
                remediation_marker=lambda task: marked.append(task["id"]),
            )
            self.assertEqual(approved["summary"]["in_progress"], 1)
            self.assertEqual(approved["approved_task"]["issue_url"], "https://github.com/org/app/issues/42")
            self.assertEqual(marked, ["fp-secret-1"])

            # 4. Incomplete scan must NOT auto-close (respects fbec03a invariant)
            deferred = sync_tasks_from_state(
                {"diagrams": [_complete_diagram("org/app", "22222222bbbb", [], incomplete=True)]},
                tasks_path=tasks_file,
            )
            d_by_id = {t["id"]: t for t in deferred["tasks"]}
            self.assertEqual(d_by_id["fp-secret-1"]["stage"], "in_progress")
            self.assertTrue(d_by_id["fp-secret-1"]["incomplete_scan_note"])

            # 5. Complete scan with finding absent -> auto-closes to verified_closed
            closed = sync_tasks_from_state(
                {"diagrams": [_complete_diagram("org/app", "33333333cccc", [], incomplete=False)]},
                tasks_path=tasks_file,
            )
            c_by_id = {t["id"]: t for t in closed["tasks"]}
            self.assertEqual(c_by_id["fp-secret-1"]["stage"], "verified_closed")
            self.assertEqual(c_by_id["fp-secret-1"]["closed_commit"], "33333333cccc")
            self.assertEqual(c_by_id["fp-secret-1"]["incomplete_scan_note"], "")

            # 6. Regression: if finding reappears, automatically reopens to triage
            reopened = sync_tasks_from_state(
                {"diagrams": [_complete_diagram("org/app", "44444444dddd", [f_p0], incomplete=False)]},
                tasks_path=tasks_file,
            )
            r_by_id = {t["id"]: t for t in reopened["tasks"]}
            self.assertEqual(r_by_id["fp-secret-1"]["stage"], "triage")

    def test_dismiss_and_reopen_gates(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tasks_file = Path(tmpdir) / "tasks.json"
            f_p1 = {
                "fingerprint": "fp-ssrf-1",
                "priority_tier": "P1",
                "title": "[CodeQL] js/request-forgery",
                "file": "src/proxy.ts:10",
                "owasp_id": "A01",
                "owasp_version": "2025",
            }
            sync_tasks_from_state(
                {"diagrams": [_complete_diagram("org/api", "aaaa1111bbbb", [f_p1])]},
                tasks_path=tasks_file,
            )
            suppressed = []
            res_dis = dismiss_task(
                "fp-ssrf-1",
                note="Internal allowlisted host",
                tasks_path=tasks_file,
                suppressor=lambda task: suppressed.append(task["fingerprint"]),
            )
            self.assertEqual(res_dis["summary"]["false_positive"], 1)
            self.assertEqual(suppressed, ["fp-ssrf-1"])

            res_reopen = reopen_task("fp-ssrf-1", tasks_path=tasks_file)
            self.assertEqual(res_reopen["summary"]["triage"], 1)

    def test_remediation_draft_never_contains_raw_secret(self):
        draft = build_remediation_draft({
            "repo": "org/app",
            "priority_tier": "P0",
            "title": "Leaked ghp_1234567890abcdefghij1234567890 token",
            "file": "src/env.ts:2",
            "owasp_id": "A04",
        })
        self.assertNotIn("ghp_1234567890abcdefghij1234567890", draft["pr_title"])
        self.assertNotIn("ghp_1234567890abcdefghij1234567890", draft["pr_body"])
        self.assertIn("[REDACTED_SECRET]", draft["pr_body"])

    def test_verifiability_classification_permanent_vs_temporary(self):
        from finding_verification import classify_verifiability

        # 1. Permanent unverifiable (GitHub Actions repo admin settings outside code)
        perm = classify_verifiability({"verification_status": "workflow_pattern_matched_ops_unverified"})
        self.assertEqual(perm["verifiability_status"], "permanent_unverifiable")
        self.assertTrue(perm["verifiability_reason_ja"])
        self.assertEqual(perm["verifiability_unblock_ja"], "")

        # 2. Temporary unverifiable (manifest-only without lockfile -> concrete unblock action)
        temp = classify_verifiability({"verification_status": "manifest_only_unverified"})
        self.assertEqual(temp["verifiability_status"], "temporary_unverifiable")
        self.assertIn("lockfile", temp["verifiability_unblock_ja"])

        # 3. Temporary unverifiable due to incomplete SAST scan on parent diagram
        incomp = classify_verifiability(
            {"verification_status": "prod_reachable_candidate", "category": "sast"},
            diagram=_complete_diagram("org/app", "aaaa1111bbbb", [], incomplete=True),
        )
        self.assertEqual(incomp["verifiability_status"], "temporary_unverifiable")
        self.assertTrue(incomp["verifiability_unblock_ja"])

        # 4. Normal verifiable item
        ok = classify_verifiability({"verification_status": "lock_version_matched"})
        self.assertEqual(ok["verifiability_status"], "verifiable")


if __name__ == "__main__":
    unittest.main()
