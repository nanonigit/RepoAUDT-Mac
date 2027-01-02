"""Unit tests for lightweight HEAD commit monitoring in SyncDaemon."""

from __future__ import annotations

import plistlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BACKEND_DIR = Path(__file__).resolve().parents[1] / "Resources" / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import server  # noqa: E402


class TestCommitMonitor(unittest.TestCase):
    def test_review_notices(self):
        import notifier
        for blocked,label in [(True,"検証不能"), (False,"要確認")]:
            messages = notifier._build_notification_messages(
                [dict(repo="demo",resolved_count=5,verification_blocked=blocked)], {})
            for message in messages:
                self.assertNotIn("解消",message)
                self.assertIn(label,message)

    def test_old_undetected_request(self):
        state = dict(remediation_requests={"old":dict(repo="demo",status="resolved",resolution_evidence="undetected")})
        summary = server.analyzer.get_remediation_summary(state)
        self.assertEqual(summary["requested_count"],1)
        self.assertEqual(summary["resolved_count"],0)
        old = state["remediation_requests"]["old"]
        old.pop("resolution_evidence")
        self.assertEqual(server.analyzer.get_remediation_summary(state)["resolved_count"], 0)
        self.assertEqual(old["status"], "resolved")
        old["resolution_evidence"] = "manual"
        self.assertEqual(server.analyzer.get_remediation_summary(state)["resolved_count"], 1)
        # Historical closure with a recorded resolved_commit stays resolved
        state_commit = dict(remediation_requests={"fixed": dict(
            repo="demo", status="resolved", resolved_commit="1a12cd02", resolution_evidence="undetected"
        )})
        summary_commit = server.analyzer.get_remediation_summary(state_commit)
        self.assertEqual(summary_commit["resolved_count"], 1)
        self.assertEqual(summary_commit["requested_count"], 0)

    def setUp(self):
        # Never send fixture results to macOS or a configured webhook.
        patcher = mock.patch("notifier.dispatch_monitor_notifications")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_git_timeout_persisted_and_safe(self):
        import source_revision
        import subprocess
        import json
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(server, "_monitor_events_path", return_value=Path(tmp)/"events"), \
             mock.patch.object(server, "_monitor_config_path", return_value=Path(tmp)/"config"), \
             mock.patch.object(server, "_revocations_path", return_value=Path(tmp)/"rev"), \
             mock.patch.object(server.analyzer, "load_saved_analyses", return_value={"diagrams": [
                 dict(id="id", repo="fixture/site", github_url="https://github.com/fixture/site",
                      commit_hash="a"*40)]}), \
             mock.patch.object(server.audit_evidence, "repository_status", return_value={"head": "b"*40}), \
             mock.patch.object(server.audit_evidence, "monitor_history", return_value=([], False)), \
             mock.patch.object(server.analyzer, "record_sync_status") as sync:
            def fail(url):
                with mock.patch.object(source_revision, "installed_github_cli", return_value=None), \
                     mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("private-test-data", 900)):
                    source_revision.run_git(Path(tmp), ["fetch"], timeout=900)
            with mock.patch.object(server, "_shared_repo_audit", side_effect=fail):
                server.SyncDaemon().check_once()
            status = server.SyncDaemon().status_dict()
            row = status["detected_updates"][0]
            self.assertEqual(status["observed_heads"]["id"], "b"*40)
            self.assertEqual((row["phase"], row["error_step"], row["error_code"], row["timeout_seconds"]),
                             ("failed", "fetch", "timeout", 900))
            self.assertTrue(row["failed_at"])
            self.assertEqual(sync.call_args.kwargs["sync_status"], "timeout")
            self.assertNotIn("private-test-data", json.dumps(status))

    def test_git_error_redacts_stderr(self):
        import source_revision
        with mock.patch.object(source_revision, "installed_github_cli", return_value=None), \
             mock.patch.object(source_revision.subprocess, "run", return_value=mock.Mock(
                 returncode=128, stderr="authentication failed private-test-data")):
            with self.assertRaises(source_revision.GitSourceError) as err:
                source_revision.run_git(Path("."), ["fetch"])
            self.assertEqual(str(err.exception), "Git fetch: access")

    def test_background_result_replaces_running_event_on_poll(self):
        import json
        import os
        with tempfile.TemporaryDirectory() as tmp:
            events = Path(tmp) / "events.json"
            with mock.patch.object(server, "_monitor_events_path", return_value=events), \
                 mock.patch.object(server, "_monitor_config_path", return_value=Path(tmp) / "config"), \
                 mock.patch.object(server, "_revocations_path", return_value=Path(tmp) / "revocations"):
                daemon = server.SyncDaemon()
                row = dict(event_id="fixture", repo="example/site", new_commit="abc1234",
                           detected_at="2026-01-01T00:00:00Z", monitor_pid=os.getpid())
                for t, phase in enumerate(("running", "completed"), 1):
                    events.write_text(json.dumps({"detected_updates": [dict(row, phase=phase)]}))
                    os.utime(events, (t, t))
                    updates = daemon.status_dict()["detected_updates"]
                    self.assertEqual([u["phase"] for u in updates], [phase])

    def test_notification_routes_without_real_delivery(self):
        import notifier
        with mock.patch.object(notifier, "_enqueue_app_native_notification") as enqueue, \
             mock.patch.object(notifier.subprocess, "run") as run:
            enqueue.return_value = True
            self.assertTrue(notifier.send_macos_notification("test", "text")[0])
            run.assert_not_called()
            enqueue.return_value = False
            run.return_value.returncode = 0
            self.assertTrue(notifier.send_macos_notification("test", "text")[0])
            self.assertEqual(run.call_args.args[0], [
                "/Applications/RepoAUDT Mac.app/Contents/MacOS/RepoAUDT Mac", "--notify-only"])
            run.return_value.returncode = 1
            self.assertFalse(notifier.send_macos_notification("test", "text")[0])
            self.assertEqual(run.call_count, 2)

    def test_check_once_reanalyzes_only_repos_with_new_head_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "commit_monitor.json"
            rev_file = Path(tmp) / "secret_revocations.json"
            ev_file = Path(tmp) / "monitor_events.json"
            with mock.patch.object(server, "_monitor_config_path", return_value=cfg_file), \
                 mock.patch.object(server, "_revocations_path", return_value=rev_file), \
                 mock.patch.object(server, "_monitor_events_path", return_value=ev_file):
                daemon = server.SyncDaemon(interval_sec=300)

                saved_state = {
                    "diagrams": [
                        {
                            "id": "org-root",
                            "is_root": True,
                            "github_url": "https://github.com/example-org",
                        },
                        {
                            "id": "repo-1",
                            "repo": "example-org/unchanged",
                            "github_url": "https://github.com/example-org/unchanged",
                            "commit_hash": "1111111",
                            "source_revision": {"commit_sha": "1" * 40},
                        },
                        {
                            "id": "repo-2",
                            "repo": "example-org/updated",
                            "github_url": "https://github.com/example-org/updated",
                            "commit_hash": "2222222",
                            "source_revision": {"commit_sha": "2" * 40},
                            "coderabbit": {
                                "action_items": [
                                    {
                                        "title": "Hardcoded AWS Key",
                                        "file": "src/config.ts:5 (Target: Core)",
                                        "severity": "critical",
                                    },
                                    {
                                        "title": "Existing low warning",
                                        "file": "src/app.ts:10",
                                        "severity": "low",
                                    },
                                ]
                            },
                        },
                    ]
                }

                progress = []

                def record_progress():
                    state = daemon.status_dict()
                    progress.append((state["check_progress_current"], state["check_progress_total"],
                                     state["reaudit_current"], state["reaudit_total"]))

                def fake_repo_status(root: str, saved: str):
                    record_progress()
                    if root == "repos/example-org/unchanged":
                        return {"head": "1" * 40, "same_head": True}
                    return {"head": "3" * 40, "same_head": False}

                analyzed_urls = []

                def fake_analyze(url: str):
                    record_progress()
                    analyzed_urls.append(url)
                    return {
                        "diagram": {
                            "id": "repo-2",
                            "repo": "example-org/updated",
                            "github_url": url,
                            "coderabbit": {
                                "action_items": [
                                    {
                                        "title": "Existing low warning",
                                        "file": "src/app.ts:10",
                                        "severity": "low",
                                    }
                                ]
                            },
                        }
                    }

                with mock.patch.object(server.analyzer, "load_saved_analyses", return_value=saved_state), \
                     mock.patch.object(server.audit_evidence, "repository_status", side_effect=fake_repo_status), \
                     mock.patch.object(server.audit_evidence, "monitor_history", return_value=([], False)), \
                     mock.patch.object(server.analyzer, "analyze_any_github_target", side_effect=fake_analyze), \
                     mock.patch.object(server.analyzer, "save_analysis_result") as mock_save:
                    status = daemon.check_once()

                self.assertEqual(progress, [(1, 2, 0, 0), (2, 2, 0, 0), (2, 2, 1, 1)])
                self.assertEqual((status["reaudit_current"], status["reaudit_total"]), (0, 0))
                self.assertEqual(analyzed_urls, ["https://github.com/example-org/updated"])
                mock_save.assert_called_once()
                self.assertEqual(len(status["detected_updates"]), 1)
                self.assertEqual(status["detected_updates"][0]["repo"], "example-org/updated")
                self.assertEqual(status["detected_updates"][0]["new_commit"], "3333333")
                self.assertEqual(status["detected_updates"][0]["findings"], 1)
                self.assertTrue(status["detected_updates"][0]["verification_blocked"])
                self.assertEqual(status["detected_updates"][0]["resolved_count"], 1)
                self.assertEqual(status["detected_updates"][0]["resolved_high_count"], 1)
                self.assertEqual(
                    status["detected_updates"][0]["resolved_findings"][0]["title"],
                    "Hardcoded AWS Key",
                )
                self.assertTrue(status["detected_updates"][0]["resolved_findings"][0]["requires_revoke"])
                self.assertEqual(len(status["revocation_checks"]), 1)
                self.assertFalse(status["revocation_checks"][0]["revoked_confirmed"])

                rev_key = status["revocation_checks"][0]["key"]
                updated_status = daemon.confirm_revocation(rev_key, True)
                self.assertTrue(updated_status["revocation_checks"][0]["revoked_confirmed"])
                self.assertIn("2件確認", status["last_check_summary"])
                self.assertIn("1リポジトリを再監査", status["last_check_summary"])

    def test_configure_persists_enabled_and_interval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_file = Path(tmp) / "commit_monitor.json"
            ev_file = Path(tmp) / "monitor_events.json"
            plist_file = Path(tmp) / "com.repoaudt.mac.monitor.plist"
            with mock.patch.object(server, "_monitor_config_path", return_value=cfg_file), \
                 mock.patch.object(server, "_monitor_events_path", return_value=ev_file), \
                 mock.patch.object(server, "_launchd_plist_path", return_value=plist_file), \
                 mock.patch.object(server, "sync_launchd_agent") as mock_sync:
                daemon = server.SyncDaemon()
                res = daemon.configure(enabled=False, interval_sec=300)
                self.assertFalse(res["enabled"])
                self.assertEqual(res["interval_sec"], 300)
                mock_sync.assert_called_once_with(False, 300)

                reloaded = server.SyncDaemon()
                self.assertFalse(reloaded.enabled)
                self.assertEqual(reloaded.interval_sec, 300)

    def test_sync_launchd_agent_writes_and_removes_plist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plist_file = Path(tmp) / "LaunchAgents" / "com.repoaudt.mac.monitor.plist"
            with mock.patch.object(server, "_launchd_plist_path", return_value=plist_file):
                res_on = server.sync_launchd_agent(True, 10800, run_launchctl=False)
                self.assertTrue(res_on["launchd_installed"])
                self.assertTrue(plist_file.exists())
                with open(plist_file, "rb") as fp:
                    loaded = plistlib.load(fp)
                self.assertEqual(loaded["Label"], server.LAUNCHD_MONITOR_LABEL)
                self.assertEqual(loaded["StartInterval"], 10800)
                self.assertEqual(loaded["ProgramArguments"][-1], "--monitor-once")

                res_off = server.sync_launchd_agent(False, 10800, run_launchctl=False)
                self.assertFalse(res_off["launchd_installed"])
                self.assertFalse(plist_file.exists())

    def test_ai_finding_rephrasing_does_not_trigger_false_resolved(self) -> None:
        before_diag = {
            "coderabbit": {
                "action_items": [
                    {
                        "title": "[GEMINI_CLI AI監査] knexfile.ts にデータベースパスワードがハードコードされている (CWE-798)",
                        "file": "knexfile.ts:14 (Target: core)",
                        "severity": "high",
                    },
                    {
                        "title": "[GEMINI_CLI AI監査] ワークフロー全体に過剰な書き込み権限 (CWE-269)",
                        "file": ".github/workflows/doc.yml:22 (Target: ci)",
                        "severity": "medium",
                    },
                ]
            }
        }
        after_diag = {
            "coderabbit": {
                "action_items": [
                    {
                        "title": "[GEMINI_CLI AI監査] knexfile.ts にデータベースパスワードのフォールバック値がハードコードされている (CWE-798)",
                        "file": "knexfile.ts:14 (Target: core)",
                        "severity": "high",
                    },
                    {
                        "title": "[GEMINI_CLI AI監査] ワークフロー全体に過剰な書き込み権限が付与されている (CWE-269)",
                        "file": ".github/workflows/doc.yml:23 (Target: ci)",
                        "severity": "medium",
                    },
                ]
            }
        }
        before_sigs = server.SyncDaemon._collect_finding_signatures(before_diag)
        after_sigs = server.SyncDaemon._collect_finding_signatures(after_diag)
        resolved = [info for k, info in before_sigs.items() if k not in after_sigs]
        self.assertEqual(resolved, [])

    def test_git_history_persistence_detects_removed_from_head_and_in_history(self) -> None:
        import subprocess
        import revocation_checker
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            secret_file = repo / "config" / "cred.json"
            secret_file.parent.mkdir(parents=True)
            secret_file.write_text('{"accessKeyId":"AKIA5S1234567890ABCD"}', encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-qm", "add cred"], cwd=repo, check=True)

            h1 = revocation_checker.check_git_history_persistence(repo, "config/cred.json:1")
            self.assertEqual(h1["status"], "still_in_head")

            secret_file.unlink()
            subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-qm", "remove cred"], cwd=repo, check=True)

            h2 = revocation_checker.check_git_history_persistence(repo, "config/cred.json:1")
            self.assertEqual(h2["status"], "head_removed_in_history")
            self.assertGreaterEqual(h2["commit_count"], 1)


if __name__ == "__main__":
    unittest.main()
