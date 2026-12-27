"""Anonymized regression tests for RepoAUDT Mac v2 audit precision,
verification metadata, secret redaction, and unified aggregation/export.
"""

from __future__ import annotations

import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1] / "Resources" / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import analyzer
import finding_verification as fv


class TestP0SecretsAndRedaction(unittest.TestCase):
    def test_p0_secret_four_way_classification(self) -> None:
        active = fv.classify_secret_finding({
            "priority_tier": "P0",
            "category": "secrets",
            "scanner": "gitleaks",
            "file": "src/auth/constants.ts:7 (Target: auth)",
            "title": "[gitleaks] Potential exposed credential (generic-api-key)",
        })
        self.assertEqual(active["original_priority"], "P0")
        self.assertEqual(active["verification_status"], "active_code_candidate")
        self.assertEqual(active["revocation_status"], "revocation_unverified")

        history = fv.classify_secret_finding({
            "priority_tier": "P0",
            "category": "secrets",
            "scanner": "gitleaks-git",
            "file": "src/legacy.ts:12",
            "title": "[gitleaks-git] Potential exposed credential (Git履歴のみ)",
        })
        self.assertEqual(history["verification_status"], "git_history_only_candidate")
        self.assertEqual(history["revocation_status"], "revocation_unverified")

        fixture = fv.classify_secret_finding({
            "priority_tier": "P0",
            "category": "secrets",
            "scanner": "gitleaks",
            "file": "__test__/src/app/form.test.tsx:156 (Target: __test__)",
            "title": "[gitleaks] Potential exposed credential (generic-api-key)",
        })
        self.assertEqual(fixture["verification_status"], "test_fixture_candidate")
        self.assertEqual(fixture["remediation_queue"], "test_fixture")
        self.assertTrue(fixture["is_test_fixture_candidate"])

        # Must NOT be silently dropped by _is_legacy_noise_finding (547 vs 549 root cause fix)
        self.assertFalse(analyzer._is_legacy_noise_finding({
            "file": "__test__/src/app/form.test.tsx:156 (Target: __test__)",
            "title": "[gitleaks] Potential exposed credential (generic-api-key)",
        }))

    def test_secret_values_never_leak_in_redaction_or_exports(self) -> None:
        fake_openai = "sk-proj-FAKE1234567890abcdef1234567890"
        fake_gh = "ghp_FAKE1234567890abcdef1234567890"
        fake_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----"
        fake_pw = 'password = "SuperSecretDummyValue999"'

        diagrams = [{
            "id": "repo-1",
            "repo": "org/anon-repo",
            "source_revision": {"commit_sha": "deadbeef12345678"},
            "coderabbit": {
                "action_items": [{
                    "fingerprint": "fp-sec-1",
                    "priority_tier": "P0",
                    "category": "secrets",
                    "scanner": "gitleaks",
                    "title": f"[gitleaks] key leaked {fake_openai}",
                    "file": "src/config.ts:6",
                    "desc": f"Found {fake_gh} and {fake_pw} and {fake_pem}",
                }]
            },
        }]
        snap = fv.build_unified_findings_snapshot(diagrams)
        csv_out = fv.export_masked_findings_csv(snap)
        json_out = fv.export_masked_findings_json(snap)

        for blob in (csv_out, json_out):
            self.assertNotIn(fake_openai, blob)
            self.assertNotIn(fake_gh, blob)
            self.assertNotIn("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw", blob)
            self.assertNotIn("SuperSecretDummyValue999", blob)
            self.assertIn("[REDACTED", blob)


class TestP1XSSRegressionCases(unittest.TestCase):
    def test_email_sender_save_to_preview_is_p1(self) -> None:
        src = [
            "import { useState } from 'react';",
            "export function CampaignForm() {",
            "  const [bodyHtml, setBodyHtml] = useState('');",
            "  async function saveDraft() { await fetch('/api/campaigns', { method: 'POST', body: bodyHtml }); }",
            "  return (<div><textarea onChange={(e) => setBodyHtml(e.target.value)} />",
            "    <div className='preview' dangerouslySetInnerHTML={{ __html: bodyHtml }} /></div>);",
            "}",
        ]
        res = fv.classify_react_xss_context("src/components/campaigns/campaign-form.tsx", src, 6)
        self.assertEqual(res["priority_tier"], "P1")
        self.assertEqual(res["verification_status"], "stored_preview_traced")

    def test_job_portal_api_derived_two_cases_are_p1(self) -> None:
        blog_src = [
            "export function BlogClient({ slug }: { slug: string }) {",
            "  const res = await fetch(`/api/blogs/${slug}`);",
            "  const data = await res.json();",
            "  return <article dangerouslySetInnerHTML={{ __html: data.content }} />;",
            "}",
        ]
        res1 = fv.classify_react_xss_context("src/app/[locale]/blogs/[slug]/BlogClient.tsx", blog_src, 4)
        self.assertEqual(res1["priority_tier"], "P1")
        self.assertEqual(res1["verification_status"], "dynamic_html_unsanitized")

        article_src = [
            "export function ArticleContent({ content }: { content: string }) {",
            "  return <div dangerouslySetInnerHTML={{ __html: content }} />;",
            "}",
        ]
        res2 = fv.classify_react_xss_context("src/lib/interviews/components/ArticleContent.tsx", article_src, 2)
        self.assertEqual(res2["priority_tier"], "P1")
        self.assertEqual(res2["verification_status"], "dynamic_html_unsanitized")

    def test_corporate_website_static_repo_two_cases_are_p2(self) -> None:
        media_src = [
            "import fs from 'fs';",
            "import path from 'path';",
            "import matter from 'gray-matter';",
            "export async function getStaticProps({ params }) {",
            "  const raw = fs.readFileSync(path.join(process.cwd(), 'content/media', `${params.slug}.md`), 'utf8');",
            "  const { content } = matter(raw);",
            "  return { props: { htmlContent: content } };",
            "}",
            "export default function MediaPage({ htmlContent }: { htmlContent: string }) {",
            "  return <div dangerouslySetInnerHTML={{ __html: htmlContent }} />;",
            "}",
        ]
        res1 = fv.classify_react_xss_context("src/pages/ai-training/media/[slug].tsx", media_src, 10)
        self.assertEqual(res1["priority_tier"], "P2")
        self.assertEqual(res1["original_priority"], "P1")
        self.assertEqual(res1["verification_status"], "static_repo_content")

        blog_src = [
            "import fs from 'fs';",
            "import matter from 'gray-matter';",
            "export async function getStaticPaths() { return { paths: [], fallback: false }; }",
            "export async function getStaticProps() { return { props: { bodyHtml: '<p>static</p>' } }; }",
            "export default function BlogPage({ bodyHtml }: { bodyHtml: string }) {",
            "  return <article dangerouslySetInnerHTML={{ __html: bodyHtml }} />;",
            "}",
        ]
        res2 = fv.classify_react_xss_context("src/pages/hr-agent-bd/blog/[slug].tsx", blog_src, 6)
        self.assertEqual(res2["priority_tier"], "P2")
        self.assertEqual(res2["verification_status"], "static_repo_content")

    def test_jsonld_seven_cases_are_p3_distinct_from_body_html(self) -> None:
        jsonld_paths = [
            "src/components/SEO.tsx",
            "src/pages/ai-training/courses/[slug].tsx",
            "src/pages/ai-training/courses/[slug].tsx",
            "src/pages/ai-training/media/[slug].tsx",
            "src/pages/ai-training/media/[slug].tsx",
            "src/pages/hr-agent-bd/blog/[slug].tsx",
            "src/pages/hr-agent-bd/blog/[slug].tsx",
        ]
        src = [
            "export function SeoJsonLd({ schema }: { schema: object }) {",
            '  return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(schema) }} />;',
            "}",
        ]
        for path in jsonld_paths:
            res = fv.classify_react_xss_context(path, src, 2)
            self.assertEqual(res["priority_tier"], "P3")
            self.assertEqual(res["verification_status"], "jsonld_script_context")


class TestP1DependencyLockfileVerification(unittest.TestCase):
    def test_maice_corporate_v2_nextjs_lockfile_differs_and_already_fixed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "package.json").write_text(json.dumps({
                "dependencies": {"next": "^15.3.6", "sharp": "^0.33.0"},
                "devDependencies": {"typescript": "^5.0.0"},
            }), encoding="utf-8")
            (repo / "package-lock.json").write_text(json.dumps({
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "anon-corp-v2"},
                    "node_modules/next": {"version": "15.5.29"},
                    "node_modules/sharp": {"version": "0.33.5"},
                },
            }), encoding="utf-8")

            lock_info = fv.resolve_repo_npm_lockfiles(repo)
            self.assertEqual(lock_info["lockfile_path"], "package-lock.json")
            self.assertEqual(lock_info["lock_versions"]["next"], ["15.5.29"])

            ver = fv.verify_dependency_finding(
                {
                    "package_name": "next",
                    "installed": "15.3.6",
                    "fixed_version": "15.5.28",
                    "cve": "GHSA-2464-fhr4-w9xw",
                    "priority_tier": "P1",
                },
                audit_commit_sha="abc1234567890",
                lockfile_path=lock_info["lockfile_path"],
                lock_versions=lock_info["lock_versions"]["next"],
                manifest_spec=lock_info["manifest_specs"]["next"]["spec"],
            )
            self.assertEqual(ver["original_priority"], "P1")
            self.assertEqual(ver["priority_tier"], "P3")
            self.assertEqual(ver["verification_status"], "lock_version_differs_fixed")
            self.assertEqual(ver["reachability_status"], "fixed_in_audited_lockfile")
            self.assertEqual(ver["lock_versions"], ["15.5.29"])
            self.assertEqual(ver["audit_commit_sha"], "abc1234567890")

    def test_lock_matched_keeps_reachability_separate_and_manifest_only_flagged(self) -> None:
        matched = fv.verify_dependency_finding(
            {
                "package_name": "next-intl",
                "installed": "4.3.4",
                "fixed_version": "4.9.2",
                "cve": "GHSA-4c35-wcg5-mm9h",
                "priority_tier": "P1",
            },
            audit_commit_sha="def56789",
            lockfile_path="pnpm-lock.yaml",
            lock_versions=["4.3.4"],
            manifest_spec="^4.3.3",
        )
        self.assertEqual(matched["verification_status"], "lock_version_matched")
        self.assertEqual(matched["reachability_status"], "conditional_feature_unconfirmed")

        manifest_only = fv.verify_dependency_finding(
            {
                "package_name": "axios",
                "installed": "1.8.4",
                "fixed_version": "1.16.0",
                "cve": "GHSA-35jp-ww65-95wh",
                "priority_tier": "P1",
            },
            audit_commit_sha="def56789",
            lockfile_path="",
            lock_versions=[],
            manifest_spec="^1.8.4",
        )
        self.assertEqual(manifest_only["verification_status"], "manifest_only_unverified")


class TestP1CICDAndUnifiedAggregation(unittest.TestCase):
    def test_cicd_workflow_evidence_separates_pattern_from_ops(self) -> None:
        wf_yaml = """
name: Branch Validation
on:
  pull_request_target:
    types: [opened, synchronize]
permissions:
  contents: write
jobs:
  validate:
    runs-on: [self-hosted, linux]
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
"""
        ev = fv.extract_workflow_evidence(
            wf_yaml,
            file_path=".github/workflows/branch-merge-validation.yml",
            line=11,
            rule_id="template-injection",
        )
        self.assertIn("pull_request_target", ev["workflow_triggers"])
        self.assertIn("[self-hosted, linux]", ev["workflow_runners"])
        self.assertIn("contents: write", ev["workflow_permissions"])
        self.assertIn("github.event.pull_request.title", ev["workflow_untrusted_inputs"])
        self.assertEqual(ev["verification_status"], "workflow_pattern_matched_ops_unverified")

    def test_cicd_queue_follows_tier_not_always_p1(self) -> None:
        for tier, expected in (("P1", "security_p1_cicd"), ("P2", "security_p2_prod")):
            item = {
                "priority_tier": tier,
                "category": "cicd",
                "scanner": "zizmor",
                "file": ".github/workflows/ci.yml:5 (Target: ci)",
                "title": "[zizmor] x",
                "remediation_queue": "security_p1_cicd",
                "verification_status": "workflow_pattern_matched_ops_unverified",
                "verification_evidence": ["a"],
                "next_verification_step": "b",
            }
            fv.enrich_finding_verification(item)
            self.assertEqual(item["remediation_queue"], expected)

    def test_unified_snapshot_counts_match_csv_json_and_explain_exclusions(self) -> None:
        diagrams = [
            {"id": "org-root", "is_root": True, "coderabbit": {"action_items": [{"title": "org summary", "priority_tier": "P3"}]}},
            {
                "id": "repo-a",
                "repo": "org/repo-a",
                "source_revision": {"commit_sha": "11112222"},
                "coderabbit": {
                    "action_items": [
                        {"fingerprint": "fp-1", "priority_tier": "P0", "category": "secrets", "scanner": "gitleaks", "title": "[gitleaks] (generic-api-key)", "file": "__test__/a.test.tsx:10"},
                        {"fingerprint": "fp-1", "priority_tier": "P0", "category": "secrets", "scanner": "gitleaks", "title": "[gitleaks] (generic-api-key)", "file": "__test__/a.test.tsx:10"},  # dup
                        {"fingerprint": "fp-2", "priority_tier": "P2", "category": "sast", "scanner": "ruff", "rule_id": "F401", "title": "[ruff] F401 unused import", "file": "app/main.py:1"},
                        {"fingerprint": "fp-3", "priority_tier": "P3", "category": "eol", "scanner": "eol", "title": "[EOL] nodejs 18", "file": "runtime:nodejs"},
                        {"fingerprint": "fp-4", "priority_tier": "P2", "suppressed": True, "title": "suppressed item", "file": "src/x.ts:1"},
                    ]
                },
            },
        ]
        snap = fv.build_unified_findings_snapshot(diagrams, include_suppressed=False)
        self.assertEqual(snap["active_total"], 3)
        self.assertEqual(snap["tier_counts"], {"P0": 0, "P1": 0, "P2": 0, "P3": 3})
        self.assertEqual(snap["accounting"]["org_summary_rows_excluded"], 1)
        self.assertEqual(snap["accounting"]["suppressed_excluded"], 1)
        self.assertEqual(snap["accounting"]["duplicate_excluded"], 1)
        self.assertEqual(snap["accounting"]["test_fixture_candidates"], 1)
        self.assertEqual(snap["queue_counts"].get("code_quality_lint"), 1)
        self.assertEqual(snap["queue_counts"].get("eol_plan"), 1)
        self.assertEqual(snap["queue_counts"].get("test_fixture"), 1)

        csv_rows = list(csv.DictReader(io.StringIO(fv.export_masked_findings_csv(snap))))
        json_obj = json.loads(fv.export_masked_findings_json(snap))
        self.assertEqual(len(csv_rows), snap["active_total"])
        self.assertEqual(len(json_obj["findings"]), snap["active_total"])


class TestConditionalFeatureAndIaCTriage(unittest.TestCase):
    def test_next_intl_precompile_auto_downgrades_only_when_unused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "next.config.ts").write_text("export default { reactStrictMode: true };\n", encoding="utf-8")
            item = {
                "package_name": "next-intl",
                "installed": "3.26.5",
                "fixed_version": "4.9.1",
                "cve": "GHSA-4c35-wcg5-mm9h",
                "priority_tier": "P1",
                "file": "package.json",
            }
            res_unused = fv.verify_dependency_finding(
                item,
                lockfile_path="package-lock.json",
                lock_versions=["3.26.5"],
                repo_dir=repo,
            )
            self.assertEqual(res_unused["priority_tier"], "P2")
            self.assertEqual(res_unused["original_priority"], "P1")
            self.assertEqual(res_unused["reachability_status"], "conditional_feature_not_used")
            self.assertIn("precompile", res_unused.get("priority_reason", ""))

            (repo / "next.config.ts").write_text(
                "export default { experimental: { messages: { precompile: true } } };\n",
                encoding="utf-8",
            )
            res_used = fv.verify_dependency_finding(
                item,
                lockfile_path="package-lock.json",
                lock_versions=["3.26.5"],
                repo_dir=repo,
            )
            self.assertEqual(res_used["priority_tier"], "P1")
            self.assertEqual(res_used["reachability_status"], "conditional_feature_confirmed")

    def test_sentry_tunnel_route_stays_p1_when_configured_and_downgrades_when_absent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "next.config.mjs").write_text(
                "export default withSentryConfig(nextConfig, { tunnelRoute: '/monitoring' });\n",
                encoding="utf-8",
            )
            item = {
                "package_name": "@sentry/nextjs",
                "installed": "10.30.0",
                "fixed_version": "10.39.0",
                "cve": "GHSA-mchm-gjx6-7h55",
                "priority_tier": "P1",
                "file": "package.json",
            }
            res_used = fv.verify_dependency_finding(
                item,
                lockfile_path="pnpm-lock.yaml",
                lock_versions=["10.30.0"],
                repo_dir=repo,
            )
            self.assertEqual(res_used["priority_tier"], "P1")
            self.assertEqual(res_used["reachability_status"], "conditional_feature_confirmed")

            (repo / "next.config.mjs").write_text("export default { reactStrictMode: true };\n", encoding="utf-8")
            res_unused = fv.verify_dependency_finding(
                item,
                lockfile_path="pnpm-lock.yaml",
                lock_versions=["10.30.0"],
                repo_dir=repo,
            )
            self.assertEqual(res_unused["priority_tier"], "P2")
            self.assertEqual(res_unused["reachability_status"], "conditional_feature_not_used")

    def test_iac_deploy_tool_auto_downgrades_p1_to_p2(self) -> None:
        item = {
            "package_name": "aws-cdk-lib",
            "installed": "2.200.0",
            "fixed_version": "2.238.0",
            "cve": "GHSA-aaaa-bbbb-cccc",
            "priority_tier": "P1",
            "file": "infra/package-lock.json",
        }
        res = fv.verify_dependency_finding(
            item,
            lockfile_path="infra/package-lock.json",
            lock_versions=["2.200.0"],
        )
        self.assertEqual(res["priority_tier"], "P2")
        self.assertEqual(res["original_priority"], "P1")
        self.assertEqual(res["reachability_status"], "deploy_or_iac_tool_only")

    def test_ip_no_upstream_fix_and_unused_ispublic_downgrades_and_avoids_latest_cmd(self) -> None:
        import analyzer

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "src").mkdir()
            (repo / "src" / "index.ts").write_text("export const ok = true;\n", encoding="utf-8")
            item = {
                "package_name": "ip",
                "ecosystem": "npm",
                "installed": "2.0.1",
                "fixed_version": "",
                "cve": "GHSA-2p57-rm9w-gvfp",
                "priority_tier": "P1",
                "file": "package-lock.json",
            }
            res = fv.verify_dependency_finding(
                item,
                lockfile_path="package-lock.json",
                lock_versions=["2.0.1"],
                repo_dir=repo,
            )
            self.assertEqual(res["priority_tier"], "P2")
            self.assertEqual(res["reachability_status"], "conditional_feature_not_used")

            rem = analyzer.build_advisory_remediation(item)
            self.assertNotIn("npm install ip@latest", rem["fix_cmd"])
            self.assertIn("ipaddr.js", rem["fix_cmd"])

    def test_group_advisories_preserves_verified_downgrade(self) -> None:
        import analyzer

        advisories = [
            {
                "package_name": "next-intl",
                "ecosystem": "npm",
                "installed": "3.26.5",
                "fixed_version": "4.9.1",
                "cve": "GHSA-4c35-wcg5-mm9h",
                "severity": "high",
                "target": "package.json",
                "title": "[OSV] next-intl v3.26.5 (GHSA-4c35-wcg5-mm9h)",
                "summary": "Server-side template injection when precompile is enabled",
                "priority_tier": "P2",
                "original_priority": "P1",
                "priority_reason": "next-intl の発生条件（experimental.messages.precompile）がコード内で未検出のため P2（計画更新）へ調整",
                "reachability_status": "conditional_feature_not_used",
                "verification_status": "lock_version_matched",
            }
        ]
        grouped = analyzer.group_advisories_by_package(advisories)
        self.assertEqual(len(grouped), 1)
        self.assertEqual(grouped[0]["priority_tier"], "P2")
        self.assertEqual(grouped[0]["reachability_status"], "conditional_feature_not_used")
        self.assertIn("precompile", grouped[0]["priority_reason"])

    def test_pwn_request_ignores_readonly_isolated_checkout_and_env_lines(self) -> None:
        import security_audit_engine as sae

        safe_wf = """
name: ci
on:
  pull_request_target:
    branches: [develop]
permissions:
  contents: read
env:
  HEAD_SHA: ${{ github.event.pull_request.head.sha }}
jobs:
  validate:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0
        with:
          repository: ${{ github.event.pull_request.head.repo.full_name }}
          ref: ${{ env.HEAD_SHA }}
          persist-credentials: false
          path: candidate
"""
        unsafe_wf = """
name: unsafe
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "safe.yml").write_text(safe_wf, encoding="utf-8")
            (wf_dir / "unsafe.yml").write_text(unsafe_wf, encoding="utf-8")
            findings = sae.scan_github_actions_workflows(repo, lambda _: "CI")
            pwn = [f for f in findings if f.get("rule_id") == "dangerous-triggers"]
            self.assertEqual(len(pwn), 1)
            self.assertIn("unsafe.yml", pwn[0]["file"])

    def test_ruff_non_crypto_sha1_and_literal_spawn_downgrade_to_p3(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "id.py").write_text(
                "import hashlib\ndef make_id(s):\n    return hashlib.sha1(s.encode()).hexdigest()[:8]\n",
                encoding="utf-8",
            )
            (repo / "media.ts").write_text(
                "function runMedia(command: 'ffmpeg' | 'ffprobe', args: string[]) {\n  return spawn(command, args, { stdio: ['ignore', 'pipe', 'ignore'] });\n}\n",
                encoding="utf-8",
            )

            ruff_item = {"priority_tier": "P2", "scanner": "ruff", "rule_id": "F821", "title": "[ruff] Undefined name (F821)", "file": "analyze.py:10"}
            fv.enrich_finding_verification(ruff_item, repo_dir=repo)
            self.assertEqual(ruff_item["priority_tier"], "P3")
            self.assertEqual(ruff_item["remediation_queue"], "code_quality_lint")

            sha1_item = {"priority_tier": "P2", "scanner": "semgrep", "rule_id": "insecure-hash-algorithm-sha1", "title": "[semgrep] insecure-hash-algorithm-sha1", "file": "id.py:3"}
            fv.enrich_finding_verification(sha1_item, repo_dir=repo)
            self.assertEqual(sha1_item["priority_tier"], "P3")
            self.assertEqual(sha1_item["verification_status"], "non_crypto_hash_id")

            spawn_item = {"priority_tier": "P2", "scanner": "semgrep", "rule_id": "detect-child-process", "title": "[semgrep] detect-child-process", "file": "media.ts:2"}
            fv.enrich_finding_verification(spawn_item, repo_dir=repo)
            self.assertEqual(spawn_item["priority_tier"], "P3")
            self.assertEqual(spawn_item["verification_status"], "constrained_literal_spawn")

    def test_generic_api_key_in_test_fixture_demotes_to_p3_but_real_provider_keys_stay_p0(self) -> None:
        import triage_engine as te

        generic_test = {
            "scanner": "gitleaks",
            "rule_id": "generic-api-key",
            "category": "secrets",
            "priority_tier": "P0",
            "title": "[gitleaks] Potential exposed credential (generic-api-key)",
            "file": "__test__/src/app/request-demo-form.test.tsx:156",
        }
        tier, _ = te.classify_priority_tier(dict(generic_test))
        self.assertEqual(tier, "P3")
        fixed = dict(generic_test)
        fv.enrich_finding_verification(fixed)
        self.assertEqual(fixed["priority_tier"], "P3")
        self.assertEqual(fixed["verification_status"], "test_fixture_candidate")

        generic_prod = dict(generic_test, file="src/auth/constants.ts:7")
        tier_prod, _ = te.classify_priority_tier(dict(generic_prod))
        self.assertEqual(tier_prod, "P0")
        prod_item = dict(generic_prod)
        fv.enrich_finding_verification(prod_item)
        self.assertEqual(prod_item.get("priority_tier", "P0"), "P0")

        openai_in_test = {
            "scanner": "gitleaks",
            "rule_id": "openai-api-key",
            "category": "secrets",
            "priority_tier": "P0",
            "title": "[gitleaks] Potential exposed credential (openai-api-key)",
            "file": "__test__/live.test.ts:3",
        }
        tier_o, _ = te.classify_priority_tier(dict(openai_in_test))
        self.assertEqual(tier_o, "P0")
        fv.enrich_finding_verification(openai_in_test)
        self.assertEqual(openai_in_test["priority_tier"], "P0")

    def test_public_exploit_intel_boosts_reachable_dependency_to_p1(self) -> None:
        import analyzer
        import exploit_intel as ei
        import triage_engine as te

        edb_csv = (
            "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes,tags\n"
            "50001,exploits/x.py,Demo RCE,2024-01-01,a,remote,multiple,80,2024-01-01,2024-01-01,1,CVE-2099-1111;OSVDB-1,\n"
            "50002,exploits/y.py,Other,2024-01-01,a,local,linux,,2024-01-01,2024-01-01,0,,\n"
        )
        msf_json = json.dumps({
            "exploit_multi_demo": {
                "fullname": "exploit/multi/http/demo_rce",
                "references": ["CVE-2099-2222", "URL-http://example.com"],
            },
            "auxiliary_scanner": {
                "fullname": "auxiliary/scanner/demo",
                "references": ["CVE-2099-3333"],
            },
        })

        def fake_fetch(url: str) -> str:
            return edb_csv if "exploitdb" in url else msf_json

        with tempfile.TemporaryDirectory() as td:
            cache = Path(td) / "cache.json"
            index = ei.load_index(force=True, fetch=fake_fetch, cache_path=cache)
            self.assertIn("CVE-2099-1111", index)
            self.assertIn("CVE-2099-2222", index)
            self.assertNotIn("CVE-2099-3333", index)  # auxiliary modules are not exploits
            # Offline second call must use the fresh on-disk cache, not the network
            def boom(url: str) -> str:
                raise OSError("offline")
            self.assertEqual(ei.load_index(fetch=boom, cache_path=cache), index)
            # Stale cache + offline still returns data (graceful degradation)
            stale = ei.load_index(fetch=boom, cache_path=cache, now=10**12)
            self.assertIn("CVE-2099-1111", stale)

            advs = [
                {"cve": "CVE-2099-1111", "package_name": "demo", "severity": "high"},
                {"cve": "CVE-2099-2222", "package_name": "demo2", "severity": "medium"},
                {"cve": "CVE-2099-9999", "package_name": "demo3", "severity": "medium"},
            ]
            ei.annotate_advisories(advs, index)
            self.assertTrue(advs[0]["exploit_public"])
            self.assertTrue(advs[1]["exploit_metasploit"])
            self.assertNotIn("exploit_public", advs[2])

        base = {"category": "sca", "package_name": "demo", "severity": "medium", "dep_scope": "prod"}
        tier, reason = te.classify_priority_tier(dict(base, exploit_public=True, exploit_sources=["Exploit-DB:50001"]))
        self.assertEqual(tier, "P1")
        self.assertIn("エクスプロイト", reason)
        # No exploit -> unchanged; dev-only or unreachable stays low even with an exploit
        self.assertNotEqual(te.classify_priority_tier(dict(base))[0], "P1")
        self.assertNotEqual(te.classify_priority_tier(dict(base, exploit_public=True, dep_scope="dev"))[0], "P1")
        self.assertEqual(te.classify_priority_tier(dict(base, exploit_public=True, reachability="unlikely"))[0], "P3")

        grouped = analyzer.group_advisories_by_package([
            {"package_name": "demo", "ecosystem": "npm", "installed": "1.0.0", "fixed_version": "1.0.1",
             "cve": "CVE-2099-1111", "severity": "medium", "target": "package.json", "dep_scope": "prod",
             "exploit_public": True, "exploit_sources": ["Exploit-DB:50001"]},
        ])
        self.assertEqual(grouped[0]["priority_tier"], "P1")
        self.assertTrue(grouped[0]["exploit_public"])

    def test_eol_recommends_active_cycle_not_eol_patch(self) -> None:
        import eol_checker

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "package.json").write_text('{"dependencies": {"next": "14.2.5"}}\n', encoding="utf-8")
            findings, status = eol_checker.scan_eol_runtimes(repo, lambda _: "Web")
            self.assertEqual(status, "complete")
            next_findings = [f for f in findings if "nextjs" in f.get("title", "")]
            self.assertTrue(next_findings)
            desc = next_findings[0]["desc"]
            self.assertNotIn("14.2.", desc)
            self.assertIn("サポート中の", desc)

    def test_codeql_triage_and_idempotent_diagram_merge(self) -> None:
        import analyzer
        import triage_engine as te

        self.assertEqual(te.classify_codeql_rule("js/path-injection")[0], "P1")
        self.assertEqual(te.classify_codeql_rule("js/request-forgery")[0], "P1")
        self.assertEqual(te.classify_codeql_rule("js/xss")[0], "P1")
        self.assertEqual(te.classify_codeql_rule("js/xss-through-dom")[0], "P2")
        self.assertEqual(te.classify_codeql_rule("js/missing-rate-limiting")[0], "P2")
        self.assertEqual(te.classify_codeql_rule("js/tainted-format-string")[0], "P3")
        self.assertEqual(te.classify_codeql_rule("js/incomplete-multi-character-sanitization")[0], "P3")

        with tempfile.TemporaryDirectory() as td:
            cql_file = Path(td) / "codeql_state.json"
            cql_file.write_text(
                json.dumps({
                    "findings": [
                        {
                            "repo": "org/admin-portal",
                            "rule_id": "js/request-forgery",
                            "severity": "medium",
                            "file": "pages/api/proxy/%5B...slug%5D.ts:40",
                            "message": "Server-side request forgery",
                        },
                        {
                            "repo": "org/admin-portal",
                            "rule_id": "js/tainted-format-string",
                            "severity": "medium",
                            "file": "public/log.js:12",
                            "message": "Format string",
                        },
                    ]
                }),
                encoding="utf-8",
            )
            diagrams = [
                {"id": "d1", "repo": "org/admin-portal", "coderabbit": {"action_items": [], "findings": []}},
            ]
            added_first = analyzer._merge_codeql_findings_into_diagrams(diagrams, codeql_state_path=cql_file)
            added_second = analyzer._merge_codeql_findings_into_diagrams(diagrams, codeql_state_path=cql_file)
            self.assertEqual(added_first, 2)
            self.assertEqual(added_second, 0)
            items = diagrams[0]["coderabbit"]["action_items"]
            self.assertEqual(len(items), 2)
            by_rule = {it["rule_id"]: it for it in items}
            self.assertEqual(by_rule["js/request-forgery"]["priority_tier"], "P1")
            self.assertIn("[...slug].ts:40", by_rule["js/request-forgery"]["file"])
            self.assertEqual(by_rule["js/tainted-format-string"]["priority_tier"], "P3")


if __name__ == "__main__":
    unittest.main()
