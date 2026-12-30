"""Executive-grade client security audit report engine for RepoAUDT Mac.

Supports:
1. Quick single-repository draft PDF (`build_client_report_pages`)
2. Human-reviewed single-repository delivery PDF (`_build_review_pages`) with
   veteran-auditor deterministic autofill (`autofill_client_report_draft`)
3. Multi-repository portfolio executive PDF (`build_portfolio_client_report_pages`)

Zero raw secret values, zero source excerpts, zero shell commands, zero internal URLs.
"""
from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
from html import escape
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import uuid

from finding_verification import build_unified_findings_snapshot, redact_secret_values

TIERS = ("P0", "P1", "P2", "P3")
PAGE_SIZE = 6
MAX_DETAILS = 120
SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", re.I)
SAFE_PATH = re.compile(r"[\w.@+/-]+(?::[0-9]+(?::[0-9]+)?)?", re.UNICODE)
ADVISORY = re.compile(r"CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.I)
OPAQUE_SEGMENT = re.compile(r"[A-Za-z0-9_-]{30,}")
STATES = {
    "lock_version_matched": ("保存ロックファイルと版が一致", "Version matches saved lockfile"),
    "lock_version_differs_fixed": ("監査時のロックファイルでは修正版", "Fixed version in audited lockfile"),
    "lock_version_differs_other": ("報告版とロックファイル版に差異あり", "Lockfile version differs from reported version"),
    "manifest_only_unverified": ("宣言版のみ（ロックファイル未照合）", "Manifest spec only (lockfile unverified)"),
    "workflow_mitigated": ("保存結果に緩和策の記録あり", "Mitigation recorded"),
    "workflow_pattern_matched_ops_unverified": ("YAMLパターン一致（本番設定は要確認）", "YAML pattern matched (ops settings unverified)"),
    "stored_preview_traced": ("保存〜プレビューの動的HTML経路を確認", "Dynamic save-to-preview HTML path traced"),
    "dynamic_html_unsanitized": ("API/DB由来の動的HTML（サニタイズ未検出）", "Dynamic API/DB HTML without sanitizer"),
    "static_repo_content": ("リポジトリ内の静的HTML/Markdown", "Static repository HTML/Markdown"),
    "jsonld_script_context": ("JSON-LD構造化データ出力（本文HTMLとは別枠）", "JSON-LD structured data context"),
    "active_code_candidate": ("現行コード内の認証情報候補（失効未確認）", "Active-code credential candidate (revocation unverified)"),
    "git_history_only_candidate": ("Git履歴のみに残存する候補（失効未確認）", "Git-history-only candidate (revocation unverified)"),
    "private_key_candidate": ("秘密鍵ファイル候補（失効未確認）", "Private key file candidate (revocation unverified)"),
    "tracked_env_candidate": ("追跡された環境設定ファイル候補（失効未確認）", "Tracked env file candidate (revocation unverified)"),
    "dev_only_scope": ("開発環境の可能性", "Possible development-only scope"),
    "sample_or_disabled_scope": ("サンプル・無効設定の可能性", "Possible sample or disabled configuration"),
    "test_fixture_candidate": ("テストデータの可能性", "Possible test fixture"),
    "code_quality_lint": ("コード品質改善（セキュリティ外）", "Code quality lint (non-security)"),
    "eol_migration_plan": ("サポート終了に伴う計画移行", "EOL planned migration"),
}
REVIEW = ("追加確認が必要", "Further review needed")

REPORT_SCHEMA = 1
REPORT_STORE = "client_report_drafts.json"
REPORT_STORE_LOCK = threading.RLock()
REVIEW_STATUSES = {"pending", "confirmed", "needs_review", "not_applicable", "out_of_scope"}
CUSTOMER_SEVERITIES = {"unset", "critical", "high", "medium", "low", "informational"}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational", "unset")
PREFLIGHT_KEYS = ("scope_confirmed", "counts_checked", "no_sensitive_data", "delivery_route_confirmed")
DEFAULT_METHODS = (
    "対象リポジトリの該当リビジョンに対する静的ソースコード監査"
    "（シークレット検知、依存関係・ロックファイル実解決版照合、SAST/XSS経路分析、CI/CD権限監査、IaC構成監査、EOL確認）"
)
DEFAULT_LIMITATIONS = (
    "本番・検証環境へのアクセス、動的侵入テスト（ペネトレーションテスト）、実行時の到達性検証、"
    "および認証情報の外部サービスに対する有効性・失効検査は行っていません。"
    "本報告は監査実施時点（対象リビジョン）における静的レビューであり、ゼロ件の検出は安全性の完全保証や第三者認証を意味しません。"
)
REPORT_FIELDS = {
    "client_name": 160,
    "document_id": 80,
    "version": 24,
    "recipient": 160,
    "handling_classification": 80,
    "review_period": 80,
    "author": 100,
    "reviewer": 100,
    "executive_conclusion": 2400,
    "scope": 1600,
    "methods": 1000,
    "limitations": 1600,
}
FINDING_FIELDS = {
    "customer_severity": 24,
    "review_status": 24,
    "evidence_id": 80,
    "impact": 1600,
    "remediation": 1600,
    "completion_criteria": 1200,
    "owner": 120,
    "due_date": 32,
    "decision_reason": 1000,
}
STATUS_LABELS = {
    "pending": ("精査中（確認待ち）", "Under Review"),
    "confirmed": ("是正対応が必要", "Action Required"),
    "needs_review": ("仕様・実環境の確認が必要", "Verification Needed"),
    "not_applicable": ("対応不要（修正済・非該当）", "No Action Needed"),
    "out_of_scope": ("監査対象外（品質改善等）", "Out of Scope"),
}
SEVERITY_LABELS = {
    "unset": ("未設定", "Not set"),
    "critical": ("重大", "Critical"),
    "high": ("高", "High"),
    "medium": ("中", "Medium"),
    "low": ("低", "Low"),
    "informational": ("情報", "Informational"),
}


def select_diagram(diagrams, query):
    query = query.strip().casefold()
    if not query:
        return None
    matches = [
        d for d in diagrams if isinstance(d, dict) and not d.get("is_root")
        and query in {str(d.get(k) or "").strip().casefold() for k in ("id", "repo", "repo_slug")}
    ]
    return matches[0] if len(matches) == 1 else None


def _safe_text(value, limit):
    value = redact_secret_values(str(value or "").replace("\x00", "")).strip()
    value = re.sub(r"https?://\S+|\b(?:localhost|127\.0\.0\.1)(?::\d+)?\b", "(URL omitted)", value, flags=re.I)
    value = re.sub(r"/(?:Users|home|private|var)/[^\s<>]+", "(path omitted)", value, flags=re.I)
    return value[:limit]


def _safe_user_text(value, limit):
    cleaned = _safe_text(value, limit + 1)
    if len(cleaned) > limit:
        raise ValueError(f"Text exceeds the {limit}-character limit.")
    return cleaned


def _candidate_fingerprint(row):
    raw = str(row.get("fingerprint") or "").strip()
    if not raw:
        raw = "|".join(str(row.get(k) or "") for k in ("title", "file", "cve", "package_name"))
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()


def _safe_location(value):
    value = str(value or "").strip()
    if (not SAFE_PATH.fullmatch(value) or len(value) > 125
        or value.startswith(("/", "-", "~")) or ".." in value.split("/")
        or OPAQUE_SEGMENT.search(value) or redact_secret_values(value) != value):
        return ""
    return value


def _extract_advisory(row):
    raw = str(row.get("cve") or "").strip()
    if ADVISORY.fullmatch(raw):
        return raw.upper()
    m = ADVISORY.search(raw + " " + str(row.get("title") or ""))
    return m.group(0).upper() if m else ""


def _veteran_finding_templates(row, lang="ja"):
    """Generate veteran-auditor customer-facing draft guidance from deterministic metadata.

    Never copies raw scanner narrative, raw secrets, code excerpts, or shell commands.
    """
    en = lang == "en"
    t = lambda ja, english: english if en else ja
    v_status = str(row.get("verification_status") or "")
    tier = str(row.get("priority_tier") or row.get("machine_priority") or "P2").upper()
    category = str(row.get("category") or "").casefold()
    scanner = str(row.get("scanner") or "").casefold()
    queue = str(row.get("remediation_queue") or "")
    pkg = _safe_text(row.get("package_name") or "", 80)
    fixed_ver = _safe_text(row.get("fixed_version") or "", 40)
    lock_vers = [v for v in (row.get("lock_versions") or []) if isinstance(v, str) and v.strip()]
    advisory = _extract_advisory(row)

    # 1. Secrets
    if scanner in {"gitleaks", "gitleaks-git", "trufflehog"} or "secret" in category or "secret" in queue:
        if v_status == "test_fixture_candidate":
            return {
                "recommended_status": "not_applicable",
                "recommended_severity": "informational",
                "decision_reason": t(
                    "テストファイル配下のダミー値候補として検出。本番認証情報の混入がないことを目視確認のうえ非該当扱い。",
                    "Detected inside a test fixture path. Marked not applicable pending confirmation that no live production credential is present.",
                ),
                "impact": t("テストコード内のダミー値であれば直接の本番影響はありません。", "No direct production impact if confirmed to be a synthetic test value."),
                "remediation": t("本番キーと紛らわしい文字列は明示的なプレースホルダーへ置換してください。", "Replace realistic-looking test strings with explicit placeholders."),
                "completion_criteria": t("本番キーが含まれないことの確認完了。", "Confirmed that no real production key is present."),
            }
        if v_status == "git_history_only_candidate":
            return {
                "recommended_status": "needs_review",
                "recommended_severity": "high",
                "decision_reason": t(
                    "現行コードには不在だがGit履歴に残存候補あり。権限者による失効・ローテーション状況の確認が必要。"
                    "（※最新コードから削除済みでも過去の変更履歴から取得できるため、外部サービス側でそのキーが現在も有効かを確認し、有効な場合は無効化と新キーへの差し替えが必要です。）",
                    "Absent from current HEAD but present in Git history. Owner verification of revocation/rotation is required. "
                    "(Note: Credentials removed from HEAD may still be retrieved from Git history; confirm whether the key is still active and rotate if so.)",
                ),
                "impact": t(
                    "リポジトリ閲覧権限を持つ第三者や侵害された端末から過去の認証情報が取得され、外部サービスへの不正アクセスに繋がる恐れがあります。",
                    "Historical credentials could be extracted by anyone with repository read access and abused against connected services.",
                ),
                "remediation": t(
                    "該当キーの有効性を権限者が確認し、有効であれば即時失効・再発行（ローテーション）およびアクセスログの確認を行ってください。",
                    "Have the credential owner verify liveness, immediately revoke and rotate if active, and audit access logs.",
                ),
                "completion_criteria": t(
                    "旧認証情報の失効完了および不正利用がないことのログ確認。",
                    "Old credential revoked and access logs reviewed for unauthorized use.",
                ),
            }
        return {
            "recommended_status": "confirmed",
            "recommended_severity": "critical",
            "decision_reason": t(
                "現行コミットのソースまたは設定ファイル内に認証情報候補を確認（値は本報告書非掲載・失効未確認）。",
                "Credential candidate present in audited commit (values omitted; revocation unverified).",
            ),
            "impact": t(
                "ソースコードやビルド成果物経由で認証情報が漏えいした場合、外部API・データベース・管理機能への不正アクセスやデータ侵害が発生する重大なリスクがあります。",
                "Exposure of hardcoded credentials via source code or build artifacts could allow unauthorized access to APIs, databases, or administrative systems.",
            ),
            "remediation": t(
                "1) 権限者による該当認証情報の即時失効・ローテーション、2) ハードコード箇所の削除と環境変数／シークレットマネージャへの移行、3) 影響範囲と利用ログの確認を実施してください。",
                "1) Immediately revoke and rotate the credential via the authorized owner, 2) Remove hardcoded values and migrate to environment variables or a secret manager, 3) Audit usage logs.",
            ),
            "completion_criteria": t(
                "旧キーの失効完了、新キーの安全な注入、および再監査でシークレット検知が0件であること。",
                "Old credential revoked, replacement injected securely, and re-audit reports zero secret candidates.",
            ),
        }

    # 2. XSS / dangerouslySetInnerHTML
    if v_status in {"stored_preview_traced", "dynamic_html_unsanitized"} or "xss" in queue:
        return {
            "recommended_status": "confirmed",
            "recommended_severity": "high",
            "decision_reason": t(
                "動的HTMLをサニタイズ無しでDOMへ直接描画する経路を確認（上流サニタイズおよび書き込み権限は要確認）。"
                "（※HTMLタグやスクリプトを無害化せずに画面表示する処理を指します。データ保存側のAPI等で既に無害化済みか、および誰がその内容を編集できるかを確認してください。）",
                "Unsanitized dynamic HTML rendering path identified (upstream sanitization and write permissions require verification). "
                "(Note: Refers to rendering raw HTML without stripping scripts; verify whether the backend already sanitizes it and who can edit the content.)",
            ),
            "impact": t(
                "悪意あるスクリプトを含むHTMLが保存・配信された場合、閲覧ユーザーのブラウザ上で任意JavaScriptが実行され、セッション乗っ取りや画面改ざん（Stored XSS）に繋がる恐れがあります。",
                "If malicious markup enters the data source, arbitrary JavaScript may execute in user browsers, enabling session hijacking or UI defacement (Stored XSS).",
            ),
            "remediation": t(
                "描画直前に信頼できるHTMLサニタイザー（例: DOMPurify）を適用し、許可タグ・属性を最小化してください。併せて保存API側での入力検証と編集権限の制御を確認してください。",
                "Apply a trusted HTML sanitizer (e.g., DOMPurify) with a strict allowlist before rendering, and verify server-side validation and write permissions.",
            ),
            "completion_criteria": t(
                "サニタイズ処理の適用、既存のHTML表示・装飾の回帰テスト通過、および再監査での解消確認。",
                "Sanitization applied, existing formatting regression-tested, and finding cleared on re-audit.",
            ),
        }
    if v_status == "static_repo_content":
        return {
            "recommended_status": "needs_review",
            "recommended_severity": "medium",
            "decision_reason": t(
                "リポジトリ内の静的HTML/Markdownからの描画を確認。外部入力経路は静的に未検出のため優先度を下げて要確認扱い。",
                "Rendered from repository-local static HTML/Markdown with no external input path statically traced; prioritized lower for review.",
            ),
            "impact": t(
                "現状はリポジトリ管理下の静的コンテンツに限定されますが、将来のCMS連携や編集権限拡大時にXSSリスクへ発展する可能性があります。",
                "Currently bounded to repository-managed static content, but could become an XSS vector if migrated to an external CMS or broader contributor base.",
            ),
            "remediation": t(
                "多層防御としてサニタイザーの導入または安全なMarkdownレンダラーへの置換を検討してください。",
                "Consider adding defense-in-depth sanitization or switching to a safe Markdown-to-JSX renderer.",
            ),
            "completion_criteria": t(
                "コンテンツ編集権限の確認、またはサニタイズ導入後の表示回帰確認。",
                "Content write permissions confirmed or defense-in-depth sanitization verified.",
            ),
        }
    if v_status == "jsonld_script_context":
        return {
            "recommended_status": "confirmed",
            "recommended_severity": "low",
            "decision_reason": t(
                "JSON-LD構造化データ出力における `<` 文字エスケープのハードニング推奨（本文HTML XSSとは別枠）。"
                "（※検索エンジン向けの構造化データ出力に関する予防的な強化推奨であり、通常の本文表示XSSとは別の軽微な確認事項です。）",
                "JSON-LD serialization hardening recommendation (distinct from body-HTML XSS). "
                "(Note: Preventive hardening for search-engine structured data output, separate from regular HTML body XSS.)",
            ),
            "impact": t(
                "構造化データの値に `</script>` 文字列が混入した場合、スクリプトタグの早期終了によるマークアップ崩れやスクリプト注入の余地が生じます。",
                "If a `</script>` sequence appears in serialized metadata, it could break out of the JSON-LD script block.",
            ),
            "remediation": t(
                "JSON-LD専用のシリアライズ処理で `<` を `\\u003c` へエスケープしてください。",
                "Escape `<` as `\\u003c` in the JSON-LD serialization helper.",
            ),
            "completion_criteria": t(
                "エスケープ適用および既存SEO構造化データの出力結果が変わらないことの確認。",
                "Escaping applied and existing SEO structured-data output verified intact.",
            ),
        }

    # 3. Dependencies / SCA
    if advisory or "dep" in category or "dep" in queue or pkg:
        if v_status == "lock_version_differs_fixed":
            lock_txt = ", ".join(lock_vers) if lock_vers else "resolved"
            return {
                "recommended_status": "not_applicable",
                "recommended_severity": "informational",
                "decision_reason": t(
                    f"監査時コミットのロックファイル実解決版（{lock_txt}）は当該勧告の修正版（{fixed_ver or '修正済'}）以上であることを確認。本番デプロイ成果物の版のみ別途確認推奨。"
                    "（※ロックファイル上では修正済みバージョンが導入されているため、実際に本番環境へ配備されているバージョンに差異がないかを確認してください。）",
                    f"Audited lockfile resolves {lock_txt}, which is at or above fixed version {fixed_ver or 'patched'}. Confirm deployed production artifact version separately.",
                ),
                "impact": t(
                    "監査時ロックファイル上では当該勧告の修正版が解決されているため、直接の影響は限定的です（デプロイ成果物の差異確認は必要）。",
                    "Direct impact is mitigated in the audited lockfile; verify that deployed build artifacts match the audited lockfile.",
                ),
                "remediation": t(
                    "マニフェストの下限指定を実解決版へ揃えることで、将来の誤検知やダウングレードを防止できます。",
                    "Align manifest minimum version constraints with the resolved lockfile version to prevent drift.",
                ),
                "completion_criteria": t(
                    "本番デプロイ成果物が修正版以降であることの確認。",
                    "Production deployment confirmed to run the patched version.",
                ),
            }
        if v_status == "manifest_only_unverified":
            return {
                "recommended_status": "needs_review",
                "recommended_severity": "medium" if tier == "P2" else "high",
                "decision_reason": t(
                    "マニフェスト宣言版のみでの照合（ロックファイル未照合）。実解決版と到達性の確認が必要。"
                    "（※設定ファイルに記載された希望バージョン範囲のみを見てチェックした状態で、実際にインストールされている正確なバージョン（lockfile等）はまだ確認できていません。「実際に本番で動いているバージョンが本当に古いか」と「その脆弱な機能をアプリ内で実際に使っているか」を確認してください。）",
                    "Matched against manifest declaration only without lockfile verification; confirm resolved version and reachability. "
                    "(Note: Checked only against declared version ranges, not the exact installed lockfile version. Verify the actual production version and whether the vulnerable feature is used.)",
                ),
                "impact": t(
                    f"依存ライブラリ（{pkg or '対象パッケージ'}）に既知の脆弱性（{advisory or '公開勧告'}）が存在する場合、該当機能の利用経路を通じてサービス妨害や情報漏えい等のリスクが生じます。",
                    f"If the deployed version of {pkg or 'the package'} falls within {advisory or 'the advisory range'}, reachable code paths may be exposed.",
                ),
                "remediation": t(
                    f"ロックファイルおよび本番成果物の実解決版を確認し、影響範囲に該当する場合は {fixed_ver or '公式修正版'} 以降へ更新してください。",
                    f"Verify the resolved version in lockfiles/production artifacts and upgrade to {fixed_ver or 'a patched release'} if affected.",
                ),
                "completion_criteria": t(
                    "実解決版の確認完了、および該当時のバージョン更新・ビルド/テスト通過。",
                    "Resolved version verified and upgraded with passing build/tests if affected.",
                ),
            }
        return {
            "recommended_status": "confirmed" if tier == "P1" else "needs_review",
            "recommended_severity": "high" if tier == "P1" else ("medium" if tier == "P2" else "low"),
            "decision_reason": t(
                f"依存ライブラリ（{pkg or '対象パッケージ'}）の公開勧告（{advisory or '既知脆弱性'}）を確認。版一致と実運用での到達性は分けて評価。"
                "（※バージョンが該当していても、脆弱な機能をアプリ内で呼び出していない場合は直ちに悪用されないため、実際の利用経路を確認のうえ更新計画をご検討ください。）",
                f"Confirmed advisory ({advisory or 'known vulnerability'}) on {pkg or 'dependency'}. Version match is evaluated separately from runtime reachability. "
                "(Note: A matching version does not automatically mean exploitability if the vulnerable code path is unused.)",
            ),
            "impact": t(
                f"依存ライブラリ `{pkg or '対象パッケージ'}` の既知脆弱性（{advisory or '公開勧告'}）により、悪用条件を満たす経路が存在する場合、権限昇格・情報漏えい・DoS等のリスクがあります。",
                f"Known vulnerability ({advisory or 'advisory'}) in `{pkg or 'dependency'}` may lead to DoS, data exposure, or bypass when affected features are reachable.",
            ),
            "remediation": t(
                f"対象パッケージを {fixed_ver or '公式の修正済みバージョン'} 以降へ更新し、ロックファイル再生成後にビルドと主要機能の回帰テストを実施してください。",
                f"Upgrade to {fixed_ver or 'the vendor-recommended fixed release'}, refresh lockfiles, and run build and regression tests.",
            ),
            "completion_criteria": t(
                f"ロックファイル上で {fixed_ver or '修正版'} 以上へ更新され、ビルド・回帰テストが通過し、再監査で解消されること。",
                f"Lockfile updated to {fixed_ver or 'patched version'} or newer, tests passing, and cleared on re-audit.",
            ),
        }

    # 4. CI/CD
    if "cicd" in queue or "ci/cd" in category or scanner in {"zizmor", "actionlint"}:
        if v_status == "workflow_mitigated":
            return {
                "recommended_status": "not_applicable",
                "recommended_severity": "informational",
                "decision_reason": t("ワークフロー定義内に緩和策の実装を確認。", "Mitigation controls observed in workflow definition."),
                "impact": t("現行の緩和策が維持されている限り、直接の悪用リスクは低減されています。", "Risk is mitigated while current workflow guardrails remain in place."),
                "remediation": t("今後のワークフロー改変時に緩和策が維持されるようレビュー基準へ組み込んでください。", "Maintain existing guardrails during future workflow changes."),
                "completion_criteria": t("緩和策の継続確認。", "Mitigation verified intact."),
            }
        return {
            "recommended_status": "confirmed" if tier == "P1" else "needs_review",
            "recommended_severity": "high" if tier == "P1" else "medium",
            "decision_reason": t(
                "ワークフロー定義上で危険パターンを静的確認。フォークPR承認設定やランナー隔離等の本番運用条件は別途確認が必要。"
                "（※自動ビルド・テスト環境（CI）が外部入力等で意図しないコマンドを実行しないよう、リポジトリ側の承認設定や実行環境の権限を確認してください。）",
                "Workflow pattern statically confirmed; repository settings (fork PR approval, runner isolation) require separate verification. "
                "(Note: Check repository approval settings and CI runner isolation to ensure untrusted inputs cannot execute commands.)",
            ),
            "impact": t(
                "信頼境界を越える入力（PRタイトル・ブランチ名等）のシェル展開や過剰なトークン権限により、CI環境での任意コマンド実行やシークレット流出のリスクが生じます。",
                "Untrusted workflow inputs or overly broad token permissions could enable arbitrary command execution or secret exfiltration in CI.",
            ),
            "remediation": t(
                "可変入力は直接展開せず環境変数経由で引用・検証し、トークン権限（permissions）を最小化してください。self-hosted ランナーは外部PR実行から分離してください。",
                "Pass untrusted inputs through environment variables with proper quoting, enforce minimal `permissions`, and isolate self-hosted runners from untrusted PRs.",
            ),
            "completion_criteria": t(
                "ワークフロー修正、CI正常動作の確認、およびリポジトリ設定（ブランチ保護・フォーク承認）の確認完了。",
                "Workflow updated, CI passes normally, and repository protection settings verified.",
            ),
        }

    # 5. EOL
    if v_status == "eol_migration_plan" or "eol" in category or "eol" in queue:
        return {
            "recommended_status": "confirmed",
            "recommended_severity": "medium",
            "decision_reason": t("サポート終了（EOL）ランタイム／フレームワークの計画移行項目。", "End-of-life runtime/framework planned migration item."),
            "impact": t(
                "公式セキュリティパッチの提供が終了しているため、今後発見される脆弱性へ迅速に対応できず運用リスクが累積します。",
                "No further upstream security patches are provided, accumulating operational risk over time.",
            ),
            "remediation": t(
                "サポート中のLTS版へのアップグレード計画を策定し、検証環境での互換性確認を経て段階的に移行してください。",
                "Plan a staged upgrade to a supported LTS release with staging compatibility verification.",
            ),
            "completion_criteria": t("サポート対象バージョンへの移行および本番稼働確認。", "Migrated to a supported release and verified in production."),
        }

    # 6. Code quality lint / dev-only
    if v_status == "code_quality_lint" or queue == "code_quality_lint":
        return {
            "recommended_status": "out_of_scope",
            "recommended_severity": "informational",
            "decision_reason": t("未使用import/変数等のコード品質項目（セキュリティ脆弱性とは別キューで計画整理）。", "Code-quality lint finding managed separately from security remediation."),
            "impact": t("直接のセキュリティ影響はありません。", "No direct security impact."),
            "remediation": t("通常の品質改善タスクとして整理してください（副作用のあるimportの機械削除は避けること）。", "Clean up as routine maintenance without blindly removing side-effect imports."),
            "completion_criteria": t("lint警告の解消とテスト通過。", "Lint clean and tests passing."),
        }

    # 7. Default SAST / IaC / Config
    sev_default = "high" if tier == "P1" else ("medium" if tier == "P2" else "low")
    return {
        "recommended_status": "needs_review",
        "recommended_severity": sev_default,
        "decision_reason": t(
            "静的解析による指摘候補。実運用での到達経路と既存防御策を確認のうえ対応要否を判断。",
            "Static analysis candidate; confirm runtime reachability and existing compensating controls.",
        ),
        "impact": t(
            "構成や実装上の防御不備により、想定外のデータアクセスや設定ミスに起因するリスクが生じる可能性があります。",
            "Configuration or implementation weakness may weaken defense-in-depth controls.",
        ),
        "remediation": t(
            "対象箇所の実装・構成を見直し、最小権限および安全なデフォルト設定へ是正してください。",
            "Review the flagged implementation/configuration and harden according to least-privilege defaults.",
        ),
        "completion_criteria": t(
            "是正対応の実施、関連テスト通過、および再監査での解消確認。",
            "Remediation applied, tests passing, and cleared on re-audit.",
        ),
    }


def create_client_report_draft(diagram, *, report_id=None, now=None):
    """Create a customer-editable, locally saved-report candidate from one pinned audit."""
    if not isinstance(diagram, dict) or diagram.get("is_root"):
        raise ValueError("Select one saved repository.")
    rev = diagram.get("source_revision") if isinstance(diagram.get("source_revision"), dict) else {}
    sha = str(rev.get("commit_sha") or diagram.get("commit_hash") or "").strip()
    if not SHA.fullmatch(sha):
        raise ValueError("A full 40- or 64-character audit commit SHA is required.")
    if not any(isinstance(diagram.get(key), dict) and diagram.get(key) for key in ("coderabbit", "deps")):
        raise ValueError("No saved audit exists for this repository.")

    snapshot = build_unified_findings_snapshot([diagram], include_suppressed=False)
    rows = sorted(
        snapshot["findings"],
        key=lambda row: (
            TIERS.index(row["priority_tier"]),
            str(row.get("category") or ""),
            str(row.get("file") or ""),
            _candidate_fingerprint(row),
        ),
    )
    findings = []
    for index, row in enumerate(rows, 1):
        advisory = _extract_advisory(row)
        findings.append({
            "finding_id": f"F-{index:02d}",
            "fingerprint": _candidate_fingerprint(row),
            "title": _safe_text(row.get("title") or "監査指摘候補", 240),
            "location": _safe_location(row.get("file")),
            "machine_priority": row.get("priority_tier") if row.get("priority_tier") in TIERS else "P2",
            "verification_status": str(row.get("verification_status") or ""),
            "remediation_queue": str(row.get("remediation_queue") or ""),
            "category": str(row.get("category") or ""),
            "scanner": str(row.get("scanner") or ""),
            "package_name": _safe_text(row.get("package_name") or "", 80),
            "fixed_version": _safe_text(row.get("fixed_version") or "", 40),
            "lock_versions": list(row.get("lock_versions") or [])[:4],
            "advisory": advisory,
            "customer_severity": "unset",
            "review_status": "pending",
            "evidence_id": "",
            "impact": "",
            "remediation": "",
            "completion_criteria": "",
            "owner": "",
            "due_date": "",
            "decision_reason": "",
        })

    timestamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "report_schema": REPORT_SCHEMA,
        "id": str(report_id or uuid.uuid4()),
        "repo_id": _safe_text(diagram.get("id") or diagram.get("repo_slug") or diagram.get("repo") or "", 120),
        "repo": _safe_text(diagram.get("repo") or diagram.get("repo_slug") or "", 200),
        "audit_sha": sha,
        "branch_ref": _safe_text(diagram.get("branch") or rev.get("branch") or "", 160),
        "analysis_updated_at": _safe_text(diagram.get("analyzed_at") or "", 64),
        "candidate_accounting": snapshot.get("accounting") or {},
        "client_name": "",
        "document_id": "",
        "version": "1.0",
        "report_state": "draft",
        "recipient": "",
        "handling_classification": "",
        "review_period": "",
        "author": "",
        "reviewer": "",
        "executive_conclusion": "",
        "scope": "",
        "methods": DEFAULT_METHODS,
        "limitations": DEFAULT_LIMITATIONS,
        "preflight": {key: False for key in PREFLIGHT_KEYS},
        "findings": findings,
        "created_at": timestamp,
        "updated_at": timestamp,
    }


def autofill_client_report_draft(draft, *, lang="ja", apply_recommended_status=False, now=None):
    """Populate blank report and finding fields with veteran-auditor customer-ready draft prose.

    Preserves any text the user already entered. Never fabricates security guarantees,
    never leaks raw secret values, and keeps human review explicit unless
    `apply_recommended_status=True` is requested by the reviewer.
    """
    en = lang == "en"
    t = lambda ja, english: english if en else ja
    enriched = deepcopy(draft)
    today = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d")
    repo = str(enriched.get("repo") or "target-repository")
    sha_short = str(enriched.get("audit_sha") or "")[:12]

    if not str(enriched.get("document_id") or "").strip():
        slug_token = re.sub(r"[^A-Za-z0-9]+", "-", repo.rsplit("/", 1)[-1]).strip("-").upper()[:16] or "AUDIT"
        enriched["document_id"] = f"SEC-{today.replace('-', '')}-{slug_token}"
    if not str(enriched.get("handling_classification") or "").strip():
        enriched["handling_classification"] = t("社外秘（関係者限り）", "CONFIDENTIAL — Restricted Distribution")
    if not str(enriched.get("review_period") or "").strip():
        enriched["review_period"] = today
    if not str(enriched.get("scope") or "").strip():
        enriched["scope"] = t(
            f"対象リポジトリ（{repo}）の該当リビジョン（{sha_short}）に含まれるソースコード、依存関係マニフェスト／ロックファイル、CI/CDワークフロー定義、およびIaC構成ファイル。",
            f"Source code, dependency manifests/lockfiles, CI/CD workflows, and IaC configurations in {repo} at revision {sha_short}.",
        )
    if not str(enriched.get("methods") or "").strip():
        enriched["methods"] = DEFAULT_METHODS
    if not str(enriched.get("limitations") or "").strip():
        enriched["limitations"] = DEFAULT_LIMITATIONS

    findings = enriched.get("findings") if isinstance(enriched.get("findings"), list) else []
    tier_counts = Counter(str(r.get("machine_priority") or "P2") for r in findings)
    for row in findings:
        if not isinstance(row, dict):
            continue
        tpl = _veteran_finding_templates(row, lang=lang)
        fid = str(row.get("finding_id") or "F-00")
        if not str(row.get("evidence_id") or "").strip():
            row["evidence_id"] = f"EV-{sha_short[:7]}-{fid}"
        if not str(row.get("impact") or "").strip():
            row["impact"] = tpl["impact"]
        if not str(row.get("remediation") or "").strip():
            row["remediation"] = tpl["remediation"]
        if not str(row.get("completion_criteria") or "").strip():
            row["completion_criteria"] = tpl["completion_criteria"]
        if not str(row.get("decision_reason") or "").strip():
            row["decision_reason"] = tpl["decision_reason"]
        if str(row.get("customer_severity") or "unset") == "unset":
            row["customer_severity"] = tpl["recommended_severity"]
        if apply_recommended_status and str(row.get("review_status") or "pending") == "pending":
            row["review_status"] = tpl["recommended_status"]

    if not str(enriched.get("executive_conclusion") or "").strip():
        active_for_summary = [
            r for r in findings
            if str(r.get("review_status") or "pending") not in {"not_applicable", "out_of_scope"}
        ]
        sev_all = Counter(str(r.get("customer_severity") or "unset") for r in active_for_summary)
        c_crit = sev_all["critical"]
        c_high = sev_all["high"]
        c_med = sev_all["medium"]
        c_low = sev_all["low"] + sev_all["informational"]
        total = len(findings)
        if c_crit > 0:
            headline = t(
                f"本静的監査（対象コミット {sha_short}）では、全 {total} 件の検出項目のうち、重大（Critical）{c_crit} 件・高（High）{c_high} 件・中（Medium）{c_med} 件・低/情報 {c_low} 件を確認しました。"
                "最優先として重大項目の認証情報に関する有効性・失効確認および是正対応を実施し、続けて高リスク項目（動的HTML・CI/CD権限・依存ライブラリ等）の仕様確認・修正を進めることを推奨します。",
                f"Static review at commit {sha_short} identified {total} items across severities: Critical {c_crit}, High {c_high}, Medium {c_med}, Low/Info {c_low}. "
                "Immediate owner verification and remediation of Critical items is recommended, followed by High-risk review and fixes.",
            )
        elif c_high > 0:
            headline = t(
                f"本静的監査（対象コミット {sha_short}）では、重大（Critical）項目は検出されませんでしたが、高（High）{c_high} 件・中（Medium）{c_med} 件・低/情報 {c_low} 件を確認しました。"
                "実運用へ到達する高リスク項目から優先的に是正することを推奨します。",
                f"No Critical items were detected at commit {sha_short}; High {c_high}, Medium {c_med}, and Low/Info {c_low} items were identified. "
                "Prioritize remediating reachable High-risk items followed by planned hardening.",
            )
        else:
            headline = t(
                f"本静的監査（対象コミット {sha_short}）では、重大（Critical）および高（High）項目は検出されませんでした（中 {c_med} 件、低・情報 {c_low} 件）。"
                "中長期的な防御強化およびサポート期限（EOL）移行計画に沿って継続改善を進めることを推奨します（ゼロ件は安全性の絶対保証ではありません）。",
                f"No Critical or High items were detected at commit {sha_short} (Medium {c_med}, Low/Info {c_low}). "
                "Proceed with planned hardening and lifecycle updates. Absence of findings does not guarantee complete security.",
            )
        enriched["executive_conclusion"] = headline

    return enriched


def _load_report_store(data_dir):
    path = Path(data_dir) / REPORT_STORE
    if not path.is_file():
        return {"drafts": []}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("The local client-report draft store cannot be read.") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("drafts"), list):
        raise ValueError("The local client-report draft store has an invalid format.")
    return payload


def _save_report_store(data_dir, payload):
    path = Path(data_dir) / REPORT_STORE
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    if len(encoded) > 8 * 1024 * 1024:
        raise ValueError("The local report draft store is too large to save.")
    temp_path = path.with_name(path.name + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(temp_path), flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise


def get_client_report_draft(diagrams, query, data_dir):
    """Return a matching stored draft or a fresh draft from the exact saved repo."""
    diagram = select_diagram(diagrams, str(query or ""))
    if diagram is None:
        raise ValueError("Select exactly one saved repository.")
    fresh = create_client_report_draft(diagram)
    with REPORT_STORE_LOCK:
        store = _load_report_store(data_dir)
    matches = [
        draft for draft in store["drafts"]
        if isinstance(draft, dict)
        and draft.get("repo_id") == fresh["repo_id"]
        and draft.get("audit_sha") == fresh["audit_sha"]
    ]
    if matches:
        return deepcopy(max(matches, key=lambda item: str(item.get("updated_at") or "")))
    return fresh


def get_stored_client_report(report_id, data_dir):
    try:
        report_id = str(uuid.UUID(str(report_id or "")))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("A valid report ID is required.") from exc
    with REPORT_STORE_LOCK:
        store = _load_report_store(data_dir)
    return next((deepcopy(d) for d in store["drafts"] if isinstance(d, dict) and d.get("id") == report_id), None)


def _merge_editable_fields(base, submitted):
    if not isinstance(submitted, dict):
        raise ValueError("Report draft must be an object.")
    merged = deepcopy(base)
    for field, limit in REPORT_FIELDS.items():
        if field in submitted:
            merged[field] = _safe_user_text(submitted[field], limit)
    preflight = submitted.get("preflight")
    if isinstance(preflight, dict):
        merged["preflight"] = {key: preflight.get(key) is True for key in PREFLIGHT_KEYS}

    submitted_findings = submitted.get("findings")
    if not isinstance(submitted_findings, list):
        raise ValueError("Report findings must be a list.")
    incoming_by_id = {str(row.get("finding_id") or ""): row for row in submitted_findings if isinstance(row, dict)}
    valid_ids = {row["finding_id"] for row in merged["findings"]}
    if set(incoming_by_id) != valid_ids:
        raise ValueError("Finding IDs changed. Reopen the draft from the pinned audit.")
    for row in merged["findings"]:
        incoming = incoming_by_id[row["finding_id"]]
        for field, limit in FINDING_FIELDS.items():
            if field not in incoming:
                continue
            value = _safe_user_text(incoming[field], limit)
            if field == "review_status" and value not in REVIEW_STATUSES:
                raise ValueError("Unknown human review status.")
            if field == "customer_severity" and value not in CUSTOMER_SEVERITIES:
                raise ValueError("Unknown customer severity.")
            if field == "due_date" and value:
                if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
                    try:
                        datetime.strptime(value, "%Y-%m-%d")
                    except ValueError as exc:
                        raise ValueError("Due date must be a valid YYYY-MM-DD date.") from exc
                elif value.casefold() not in {"未定", "tbd"}:
                    raise ValueError("Due date must use YYYY-MM-DD, 未定, or TBD.")
            row[field] = value
    merged["report_state"] = "draft"
    merged["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return merged


def save_client_report_draft(diagrams, submitted, data_dir):
    """Save only editable fields while preserving the server-created immutable audit snapshot."""
    if not isinstance(submitted, dict):
        raise ValueError("Report draft must be an object.")
    try:
        report_id = str(uuid.UUID(str(submitted.get("id") or "")))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("A valid report ID is required.") from exc

    with REPORT_STORE_LOCK:
        store = _load_report_store(data_dir)
        index = next((i for i, item in enumerate(store["drafts"]) if isinstance(item, dict) and item.get("id") == report_id), None)
        if index is not None:
            base = store["drafts"][index]
            merged = _merge_editable_fields(base, submitted)
            store["drafts"][index] = merged
        else:
            query = str(submitted.get("repo_id") or submitted.get("repo") or "")
            diagram = select_diagram(diagrams, query)
            if diagram is None:
                raise ValueError("Select exactly one saved repository.")
            fresh = create_client_report_draft(diagram, report_id=report_id)
            if str(submitted.get("audit_sha") or "") != fresh["audit_sha"]:
                raise ValueError("The saved repository has a different audit commit. Reopen the report draft.")
            merged = _merge_editable_fields(fresh, submitted)
            merged["created_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            store["drafts"].append(merged)
        _save_report_store(data_dir, store)
    return deepcopy(merged)


def report_readiness(draft, lang="ja"):
    """Return human-readable blockers before a report may be labelled for distribution."""
    en = lang == "en"
    field_names = {
        "client_name": ("顧客名", "client name"),
        "document_id": ("文書ID", "document ID"), "version": ("版", "version"),
        "recipient": ("提出先", "recipient"), "handling_classification": ("取扱区分", "handling classification"),
        "review_period": ("確認期間", "review period"), "author": ("作成者", "author"),
        "reviewer": ("確認者", "reviewer"), "executive_conclusion": ("結論", "executive conclusion"),
        "scope": ("対象範囲", "scope"), "methods": ("確認方法", "methods"),
        "limitations": ("制約・対象外", "limitations"),
    }
    errors = []
    if not SHA.fullmatch(str(draft.get("audit_sha") or "")):
        errors.append("Full audit commit SHA is missing." if en else "完全な監査コミットSHAがありません。")
    for field in field_names:
        if not str(draft.get(field) or "").strip():
            errors.append(f"{field_names[field][int(en)]} is required." if en else f"{field_names[field][int(en)]} が未入力です。")
        elif re.search(r"\[[^\]]{1,100}\]", str(draft.get(field) or "")):
            errors.append(f"{field_names[field][int(en)]}: remove the remaining placeholder." if en else f"{field_names[field][int(en)]}：記入欄が残っています。")
    findings = draft.get("findings") if isinstance(draft.get("findings"), list) else []
    for row in findings:
        finding_id = str(row.get("finding_id") or "指摘")
        status = str(row.get("review_status") or "pending")
        if status not in REVIEW_STATUSES or status == "pending":
            errors.append(f"{finding_id}: review is incomplete." if en else f"{finding_id}：判定が未完了です。")
        elif status == "confirmed":
            required = ("customer_severity", "evidence_id", "impact", "remediation", "completion_criteria")
            for field in required:
                value = str(row.get(field) or "").strip()
                if not value or (field == "customer_severity" and value == "unset"):
                    errors.append(f"{finding_id}: {field.replace('_', ' ')} is required." if en else f"{finding_id}：{field} が未入力です。")
                elif re.search(r"\[[^\]]{1,100}\]", value):
                    errors.append(f"{finding_id}: remove the remaining placeholder." if en else f"{finding_id}：記入欄が残っています。")
        elif status in {"needs_review", "not_applicable", "out_of_scope"} and not str(row.get("decision_reason") or "").strip():
            errors.append(f"{finding_id}: add the decision reason." if en else f"{finding_id}：判定理由を入力してください。")
    preflight = draft.get("preflight") if isinstance(draft.get("preflight"), dict) else {}
    for key in PREFLIGHT_KEYS:
        if preflight.get(key) is not True:
            labels = {
                "scope_confirmed": ("対象とSHA", "repository and SHA"),
                "counts_checked": ("集計と明細", "counts and details"),
                "no_sensitive_data": ("秘密情報と内部URL", "secrets and internal URLs"),
                "delivery_route_confirmed": ("提出経路", "delivery route"),
            }
            errors.append(f"Preflight is incomplete: {labels[key][int(en)]}." if en else f"提出前チェックが未完了です: {labels[key][int(en)]}")
    return {"ready": not errors, "errors": errors}


def _label(row):
    scanner = str(row.get("scanner") or "").casefold()
    category = str(row.get("category") or "").casefold()
    queue = str(row.get("remediation_queue") or "")
    advisory = _extract_advisory(row)
    if scanner in {"gitleaks", "gitleaks-git", "trufflehog"} or "secret" in category or "secret" in queue:
        return ("秘密情報の混入候補", "Possible secret exposure", "値は掲載していません。所有者が取り扱いと失効状況を確認してください。", "Values are omitted. Ask the owner to verify handling and revocation.", "", "")
    location = _safe_location(row.get("file"))
    if advisory or "dep" in category or "dep" in queue or row.get("package_name"):
        return ("依存ライブラリの確認", "Dependency review", "確定版を公式勧告と照合し、必要な更新を検討してください。", "Compare the resolved version with the vendor advisory and plan any required update.", location, advisory)
    if "cicd" in queue or scanner == "zizmor":
        return ("CI設定の確認", "CI configuration review", "設定と実運用の権限を確認し、必要最小限に見直してください。", "Review configured and effective permissions and apply least privilege.", location, "")
    return ("ソース・構成の指摘候補", "Source or configuration finding", "対象箇所を確認し、影響と修正の必要性を判断してください。", "Review the indicated area to determine impact and whether a fix is needed.", location, "")


# ---------------------------------------------------------------------------
# Executive Audit-Firm HTML/CSS Renderer
# ---------------------------------------------------------------------------

_REPORT_CSS = """
html { background: #ffffff; color: #102a43; }
body {
  font: 10.5px/1.55 'BIZ UDGothic', 'BIZ UDPGothic', 'Meiryo', 'Yu Gothic', sans-serif;
  margin: 0; padding: 26px 36px 24px; width: 595px; color: #102a43;
  overflow-wrap: anywhere; -webkit-font-smoothing: antialiased;
}
* { box-sizing: border-box; }
.topbar {
  display: flex; justify-content: space-between; align-items: center;
  border-bottom: 2px solid #0f2439; padding-bottom: 6px; margin-bottom: 14px;
}
.brand {
  font-size: 9px; font-weight: 800; letter-spacing: 1.4px; color: #0f2439; text-transform: uppercase;
}
.kicker {
  font-size: 8.5px; font-weight: 700; color: #0d7377; letter-spacing: 0.4px;
}
h1 { font-size: 18px; line-height: 1.25; margin: 4px 0 10px; color: #0f2439; font-weight: 800; }
h2 {
  font-size: 12px; margin: 14px 0 6px; color: #0f2439; font-weight: 700;
  border-left: 3px solid #0d7377; padding-left: 7px;
}
h3 { font-size: 10.5px; margin: 8px 0 4px; color: #243b53; font-weight: 700; }
p { margin: 4px 0; }
.muted { color: #627d98; font-size: 9px; }
.sha { font: 9px 'SF Mono', Menlo, monospace; color: #243b53; background: #f0f4f8; padding: 1px 4px; border-radius: 3px; }
.loc { font: 9px 'SF Mono', Menlo, monospace; color: #334e68; }
code { font: 9px 'SF Mono', Menlo, monospace; background: #f0f4f8; padding: 1px 4px; border-radius: 3px; }

/* Cover Page */
.cover-wrap {
  border-left: 6px solid #0f2439; padding: 16px 0 12px 20px; margin-top: 18px;
}
.cover-badge {
  display: inline-block; font-size: 8.5px; font-weight: 700; letter-spacing: 0.8px;
  padding: 3px 9px; border-radius: 999px; background: #0f2439; color: #ffffff; margin-bottom: 12px;
}
.cover-badge.draft { background: #fef3c7; color: #92400e; border: 1px solid #f59e0b; }
.cover-badge.final { background: #0d7377; color: #ffffff; }
.cover-title { font-size: 24px; font-weight: 800; color: #0f2439; line-height: 1.22; margin: 6px 0 6px; }
.cover-sub { font-size: 11px; color: #486581; margin-bottom: 22px; }
.cover-client {
  font-size: 15px; font-weight: 700; color: #102a43; padding: 10px 14px;
  background: #f7fafc; border: 1px solid #d9e2ec; border-left: 4px solid #0d7377;
  border-radius: 4px; margin-bottom: 18px;
}
.cover-meta { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 9.5px; }
.cover-meta th {
  width: 28%; text-align: left; padding: 6px 8px; color: #486581; font-weight: 700;
  border-bottom: 1px solid #d9e2ec; background: #f8fafc;
}
.cover-meta td {
  padding: 6px 8px; color: #102a43; border-bottom: 1px solid #d9e2ec;
}
.cover-notice {
  margin-top: 26px; padding: 10px 12px; background: #f8fafc; border: 1px solid #d9e2ec;
  border-radius: 4px; font-size: 8.8px; color: #486581; line-height: 1.45;
}

/* KPI Grid & Risk Bar */
.kpi-grid { display: flex; gap: 8px; margin: 8px 0 10px; }
.kpi-card {
  flex: 1; padding: 8px 10px; border-radius: 6px; border: 1px solid #d9e2ec; background: #f8fafc;
}
.kpi-card.crit { border-top: 3px solid #b91c1c; background: #fef2f2; }
.kpi-card.high { border-top: 3px solid #c2410c; background: #fff7ed; }
.kpi-card.med { border-top: 3px solid #b45309; background: #fefce8; }
.kpi-card.low { border-top: 3px solid #1d4ed8; background: #eff6ff; }
.kpi-label { font-size: 8.5px; font-weight: 700; color: #486581; }
.kpi-val { font-size: 18px; font-weight: 800; color: #0f2439; margin-top: 2px; line-height: 1.1; }
.kpi-card.crit .kpi-val { color: #991b1b; }
.kpi-card.high .kpi-val { color: #9a3412; }
.kpi-card.med .kpi-val { color: #92400e; }
.kpi-card.low .kpi-val { color: #1e40af; }

.dist-bar {
  display: flex; height: 8px; border-radius: 4px; overflow: hidden;
  background: #e2e8f0; margin: 4px 0 10px;
}
.dist-seg.crit { background: #dc2626; }
.dist-seg.high { background: #ea580c; }
.dist-seg.med { background: #d97706; }
.dist-seg.low { background: #2563eb; }

/* Pills & Badges */
.chip {
  display: inline-block; background: #e6f4f1; color: #0d7377; border-radius: 999px;
  padding: 2px 8px; font-size: 8.5px; font-weight: 700;
}
.pill {
  display: inline-block; padding: 1.5px 6px; border-radius: 4px;
  font-size: 8.5px; font-weight: 700; white-space: nowrap;
}
.pill-critical, .pill-P0 { background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }
.pill-high, .pill-P1 { background: #ffedd5; color: #9a3412; border: 1px solid #fdba74; }
.pill-medium, .pill-P2 { background: #fef9c3; color: #854d0e; border: 1px solid #fde047; }
.pill-low, .pill-P3 { background: #dbeafe; color: #1e40af; border: 1px solid #93c5fd; }
.pill-informational, .pill-unset { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }
.pill-status { background: #e6f4f1; color: #0d7377; border: 1px solid #99d5cf; }

/* Callouts & Cards */
.scope, .callout {
  padding: 9px 11px; background: #f7fafc; border: 1px solid #d9e2ec;
  border-left: 3px solid #0d7377; border-radius: 4px; margin: 6px 0;
}
.finding-card {
  border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px 12px;
  margin: 8px 0; background: #ffffff;
}
.finding-head {
  display: flex; align-items: center; gap: 6px; flex-wrap: wrap;
  border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin-bottom: 6px;
}
.finding-title { font-size: 11px; font-weight: 700; color: #0f2439; }
.finding-grid { width: 100%; border-collapse: collapse; margin: 4px 0 6px; font-size: 9px; }
.finding-grid th { width: 22%; color: #486581; background: #f8fafc; padding: 4px 6px; border: 1px solid #e2e8f0; text-align: left; }
.finding-grid td { padding: 4px 6px; border: 1px solid #e2e8f0; color: #102a43; }
.finding-sec { margin-top: 6px; }
.finding-sec-label { font-size: 8.8px; font-weight: 700; color: #0d7377; margin-bottom: 2px; }

/* Roadmap */
.phase-box {
  border: 1px solid #d9e2ec; border-radius: 6px; padding: 8px 10px; margin: 7px 0; background: #ffffff;
}
.phase-box.p1 { border-left: 4px solid #b91c1c; }
.phase-box.p2 { border-left: 4px solid #c2410c; }
.phase-box.p3 { border-left: 4px solid #b45309; }
.phase-box.p4 { border-left: 4px solid #1d4ed8; }
.phase-title { font-size: 10px; font-weight: 700; color: #0f2439; margin-bottom: 4px; }

/* Tables */
table { width: 100%; border-collapse: collapse; font-size: 9.2px; table-layout: fixed; margin: 5px 0; }
th, td { border-bottom: 1px solid #d9e2ec; padding: 4.5px 6px; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
thead th { background: #f0f4f8; color: #243b53; font-weight: 700; border-bottom: 1.5px solid #bcccdc; }
.meta th { width: 28%; background: #f8fafc; color: #486581; }
.counts th { width: 70%; color: #243b53; }
.row { padding: 6px 8px; border: 1px solid #e2e8f0; border-radius: 5px; margin: 6px 0; background: #fbfdff; }
.row p { font-size: 9.3px; margin: 2px 0; }
ul { padding-left: 16px; margin: 4px 0; }
li { margin: 3px 0; }
footer {
  border-top: 1px solid #bcccdc; margin-top: 14px; padding-top: 6px;
  font-size: 8px; color: #627d98; display: flex; justify-content: space-between;
}
@page { size: A4; margin: 0; }
"""


FONT_PRESETS = {
    "biz_gothic": "'BIZ UDGothic', 'BIZ UDPGothic', 'Meiryo', sans-serif",
    "meiryo": "'Meiryo', 'BIZ UDGothic', sans-serif",
    "biz_mincho": "'BIZ UDMincho', 'YuMincho', 'MS PMincho', serif",
}


def _document(title, body, footer, lang, *, kicker="", font_preset="biz_gothic"):
    kicker_html = f'<div class="kicker">{escape(kicker)}</div>' if kicker else ""
    font_stack = FONT_PRESETS.get(str(font_preset or "biz_gothic"), FONT_PRESETS["biz_gothic"])
    css = _REPORT_CSS.replace(
        "font: 10.5px/1.55 'BIZ UDGothic', 'BIZ UDPGothic', 'Meiryo', 'Yu Gothic', sans-serif;",
        f"font: 10.5px/1.55 {font_stack};",
    )
    return (
        f'<!doctype html><html lang="{lang}"><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
        f'<title>{escape(title)}</title><style>{css}</style><body>'
        f'<div class="topbar"><div class="brand">CODE SECURITY AUDIT REPORT</div>{kicker_html}</div>'
        f'<main>{body}</main>'
        f'<footer><span>{escape(footer)}</span></footer></body></html>'
    )


def _severity_pill(sev_key, lang="ja"):
    en = lang == "en"
    ja_l, en_l = SEVERITY_LABELS.get(sev_key, SEVERITY_LABELS["unset"])
    label = en_l if en else ja_l
    css = sev_key if sev_key in CUSTOMER_SEVERITIES else "unset"
    return f'<span class="pill pill-{css}">{escape(label)}</span>'


def _tier_pill(tier):
    t_val = tier if tier in TIERS else "P2"
    return f'<span class="pill pill-{t_val}">{escape(t_val)}</span>'


def _risk_distribution_bar(c_crit, c_high, c_med, c_low):
    total = c_crit + c_high + c_med + c_low
    if total <= 0:
        return '<div class="dist-bar"></div>'
    segs = []
    for cls, n in (("crit", c_crit), ("high", c_high), ("med", c_med), ("low", c_low)):
        if n > 0:
            pct = max(2.0, (n / total) * 100.0)
            segs.append(f'<div class="dist-seg {cls}" style="width:{pct:.1f}%"></div>')
    return f'<div class="dist-bar">{"".join(segs)}</div>'


def _owasp_status_pill(status: str, lang: str = "ja") -> str:
    en = lang == "en"
    if status == "critical":
        lbl = "Urgent Action" if en else "要緊急対応"
        cls = "pill-critical"
    elif status == "high":
        lbl = "Priority Action" if en else "要優先対応"
        cls = "pill-high"
    elif status == "advisory":
        lbl = "Planned" if en else "計画対応"
        cls = "pill-medium"
    else:
        lbl = "None Detected" if en else "検出なし"
        cls = "pill-status"
    return f'<span class="pill {cls}" style="font-size:8px;padding:1px 6px">{escape(lbl)}</span>'


def _owasp_top10_summary_html(findings, lang="ja", *, compact=False):
    """Render an offline deterministic OWASP Top 10 (A01-A10) evaluation summary table."""
    from owasp_mapper import get_active_standard_version, summarize_owasp_top10

    en = lang == "en"
    t = lambda ja, english: english if en else ja
    ver = get_active_standard_version()
    rows = summarize_owasp_top10(findings)
    cell_pad = "2px 5px" if compact else "4px 6px"
    font_sz = "8.5px" if compact else "9.5px"
    tr_html = []
    for r in rows:
        name = r["name_en"] if en else f'{r["name_ja"]} ({r["name_en"]})'
        p0_s = f'<b>{r["p0"]}</b>' if r["p0"] else "0"
        p1_s = f'<b>{r["p1"]}</b>' if r["p1"] else "0"
        tr_html.append(
            f'<tr>'
            f'<td style="padding:{cell_pad}"><b>{escape(r["id"])}</b> · {escape(name)}</td>'
            f'<td style="padding:{cell_pad};text-align:center">{p0_s}</td>'
            f'<td style="padding:{cell_pad};text-align:center">{p1_s}</td>'
            f'<td style="padding:{cell_pad};text-align:center">{r["p2"]}</td>'
            f'<td style="padding:{cell_pad};text-align:center">{r["p3"]}</td>'
            f'<td style="padding:{cell_pad};text-align:center">{_owasp_status_pill(r["status"], lang)}</td>'
            f'</tr>'
        )
    table = (
        f'<table style="font-size:{font_sz};margin-top:4px;margin-bottom:4px">'
        f'<thead><tr>'
        f'<th style="width:52%;padding:{cell_pad}">{escape(t(f"カテゴリ (OWASP Top 10:{ver})", f"Category (OWASP Top 10:{ver})"))}</th>'
        f'<th style="width:7%;padding:{cell_pad};text-align:center">P0</th>'
        f'<th style="width:7%;padding:{cell_pad};text-align:center">P1</th>'
        f'<th style="width:7%;padding:{cell_pad};text-align:center">P2</th>'
        f'<th style="width:7%;padding:{cell_pad};text-align:center">P3</th>'
        f'<th style="width:20%;padding:{cell_pad};text-align:center">{escape(t("判定", "Status"))}</th>'
        f'</tr></thead>'
        f'<tbody>{"".join(tr_html)}</tbody></table>'
        f'<p class="muted" style="font-size:8px;margin-top:2px">'
        f'{escape(t(f"※ 純粋なコード品質 Lint（未使用 import・肥大化モジュール等）は OWASP Top 10:{ver} 集計対象外です。検出なしは安全性の完全な保証ではありません。", f"Note: Pure non-security code quality lints are excluded from OWASP Top 10:{ver} counts. None Detected does not guarantee complete security."))}'
        f'</p>'
    )
    return table


def build_client_report_pages(diagram, lang="ja", *, now=None):
    """No scanner, git, network or AI calls. Never render scanner narrative or evidence."""
    en = lang == "en"
    t = lambda ja, english: english if en else ja
    rev = diagram.get("source_revision") or {}
    sha = str(rev.get("commit_sha") or diagram.get("commit_hash") or "")
    if not SHA.fullmatch(sha):
        raise ValueError(t("対象コミットが確定していないため出力できません。", "The audited commit is not pinned."))
    if not any(isinstance(diagram.get(key), dict) and diagram.get(key) for key in ("coderabbit", "deps")):
        raise ValueError(t("このリポジトリの監査結果が保存されていません。", "No saved audit exists for this repository."))
    snapshot = build_unified_findings_snapshot([diagram], include_suppressed=False)
    findings = sorted(snapshot["findings"], key=lambda row: (TIERS.index(row["priority_tier"]), str(row.get("category", "")), str(row.get("file", "")), str(row.get("fingerprint", ""))))
    details = findings[:MAX_DETAILS]
    counts = Counter(row["priority_tier"] for row in findings)
    account = snapshot["accounting"]
    title = t("セキュリティレビュー報告書", "Code Security Review")
    repo = _safe_location(diagram.get("repo") or diagram.get("repo_slug") or "") or t("選択したリポジトリ", "Selected repository")
    today = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    n = len(findings)
    total_pages = 1 + (len(details) + PAGE_SIZE - 1) // PAGE_SIZE
    footer = lambda i: t("提出前の確認用", "Review before distribution") + f"  |  {i}/{total_pages}"
    chips = " · ".join(f"{p}: {counts[p]}" for p in TIERS)
    kpi_html = (
        f'<div class="kpi-grid">'
        f'<div class="kpi-card crit"><div class="kpi-label">P0 ({t("緊急", "Critical")})</div><div class="kpi-val">{counts["P0"]}</div></div>'
        f'<div class="kpi-card high"><div class="kpi-label">P1 ({t("最優先", "High")})</div><div class="kpi-val">{counts["P1"]}</div></div>'
        f'<div class="kpi-card med"><div class="kpi-label">P2 ({t("計画", "Medium")})</div><div class="kpi-val">{counts["P2"]}</div></div>'
        f'<div class="kpi-card low"><div class="kpi-label">P3 ({t("低・情報", "Low/Info")})</div><div class="kpi-val">{counts["P3"]}</div></div>'
        f'</div>'
        + _risk_distribution_bar(counts["P0"], counts["P1"], counts["P2"], counts["P3"])
    )
    from owasp_mapper import get_active_standard_version
    owasp_ver = get_active_standard_version()
    report = [
        f'<p class="chip">{t("提出前確認用の下書き", "Draft for review")}</p><h1>{title}</h1>',
        f'<div class="scope"><b>{escape(repo)}</b><p>{t("対象コミット", "Audited commit")}: <span class="sha">{escape(sha)}</span></p><p>{t("生成日時", "Generated")}: {today}</p></div>',
        f'<h2>{t("結果の要約", "Executive summary")}</h2>',
        kpi_html,
        f'<p>{t("保存済みの静的分析に基づく指摘候補", "Candidates from saved static analysis")}: <b>{n}</b> ({chips})</p>',
        f'<p class="muted">{t("抑制除外", "Suppressed excluded")}: {account["suppressed_excluded"]} ／ {t("重複除外", "Duplicates excluded")}: {account["duplicate_excluded"]} ／ {t("明細として掲載", "Detail rows shown")}: {len(details)} / {n}</p>',
        f'<h2>{t(f"OWASP Top 10:{owasp_ver} 評価サマリー（A01〜A10）", f"OWASP Top 10:{owasp_ver} Evaluation Summary (A01–A10)")}</h2>',
        _owasp_top10_summary_html(findings, lang=lang, compact=True),
        f'<h2>{t("この報告書の範囲", "Scope and limitations")}</h2>',
        '<ul><li>' + t("選択したリポジトリの、指定コミットに保存されている監査結果のみ。", "Only the saved audit for the selected repository and commit.") + '</li>',
        '<li>' + t("本番・検証環境へのアクセス、攻撃テスト、実行時の影響確認は行っていません。", "No production or staging access, attack testing, or runtime impact validation.") + '</li>',
        '<li>' + t("P0〜P3は保存済みの優先度です。検出は脆弱性の確定、ゼロ件は安全性の保証ではありません。", "P0–P3 are saved priorities, not independently confirmed severity. No findings does not establish safety.") + '</li>',
        '<li>' + t("秘密値、コード断片、実行コマンド、内部URL、診断ツールの生出力は掲載していません。", "Secret values, source excerpts, commands, internal URLs, and raw scanner output are omitted.") + '</li></ul>',
        f'<h2>{t("次にすること", "Recommended next step")}</h2><div class="callout">{t("優先度の高い候補から、人が根拠・影響・対応方針を確認して提出内容を確定してください。", "Have a reviewer verify the high-priority candidates, impact, and remediation before distributing.")}</div>',
    ]
    pages = [_document(title, "".join(report), footer(1), "en" if en else "ja", kicker=t("提出前ドラフト", "DRAFT"))]
    for start in range(0, len(details), PAGE_SIZE):
        page_rows = [f'<h1>{t("優先度別の指摘候補", "Findings by priority")}</h1>']
        for j, row in enumerate(details[start:start + PAGE_SIZE], start + 1):
            ja, eng, next_ja, next_en, location, advisory = _label(row)
            state = STATES.get(row.get("verification_status"), REVIEW)[int(en)]
            location_text = (" · " + escape(location)) if location else ""
            advisory_text = (" · " + escape(advisory)) if advisory else ""
            page_rows.append(
                f'<div class="row"><b>R-{j:03d} · {row["priority_tier"]} · {t(ja, eng)}</b>'
                f'<p>{escape(state)}{advisory_text}<span class="loc">{location_text}</span></p>'
                f'<p>{t(next_ja, next_en)}</p></div>'
            )
        pages.append(_document(title, "".join(page_rows), footer(len(pages) + 1), "en" if en else "ja", kicker=t("指摘候補一覧", "CANDIDATES")))
    return pages


def _clean_customer_title(raw_title, lang="ja"):
    """Remove internal scanner prefixes ([gitleaks], [semgrep], etc.), rule suffixes, backticks, and emojis."""
    text = _safe_text(raw_title, 240)
    # Strip leading emojis / warning symbols
    text = re.sub(r"^[\U0001F300-\U0001FAFF\u2600-\u27BF\uFE0F\s]+", "", text).strip()
    # Strip internal tool prefixes like [gitleaks], [semgrep], [zizmor], [OSV脆弱性検出], etc.
    text = re.sub(r"^\[[^\]]{1,40}\]\s*", "", text).strip()
    # Strip markdown backticks
    text = text.replace("`", "")
    if lang != "en":
        if text.lower().startswith("potential exposed credential"):
            return "認証情報・APIキー等のハードコード候補"
    return text or ("監査指摘項目" if lang != "en" else "Security Audit Finding")


def _report_text(value, limit=2400):
    cleaned = _safe_text(value, limit).replace("`", "")
    return escape(cleaned).replace("\n", "<br>")


def _overall_rating_badge(c_crit, c_high, c_med, lang="ja"):
    en = lang == "en"
    if c_crit > 0:
        label = "IMMEDIATE ACTION REQUIRED" if en else "総合判定：要緊急対応"
        cls = "pill-critical"
    elif c_high > 0:
        label = "PRIORITY ACTION REQUIRED" if en else "総合判定：要優先対応"
        cls = "pill-high"
    elif c_med > 0:
        label = "PLANNED HARDENING RECOMMENDED" if en else "総合判定：計画改善推奨"
        cls = "pill-medium"
    else:
        label = "GOOD (CONTINUOUS MONITORING)" if en else "総合判定：良好（継続監視）"
        cls = "pill-status"
    return f'<span class="pill {cls}" style="font-size:9.5px;padding:3px 9px">{escape(label)}</span>'


def _format_report_date(dt, lang="ja"):
    local_dt = dt.astimezone()
    if lang == "en":
        return local_dt.strftime("%Y-%m-%d")
    return f"{local_dt.year}年{local_dt.month}月{local_dt.day}日"


def _text_chunks(value, size=650):
    text = str(value or "").strip()
    if not text:
        return []
    return [text[index:index + size] for index in range(0, len(text), size)]


def _advisory_url(advisory):
    advisory = str(advisory or "").upper()
    if advisory.startswith("CVE-") and ADVISORY.fullmatch(advisory):
        return f"https://nvd.nist.gov/vuln/detail/{advisory}"
    if advisory.startswith("GHSA-") and ADVISORY.fullmatch(advisory):
        return f"https://github.com/advisories/{advisory}"
    return ""


def _build_review_pages(draft, lang="ja", *, final=False, now=None, font_preset="biz_gothic"):
    """Render an executive audit-firm-grade multi-page PDF from a saved human-edited draft."""
    en = lang == "en"
    t = lambda ja, english: english if en else ja
    if not isinstance(draft, dict) or draft.get("report_schema") != REPORT_SCHEMA:
        raise ValueError(t("レポート下書きの形式が不正です。", "Invalid report draft."))
    if not SHA.fullmatch(str(draft.get("audit_sha") or "")):
        raise ValueError(t("対象コミットが確定していません。", "The audited commit is not pinned."))

    findings = [row for row in (draft.get("findings") or []) if isinstance(row, dict)]
    states = Counter(str(row.get("review_status") or "pending") for row in findings)
    machine = Counter(str(row.get("machine_priority") or "P2") for row in findings)
    confirmed = [row for row in findings if row.get("review_status") == "confirmed"]
    confirmed.sort(key=lambda row: (
        SEVERITY_ORDER.index(row.get("customer_severity")) if row.get("customer_severity") in SEVERITY_ORDER else 9,
        TIERS.index(row.get("machine_priority")) if row.get("machine_priority") in TIERS else 2,
        row.get("finding_id", ""),
    ))
    sev_counts = Counter(str(row.get("customer_severity") or "unset") for row in confirmed)
    now_dt = now or datetime.now(timezone.utc)
    report_date = _format_report_date(now_dt, lang)
    title = t("ソースコード セキュリティ監査報告書", "Source Code Security Audit Report")
    state_label = t("正式提出版", "FINAL DELIVERY") if final else t("提出前確認用ドラフト", "DRAFT FOR REVIEW")
    badge_cls = "final" if final else "draft"
    repo_raw = str(draft.get("repo") or t("選択したリポジトリ", "Selected repository"))
    repo = _report_text(repo_raw, 200)
    sha = escape(str(draft.get("audit_sha") or ""))
    branch = _report_text(draft.get("branch_ref") or "—", 160)
    report_id = escape(str(draft.get("id") or ""))
    client_display = _report_text(draft.get("client_name") or t("（顧客名未入力）", "(Client Name Unset)"), 160)
    recipient_display = _report_text(draft.get("recipient") or "—", 160)
    handling_display = _report_text(draft.get("handling_classification") or t("社外秘", "CONFIDENTIAL"), 80)

    # --- PAGE 1: Executive Cover Page ---
    cover_meta_rows = [
        (t("対象リポジトリ", "Target Repository"), repo),
        (t("対象リビジョン（コミットSHA）", "Target Revision (Commit SHA)"), f'<span class="sha">{sha}</span>'),
        (t("対象ブランチ", "Target Branch"), branch),
        (t("文書番号 / 版", "Document No. / Version"), f"{_report_text(draft.get('document_id') or '—', 80)} / v{_report_text(draft.get('version') or '1.0', 24)}"),
        (t("確認期間", "Review Period"), _report_text(draft.get("review_period") or "—", 80)),
        (t("作成者 / レビュー確認者", "Author / Reviewer"), f"{_report_text(draft.get('author') or '—', 100)} / {_report_text(draft.get('reviewer') or '—', 100)}"),
        (t("取扱区分", "Classification"), handling_display),
    ]
    cover_meta_html = "".join(f"<tr><th>{escape(k)}</th><td>{v}</td></tr>" for k, v in cover_meta_rows)
    cover_body = (
        f'<div class="cover-wrap">'
        f'<span class="cover-badge {badge_cls}">{escape(state_label)}</span> '
        f'<span class="cover-badge">{handling_display}</span>'
        f'<div class="cover-title">{escape(title)}</div>'
        f'<div class="cover-sub">{escape(t("静的セキュリティ診断結果および改善提言書", "Static Security Assessment Findings & Remediation Recommendations"))}</div>'
        f'<div class="cover-client">{client_display} {escape(t("御中", ""))}<br><span class="muted">{escape(t("提出先", "Recipient"))}: {recipient_display}</span></div>'
        f'<table class="cover-meta">{cover_meta_html}</table>'
        f'<div class="scope" style="margin-top:14px">'
        f'<b>{escape(t("本報告書の構成", "Report Contents"))}</b><br>'
        f'<span class="muted">{escape(t("第1章 エグゼクティブサマリー ／ 第2章 監査範囲・手法・判定基準・用語補足 ／ 第3章 優先度別 修正ロードマップ ／ 第4章 指摘事項 詳細レポート", "1. Executive Summary · 2. Scope, Methodology & Criteria · 3. Phased Remediation Roadmap · 4. Detailed Findings Report"))}</span>'
        f'</div>'
        f'<div class="cover-notice">'
        f'<b>{escape(t("本報告書の取り扱いについて", "Confidentiality & Scope Notice"))}</b><br>'
        f'{escape(t("本報告書は監査実施時点（上記リビジョン）における静的コードレビュー結果です。認証情報の生値・ソースコード断片・内部URL・実行コマンドは安全管理上掲載していません。検出の有無はシステム全体の安全性を保証するものではありません。", "This report reflects a point-in-time static review of the target revision above. Raw secret values, source excerpts, internal URLs, and shell commands are intentionally omitted. Findings do not constitute a certification or guarantee of complete security."))}'
        f'</div></div>'
    )

    # --- PAGE 2: Executive Summary ---
    active_findings = [
        row for row in findings
        if str(row.get("review_status") or "pending") not in {"not_applicable", "out_of_scope"}
    ]
    active_sev = Counter(str(row.get("customer_severity") or "unset") for row in active_findings)
    conf_sev = Counter(str(row.get("customer_severity") or "unset") for row in confirmed)
    review_sev = Counter(
        str(row.get("customer_severity") or "unset")
        for row in active_findings
        if str(row.get("review_status") or "pending") != "confirmed"
    )
    c_crit = active_sev["critical"]
    c_high = active_sev["high"]
    c_med = active_sev["medium"]
    c_low = active_sev["low"] + active_sev["informational"]

    def _kpi_sub(keys):
        cf = sum(conf_sev[k] for k in keys)
        rv = sum(review_sev[k] for k in keys)
        if cf == 0 and rv == 0:
            return t("該当なし", "None")
        parts = []
        if cf > 0:
            parts.append(t(f"要是正 {cf}", f"Fix {cf}"))
        if rv > 0:
            parts.append(t(f"要確認 {rv}", f"Check {rv}"))
        return " / ".join(parts)

    kpi_html = (
        f'<div class="kpi-grid">'
        f'<div class="kpi-card crit"><div class="kpi-label">{escape(t("重大 (Critical)", "Critical"))}</div><div class="kpi-val">{c_crit}</div><div class="muted">{escape(_kpi_sub(["critical"]))}</div></div>'
        f'<div class="kpi-card high"><div class="kpi-label">{escape(t("高 (High)", "High"))}</div><div class="kpi-val">{c_high}</div><div class="muted">{escape(_kpi_sub(["high"]))}</div></div>'
        f'<div class="kpi-card med"><div class="kpi-label">{escape(t("中 (Medium)", "Medium"))}</div><div class="kpi-val">{c_med}</div><div class="muted">{escape(_kpi_sub(["medium"]))}</div></div>'
        f'<div class="kpi-card low"><div class="kpi-label">{escape(t("低・情報 (Low/Info)", "Low / Info"))}</div><div class="kpi-val">{c_low}</div><div class="muted">{escape(_kpi_sub(["low", "informational"]))}</div></div>'
        f'</div>'
        + _risk_distribution_bar(c_crit, c_high, c_med, c_low)
    )
    counts_rows = "".join(
        f"<tr><th>{escape(t(STATUS_LABELS[key][0], STATUS_LABELS[key][1]))}</th><td><b>{states.get(key, 0)}{escape(t('件', ''))}</b></td></tr>"
        for key in ("confirmed", "needs_review", "not_applicable", "out_of_scope", "pending")
        if key == "confirmed" or states.get(key, 0) > 0
    )
    summary_rows = []
    for row in confirmed[:6]:
        loc_cell = _report_text(row.get("location") or "—", 80)
        summary_rows.append(
            f"<tr><td><b>{escape(str(row.get('finding_id') or ''))}</b></td>"
            f"<td>{_severity_pill(row.get('customer_severity'), lang)}</td>"
            f"<td>{escape(_clean_customer_title(row.get('title'), lang))}</td>"
            f"<td><code>{loc_cell}</code></td></tr>"
        )
    summary_table = "".join(summary_rows) or (
        f"<tr><td colspan='4'>{escape(t('現時点で是正必須として確定した指摘はありません。', 'No confirmed findings currently require mandatory remediation.'))}</td></tr>"
    )
    conclusion_chunks = _text_chunks(draft.get("executive_conclusion"), 750) or [""]
    accounting = draft.get("candidate_accounting") if isinstance(draft.get("candidate_accounting"), dict) else {}
    test_fix_n = int(accounting.get("test_fixture_candidates") or 0)
    note_extra = t(f"（うちテスト用データ候補 {test_fix_n} 件は本番リスクと分別）", f" ({test_fix_n} test-fixture items separated)") if test_fix_n > 0 else ""
    pending_count = states.get("pending", 0)
    reviewed_count = len(findings) - pending_count
    summary_note = t(
        f"全 {len(findings)} 件中、判定済み {reviewed_count} 件・未判定 {pending_count} 件。是正対応が必要 {len(confirmed)} 件・仕様/実環境の確認が必要 {states.get('needs_review', 0)} 件に整理しています{note_extra}。",
        f"Reviewed {reviewed_count} of {len(findings)} findings ({pending_count} pending): {len(confirmed)} require remediation and {states.get('needs_review', 0)} require operational/spec verification{note_extra}.",
    )
    exec_body = "".join([
        f'<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">'
        f'<h1 style="margin:0">{escape(t("1. エグゼクティブサマリー", "1. Executive Summary"))}</h1>'
        f'{_overall_rating_badge(c_crit, c_high, c_med, lang)}</div>',
        f'<h2>{escape(t("1.1 総合所見・結論", "1.1 Executive Conclusion"))}</h2><div class="callout">{_report_text(conclusion_chunks[0], 800)}</div>',
        f'<h2>{escape(t("1.2 重要度別の指摘件数", "1.2 Confirmed Findings by Severity"))}</h2>',
        kpi_html,
        f'<h2>{escape(t("1.3 指摘事項の対応区分サマリー", "1.3 Finding Disposition Summary"))}</h2>',
        f'<p>{escape(summary_note)}</p>',
        f'<table class="counts">{counts_rows}</table>',
        f'<h2>{escape(t("1.4 最優先で対応すべき項目", "1.4 Priority Action Items"))}</h2>',
        f'<table><thead><tr><th style="width:11%">{escape(t("指摘No.", "No."))}</th><th style="width:13%">{escape(t("重要度", "Severity"))}</th><th style="width:48%">{escape(t("指摘内容", "Finding"))}</th><th style="width:28%">{escape(t("対象箇所", "Location"))}</th></tr></thead><tbody>{summary_table}</tbody></table>',
    ])
    conclusion_pages = [
        f'<h1>{escape(t("1.1 総合所見・結論（続き）", "1.1 Executive Conclusion (Continued)"))}</h1><div class="callout">{_report_text(part, 800)}</div>'
        for part in conclusion_chunks[1:]
    ]

    # --- PAGE 3: Scope, Methodology & Limitations ---
    domain_rows = [
        (t("シークレット検知", "Secret Detection"), t("現行コード・設定ファイル・Git履歴の認証情報候補を抽出（生値非掲載・失効は権限者確認）", "Detects credential candidates in HEAD and history (values omitted; owner verifies revocation)")),
        (t("依存関係・サプライチェーン", "Dependency / Supply Chain"), t("対象リビジョンのロックファイル実解決版と公開脆弱性勧告（CVE/GHSA）を照合し到達性を別評価", "Matches target lockfile resolved versions against advisories; reachability assessed separately")),
        (t("静的コード解析・XSS", "SAST & XSS Flow"), t("動的HTML・静的本文・JSON-LDを分離し、サニタイズ有無と入力経路を分析", "Separates dynamic HTML, static content, and JSON-LD; checks sanitizer presence")),
        (t("CI/CD・IaC・EOL", "CI/CD, IaC & EOL"), t("ワークフロー権限・信頼境界・インフラ構成設定およびランタイムのサポート期限（EOL）を監査", "Audits workflow permissions, trust boundaries, IaC hardening, and runtime EOL")),
    ]
    domain_table = "".join(f"<tr><td><b>{escape(a)}</b></td><td>{escape(b)}</td></tr>" for a, b in domain_rows)
    scope_body = "".join([
        f'<h1>{escape(t("2. 監査範囲・手法・前提制約", "2. Scope, Methodology & Limitations"))}</h1>',
        f'<h2>{escape(t("2.1 対象範囲", "2.1 Audit Scope"))}</h2>',
        f'<div class="scope"><b>{repo}</b><br>{escape(t("完全SHA", "Full SHA"))}: <span class="sha">{sha}</span> · {escape(t("対象ブランチ", "Target Branch"))}: {branch}<br>{_report_text(draft.get("scope"), 1600)}</div>',
        f'<h2>{escape(t("2.2 監査ドメインと確認観点", "2.2 Audit Domains & Focus Areas"))}</h2>',
        f'<p>{_report_text(draft.get("methods"), 1000)}</p>',
        f'<table><thead><tr><th style="width:28%">{escape(t("監査ドメイン", "Audit Domain"))}</th><th style="width:72%">{escape(t("確認観点", "Focus Area"))}</th></tr></thead><tbody>{domain_table}</tbody></table>',
        f'<h2>{escape(t("2.3 重要度の判定基準", "2.3 Severity Rating Criteria"))}</h2>',
        f'<table><tbody>'
        f'<tr><th style="width:20%">{_severity_pill("critical", lang)}</th><td>{escape(t("直ちに不正アクセス・認証情報漏えい・任意コード実行等へ直結する恐れがあり、最優先で是正が必要な事項。", "Immediate risk of unauthorized access, credential compromise, or code execution requiring urgent remediation."))}</td></tr>'
        f'<tr><th>{_severity_pill("high", lang)}</th><td>{escape(t("特定条件下で情報漏えい・改ざん・サービス妨害等の重大な影響が生じ得るため、短期的な是正・確認が推奨される事項。", "Significant risk of data exposure, tampering, or disruption under reachable conditions; short-term action recommended."))}</td></tr>'
        f'<tr><th>{_severity_pill("medium", lang)}</th><td>{escape(t("直ちに悪用される可能性は限定的だが、多層防御の強化やサポート期限（EOL）対応として計画的な是正が望ましい事項。", "Defense-in-depth hardening or lifecycle/EOL updates recommended for planned remediation."))}</td></tr>'
        f'<tr><th>{_severity_pill("low", lang)}</th><td>{escape(t("予防的なセキュリティ強化、設定のベストプラクティス、またはコード品質改善に該当する事項。", "Preventive hardening, configuration best practices, or non-security code quality improvements."))}</td></tr>'
        f'</tbody></table>',
        f'<h2>{escape(t("2.4 制約事項・対象外および免責", "2.4 Limitations & Disclaimer"))}</h2>',
        f'<div class="callout">{_report_text(draft.get("limitations"), 1600)}</div>',
        f'<h2>{escape(t("2.5 本報告書で用いる主な専門用語の補足", "2.5 Key Terminology Guide"))}</h2>',
        f'<table><tbody>'
        f'<tr><th style="width:28%">{escape(t("マニフェスト宣言版 / 実解決版", "Manifest vs. Resolved Version"))}</th><td>{escape(t("設定ファイル（package.json等）に書かれた希望バージョン範囲が「宣言版」、ロックファイル等で実際にインストールされる正確なバージョンが「実解決版」です。", "Declared version ranges in manifests (e.g., package.json) vs. the exact installed version recorded in lockfiles."))}</td></tr>'
        f'<tr><th>{escape(t("到達性（Reachability）", "Reachability"))}</th><td>{escape(t("脆弱性を持つライブラリや処理が、実際のアプリの画面・API経路から外部入力によって呼び出され得るかどうかの観点です。", "Whether a vulnerable library function or code pattern can actually be triggered through real app routes."))}</td></tr>'
        f'<tr><th>{escape(t("サニタイズ（Sanitize）", "Sanitization"))}</th><td>{escape(t("HTML文字列等に含まれる危険なスクリプトタグや属性を除去・無害化し、ブラウザ上での不正実行（XSS）を防ぐ処理です。", "Stripping or neutralizing dangerous script tags/attributes from HTML before rendering to prevent XSS."))}</td></tr>'
        f'<tr><th>{escape(t("失効・ローテーション", "Revocation & Rotation"))}</th><td>{escape(t("漏えいの恐れがあるAPIキーやパスワードを外部サービス側で無効化（失効）し、新しいキーへ差し替える（ローテーション）対応です。", "Invalidating a potentially exposed key at the provider and replacing it with a newly issued credential."))}</td></tr>'
        f'<tr><th>{escape(t("EOL（End of Life）", "End of Life (EOL)"))}</th><td>{escape(t("開発元による公式セキュリティ修正の提供が終了した状態を指します。", "A runtime or framework version that no longer receives official security patches."))}</td></tr>'
        f'</tbody></table>',
    ])

    # --- PAGE 4: Phased Remediation Roadmap ---
    phase_defs = [
        ("p1", t("Phase 1：即時対応（24〜72時間以内）— 重大 (Critical)", "Phase 1: Immediate (24–72h) — Critical"), [r for r in confirmed if r.get("customer_severity") == "critical"]),
        ("p2", t("Phase 2：短期対応（1〜2週間以内）— 高 (High)", "Phase 2: Short-Term (1–2 Weeks) — High"), [r for r in confirmed if r.get("customer_severity") == "high"]),
        ("p3", t("Phase 3：計画対応（1ヶ月以内）— 中 (Medium)", "Phase 3: Planned (Within 30 Days) — Medium"), [r for r in confirmed if r.get("customer_severity") == "medium"]),
        ("p4", t("Phase 4：継続改善 — 低・情報 (Low / Info)", "Phase 4: Continuous Hardening — Low / Info"), [r for r in confirmed if r.get("customer_severity") in {"low", "informational", "unset"}]),
    ]
    roadmap_parts = [f'<h1>{escape(t("3. 優先度別 修正ロードマップ", "3. Phased Remediation Roadmap"))}</h1>']
    roadmap_parts.append(f'<p class="muted">{escape(t("本監査で是正対象とした指摘事項を、推奨対応フェーズ別に整理しています。緊急修正（Phase 1/2）と計画改善（Phase 3/4）は別PRに分離して進めることを推奨します。", "Findings requiring remediation organized into recommended phases. Separate emergency fixes (Phase 1–2) from planned hardening PRs (Phase 3–4)."))}</p>')
    for cls, p_title, p_rows in phase_defs:
        if p_rows:
            items_html = "".join(
                f"<li><b>{escape(str(r.get('finding_id') or ''))}</b>: {escape(_clean_customer_title(r.get('title'), lang))}"
                + (f" <span class='loc'>({_report_text(r.get('location'), 60)})</span>" if str(r.get("location") or "").strip() else "")
                + "</li>"
                for r in p_rows[:8]
            )
            more = f"<p class='muted'>{escape(t(f'ほか {len(p_rows) - 8} 件（第4章明細を参照）', f'and {len(p_rows) - 8} more (see Section 4)'))}</p>" if len(p_rows) > 8 else ""
            roadmap_parts.append(f'<div class="phase-box {cls}"><div class="phase-title">{escape(p_title)} ({len(p_rows)}{escape(t("件", ""))})</div><ul>{items_html}</ul>{more}</div>')
        else:
            roadmap_parts.append(f'<div class="phase-box {cls}"><div class="phase-title">{escape(p_title)} (0{escape(t("件", ""))})</div><p class="muted">{escape(t("該当する確認済み指摘はありません。", "No confirmed findings in this phase."))}</p></div>')
    roadmap_body = "".join(roadmap_parts)

    # --- PAGE 5+: Detailed Finding Cards ---
    finding_pages = []
    ordered_findings = sorted(
        findings,
        key=lambda row: (
            0 if row.get("review_status") == "confirmed" else 1,
            SEVERITY_ORDER.index(row.get("customer_severity")) if row.get("customer_severity") in SEVERITY_ORDER else 9,
            TIERS.index(row.get("machine_priority")) if row.get("machine_priority") in TIERS else 2,
            str(row.get("finding_id") or ""),
        ),
    )
    pending_findings = []
    reviewed_cards = []
    for row in ordered_findings:
        status = str(row.get("review_status") or "pending")
        if status == "pending":
            pending_findings.append(row)
            continue
        status_labels = STATUS_LABELS.get(status, STATUS_LABELS["pending"])
        status_html = escape(t(status_labels[0], status_labels[1]))
        machine_priority = row.get("machine_priority") if row.get("machine_priority") in TIERS else "P2"
        title_html = escape(_clean_customer_title(row.get("title"), lang))
        location = _report_text(row.get("location"), 125) or escape(t("位置情報なし", "Location omitted"))
        evidence = _report_text(row.get("evidence_id"), 80) or "—"
        advisory = str(row.get("advisory") or "")
        advisory_url = _advisory_url(advisory)
        adv_cell = f'<a href="{escape(advisory_url, quote=True)}">{escape(advisory)}</a>' if advisory_url else (escape(advisory) if advisory else "—")
        v_state_label = STATES.get(str(row.get("verification_status") or ""), REVIEW)[int(en)]

        card = [
            f'<div class="finding-card">',
            f'<div class="finding-head">'
            f'<b>{escape(str(row.get("finding_id") or ""))}</b>'
            f'{_severity_pill(row.get("customer_severity"), lang)}'
            f'<span class="pill pill-status">{status_html}</span>'
            f'<span class="finding-title">{title_html}</span>'
            f'</div>',
            f'<table class="finding-grid">'
            f'<tr><th>{escape(t("対象箇所", "Location"))}</th><td><code>{location}</code></td><th>{escape(t("公開勧告", "Advisory"))}</th><td>{adv_cell}</td></tr>'
            f'<tr><th>{escape(t("確認状況", "Assessment"))}</th><td colspan="3">{escape(v_state_label)}</td></tr>'
            f'</table>',
        ]
        if status == "confirmed":
            card.append(f'<div class="finding-sec"><div class="finding-sec-label">{escape(t("想定される影響", "Potential Impact"))}</div><p>{_report_text(row.get("impact"), 900)}</p></div>')
            card.append(f'<div class="finding-sec"><div class="finding-sec-label">{escape(t("推奨修正方針", "Recommended Remediation"))}</div><p>{_report_text(row.get("remediation"), 900)}</p></div>')
            card.append(f'<div class="finding-sec"><div class="finding-sec-label">{escape(t("完了条件（受け入れ基準）", "Completion Criteria"))}</div><p>{_report_text(row.get("completion_criteria"), 700)}</p></div>')
            owner_txt = str(row.get("owner") or "").strip()
            due_txt = str(row.get("due_date") or "").strip()
            if owner_txt or due_txt:
                meta_parts = []
                if owner_txt:
                    meta_parts.append(f"{escape(t('担当', 'Owner'))}: <b>{_report_text(owner_txt, 100)}</b>")
                if due_txt:
                    meta_parts.append(f"{escape(t('目標期限', 'Due'))}: <b>{_report_text(due_txt, 32)}</b>")
                card.append(f'<p class="muted" style="margin-top:6px">{" · ".join(meta_parts)}</p>')
        else:
            reason = row.get("decision_reason") or t("仕様および実環境での影響確認が必要です。", "Operational and specification verification required.")
            card.append(f'<div class="finding-sec"><div class="finding-sec-label">{escape(t("判定理由・次の確認", "Decision Rationale & Next Check"))}</div><p>{_report_text(reason, 900)}</p></div>')
        card.append('</div>')
        reviewed_cards.append("".join(card))

    # Pack 2 detailed cards per page for clean readable density
    for start in range(0, len(reviewed_cards), 2):
        hdr = f'<h1>{escape(t("4. 指摘事項 詳細レポート", "4. Detailed Findings Report"))}</h1>' if start == 0 else f'<h2>{escape(t("4. 指摘事項 詳細レポート（続き）", "4. Detailed Findings (Continued)"))}</h2>'
        finding_pages.append(hdr + "".join(reviewed_cards[start:start + 2]))

    for start in range(0, len(pending_findings), 10):
        rows_html = []
        for row in pending_findings[start:start + 10]:
            v_lbl = STATES.get(str(row.get("verification_status") or ""), REVIEW)[int(en)]
            rows_html.append(
                f'<tr><td>{escape(str(row.get("finding_id") or ""))}</td>'
                f'<td>{escape(_clean_customer_title(row.get("title"), lang))}</td>'
                f'<td><span class="muted">{escape(v_lbl)}</span></td></tr>'
            )
        pending_body = (
            f'<h1>{escape(t("付録: 精査中（確認待ち）の検出項目", "Appendix: Items Under Review"))}</h1>'
            f'<table><thead><tr><th style="width:11%">{escape(t("指摘No.", "No."))}</th><th style="width:57%">{escape(t("検出項目", "Item"))}</th><th style="width:32%">{escape(t("確認状況", "Assessment"))}</th></tr></thead><tbody>{"".join(rows_html)}</tbody></table>'
            f'<p class="muted">{escape(t("以下の項目は現在精査中です。実環境での影響や仕様を確認のうえ、対応要否を確定します。", "These items are currently under review to confirm operational impact and remediation need."))}</p>'
        )
        finding_pages.append(pending_body)

    if not finding_pages:
        finding_pages.append(
            f'<h1>{escape(t("4. 指摘事項 詳細レポート", "4. Detailed Findings Report"))}</h1>'
            f'<div class="callout">{escape(t("本監査の検出範囲において、指摘事項は検出されませんでした。ゼロ件は安全性の完全な保証を意味するものではありません。", "No findings were identified within the static audit scope. Zero findings does not guarantee complete security."))}</div>'
        )

    from owasp_mapper import get_active_standard_version
    owasp_ver = get_active_standard_version()
    owasp_review_body = (
        f'<h1>{escape(t(f"1.5 OWASP Top 10:{owasp_ver} 評価サマリー（A01〜A10）", f"1.5 OWASP Top 10:{owasp_ver} Evaluation Summary (A01–A10)"))}</h1>'
        f'<p class="muted">{escape(t(f"静的コード監査で検出されたセキュリティ指摘候補を、国際標準フレームワーク OWASP Top 10:{owasp_ver} の 10 カテゴリへ自動分類して集計しています。", f"Security findings from static analysis are deterministically mapped and aggregated into the 10 OWASP Top 10:{owasp_ver} categories."))}</p>'
        + _owasp_top10_summary_html(active_findings, lang=lang, compact=False)
    )

    body_sections = [
        (cover_body, t("監査報告書 表紙", "COVER PAGE")),
        (exec_body, t("第1章 エグゼクティブサマリー", "SECTION 1 · SUMMARY")),
        *[(p, t("第1章 総合所見（続き）", "SECTION 1 · CONTINUED")) for p in conclusion_pages],
        (owasp_review_body, t("第1章 OWASP Top 10", "SECTION 1 · OWASP")),
        (scope_body, t("第2章 範囲・手法・基準", "SECTION 2 · SCOPE")),
        (roadmap_body, t("第3章 修正ロードマップ", "SECTION 3 · ROADMAP")),
        *[(p, t("第4章 指摘事項詳細", "SECTION 4 · FINDINGS")) for p in finding_pages],
    ]
    total_pages = len(body_sections)
    pages = []
    for idx, (sec_body, kicker) in enumerate(body_sections, 1):
        footer = f'{draft.get("document_id") or report_id} · {repo_raw} · {state_label} · {idx}/{total_pages} · {report_date}'
        pages.append(_document(title, sec_body, footer, "en" if en else "ja", kicker=kicker, font_preset=font_preset))
    return pages


def build_portfolio_client_report_pages(diagrams, *, meta=None, lang="ja", now=None, font_preset=None):
    """Build an executive multi-repository client security audit report across saved repos."""
    en = lang == "en"
    t = lambda ja, english: english if en else ja
    meta = meta if isinstance(meta, dict) else {}
    non_root = [d for d in (diagrams or []) if isinstance(d, dict) and not d.get("is_root")]
    if not non_root:
        raise ValueError(t("監査済みのリポジトリが保存されていません。", "No audited repositories are saved."))

    snapshot = build_unified_findings_snapshot(diagrams, include_suppressed=False)
    findings = snapshot["findings"]
    tier_counts = snapshot["tier_counts"]
    accounting = snapshot["accounting"]
    queue_counts = snapshot["queue_counts"]
    now_dt = now or datetime.now(timezone.utc)
    report_date = _format_report_date(now_dt, lang)
    today = now_dt.strftime("%Y-%m-%d")

    title = t("全リポジトリ横断 セキュリティ監査報告書", "Portfolio Code Security Audit Report")
    client_name = _report_text(meta.get("client_name") or t("お客様各位", "Valued Client"), 160)
    recipient = _report_text(meta.get("recipient") or t("開発・セキュリティご担当者様", "Engineering & Security Leadership"), 160)
    handling = _report_text(meta.get("handling_classification") or t("社外秘（関係者限り）", "CONFIDENTIAL"), 80)
    doc_id = _report_text(meta.get("document_id") or f"SEC-PORTFOLIO-{today.replace('-', '')}", 80)
    author = _report_text(meta.get("author") or "RepoAUDT Security Audit Team", 100)
    reviewer = _report_text(meta.get("reviewer") or "—", 100)
    final_flag = meta.get("final") is True
    state_label = t("提出版", "DELIVERY COPY") if final_flag else t("提出前確認用ドラフト", "DRAFT FOR REVIEW")

    # Per-repository breakdown
    repo_rows = []
    by_repo = {}
    for row in findings:
        by_repo.setdefault(row["repo"], []).append(row)
    for d in non_root:
        r_name = str(d.get("repo") or d.get("repo_slug") or d.get("id") or "Repository")
        rev = d.get("source_revision") if isinstance(d.get("source_revision"), dict) else {}
        sha_s = str(rev.get("commit_sha") or d.get("commit_hash") or "—")[:10]
        r_items = by_repo.get(r_name, [])
        rc = Counter(it["priority_tier"] for it in r_items)
        fixtures = sum(1 for it in r_items if it.get("verification_status") == "test_fixture_candidate")
        repo_rows.append((r_name, sha_s, rc["P0"], rc["P1"], rc["P2"], rc["P3"], fixtures, len(r_items)))
    repo_rows.sort(key=lambda x: (-x[2], -x[3], -x[4], x[0]))

    # Cover Page
    cover_meta = [
        (t("対象リポジトリ数", "Repositories Audited"), f"<b>{len(non_root)}</b> {t('リポジトリ', 'repositories')}"),
        (t("文書ID / 発行日", "Document ID / Date"), f"{doc_id} / {today}"),
        (t("作成者 / 確認者", "Author / Reviewer"), f"{author} / {reviewer}"),
        (t("取扱区分", "Classification"), handling),
    ]
    cover_meta_html = "".join(f"<tr><th>{escape(k)}</th><td>{v}</td></tr>" for k, v in cover_meta)
    cover_body = (
        f'<div class="cover-wrap">'
        f'<span class="cover-badge {"final" if final_flag else "draft"}">{escape(state_label)}</span> '
        f'<span class="cover-badge">{handling}</span>'
        f'<div class="cover-title">{escape(title)}</div>'
        f'<div class="cover-sub">{escape(t("ポートフォリオ横断 静的コードセキュリティ監査エグゼクティブレポート", "Cross-Repository Static Code Security Audit Executive Report"))}</div>'
        f'<div class="cover-client">{client_name} {escape(t("御中", ""))}<br><span class="muted">{escape(t("提出先", "Recipient"))}: {recipient}</span></div>'
        f'<table class="cover-meta">{cover_meta_html}</table>'
        f'<div class="scope" style="margin-top:14px">'
        f'<b>{escape(t("本報告書の構成", "Report Contents"))}</b><br>'
        f'<span class="muted">{escape(t("第1章 ポートフォリオ エグゼクティブサマリー ／ 第2章 リポジトリ別リスクマトリクス ／ 第3章 優先対応項目ハイライト", "1. Portfolio Executive Summary · 2. Repository Risk Matrix · 3. Priority Highlights"))}</span>'
        f'</div>'
        f'<div class="cover-notice">'
        f'<b>{escape(t("監査の前提と安全管理", "Audit Scope & Confidentiality"))}</b><br>'
        f'{escape(DEFAULT_LIMITATIONS)}'
        f'</div></div>'
    )

    # Executive Summary
    conclusion = str(meta.get("executive_conclusion") or "").strip()
    if not conclusion:
        conclusion = t(
            f"対象 {len(non_root)} リポジトリに対する静的コード監査の結果、指摘項目は計 {snapshot['active_total']} 件（重大: {tier_counts['P0']}件、高: {tier_counts['P1']}件、中: {tier_counts['P2']}件、低・情報: {tier_counts['P3']}件）でした。"
            f"なお「重大」にはテストデータ候補 {accounting.get('test_fixture_candidates', 0)} 件が含まれており、本番認証情報候補とは分別して管理しています。"
            "最優先として重大項目の認証情報に関する失効・ローテーション確認、次いで高リスク項目（動的XSS・CI/CD権限・依存ライブラリ脆弱性）の是正を推奨します。",
            f"Portfolio static review across {len(non_root)} repositories identified {snapshot['active_total']} items (Critical: {tier_counts['P0']}, High: {tier_counts['P1']}, Medium: {tier_counts['P2']}, Low/Info: {tier_counts['P3']}), "
            f"including {accounting.get('test_fixture_candidates', 0)} separated test-fixture items. Prioritize owner revocation checks for Critical credential items followed by reachable High-risk items.",
        )
    kpi_html = (
        f'<div class="kpi-grid">'
        f'<div class="kpi-card crit"><div class="kpi-label">{escape(t("重大 (Critical)", "Critical"))}</div><div class="kpi-val">{tier_counts["P0"]}</div></div>'
        f'<div class="kpi-card high"><div class="kpi-label">{escape(t("高 (High)", "High"))}</div><div class="kpi-val">{tier_counts["P1"]}</div></div>'
        f'<div class="kpi-card med"><div class="kpi-label">{escape(t("中 (Medium)", "Medium"))}</div><div class="kpi-val">{tier_counts["P2"]}</div></div>'
        f'<div class="kpi-card low"><div class="kpi-label">{escape(t("低・情報 (Low/Info)", "Low / Info"))}</div><div class="kpi-val">{tier_counts["P3"]}</div></div>'
        f'</div>'
        + _risk_distribution_bar(tier_counts["P0"], tier_counts["P1"], tier_counts["P2"], tier_counts["P3"])
    )
    queue_labels = [
        ("security_p0_secret", t("重大：認証情報候補（要失効確認）", "Critical: Credential Candidates")),
        ("test_fixture", t("テストデータ候補（本番リスクと分別）", "Test Fixture Candidates (Separated)")),
        ("security_p1_xss", t("高：動的HTML / XSSリスク", "High: Dynamic HTML / XSS")),
        ("security_p1_cicd", t("高：CI/CD ワークフロー権限・注入", "High: CI/CD Workflow Risks")),
        ("security_p1_dep", t("高：依存ライブラリ脆弱性", "High: Dependency Advisories")),
        ("eol_plan", t("中：サポート終了（EOL）計画移行", "Medium: EOL Planned Migration")),
        ("code_quality_lint", t("情報：コード品質改善（非セキュリティ）", "Info: Code Quality Lint (Non-Security)")),
    ]
    q_rows = "".join(f"<tr><th>{escape(lbl)}</th><td><b>{queue_counts.get(k, 0)}</b></td></tr>" for k, lbl in queue_labels if queue_counts.get(k, 0) > 0)
    exec_body = (
        f'<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px">'
        f'<h1 style="margin:0">{escape(t("1. ポートフォリオ エグゼクティブサマリー", "1. Portfolio Executive Summary"))}</h1>'
        f'{_overall_rating_badge(tier_counts["P0"], tier_counts["P1"], tier_counts["P2"], lang)}</div>'
        f'<div class="callout">{_report_text(conclusion, 1200)}</div>'
        f'{kpi_html}'
        f'<h2>{escape(t("対応キュー別の内訳", "Breakdown by Remediation Queue"))}</h2>'
        f'<table class="counts">{q_rows}</table>'
        f'<p class="muted">{escape(accounting.get("explanation") or "")}</p>'
    )

    # Repository Matrix Pages (16 repos per page)
    matrix_pages = []
    for start in range(0, len(repo_rows), 16):
        tr_list = []
        for r_name, sha_s, p0, p1, p2, p3, fix_n, tot in repo_rows[start:start + 16]:
            note = f" ({t('テスト候補', 'test')}:{fix_n})" if fix_n else ""
            tr_list.append(
                f'<tr><td><b>{_report_text(r_name, 64)}</b></td>'
                f'<td><span class="sha">{escape(sha_s)}</span></td>'
                f'<td>{"<b>" + str(p0) + "</b>" if p0 else "0"}{escape(note)}</td>'
                f'<td>{"<b>" + str(p1) + "</b>" if p1 else "0"}</td>'
                f'<td>{p2}</td><td>{p3}</td><td><b>{tot}</b></td></tr>'
            )
        hdr = t("2. リポジトリ別リスクマトリクス", "2. Repository Risk Matrix") if start == 0 else t("2. リポジトリ別リスクマトリクス（続き）", "2. Repository Risk Matrix (Continued)")
        matrix_pages.append(
            f'<h1>{escape(hdr)}</h1>'
            f'<table><thead><tr><th style="width:38%">{escape(t("リポジトリ", "Repository"))}</th><th style="width:14%">SHA</th>'
            f'<th style="width:12%">{escape(t("重大", "Crit"))}</th><th style="width:9%">{escape(t("高", "High"))}</th><th style="width:9%">{escape(t("中", "Med"))}</th><th style="width:10%">{escape(t("低・情報", "Low"))}</th><th style="width:8%">{escape(t("計", "Tot"))}</th></tr></thead>'
            f'<tbody>{"".join(tr_list)}</tbody></table>'
        )

    # Top Priority Highlights (10 rows per page, masked)
    high_items = [r for r in findings if r["priority_tier"] in ("P0", "P1") and r.get("verification_status") != "test_fixture_candidate"]
    high_items.sort(key=lambda r: (TIERS.index(r["priority_tier"]), r["repo"], r["file"]))
    hi_pages = []
    for start in range(0, min(len(high_items), 60), 10):
        h_rows = []
        for row in high_items[start:start + 10]:
            ja, eng, _, _, loc, adv = _label(row)
            v_lbl = STATES.get(str(row.get("verification_status") or ""), REVIEW)[int(en)]
            sev_key = "critical" if row["priority_tier"] == "P0" else "high"
            pkg_name = _safe_text(row.get("package_name") or "", 60)
            if pkg_name:
                item_summary = t(f"{pkg_name}（依存ライブラリの既知脆弱性）", f"{pkg_name} (dependency advisory)")
            else:
                item_summary = t(ja, eng)
            h_rows.append(
                f'<tr><td>{_severity_pill(sev_key, lang)}</td>'
                f'<td><b>{_report_text(row["repo"], 45)}</b><br><span class="loc">{escape(loc or "—")}</span></td>'
                f'<td><b>{escape(item_summary)}</b>{(" · " + escape(adv)) if adv else ""}<br><span class="muted">{escape(v_lbl)}</span></td></tr>'
            )
        hdr = t("3. 優先対応項目（重大 / 高 ハイライト）", "3. Priority Highlights (Critical / High)") if start == 0 else t("3. 優先対応項目（続き）", "3. Priority Highlights (Continued)")
        hi_pages.append(
            f'<h1>{escape(hdr)}</h1>'
            f'<table><thead><tr><th style="width:12%">{escape(t("重要度", "Severity"))}</th><th style="width:40%">{escape(t("リポジトリ / 対象", "Repo / Target"))}</th><th style="width:48%">{escape(t("区分・確認状況", "Category & Assessment"))}</th></tr></thead>'
            f'<tbody>{"".join(h_rows)}</tbody></table>'
            f'<p class="muted">{escape(t("秘密情報の生値・コード断片・実行コマンドは非掲載です。各指摘の修正作業前に権限者による根拠・到達性確認を実施してください。", "Raw secret values, source excerpts, and shell commands are omitted. Verify evidence and reachability before remediation."))}</p>'
        )

    from owasp_mapper import get_active_standard_version
    owasp_ver = get_active_standard_version()
    owasp_portfolio_body = (
        f'<h1>{escape(t(f"1.2 OWASP Top 10:{owasp_ver} 評価サマリー（A01〜A10）", f"1.2 OWASP Top 10:{owasp_ver} Evaluation Summary (A01–A10)"))}</h1>'
        f'<p class="muted">{escape(t(f"全対象リポジトリの静的監査結果を、国際標準 OWASP Top 10:{owasp_ver}（A01〜A10）へ自動マッピングして集計しています。", f"Cross-repository static audit findings are deterministically mapped into OWASP Top 10:{owasp_ver} (A01–A10)."))}</p>'
        + _owasp_top10_summary_html(findings, lang=lang, compact=False)
    )

    body_sections = [
        (cover_body, t("監査報告書 表紙", "COVER PAGE")),
        (exec_body, t("第1章 サマリー", "SECTION 1 · SUMMARY")),
        (owasp_portfolio_body, t("第1章 OWASP Top 10", "SECTION 1 · OWASP")),
        *[(p, t("第2章 リポジトリ別マトリクス", "SECTION 2 · MATRIX")) for p in matrix_pages],
        *[(p, t("第3章 優先対応ハイライト", "SECTION 3 · HIGHLIGHTS")) for p in hi_pages],
    ]
    total_pages = len(body_sections)
    pages = []
    repo_unit = t(f"{len(non_root)}リポジトリ", f"{len(non_root)} Repos")
    chosen_font = font_preset or str(meta.get("font_preset") or "biz_gothic")
    for idx, (sec_body, kicker) in enumerate(body_sections, 1):
        footer = f'{doc_id} · {repo_unit} · {state_label} · {idx}/{total_pages} · {report_date}'
        pages.append(_document(title, sec_body, footer, "en" if en else "ja", kicker=kicker, font_preset=chosen_font))
    return pages
