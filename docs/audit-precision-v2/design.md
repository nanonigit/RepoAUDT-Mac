# RepoAUDT Mac 検出精度・検証説明・統一エクスポート改修設計 (v2)

## 1. 調査で確定した根本原因

### 1.1 画面 547件 vs 保存データ 549件（P0 12件 vs 14件）の差異原因
- 保存ファイル `analyzed_repos.json` には `plusimpact/maice-frontend` の `__test__/src/app/[locale]/(marketing)/request-demo/request-demo-form.test.tsx:156, 420` の2件が `priority_tier: "P0"`, `suppressed: false` のまま残っている（合計 549件、P0 14件）。
- 一方、`Resources/backend/analyzer.py` の `_load_saved_analyses_unlocked()` が読み込み時に `_is_legacy_noise_finding()` を通し、`(generic-api-key)` かつ `.test.` ファイルに該当するこの2件を **メモリ上だけで黙って除外** し、ディスクには書き戻さず、除外理由も集計に出していなかった。
- 結果として、保存データを直接読むと 549件（P0: 14）、実行中アプリの画面・API は 547件（P0: 12）となっていた。
- **方針**: 件数合わせのために2件を削除するのではなく、テストファイル配下のシークレット候補を黙って消さずに `verification_status: "test_fixture_candidate"` / `remediation_queue: "test_fixture"` として明示的に保持・集計し、画面・API・CSV/JSON エクスポートのすべてが **単一の集計関数 (`build_unified_findings_snapshot`)** を参照するよう統一する。

### 1.2 P1 依存関係の lockfile 差異原因
- `Resources/backend/security_audit_engine.py`（L1168–1189）が `package.json` の範囲指定下限（例: `^15.3.6` → `15.3.6`）を先に `osv_query_list` へ積み、その後に `package-lock.json` の先頭 60 件だけを追記していた。さらに `yarn.lock` / `pnpm-lock.yaml` は未パースで、`query_osv_batch()` が `packages[:40]` で打ち切るため、lockfile の実解決版（例: `next 15.5.29`）が無視されていた。

### 1.3 P1 XSS の静的本文 vs 動的HTML 混在原因
- `Resources/backend/source_scanners.py`（L506–526）がファイルパスに `blog` や `media/[slug]` が含まれ、式に `html` / `content` があるだけで一律 `high` (P1) にしており、リポジトリ内の静的 Markdown/HTML（`fs.readFileSync` / `getStaticProps` / 固定メタデータ）と API/DB・エディタ由来の動的 HTML を区別できていなかった。

### 1.4 P1 CI/CD の根拠不足
- `Resources/backend/workflow_audit.py` はルール名と行番号は出すが、トリガー・信頼境界（可変入力）・実行ランナー・権限・運用確認要否を構造化根拠として保持していなかった。

---

## 2. 設計（共通検証スキーマ）

すべての指摘に以下のフィールドを付与する（既存フィールドは破壊しない）：
- `original_priority`: スキャナー元の優先度（`P0` / `P1` / `P2` / `P3`）
- `verification_status`: 静的検証ステータス（例: `active_code_candidate`, `git_history_only_candidate`, `test_fixture_candidate`, `dynamic_html_unsanitized`, `stored_preview_traced`, `static_repo_content`, `jsonld_script_context`, `lock_version_matched`, `lock_version_differs_fixed`, `lock_version_differs_other`, `manifest_only_unverified`, `workflow_pattern_matched_ops_unverified`, `prod_reachable_candidate`, `dev_only_scope`, `sample_or_disabled_scope`, `code_quality_lint`, `eol_migration_plan`）
- `verification_evidence`: 根拠のリスト／構造化辞書（監査SHA、lockfileパス・実解決版・宣言版・公式修正版、XSS入力源・サニタイザー有無、CI/CDトリガー・入力・ランナー・権限など）
- `next_verification_step`: 人間・権限者が次に確認すべき事項
- `reachability_status`: 到達性判定（バージョン一致やパターン一致と分離）
- `remediation_queue`: 修正キュー分類（本番セキュリティ / テストフィクスチャ / 開発専用・サンプル / EOL移行 / コード品質lint）

---

## 3. 実装計画（P0/P1 優先 → P2/P3・統一集計・出力 → UI/AI → 匿名化回帰テスト）

1. **新モジュール `Resources/backend/finding_verification.py`**
   - 秘密情報マスク関数 (`redact_secret_values`)
   - P0 秘密情報分類器 (`classify_secret_finding`)
   - P1 XSS コンテキスト分類器 (`classify_react_xss_context`)
   - P1 依存関係 lockfile パーサー (`package-lock.json` / `yarn.lock` / `pnpm-lock.yaml`) & 照合器 (`verify_dependency_finding`)
   - P1 CI/CD 根拠抽出器 (`extract_workflow_evidence`)
   - P2/P3 スコープ分類器 (`classify_p2_p3_scope`)
   - 単一ソース統一集計 & マスク済み CSV / JSON エクスポート (`build_unified_findings_snapshot`, `export_masked_findings_csv`, `export_masked_findings_json`)
2. **既存バックエンド統合**
   - `analyzer.py`: `_is_legacy_noise_finding` でテストファイル内シークレットを黙って削除せず `test_fixture_candidate` として保持・正規化。読み込み時・保存時に検証メタデータを付与。
   - `source_scanners.py`: `dangerouslySetInnerHTML` 分類を `finding_verification.classify_react_xss_context` と連動させ、API/DB動的HTML・静的本文・JSON-LD を分離。
   - `security_audit_engine.py`: OSV照合で lockfile 実解決版を優先し、`lockfile_path` / `lock_versions` / `manifest_spec` / `dep_scope` / `audit_commit_sha` を付与。
   - `workflow_audit.py`: トリガー・信頼境界・ランナー・権限の根拠を付与。
   - `server.py` & `aspm_engine.py` & `audit_evidence.py`: 統一集計ロジック共有、`/api/findings/export`（CSV/JSON、完全マスク）追加、AIチャット根拠への検証ステータス連携（秘密値除外）。
3. **UI 反映 (`Sources/WorkspaceView.swift`)**
   - 指摘詳細に「元の優先度・検証状況・根拠・次に確認すること」を表示。
   - マスク済み CSV / JSON エクスポートボタンを追加。
4. **匿名化回帰テスト (`tests/test_audit_precision_v2.py`)**
   - P0 秘密情報4分類＋値非露出、P1 XSS 回帰ケース（`email-sender`, `Job Portal` 2件, `Corporate Website` 2件, JSON-LD 7件）、P1 依存関係（`maice-corporate-v2` Next.js 15.3.6 vs lock 15.5.29、manifestのみ、一致＋到達性分離）、P1 CI/CD根拠、P2/P3分類、統一集計の件数一致（有効・非表示・重複・テスト候補・組織サマリー除外）を網羅検証。
