# RepoAUDT Mac 顧客向け監査報告書 — 設計

## 情報源

- 監査候補は `finding_verification.build_unified_findings_snapshot` の保存済み単一リポジトリ結果を使う。
- レポート下書きは監査候補の安全なスナップショットと、人が入力した顧客向け判定・説明を一緒に保存する。再解析やAI呼び出しで下書きを暗黙に更新しない。
- リポジトリの表示名ではなく、リポジトリIDと監査SHAの組でレポート対象を識別する。
- 保存先は RepoAUDT の Application Support 配下に分離し、JSONファイルは所有者のみ読み書きできる権限にする。
- 下書きAPIは同一のローカルアプリOriginだけに応答し、他のlocalhostポートからのブラウザー呼び出しを拒否する。ファイル保存は一時ファイルからの置換を使う。

## データモデル

### ReportDraft

- `id`, `repo_id`, `repo`, `audit_sha`, `branch_ref`
- `kind` (`initial_review`), `document_id`, `version`, `state`
- `client_name`, `recipient`, `handling_classification`, `review_period`, `author`, `reviewer`
- `executive_conclusion`, `scope`, `methods`, `limitations`
- `candidate_snapshot[]`, `preflight[]`, `created_at`, `updated_at`

### ReportFinding

- Stable report-local ID (`F-01` …), source fingerprint, sanitized title and safe relative location
- `machine_priority` (`P0`–`P3`), independent `customer_severity`
- `review_status`: `pending`, `confirmed`, `needs_review`, `not_applicable`, `out_of_scope`
- `evidence_id`, human-checked `impact`, `remediation`, `completion_criteria`, `owner`, `due_date`, `decision_reason`
- Candidate descriptions and raw evidence never flow into customer PDF.

## API

- `GET /api/report/client-draft?repo=<exact id or slug>` returns the latest matching draft for the pinned saved analysis, or a new unsaved draft plus safe candidate rows.
- `POST /api/report/client-draft` validates and atomically persists a draft locally. Reject unknown finding IDs and overlong fields.
- `POST /api/report/client-pdf-html` accepts a saved `report_id` and language and renders its immutable snapshot. It must not rescan or read a later repository analysis.
- Preserve the existing read-only GET PDF route while the WebUI migration is in progress.
- Continue enforcing the local API's origin check and request-size limit.

## 出力ルール

- 1ページ目から結論・対象・次の対応が読める構成。続くページに対応表と技術明細を置く。
- PDFの状態は `提出前確認用` または `提出版`。未入力を埋めず、未評価候補の集計を独立表示する。
- `confirmed` の明細だけを確認済み所見として掲載する。その他の状態は件数と判断理由を区分し、非該当・対象外を未確認と混ぜない。
- P0–P3と顧客向け重要度は別フィールド・別ラベルで出す。P0–P3からCritical/Highなどを算出しない。
- 提出版は完全SHA、必須メタデータ、結論・対象範囲・制約、全候補の人による状態、確認済み明細の必須項目、必須の提出前確認が揃った場合だけ許可する。
- 状態表示は「コード上の差分確認」「本番反映確認」「認証情報の失効確認」を別の事実として扱う。
- HTMLは固定テンプレートとHTMLエスケープを使い、CSPを維持する。URLは公式勧告など公開ソースに限定する。

## UI

- 既存の「顧客向け報告書」操作からレポート作成画面を開く。
- 上部に出力セット（初回 01＋02）、対象リポジトリ、完全SHA、ドラフト状態を固定表示する。
- 文書情報・結論・範囲を編集し、候補ごとに人の判定と顧客向け内容を入力する。
- 画面の集計では「保存済みの候補」「人が確認済み」「要確認」「非該当」「対象外」「未評価」を分ける。
- 「ドラフト保存」と「提出版PDF」を区別し、提出版は不足項目を表示して停止する。

## 参照した設計根拠

- OWASP WSTG Reporting: 読者別の要約と技術明細、対象・制約、再テストでの前回IDとの対応。
- NIST SP 800-115 §8: 報告結果を、緩和策と修正・フォローアップへ結び付ける考え方。版は2008年であり、最新規格への適合を意味しない。
- IPA「脆弱性診断内製化ガイド」§5.2.1–5.2.6: 危険度・対応基準、報告書様式、役割分担、報告から修正・再診断までの運用を組織で定義する考え方。
- ユーザー添付01–04: 初回要約＋技術明細、別版の再確認、静的構成レビューと実環境の分離。
- Lazywebのデスクトップ画面検索で見つかったセキュリティレポート要約画面、脆弱性管理ダッシュボード: 結論と分布・対応状況を先に見せ、指摘明細へ進める配置を参考にする。セキュリティの判定根拠には使わない。
