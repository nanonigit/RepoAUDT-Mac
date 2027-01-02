# Source scanner design

This backend-only integration uses the existing results surface. Lazyweb is out of scope.

| Purpose | Common tools | Decision |
| --- | --- | --- |
| Language lint | [Ruff](https://docs.astral.sh/ruff/linter/), ESLint | Add Ruff for Python diagnostics. |
| Security static analysis | [CodeQL](https://docs.github.com/en/code-security/concepts/code-scanning/codeql/codeql-code-scanning) | Keep existing static checks. Treat CodeQL results as a separate integration. |
| Dependency vulnerabilities | [OSV-Scanner](https://google.github.io/osv-scanner/) | Existing direct OSV queries remain the dependency check. |
| Secret detection | [Gitleaks](https://github.com/gitleaks/gitleaks) | Add built-in Gitleaks rules for the checked-out tracked files. |
| CI workflows | [zizmor](https://docs.zizmor.sh/) | Already integrated. |

Both tools run against a temporary copy of bounded, regular files tracked by Git. Use explicit executable paths and isolated configuration. Skip symlinks, previous commits, external registries, repository execution and automatic fixes. Import only structured rule and location data. Ruff findings are quality observations. Gitleaks findings are candidates that warrant verification. Report any coverage limit or tool error in the MCP audit report.

- TruffleHog の非空 bytes に文字列判定を適用して TypeError。NDJSON を厳密に復号。大きな追跡ファイルの欠落が複数ツールに伝播するため、ソース限定で16 MiB/件、512 MiB/12,000件まで。ワークフロー上限は維持。DB更新込みで時間制限を設定。
- Nonempty detector bytes triggered a string comparison error. Decode before parsing. Keep bounded staging and timeouts, and report skipped inputs as partial.

- Semgrep 公式ルールは最長1時間メモリで共有し、取得失敗時は通常のレジストリ取得を試す。解析エラーを終了コードと別に記録。Git履歴の検査は240秒、Semgrepは900秒で打ち切る。
- Cache public rules for one hour. Keep diagnostic counts without source text and preserve timeout failures.

- HTMLの同一行で一意に一致する未検証候補のみ、PNGのCRC・圧縮ストリーム・IDAT位置を検証。画像ハッシュ別に根拠と位置を保存。Fail closed on ambiguous matches.

- 未検証UUIDv5の全出現箇所とid参照をテスト内で照合。Keep ambiguous or verified matches actionable.
