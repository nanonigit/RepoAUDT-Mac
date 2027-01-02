# Verification Recovery Design

## 1. Granular 13-State Taxonomy (`finding_verification.py`)
Every finding preserves backward-compatible `verifiability_status` (`verifiable` / `temporary_unverifiable` / `permanent_unverifiable`) while emitting a granular `verification_state`:
- `verified`
- `auto_reverify_ready`
- `reverify_queued`
- `reverify_running`
- `tool_missing`
- `scanner_failed`
- `ai_review_pending`
- `dep_version_unconfirmed`
- `github_permission_missing`
- `external_system_pending`
- `manual_review_needed`
- `technically_unverifiable`
- `investigating`

## 2. Recovery Modules (`verification_recovery.py`, `credential_review.py`)
- **Dependency lockfile verification**: Reads pinned audited commit via `git archive <sha>` (never mutates user working tree). Supports `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `requirements.txt`, monorepo subdirectories, and all title formats (`[pkg ver]`, `[依存関係脆弱性集約]`, `[Trivy]`). Distinguishes `missing` vs `parse_error`.
- **Semgrep / Trivy auto-recovery**: Classifies concrete failure causes (`timeout`, `oom`, `db_update_failed`, `tool_not_installed`, etc.), retries with exponential backoff, directory-split Semgrep scans, and Trivy DB refresh. Never marks a partial or reduced-scope scan as complete.
- **AI credential review fallback**: `Primary AI -> Secondary AI -> Local Ollama` with local LLM health check (`check_local_llm_health`). Never sends raw secrets externally, never logs raw secrets, never auto-dismisses solely on AI, and never downgrades `P0` on AI failure.
- **GitHub read-only admin checks**: Uses read-only `gh api GET` for visibility, branch protection, rulesets, Actions permissions, and self-hosted runners. Never modifies GitHub settings.
- **External system review persistence**: Persists manual confirmation records (`status`, `reviewer`, `reviewed_at`, `evidence`) in `analyzed_repos.json["external_reviews"]` keyed by finding `fingerprint`.

## 3. REST APIs & Periodic Integration (`server.py`)
- `GET /api/recovery/summary`
- `GET /api/recovery/status`
- `GET /api/recovery/manual-requests`
- `GET /api/recovery/local-llm-health`
- `POST /api/recovery/run`
- `POST /api/recovery/cancel`
- `POST /api/recovery/external-review`
- Cooldown-guarded `maybe_trigger_periodic_recovery` wired into `_SYNC_DAEMON` and `update_audit_databases`.

## 4. macOS UI (`WorkspaceView.swift`, `ConnectionViews.swift`)
- Compact clickable cause-count pills at the top of the P0–P3 drilldown sheet.
- 4 batch recovery buttons with live progress bar, cancel button, and exact 5-line diff summary (`再検証前` / `検証可能化` / `引き続き未確認` / `再検出なし` / `実行失敗`).
- Per-finding cause-specific inline guidance and buttons; `Open Runtime` is shown **only** for `tool_missing` and scrolls to + highlights that exact tool in `SystemUpdateView`.
