# Verification Recovery Tasks

- [x] Baseline live `/api/state` audit (140 P1 / 106 unverifiable breakdown verified)
- [x] Integrate Codex WIP (`analyzer.py`, `credential_review.py`, `finding_verification.py`, `server.py`, `tests/test_recovery.py`)
- [x] Implement multi-lockfile & monorepo resolution (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `requirements.txt`)
- [x] Implement Semgrep/Trivy failure classification and safe auto-recovery (`verification_recovery.py`)
- [x] Implement AI fallback chain (`Primary -> Secondary -> Local Ollama`) & local LLM health check
- [x] Implement read-only GitHub admin settings verification & direct settings URL
- [x] Implement external system confirmation copy & persisted review recording
- [x] Wire `/api/recovery/*` endpoints and periodic monitor recovery hooks (`server.py`)
- [x] Upgrade P0–P3 drilldown UI with cause filter pills, cause-specific actions, batch recovery, progress/cancel, 5-line diff summary, and targeted tool highlight in `SystemUpdateView`
- [x] Expand unit tests (`tests/test_recovery.py`) and run full regression suite
- [x] Build, sign, install, and verify live re-verification on RepoAUDT Mac
- [x] Commit and push to `origin/main`
