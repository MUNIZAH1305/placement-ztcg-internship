# Changelog

## [1.0.0] — Week 1, Task 1
### Added
- Hardened `.gitignore`, `.gitleaks.toml` (5 custom rules + upstream defaults), `.env.example`.
- `githooks/pre-commit` and `githooks/pre-push` (gitleaks + stdlib `secret_guard.py` fallback).
- CI workflow: full-history gitleaks scan, canary verification, SARIF upload, tests, reproducibility gate.
- `SECURITY.md` disclosure policy, branch protection guide, repository ruleset + hardening script.
- `synthlog` deterministic telemetry generator (baseline, brute force, spray, stuffing, IDOR) with labels and reference detections.
