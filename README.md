# placement-ztcg-internship — Security Lab

[![security](../../actions/workflows/security.yml/badge.svg)](../../actions/workflows/security.yml)

An isolated security lab repository with:

1. **Secret scanning and repo hygiene.** A hardened `.gitignore`, `.gitleaks.toml`, pre-commit **and** pre-push hooks, and CI that block `.env` files, PEM/key material and bearer tokens **before they are pushed**.
2. **Governance.** [`SECURITY.md`](SECURITY.md) (scope, SLA, coordinated disclosure) and [branch protection recommendations](docs/branch-protection.md) with a ready-to-apply ruleset.
3. **`synthlog`.** A **deterministic** synthetic auth/API telemetry generator (ECS-style JSON Lines) with a realistic baseline, brute force, password spraying, credential stuffing and IDOR/BOLA probes, plus ground-truth labels.

Standard library only (Python ≥ 3.11). `pytest` is the only dev dependency. `gitleaks` is optional locally and mandatory in CI.

---

## Quick start (reproducible)

```bash
git clone https://github.com/<you>/placement-ztcg-internship.git
cd placement-ztcg-internship

make setup        # pip install pytest + point git at ./githooks
make verify       # selftest + 62 tests + reproducibility + detections + repo scan
```

Expected tail of `make verify`:

```
selftest: 12/12 passed
62 passed
reproducible: OK 78b2def494f604c03c14185d7fe90e3e71a60e63781f06d3f47644264313cf1c
"precision": 1.0 ... "campaign_recall": 1.0
secret_guard: clean (.)
✓ verify: all checks passed
```

Without `make` (e.g. Windows PowerShell):

```bash
python -m pip install -r requirements-dev.txt
git config core.hooksPath githooks
python scripts/secret_guard.py selftest
python -m pytest -q
python -m synthlog generate --seed 1337
python -m synthlog detect data/events.jsonl --labels data/labels.jsonl --strict
```

---

## 1. Secret scanning and repo hygiene

### Defense in depth

| Layer | Where | Blocks | Bypassable by |
|---|---|---|---|
| `.gitignore` | laptop | `git add .` of `.env*`, `*.pem`, `*.key`, `id_rsa*`, cloud creds, tfstate, **scanner reports** | `git add -f` |
| `githooks/pre-commit` | laptop | staged `.env`, key files, PEM blocks, bearer tokens, secret assignments | `--no-verify` |
| `githooks/pre-push` | laptop | **every outgoing commit**, including ones made with `--no-verify` | deleting hooks |
| GitHub push protection | server | known provider tokens | nothing practical |
| CI `gitleaks` job + ruleset | server | full-history scan; merge to `main` blocked unless green | nothing (admins included) |

Each hook runs **gitleaks** (about 200 upstream rules plus the custom ones) when it's installed, **and** always runs
`scripts/secret_guard.py`. That script is a stdlib-only scanner that reads the **same** `.gitleaks.toml`, so the
core guarantees hold even on a laptop without gitleaks. Findings are always redacted.

### Custom rules (`.gitleaks.toml`)

| Rule ID | Catches | Allowed |
|---|---|---|
| `dotenv-file` | `.env`, `.env.local`, `.env.production`, `prod.env` (by path, any content) | `.env.example`, `.env.sample`, `.env.template` |
| `key-material-file` | `*.pem *.key *.p8 *.p12 *.pfx *.jks *.keystore *.ppk`, `id_rsa`/`id_ed25519`… (binary too) | `*.pub` |
| `pem-private-key-block` | `-----BEGIN … PRIVATE KEY-----` pasted in **any** file (code, JSON, YAML) | n/a |
| `http-bearer-token` | `Authorization: Bearer …`, `curl -H`, f-strings, JWT-shaped tokens (entropy ≥ 3.2) | `<token>`, `REDACTED`, `$TOKEN`, `${VAR}`, `xxxx` |
| `config-secret-assignment` | `*SECRET*/*TOKEN*/*PASSWORD*/*API_KEY*=value` in `.env/.conf/.ini/.sh/.tfvars` | `changeme`, `${VAR}`, `<placeholder>` |

Plus all upstream defaults (`useDefault = true`): AWS, GitHub, Slack, Stripe, JWT, generic API keys and more.
All regexes were checked to compile and match identically under Go RE2 (gitleaks' engine) and Python `re`.

### See it block a push

```bash
make setup
echo "DB_PASSWORD=$(openssl rand -hex 12)" > .env
git add -f .env && git commit -m "oops"
# secret_guard: BLOCKED — 1 finding(s) in staged changes:
#   ✗ dotenv-file                .env  secret=REDACTED
# pre-commit: commit BLOCKED by secret scanning.

git commit --no-verify -m "sneaky" && git push
# pre-push: push BLOCKED ...   (the commit never leaves your machine)
git reset --soft HEAD~1 && git rm --cached .env && rm .env     # clean up
```

The same scenarios run automatically in `tests/test_secret_guard.py` against throwaway repos with a bare
`origin` remote, **with gitleaks deliberately removed from `PATH`**, to prove the fallback layer works.

### Verify the gitleaks config with real gitleaks

```bash
brew install gitleaks            # or: https://github.com/gitleaks/gitleaks/releases (v8.28.0+)
make canary                      # writes FAKE secrets to /tmp, asserts each custom rule fires & decoys don't
make scan                        # full-history scan of this repo
```

CI does both on every push and PR, using a pinned, checksum-verified gitleaks binary.

### Optional: pre-commit framework

```bash
pipx install pre-commit
pre-commit install --hook-type pre-commit --hook-type pre-push
```

---

## 2. Governance

- **[SECURITY.md](SECURITY.md)** covers: supported versions, in-scope and out-of-scope tables, a private reporting path (GitHub Private Vulnerability Reporting), the acknowledgement SLA (2 business days), the triage SLA (5 business days), fix targets by CVSS severity (7 / 14 / 30 / 90 days), a 90-day coordinated disclosure window, safe harbor, and a leaked-secret runbook (rotate first, then purge).
- **[docs/branch-protection.md](docs/branch-protection.md)** has 11 recommended `main` rules with the reason for each.
- **`.github/rulesets/main-protection.json`** plus **`scripts/github-hardening.sh`** apply the ruleset, secret scanning, push protection, private vulnerability reporting, Dependabot and a read-only `GITHUB_TOKEN` with one command:

```bash
gh auth login
./scripts/github-hardening.sh <you>/placement-ztcg-internship
```

---

## 3. `synthlog`: synthetic SIEM telemetry

```bash
python -m synthlog generate --seed 1337 --hours 24 --users 200      # → data/events.jsonl, labels.jsonl, manifest.json
python -m synthlog summarize data/events.jsonl --labels data/labels.jsonl
python -m synthlog detect    data/events.jsonl --labels data/labels.jsonl --strict
python -m synthlog generate --scenarios baseline --out - --labels '' --manifest '' | head   # stream to stdout
```

### What it generates (seed 1337, 24 h, 200 users → 7,440 events)

| Scenario | Technique | Realism details |
|---|---|---|
| `baseline` (6,421) | — | Per-user timezone and **diurnal** curve, home IP/ISP/device UA, 70% MFA, password typos then success, forgot-password → reset, token refresh after 15 min, logouts, a stale link giving 404, a shared link giving 403, transient 5xx errors, a 60 s uptime monitor |
| `brute_force` (2 campaigns) | T1110.001 | Single IP, tool UA, lockout after 10 fails / 15 min (**423**), attacker waits out the lock. Campaign 2 succeeds, then **account takeover** (profile read, email change, invoices, order) |
| `password_spray` | T1110.003 | 3 rotating IPs, 1 password × 90 accounts, 15–75 s apart, two rounds 3 h apart, `user_not_found` vs `invalid_password`, one weak account |
| `credential_stuffing` | T1110.004 | 40–70 residential-proxy IPs with spoofed browser UAs, 350–500 combos, per-IP rate limit (**429**), password-reuse hits, **blocked by MFA** where enabled |
| `idor_probe` | OWASP API1:2023 / CWE-639 | A legit new customer; the token is copied into a script (**UA switch**) that walks order IDs sequentially (403/404). It then pivots to a legacy `/invoices/{id}` endpoint that **returns 200** (a real exposure), then probes user profiles |

**Safe by construction:** IPs come only from RFC 5737 / RFC 3849 documentation ranges, domains are RFC 2606
`example.*`, people are fictional, and no credentials appear in any field (tests enforce all of this).

**Deterministic:** output depends only on `(seed, start, hours, users, scenarios)`. There is no wall clock, each
scenario has its own independent RNG stream (removing attacks leaves every baseline byte unchanged), and the output
is sorted with canonical JSON. `samples/manifest-seed1337.json` pins the SHA-256, and CI fails on drift.

### Example event (IDOR exploitation on the legacy endpoint)

```json
{
  "@timestamp": "2027-01-04T05:22:54.293Z",
  "event": { "action": "invoice_read", "category": ["web"], "outcome": "success", "dataset": "orders-api.access" },
  "http": { "request": { "method": "GET" }, "response": { "status_code": 200, "body": { "bytes": 1798 } } },
  "url": { "path": "/api/v1/invoices/48820" },
  "source": { "ip": "192.0.2.167", "geo": { "country_iso_code": "GB" }, "as": { "organization": { "name": "Sample Broadband" } } },
  "user": { "id": "11490", "name": "qa.freelance77@example.net" },
  "user_agent": { "original": "python-requests/2.32.3" },
  "session": { "id": "sess-404c015aa55b3606f55b" },
  "latency_ms": 246
}
```

Ground truth is in a **separate** `labels.jsonl` (`event_id, scenario, campaign_id, malicious, technique`), so
detections can't cheat by reading a label field.

### Realism check: reference detections

`synthlog detect` runs four SIEM-style correlation rules:

| Rule | Logic |
|---|---|
| R1 | ≥ 10 failed logins, one account, one IP, 10 min |
| R2 | failed logins against ≥ 10 distinct accounts from one IP in 60 min |
| R3 | ≥ 20 object-endpoint 403/404 in one session in 10 min |
| R4 | successful login from an IP already flagged by R1/R2 |

Result (seed 1337): **5/5 campaigns detected, 684 flagged events, 0 false positives**, and both real compromises
are surfaced by R4. The test suite repeats this across seeds 1, 42, 1337 and 2027, and asserts that a
**baseline-only** run raises **zero** alerts, even though it contains benign 401/403/404/5xx noise.

---

## Repository layout

```
.gitignore  .gitleaks.toml  .pre-commit-config.yaml  .env.example
SECURITY.md  README.md  Makefile  requirements-dev.txt  LICENSE  CHANGELOG.md
githooks/            pre-commit, pre-push
scripts/             secret_guard.py, make_canaries.py, install-hooks.sh, github-hardening.sh
synthlog/            world.py, generator.py, detect.py, __main__.py
tests/               test_secret_guard.py (unit + real-git E2E), test_synthlog.py
samples/             manifest-seed1337.json (golden hash)
docs/                branch-protection.md
.github/             workflows/security.yml, rulesets/main-protection.json, dependabot.yml,
                     pull_request_template.md, ISSUE_TEMPLATE/config.yml
```

## Limitations

- Local hooks are a convenience layer. The enforcement point is CI plus the ruleset on `main`.
- `secret_guard` implements only the **custom** rules. The upstream provider rules need gitleaks.
- `synthlog` models one auth service and one API. It doesn't yet model network, EDR or cloud control-plane logs.
