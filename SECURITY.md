# Security Policy

`placement-ztcg-internship` is a **security lab repository**: secret-scanning
configuration, git hooks, CI workflows and a synthetic SIEM log generator.
We take reports about it seriously, including reports about our own
detection logic being bypassable.

## Supported versions

| Version / branch | Supported |
| --- | --- |
| `main` (latest commit) | ✅ |
| Tagged releases `v1.x` | ✅ latest minor only |
| Older tags, forks, feature branches | ❌ |

## Scope

### In scope

| Area | Examples of valid findings |
| --- | --- |
| Secret-scanning controls | `.gitleaks.toml` rule or allowlist that lets a real `.env`, private key, or bearer token through; hook bypass that does not require `--no-verify` or removing hooks |
| Git hooks & scripts (`githooks/`, `scripts/`) | Command injection via crafted file names or ref names, unsafe temp-file handling, secrets printed unredacted |
| CI/CD (`.github/workflows/`) | Script injection from PR titles/branch names, over-broad `GITHUB_TOKEN` permissions, unpinned or tampered tool downloads, fork-PR privilege escalation |
| Generator (`synthlog/`) | Output that contains real-looking secrets or routable IPs/real domains, non-determinism that breaks reproducibility guarantees, path traversal in output arguments |
| Supply chain | Dependency confusion, compromised or typosquatted dependencies referenced by this repo |

### Out of scope

- Vulnerabilities in **third-party tools** themselves (gitleaks, GitHub, Python) — report those upstream. A *misconfiguration* of them in this repo **is** in scope.
- The **synthetic data content**: all IPs are RFC 5737/3849 documentation ranges, all domains are RFC 2606 `example.*`, all users are fictional. "I found attacks in the logs" is by design.
- Bypasses that require the developer to deliberately disable controls (`--no-verify` **and** pushing directly to an unprotected branch, deleting hooks, editing the allowlist without review).
- Social engineering, physical attacks, denial-of-service/volumetric testing against GitHub infrastructure.
- Reports produced only by automated scanners without a demonstrated impact.
- Missing best-practice headers or similar findings with no exploit path.

## How to report (coordinated disclosure path)

**Do not open a public issue, discussion, or pull request for a vulnerability.**

1. **Preferred — GitHub Private Vulnerability Reporting:**
   go to this repository's **Security** tab → **Advisories** → **Report a vulnerability**.
   This creates a private draft advisory visible only to you and the maintainers.
2. **If private reporting is unavailable:** open a public issue titled
   `Security contact request` **containing no technical details**. A maintainer
   will reply with a private channel within the acknowledgement SLA below.

Please include:

- Affected file(s), commit SHA or release tag
- Step-by-step reproduction (commands, minimal test repo or file layout)
- Impact — what an attacker gains (e.g. "a PEM key in a `.crt` file is committed unflagged")
- Whether any **real** credential was exposed (if so, rotate it first; do not send it to us)
- Your preferred name/handle for credit, or a request to stay anonymous

**Never include live secrets in a report.** Use obviously fake values or describe the pattern.

## Response SLA

Times are in business days from receipt of a report with enough detail to reproduce.

| Stage | Target |
| --- | --- |
| Acknowledge receipt | **2 business days** |
| Triage: confirm/reject, assign severity (CVSS v3.1/v4.0) | **5 business days** |
| Status updates to reporter | At least every **7 days** until closed |

| Severity | Fix or mitigation target | Example |
| --- | --- | --- |
| Critical (9.0–10.0) | **7 days** | CI workflow allows a fork PR to exfiltrate repository secrets |
| High (7.0–8.9) | **14 days** | Hook or CI rule silently misses a whole class of PEM private keys |
| Medium (4.0–6.9) | **30 days** | Bearer-token rule bypassable with an unusual but common header format |
| Low (0.1–3.9) | **90 days** or next release | Finding printed with slightly too little redaction |

If we cannot meet a target we will tell you why and agree a new date with you.

## Disclosure policy

- We follow **coordinated disclosure** with a default **90-day** embargo from the acknowledgement date, or earlier once a fix is released and users have had a reasonable window to update (normally 7 days).
- If a vulnerability is being **actively exploited**, we may publish an advisory and mitigation immediately.
- Fixes are published as a **GitHub Security Advisory** (with a CVE requested where applicable), a patched release, and a `CHANGELOG` entry.
- Reporters are credited in the advisory unless they ask not to be.
- If we go silent for more than 14 days past an SLA, you may disclose after giving us 7 days' written notice.

## Safe harbor

We will not pursue or support legal action against research that:

- is performed in good faith against **this repository, your own fork, or your own local clone**;
- avoids privacy violations, data destruction, and service degradation;
- does not use, keep, or share any real credential you encounter beyond the minimum needed to show the issue;
- is reported to us privately and kept confidential until the disclosure terms above are met.

This is not a grant of permission to test any system other than this repository.

## If a secret was committed to this repository

Treat it as **compromised**; removing the commit does not un-leak it (forks, clones, caches, CI logs).

1. **Revoke/rotate the credential at its issuer first** (this is the fix).
2. Open a private advisory (above) so maintainers can track it.
3. Purge from history with `git filter-repo --invert-paths --path <file>` (or `--replace-text`), force-push with maintainers' approval, and ask GitHub Support to purge cached views if needed.
4. Add a regression test or rule to `.gitleaks.toml` so the same pattern is blocked next time.

## Security controls in this repository

- **Pre-commit & pre-push hooks** — gitleaks plus the stdlib `scripts/secret_guard.py` fallback (see README).
- **CI** — full-history gitleaks scan, canary test proving the rules fire, SARIF upload to code scanning.
- **Branch protection** — see [`docs/branch-protection.md`](docs/branch-protection.md).
- **GitHub secret scanning + push protection** — enabled via `scripts/github-hardening.sh`.
