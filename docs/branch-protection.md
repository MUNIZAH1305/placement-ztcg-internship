# Branch protection recommendations

Local hooks can be skipped (`git commit --no-verify`, a fresh clone without
`make setup`). Branch protection makes the **server** the final gate:
nothing reaches `main` unless the CI secret scan and tests pass.

## Recommended rules for `main` (the default branch)

| # | Setting | Value | Why |
|---|---|---|---|
| 1 | Require a pull request before merging | ✅ | No direct pushes, so every change gets CI and review |
| 2 | Required approvals | **1** (0 while you're the only maintainer — see note) | Four-eyes principle |
| 3 | Dismiss stale approvals on new commits | ✅ | Stops "approve, then push a secret" |
| 4 | Require approval of the most recent push | ✅ | The last pusher can't self-approve their own final change |
| 5 | Require conversation resolution | ✅ | Security review comments can't be ignored |
| 6 | Require status checks: **`gitleaks`**, **`tests`** | ✅ strict (branch must be up to date) | Secret scan + hook/generator tests are mandatory |
| 7 | Block force pushes | ✅ | History can't be rewritten to hide or "un-scan" commits |
| 8 | Block branch deletion | ✅ | Protects the audit trail |
| 9 | Require linear history | ✅ | Every commit on `main` is a scanned, reviewable unit |
| 10 | Require signed commits | Recommended | Proves who authored the commit (set up SSH/GPG signing first) |
| 11 | Apply rules to administrators (no bypass list) | ✅ | Admin accounts are the most valuable to steal |

**Solo-maintainer note:** GitHub doesn't let you approve your own PR. While
you're the only maintainer, keep `required_approving_review_count: 0` (PR +
checks still mandatory), then raise it to `1` when a reviewer joins.

## Repository-level settings (Settings → Code security)

| Setting | Value |
|---|---|
| Secret scanning | Enabled |
| **Push protection** | Enabled. GitHub blocks pushes that contain known provider tokens, server-side |
| Private vulnerability reporting | Enabled (this is the disclosure path in `SECURITY.md`) |
| Dependabot alerts + security updates | Enabled (`.github/dependabot.yml` keeps Actions updated) |
| Actions → Workflow permissions | **Read repository contents** (default `GITHUB_TOKEN` is read-only) |
| Actions → Fork PR workflows | Require approval for first-time contributors |

## Apply it automatically

`.github/rulesets/main-protection.json` encodes rules 1–9 and 11 as a
GitHub **repository ruleset** (the newer replacement for classic branch
protection). `scripts/github-hardening.sh` applies it together with the
security settings above:

```bash
gh auth login                              # needs admin on the repo
./scripts/github-hardening.sh OWNER/placement-ztcg-internship
```

Verify:

```bash
gh api repos/OWNER/placement-ztcg-internship/rulesets --jq '.[].name'
gh api repos/OWNER/placement-ztcg-internship --jq '.security_and_analysis'
```

> Required status checks only match after the `security` workflow has run
> at least once, so push the first commit (or open the first PR) before
> relying on them.

## Defense in depth (where each control sits)

```
developer laptop                    GitHub (server side)
────────────────                    ─────────────────────────────────────
.gitignore  ─► pre-commit ─► pre-push ─► push protection ─► PR + CI (gitleaks full
 (accidents)   (gitleaks +   (scans all    (provider        history + canaries,
               secret_guard) outgoing      tokens)          tests) ─► ruleset gate ─► main
                             commits)
```
