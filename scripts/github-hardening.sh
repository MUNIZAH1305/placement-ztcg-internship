#!/usr/bin/env bash
# Apply repository security settings + main-branch ruleset with the GitHub CLI.
# Usage: ./scripts/github-hardening.sh OWNER/REPO      (requires repo admin)
set -euo pipefail
repo="${1:?usage: $0 OWNER/REPO}"
here="$(cd "$(dirname "$0")/.." && pwd)"

echo "→ enabling secret scanning + push protection"
gh api -X PATCH "repos/$repo" --silent --input - <<'JSON'
{"security_and_analysis":{"secret_scanning":{"status":"enabled"},
 "secret_scanning_push_protection":{"status":"enabled"}}}
JSON

echo "→ enabling private vulnerability reporting"
gh api -X PUT "repos/$repo/private-vulnerability-reporting" --silent

echo "→ enabling Dependabot alerts + security updates"
gh api -X PUT "repos/$repo/vulnerability-alerts" --silent
gh api -X PUT "repos/$repo/automated-security-fixes" --silent

echo "→ default GITHUB_TOKEN = read-only"
gh api -X PUT "repos/$repo/actions/permissions/workflow" --silent \
  -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false

echo "→ applying ruleset main-protection"
existing=$(gh api "repos/$repo/rulesets" --jq '.[] | select(.name=="main-protection") | .id')
if [ -n "$existing" ]; then
  gh api -X PUT "repos/$repo/rulesets/$existing" --silent --input "$here/.github/rulesets/main-protection.json"
else
  gh api -X POST "repos/$repo/rulesets" --silent --input "$here/.github/rulesets/main-protection.json"
fi

echo "✓ done. Verify:"
gh api "repos/$repo" --jq '.security_and_analysis'
gh api "repos/$repo/rulesets" --jq '.[] | "\(.name)  enforcement=\(.enforcement)"'
