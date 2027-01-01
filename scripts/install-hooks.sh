#!/usr/bin/env sh
# Point git at the versioned hooks in ./githooks (no copying, stays in sync).
set -eu
cd "$(git rev-parse --show-toplevel)"
chmod +x githooks/* scripts/*.sh scripts/*.py
git config core.hooksPath githooks
echo "hooks installed: core.hooksPath=$(git config core.hooksPath)"
if command -v gitleaks >/dev/null 2>&1; then
  echo "gitleaks: $(gitleaks version)"
else
  echo "gitleaks: NOT installed — hooks will use scripts/secret_guard.py only."
  echo "          install: brew install gitleaks | https://github.com/gitleaks/gitleaks/releases"
fi
python3 scripts/secret_guard.py selftest >/dev/null && echo "secret_guard selftest: OK"
