## What & why
<!-- one paragraph -->

## How I verified
```bash
make verify
```
<!-- paste the relevant output (selftest result, pytest summary, detect score) -->

## Security checklist
- [ ] No real secrets, tokens, keys or `.env` files (hooks + CI gitleaks are green)
- [ ] New config values are documented in `.env.example` with placeholders only
- [ ] If `.gitleaks.toml` changed: rule/allowlist is as narrow as possible and `make canary`/tests cover it
- [ ] If `synthlog/` output changed: `generator_version` bumped and `samples/manifest-seed1337.json` regenerated
- [ ] Workflows keep least-privilege `permissions:` and do not interpolate untrusted input into `run:`
