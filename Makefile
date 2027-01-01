PY      ?= python3
SEED    ?= 1337
HOURS   ?= 24
USERS   ?= 200
OUT     ?= data
CANARY  ?= /tmp/ztcg-canaries

.DEFAULT_GOAL := help
.PHONY: help setup selftest test generate summarize detect reproduce scan canary verify clean

help: ## list targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  make %-11s %s\n", $$1, $$2}'

setup: ## install git hooks (core.hooksPath=githooks) + dev deps
	$(PY) -m pip install -q -r requirements-dev.txt
	./scripts/install-hooks.sh

selftest: ## prove secret rules fire on fakes and ignore placeholders
	$(PY) scripts/secret_guard.py selftest

test: ## unit + end-to-end tests (real git repos, real hooks)
	$(PY) -m pytest -q

generate: ## generate synthetic telemetry into $(OUT)/
	$(PY) -m synthlog generate --seed $(SEED) --hours $(HOURS) --users $(USERS) \
	  --out $(OUT)/events.jsonl --labels $(OUT)/labels.jsonl --manifest $(OUT)/manifest.json

summarize: generate ## print telemetry statistics
	$(PY) -m synthlog summarize $(OUT)/events.jsonl --labels $(OUT)/labels.jsonl

detect: generate ## run reference SIEM detections, score against ground truth
	$(PY) -m synthlog detect $(OUT)/events.jsonl --labels $(OUT)/labels.jsonl --strict

reproduce: ## regenerate with seed 1337 and compare hash to the committed golden manifest
	$(PY) -m synthlog generate --seed 1337 --out $(OUT)/events.jsonl --labels '' --manifest $(OUT)/manifest.json
	@$(PY) -c "import json,sys; a=json.load(open('$(OUT)/manifest.json'))['events_sha256']; b=json.load(open('samples/manifest-seed1337.json'))['events_sha256']; print('reproducible: OK', a) if a==b else sys.exit('MISMATCH %s != %s'%(a,b))"

scan: ## scan the repo: gitleaks full history if installed, else secret_guard on disk
	@if command -v gitleaks >/dev/null 2>&1; then \
	  gitleaks git --no-banner --redact -v --config .gitleaks.toml --log-opts="--all" . ; \
	else echo "gitleaks not installed -> secret_guard fallback"; $(PY) scripts/secret_guard.py scan . ; fi

canary: ## run real gitleaks against generated fake secrets (requires gitleaks)
	rm -rf $(CANARY) && $(PY) scripts/make_canaries.py $(CANARY)
	gitleaks dir $(CANARY) --no-banner --redact --config .gitleaks.toml --exit-code 0 \
	  --report-format json --report-path $(CANARY)-report.json
	$(PY) scripts/make_canaries.py $(CANARY) --check $(CANARY)-report.json

verify: selftest test reproduce detect scan ## everything CI checks (canary needs gitleaks)
	@echo "✓ verify: all checks passed"

clean: ## remove generated data and caches
	rm -rf $(OUT) .pytest_cache **/__pycache__ $(CANARY) $(CANARY)-report.json
