#!/usr/bin/env python3
"""Write FAKE secret canaries into a directory OUTSIDE the repo, then (with
--check REPORT) assert gitleaks found every custom rule.

    python3 scripts/make_canaries.py /tmp/canaries
    gitleaks dir /tmp/canaries -c .gitleaks.toml --report-format json --report-path /tmp/r.json --exit-code 0
    python3 scripts/make_canaries.py /tmp/canaries --check /tmp/r.json

Canary values are random and generated at runtime; nothing sensitive is stored in git.
"""
from __future__ import annotations

import base64
import json
import secrets
import string
import sys
from pathlib import Path

EXPECTED = {
    "dotenv-file": ".env",
    "key-material-file": "certs/server.pem",
    "pem-private-key-block": "src/config.py",
    "http-bearer-token": "docs/api-call.md",
    "config-secret-assignment": "deploy/app.conf",
}
# These must NOT produce findings from our custom rules.
DECOYS = {
    ".env.example": "API_TOKEN=changeme\n",
    "docs/usage.md": "curl -H 'Authorization: Bearer <token>' https://api.example.com\n",
}


def rand(n: int) -> str:
    return "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(n))


def pem() -> str:
    body = base64.b64encode(secrets.token_bytes(600)).decode()
    kind = "RSA " + "PRIVATE KEY"
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN {kind}-----\n{lines}\n-----END {kind}-----\n"


def write(root: Path) -> None:
    files = {
        ".env": f"DATABASE_URL=postgres://lab:{rand(18)}@db.example.com/lab\n",
        "certs/server.pem": pem(),
        "src/config.py": f'SIGNING_KEY = """{pem()}"""\n',
        "docs/api-call.md": f"curl -H 'Authorization: Bearer {rand(24)}.{rand(36)}.{rand(30)}' https://api.example.com\n",
        "deploy/app.conf": f"SERVICE_API_KEY={rand(28)}\n",
        **DECOYS,
    }
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    print(f"wrote {len(files)} canary files to {root}")


def check(root: Path, report: Path) -> int:
    findings = json.loads(report.read_text() or "[]")
    by_rule: dict[str, set[str]] = {}
    for f in findings:
        rel = Path(f["File"]).resolve().relative_to(root.resolve()).as_posix()
        by_rule.setdefault(f["RuleID"], set()).add(rel)
    ok = True
    for rule, rel in EXPECTED.items():
        hit = rel in by_rule.get(rule, set())
        ok &= hit
        print(f"  {'PASS' if hit else 'FAIL'}  {rule:<26} {rel}")
    for rule in EXPECTED:
        for rel in DECOYS:
            if rel in by_rule.get(rule, set()):
                ok = False
                print(f"  FAIL  {rule:<26} false positive on decoy {rel}")
    print("canary check:", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    root = Path(sys.argv[1])
    if "--check" in sys.argv:
        sys.exit(check(root, Path(sys.argv[sys.argv.index("--check") + 1])))
    write(root)
