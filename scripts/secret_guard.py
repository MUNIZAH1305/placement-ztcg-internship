#!/usr/bin/env python3
"""secret_guard — zero-dependency fallback secret scanner.

Reads the *custom* rules from .gitleaks.toml (single source of truth) and
enforces them in git hooks even on machines where gitleaks is not
installed. Gitleaks (with ~200 upstream rules) still runs in the hooks when
available and always runs in CI; this guard guarantees the repo's three
core promises -- no .env, no PEM/key material, no bearer tokens -- with
nothing but Python 3.11+ (stdlib ``tomllib``).

Usage:
    secret_guard.py staged                 # pre-commit: scan the index
    secret_guard.py push < refs            # pre-push: scan outgoing commits
    secret_guard.py scan [PATH ...]        # scan files/dirs on disk
    secret_guard.py selftest               # prove the rules fire

Exit codes: 0 clean, 1 findings, 2 usage/config error.
Findings are always redacted -- the guard never prints a full secret.
"""
from __future__ import annotations

import math
import os
import re
import subprocess
import sys
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

ZERO_SHA = "0" * 40
MAX_BYTES = 2 * 1024 * 1024  # skip content scan of files > 2 MiB (path rules still apply)
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "node_modules"}


# --------------------------------------------------------------------------- rules
@dataclass
class Allowlist:
    paths: list[re.Pattern] = field(default_factory=list)
    regexes: list[re.Pattern] = field(default_factory=list)
    stopwords: list[str] = field(default_factory=list)
    regex_target: str = "secret"

    def allows(self, path: str, secret: str = "", match: str = "", line: str = "") -> bool:
        if any(p.search(path) for p in self.paths):
            return True
        target = {"secret": secret, "match": match, "line": line}.get(self.regex_target, secret)
        if target and any(r.search(target) for r in self.regexes):
            return True
        low = secret.lower()
        return bool(secret) and any(w.lower() in low for w in self.stopwords)


@dataclass
class Rule:
    id: str
    description: str
    regex: re.Pattern | None = None
    path: re.Pattern | None = None
    secret_group: int = 0
    entropy: float = 0.0
    keywords: list[str] = field(default_factory=list)
    allowlists: list[Allowlist] = field(default_factory=list)


@dataclass
class Finding:
    rule: str
    path: str
    line: int
    secret: str
    where: str = ""

    def render(self) -> str:
        s = self.secret
        red = (s[:4] + "…REDACTED") if len(s) > 8 else "REDACTED"
        loc = f"{self.path}:{self.line}" if self.line else self.path
        ctx = f" [{self.where}]" if self.where else ""
        return f"  ✗ {self.rule:<26} {loc}{ctx}  secret={red}"


def _compile(p: str) -> re.Pattern:
    return re.compile(p)


def _allowlist(d: dict) -> Allowlist:
    return Allowlist(
        paths=[_compile(p) for p in d.get("paths", [])],
        regexes=[_compile(r) for r in d.get("regexes", [])],
        stopwords=list(d.get("stopwords", [])),
        regex_target=d.get("regexTarget", "secret"),
    )


def load_config(path: Path) -> tuple[list[Rule], list[Allowlist]]:
    with open(path, "rb") as fh:
        cfg = tomllib.load(fh)
    rules = []
    for r in cfg.get("rules", []):
        rules.append(Rule(
            id=r["id"],
            description=r.get("description", ""),
            regex=_compile(r["regex"]) if "regex" in r else None,
            path=_compile(r["path"]) if "path" in r else None,
            secret_group=int(r.get("secretGroup", 0)),
            entropy=float(r.get("entropy", 0.0)),
            keywords=[k.lower() for k in r.get("keywords", [])],
            allowlists=[_allowlist(a) for a in r.get("allowlists", [])],
        ))
    glob = [_allowlist(a) for a in cfg.get("allowlists", [])]
    if not rules:
        raise ValueError(f"no [[rules]] found in {path}")
    return rules, glob


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


# --------------------------------------------------------------------------- scanner
class Scanner:
    def __init__(self, config: Path):
        self.rules, self.global_allow = load_config(config)

    def scan(self, path: str, content: bytes | None, where: str = "") -> list[Finding]:
        path = path.replace(os.sep, "/")
        if any(a.allows(path) for a in self.global_allow):
            return []
        out: list[Finding] = []
        text = None
        if content is not None and len(content) <= MAX_BYTES and b"\x00" not in content[:8192]:
            text = content.decode("utf-8", errors="replace")
        lowered = text.lower() if text is not None else ""

        for rule in self.rules:
            if rule.path is not None and not rule.path.search(path):
                continue
            if rule.regex is None:  # path-only rule: the file itself is the finding
                if not any(a.allows(path) for a in rule.allowlists):
                    out.append(Finding(rule.id, path, 0, Path(path).name, where))
                continue
            if text is None:
                continue
            if rule.keywords and not any(k in lowered for k in rule.keywords):
                continue
            for m in rule.regex.finditer(text):
                secret = m.group(rule.secret_group) if rule.secret_group else m.group(0)
                if secret is None:
                    continue
                if rule.entropy and shannon(secret) < rule.entropy:
                    continue
                line_no = text.count("\n", 0, m.start()) + 1
                line = text.splitlines()[line_no - 1] if text else ""
                if any(a.allows(path, secret, m.group(0), line) for a in rule.allowlists):
                    continue
                if any(a.allows(path, secret, m.group(0), line) for a in self.global_allow):
                    continue
                out.append(Finding(rule.id, path, line_no, secret, where))
        return out


# --------------------------------------------------------------------------- git helpers
def git(*args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(["git", *args], input=data, check=True, capture_output=True).stdout


def staged_files() -> list[tuple[str, bytes]]:
    names = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").split(b"\x00")
    files = []
    for raw in filter(None, names):
        name = raw.decode("utf-8", "replace")
        files.append((name, git("show", f":{name}")))
    return files


def outgoing_commits(stdin_text: str) -> list[str]:
    commits: list[str] = []
    for line in stdin_text.splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        _lref, lsha, _rref, rsha = parts
        if lsha == ZERO_SHA:  # branch deletion -> nothing to scan
            continue
        rng = [lsha, "--not", "--remotes"] if rsha == ZERO_SHA else [f"{rsha}..{lsha}"]
        try:
            out = git("rev-list", *rng).decode().split()
        except subprocess.CalledProcessError:  # remote sha unknown locally
            out = git("rev-list", lsha, "--not", "--remotes").decode().split()
        commits.extend(c for c in out if c not in commits)
    return commits


def commit_files(sha: str) -> list[tuple[str, bytes]]:
    raw = git("diff-tree", "--root", "--no-commit-id", "-r", "--name-only", "--diff-filter=ACMR", "-z", sha)
    files = []
    for name in filter(None, raw.split(b"\x00")):
        n = name.decode("utf-8", "replace")
        files.append((n, git("show", f"{sha}:{n}")))
    return files


def disk_files(paths: list[str]) -> list[tuple[str, bytes | None]]:
    files = []
    for p in paths or ["."]:
        root = Path(p)
        if root.is_file():
            files.append((str(root), _read(root)))
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fn in sorted(filenames):
                fp = Path(dirpath) / fn
                rel = os.path.relpath(fp, root) if root != Path(".") else os.path.relpath(fp)
                files.append((rel, _read(fp)))
    return files


def _read(p: Path) -> bytes | None:
    try:
        return p.read_bytes()
    except OSError:
        return None


# --------------------------------------------------------------------------- selftest
def selftest(scanner: Scanner) -> int:
    """Synthesise fake secrets at runtime (never stored in the repo) and
    check each rule fires -- and that placeholders do NOT fire."""
    pem = "-----BEGIN " + "RSA PRIVATE" + " KEY-----\nMIIEow" + "IBAAKCAQEA7x3k9Q\n-----END RSA PRIVATE KEY-----\n"
    tok = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiJsYWIifQ" + ".Qm9ndXNTaWduYXR1cmUx"
    cases = [
        ("should-block", ".env", b"DB_HOST=localhost\n", "dotenv-file"),
        ("should-block", "config/prod.env", b"X=1\n", "dotenv-file"),
        ("should-block", "certs/server.pem", b"", "key-material-file"),
        ("should-block", "deploy/id_ed25519", b"", "key-material-file"),
        ("should-block", "src/app.py", f'KEY = """{pem}"""'.encode(), "pem-private-key-block"),
        ("should-block", "notes.md", f"curl -H 'Authorization: Bearer {tok}' https://api.example.com".encode(),
         "http-bearer-token"),
        ("should-block", "deploy/settings.conf", ("API_KEY" + "=" + "q8Zr2Lx9" + "Vn4Tp7Wm\n").encode(),
         "config-secret-assignment"),
        ("should-pass", ".env.example", b"API_KEY=changeme\n", None),
        ("should-pass", "README.md", b"curl -H 'Authorization: Bearer <token>' ...", None),
        ("should-pass", "README.md", b"Authorization: Bearer REDACTED", None),
        ("should-pass", "run.sh", b'export API_TOKEN="${API_TOKEN}"\n', None),
        ("should-pass", "keys/deploy_key.pub", b"ssh-ed25519 AAAAC3Nz lab@example", None),
    ]
    failed = 0
    for kind, path, content, expect in cases:
        hits = {f.rule for f in scanner.scan(path, content)}
        ok = (expect in hits) if expect else not hits
        failed += not ok
        print(f"  {'PASS' if ok else 'FAIL'}  {kind:<12} {path:<22} -> {sorted(hits) or 'clean'}")
    print(f"selftest: {len(cases) - failed}/{len(cases)} passed")
    return 1 if failed else 0


# --------------------------------------------------------------------------- main
def find_config() -> Path:
    env = os.environ.get("SECRET_GUARD_CONFIG")
    if env:
        return Path(env)
    try:
        top = git("rev-parse", "--show-toplevel").decode().strip()
        return Path(top) / ".gitleaks.toml"
    except (subprocess.CalledProcessError, FileNotFoundError):
        return Path(__file__).resolve().parent.parent / ".gitleaks.toml"


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in {"staged", "push", "scan", "selftest"}:
        print(__doc__, file=sys.stderr)
        return 2
    mode, rest = argv[0], argv[1:]
    cfg = find_config()
    try:
        scanner = Scanner(cfg)
    except (OSError, ValueError, re.error, tomllib.TOMLDecodeError) as e:
        print(f"secret_guard: cannot load {cfg}: {e}", file=sys.stderr)
        return 2

    if mode == "selftest":
        return selftest(scanner)

    findings: list[Finding] = []
    if mode == "staged":
        for name, blob in staged_files():
            findings += scanner.scan(name, blob)
        label = "staged changes"
    elif mode == "push":
        commits = outgoing_commits(sys.stdin.read())
        for sha in commits:
            for name, blob in commit_files(sha):
                findings += scanner.scan(name, blob, where=sha[:10])
        label = f"{len(commits)} outgoing commit(s)"
    else:
        for name, blob in disk_files(rest):
            findings += scanner.scan(name, blob)
        label = ", ".join(rest) or "."

    if findings:
        print(f"\nsecret_guard: BLOCKED — {len(findings)} finding(s) in {label}:", file=sys.stderr)
        for f in findings:
            print(f.render(), file=sys.stderr)
        print(
            "\nFix: remove the secret, rotate it if it was ever real, and use .env.example placeholders.\n"
            "     git rm --cached <file>   # un-stage a tracked secret file\n"
            "     If a finding is a true false positive, narrow the allowlist in .gitleaks.toml via PR.\n",
            file=sys.stderr,
        )
        return 1
    print(f"secret_guard: clean ({label})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
