"""End-to-end tests: real git repos, real hooks, real commits/pushes.
Fake secrets are assembled at runtime so none are ever stored in this repo."""
import base64
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import secret_guard  # noqa: E402

rnd = random.Random(99)


def fake_pem() -> str:
    body = base64.b64encode(bytes(rnd.getrandbits(8) for _ in range(300))).decode()
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    kind = "RSA " + "PRIVATE KEY"
    return f"-----BEGIN {kind}-----\n{lines}\n-----END {kind}-----\n"


def fake_bearer() -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    seg = lambda n: "".join(rnd.choice(alphabet) for _ in range(n))  # noqa: E731
    return f"{seg(20)}.{seg(40)}.{seg(32)}"


@pytest.fixture(scope="module")
def scanner():
    return secret_guard.Scanner(ROOT / ".gitleaks.toml")


def sh(*args, cwd, stdin=None, check=True, env=None):
    return subprocess.run(args, cwd=cwd, input=stdin, text=True, capture_output=True, check=check,
                          env={**os.environ, **(env or {})})


@pytest.fixture
def repo(tmp_path):
    """Fresh clone-like repo with this project's hooks + config and a bare 'origin'."""
    origin = tmp_path / "origin.git"
    work = tmp_path / "work"
    sh("git", "init", "-q", "--bare", "-b", "main", str(origin), cwd=tmp_path)
    work.mkdir()
    for rel in (".gitleaks.toml", ".gitignore", "scripts/secret_guard.py", "githooks/pre-commit", "githooks/pre-push"):
        dst = work / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dst)
        os.chmod(dst, 0o755)
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
           # drop any directory holding gitleaks from PATH -> proves the fallback layer works
           "PATH": os.pathsep.join(d for d in os.environ.get("PATH", "").split(os.pathsep)
                                   if not (shutil.which("gitleaks", path=d) if d else False))}
    sh("git", "init", "-q", "-b", "main", cwd=work)
    sh("git", "config", "core.hooksPath", "githooks", cwd=work)
    sh("git", "remote", "add", "origin", str(origin), cwd=work)
    sh("git", "add", "-A", cwd=work)
    sh("git", "commit", "-q", "-m", "init", cwd=work, env=env)
    sh("git", "push", "-q", "origin", "main", cwd=work, env=env)
    return work, env


# ---------------------------------------------------------------- unit
def test_config_loads_all_custom_rules(scanner):
    assert {r.id for r in scanner.rules} == {
        "dotenv-file", "key-material-file", "pem-private-key-block",
        "http-bearer-token", "config-secret-assignment"}


def test_selftest_passes(scanner):
    assert secret_guard.selftest(scanner) == 0


@pytest.mark.parametrize("path", [".env", ".env.local", ".env.production", "api/.env", "prod.env", "APP.ENV"])
def test_dotenv_paths_blocked(scanner, path):
    assert "dotenv-file" in {f.rule for f in scanner.scan(path, b"A=1")}


@pytest.mark.parametrize("path", [".env.example", ".env.sample", ".env.template", "docs/env.md", "environment.py"])
def test_dotenv_templates_allowed(scanner, path):
    assert not [f for f in scanner.scan(path, b"A=changeme") if f.rule == "dotenv-file"]


@pytest.mark.parametrize("path", ["tls/server.key", "a/b.pem", "store.p12", "k.pfx", "app.jks", "id_rsa", "x/id_ed25519"])
def test_key_files_blocked_even_if_binary(scanner, path):
    assert "key-material-file" in {f.rule for f in scanner.scan(path, b"\x00\x01binary")}


def test_public_key_allowed(scanner):
    assert scanner.scan("id_ed25519.pub", b"ssh-ed25519 AAAA lab") == []


@pytest.mark.parametrize("wrapper", [
    "{pem}",
    'PRIVATE_KEY = """{pem}"""',
    '{{"private_key": "{pem_escaped}"}}',
])
def test_pem_block_blocked_anywhere(scanner, wrapper):
    pem = fake_pem()
    content = wrapper.format(pem=pem, pem_escaped=pem.replace("\n", "\\n"))
    assert "pem-private-key-block" in {f.rule for f in scanner.scan("src/anything.py", content.encode())}


@pytest.mark.parametrize("template", [
    "Authorization: Bearer {t}",
    "curl -H 'Authorization: Bearer {t}' https://api.example.com/v1",
    'headers = {{"Authorization": f"Bearer {t}"}}',
    "authorization: bearer {t}",
])
def test_bearer_tokens_blocked(scanner, template):
    tok = fake_bearer()
    hits = [f for f in scanner.scan("notes/http.txt", template.format(t=tok).encode()) if f.rule == "http-bearer-token"]
    assert hits and tok.startswith(hits[0].secret[:10])
    assert tok not in hits[0].render(), "findings must be redacted"


@pytest.mark.parametrize("text", [
    "Authorization: Bearer <token>", "Bearer REDACTED", "Bearer $TOKEN",
    "Bearer ${API_TOKEN}", "Bearer xxxxxxxxxxxx", "use a Bearer token for auth",
])
def test_bearer_placeholders_allowed(scanner, text):
    assert not [f for f in scanner.scan("README.md", text.encode()) if f.rule == "http-bearer-token"]


def test_global_allowlist_only_covers_config(scanner):
    assert scanner.scan(".gitleaks.toml", fake_pem().encode()) == []
    assert scanner.scan("gitleaks.toml.bak", fake_pem().encode()) != []


# ---------------------------------------------------------------- end-to-end via real git hooks
def test_precommit_blocks_dotenv(repo):
    work, env = repo
    (work / ".env").write_text("DB_PASSWORD=hunter2hunter2\n")
    sh("git", "add", "-f", ".env", cwd=work)              # -f bypasses .gitignore on purpose
    r = sh("git", "commit", "-m", "oops", cwd=work, env=env, check=False)
    assert r.returncode != 0 and "BLOCKED" in r.stderr and "dotenv-file" in r.stderr


def test_precommit_blocks_pem_and_bearer(repo):
    work, env = repo
    (work / "deploy.py").write_text(f'KEY = """{fake_pem()}"""\nHDR = "Bearer {fake_bearer()}"\n')
    sh("git", "add", "deploy.py", cwd=work)
    r = sh("git", "commit", "-m", "oops", cwd=work, env=env, check=False)
    assert r.returncode != 0
    assert "pem-private-key-block" in r.stderr and "http-bearer-token" in r.stderr


def test_precommit_allows_clean_commit(repo):
    work, env = repo
    (work / ".env.example").write_text("API_TOKEN=changeme\n")
    (work / "app.py").write_text('import os\nTOKEN = os.environ["API_TOKEN"]\n')
    sh("git", "add", ".env.example", "app.py", cwd=work)
    r = sh("git", "commit", "-m", "clean", cwd=work, env=env, check=False)
    assert r.returncode == 0, r.stderr


def test_gitignore_keeps_secrets_out_of_git_add_all(repo):
    work, _ = repo
    for name in (".env", "server.key", "id_rsa", "gitleaks-report.json", "data/events.jsonl"):
        p = work / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x")
    sh("git", "add", "-A", cwd=work)
    staged = sh("git", "diff", "--cached", "--name-only", cwd=work).stdout.split()
    assert staged == []


def test_prepush_blocks_commit_that_skipped_precommit(repo):
    work, env = repo
    (work / "token.txt").write_text(f"Authorization: Bearer {fake_bearer()}\n")
    sh("git", "add", "token.txt", cwd=work)
    sh("git", "commit", "-q", "--no-verify", "-m", "sneaky", cwd=work, env=env)   # bypass layer 1
    r = sh("git", "push", "origin", "main", cwd=work, env=env, check=False)
    assert r.returncode != 0 and "http-bearer-token" in r.stderr
    remote_log = sh("git", "log", "--oneline", "origin/main", cwd=work).stdout
    assert "sneaky" not in remote_log


def test_prepush_blocks_new_branch(repo):
    work, env = repo
    sh("git", "checkout", "-q", "-b", "feature", cwd=work)
    (work / "certs").mkdir()
    (work / "certs" / "tls.pem").write_text(fake_pem())
    sh("git", "add", "-f", "certs/tls.pem", cwd=work)
    sh("git", "commit", "-q", "--no-verify", "-m", "add cert", cwd=work, env=env)
    r = sh("git", "push", "-u", "origin", "feature", cwd=work, env=env, check=False)
    assert r.returncode != 0 and "key-material-file" in r.stderr


def test_prepush_allows_clean_push(repo):
    work, env = repo
    (work / "README.md").write_text("Use `Authorization: Bearer <token>`\n")
    sh("git", "add", "README.md", cwd=work)
    sh("git", "commit", "-q", "-m", "docs", cwd=work, env=env)
    r = sh("git", "push", "origin", "main", cwd=work, env=env, check=False)
    assert r.returncode == 0, r.stderr


def test_repository_itself_is_clean():
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "secret_guard.py"), "scan", str(ROOT)],
                       capture_output=True, text=True, cwd=ROOT)
    # data/ may exist locally with generated logs — those are git-ignored and contain no secrets either
    assert r.returncode == 0, r.stderr
