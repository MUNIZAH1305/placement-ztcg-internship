import ipaddress
import json
from collections import Counter
from pathlib import Path

import pytest

from synthlog import detect
from synthlog.__main__ import main as cli
from synthlog.generator import generate

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = json.loads((ROOT / "samples" / "manifest-seed1337.json").read_text())
DOC_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]


@pytest.fixture(scope="module")
def run():
    return generate(seed=1337)


# ---------------------------------------------------------------- determinism
def test_matches_committed_golden_manifest(run):
    assert run.manifest == GOLDEN, "generator output drifted — bump generator_version and regenerate samples/"


def test_same_seed_same_bytes():
    assert generate(seed=7, hours=3).manifest["events_sha256"] == generate(seed=7, hours=3).manifest["events_sha256"]


def test_different_seed_different_output():
    assert generate(seed=1).manifest["events_sha256"] != generate(seed=2).manifest["events_sha256"]


def test_scenarios_are_independent_streams():
    """Removing attacks must not change a single baseline event."""
    full = generate(seed=11)
    base = generate(seed=11, scenarios=("baseline",))
    full_base = [e for e, lb in zip(full.events, full.labels) if lb["scenario"] == "baseline"]
    assert full_base == base.events


def test_cli_writes_files(tmp_path):
    out, lab, man = tmp_path / "e.jsonl", tmp_path / "l.jsonl", tmp_path / "m.json"
    assert cli(["generate", "--hours", "2", "--out", str(out), "--labels", str(lab), "--manifest", str(man)]) == 0
    assert len(out.read_text().splitlines()) == len(lab.read_text().splitlines()) == json.loads(man.read_text())["event_count"]


def test_rejects_bad_input():
    with pytest.raises(ValueError):
        generate(scenarios=("baseline", "ransomware"))
    with pytest.raises(ValueError):
        generate(users=5)


# ---------------------------------------------------------------- schema & safety
def test_schema_and_ordering(run):
    prev = ""
    ids = set()
    for e in run.events:
        assert e["@timestamp"] >= prev
        prev = e["@timestamp"]
        assert e["event"]["outcome"] in {"success", "failure"}
        assert e["service"]["name"] in {"auth-svc", "orders-api"}
        assert 100 <= e["http"]["response"]["status_code"] <= 599
        ids.add(e["event"]["id"])
    assert len(ids) == len(run.events)
    assert [lb["event_id"] for lb in run.labels] == [e["event"]["id"] for e in run.events]


def test_only_documentation_ips_and_domains(run):
    for e in run.events:
        ip = ipaddress.ip_address(e["source"]["ip"])
        assert any(ip in n for n in DOC_NETS), ip
        name = e["user"]["name"]
        if name:
            assert name.rsplit("@", 1)[1] in {"example.com", "example.net", "example.org"}


def test_no_secrets_in_telemetry(run):
    blob = "\n".join(json.dumps(e) for e in run.events).lower()
    for needle in ("bearer ", "password\":", "private key", "authorization"):
        assert needle not in blob


# ---------------------------------------------------------------- realism
def test_baseline_dominates_and_has_benign_noise(run):
    scn = Counter(lb["scenario"] for lb in run.labels)
    assert scn["baseline"] / len(run.labels) > 0.8
    base = [e for e, lb in zip(run.events, run.labels) if lb["scenario"] == "baseline"]
    statuses = Counter(e["http"]["response"]["status_code"] for e in base)
    # benign users also fail logins, hit 403/404 and see 5xx — attacks are not trivially separable
    assert statuses[401] > 0 and statuses[403] > 0 and statuses[404] > 0
    assert sum(statuses[s] for s in (500, 502, 503)) > 0


def test_baseline_follows_diurnal_pattern(run):
    hours = Counter()
    for e, lb in zip(run.events, run.labels):
        if lb["scenario"] == "baseline" and e["event"]["action"] == "user_login":
            hours[int(e["@timestamp"][11:13])] += 1
    # users are mostly UTC+4/+5 -> business hours ~04-12 UTC busier than ~20-01 UTC
    assert sum(hours[h] for h in range(4, 12)) > 2 * sum(hours[h] for h in (20, 21, 22, 23, 0))


def test_auth_failures_have_realistic_reasons(run):
    reasons = Counter(e["auth"]["failure_reason"] for e in run.events if e["auth"]["failure_reason"])
    assert {"invalid_password", "user_not_found", "account_locked", "invalid_otp"} <= set(reasons)
    assert any(e["http"]["response"]["status_code"] == 423 for e in run.events)   # lockout enforced


def test_idor_probe_shape(run):
    idor = [e for e, lb in zip(run.events, run.labels) if lb["scenario"] == "idor_probe"]
    assert len({e["session"]["id"] for e in idor}) == 1, "enumeration reuses one stolen/own session"
    paths = [e["url"]["path"] for e in idor]
    order_ids = [int(p.rsplit("/", 1)[1]) for p in paths if p.startswith("/api/v1/orders/")]
    diffs = Counter(b - a for a, b in zip(order_ids[4:], order_ids[5:]))
    assert diffs[-1] > 50, "sequential ID walking"
    st = Counter(e["http"]["response"]["status_code"] for e in idor)
    assert st[403] > 20 and st[404] > 0 and st[200] > 10, "denials + real exposure on legacy endpoint"
    assert len({e["user_agent"]["original"] for e in idor}) == 2, "browser -> script UA switch"


def test_successful_brute_force_leads_to_account_takeover(run):
    bf = [(e, lb) for e, lb in zip(run.events, run.labels) if lb["campaign_id"] == "cmp-bf-02"]
    assert any(e["event"]["action"] == "user_login" and e["event"]["outcome"] == "success" for e, _ in bf)
    assert any(lb["technique"].startswith("T1078") for _, lb in bf)


# ---------------------------------------------------------------- detectability
@pytest.mark.parametrize("seed", [1337, 1, 42, 2027])
def test_reference_detections_find_every_campaign_without_false_positives(seed):
    res = generate(seed=seed)
    s = detect.score(detect.run(res.events), {lb["event_id"]: lb for lb in res.labels})
    assert s["campaign_recall"] == 1.0
    assert s["precision"] >= 0.99


def test_pure_baseline_raises_no_alerts():
    res = generate(seed=5, scenarios=("baseline",))
    assert all(not v for v in detect.run(res.events).values())
