"""CLI:  python -m synthlog {generate,summarize,detect} ..."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from . import __version__, detect
from .generator import ALL_SCENARIOS, DEFAULT_START, dumps, generate


def _write_jsonl(path: str, rows: list[dict]) -> None:
    if path == "-":
        for r in rows:
            sys.stdout.write(dumps(r) + "\n")
        return
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(dumps(r) + "\n")


def _read_jsonl(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def cmd_generate(a) -> int:
    scenarios = tuple(s.strip() for s in a.scenarios.split(",") if s.strip())
    res = generate(seed=a.seed, start=a.start, hours=a.hours, users=a.users, scenarios=scenarios)
    _write_jsonl(a.out, res.events)
    if a.labels:
        _write_jsonl(a.labels, res.labels)
    if a.manifest:
        Path(a.manifest).parent.mkdir(parents=True, exist_ok=True)
        Path(a.manifest).write_text(json.dumps(res.manifest, indent=2, sort_keys=True) + "\n")
    m = res.manifest
    print(f"synthlog: {m['event_count']} events ({m['malicious_event_count']} malicious) "
          f"seed={m['seed']} sha256={m['events_sha256'][:16]}…", file=sys.stderr)
    return 0


def cmd_summarize(a) -> int:
    ev = _read_jsonl(a.events)
    print(f"events: {len(ev)}   window: {ev[0]['@timestamp']} → {ev[-1]['@timestamp']}")
    c = Counter((e["service"]["name"], e["event"]["action"], e["event"]["outcome"]) for e in ev)
    print("\nservice / action / outcome:")
    for (s, act, out), n in sorted(c.items()):
        print(f"  {s:<11} {act:<24} {out:<8} {n:>7}")
    print("\nHTTP status:", dict(sorted(Counter(e["http"]["response"]["status_code"] for e in ev).items())))
    reasons = Counter(e["auth"]["failure_reason"] for e in ev if e["auth"]["failure_reason"])
    print("auth failure reasons:", dict(reasons.most_common()))
    fails = Counter(e["source"]["ip"] for e in ev
                    if e["event"]["action"] == "user_login" and e["event"]["outcome"] == "failure")
    print("\ntop source IPs by failed logins:")
    for ip, n in fails.most_common(8):
        print(f"  {ip:<18} {n}")
    if a.labels:
        lb = _read_jsonl(a.labels)
        print("\nground truth by scenario:", dict(sorted(Counter(x["scenario"] for x in lb).items())))
    return 0


def cmd_detect(a) -> int:
    ev = _read_jsonl(a.events)
    hits = detect.run(ev)
    for rule, ents in hits.items():
        print(f"\n[{rule}] {detect.RULES[rule]}")
        if not ents:
            print("  (no hits)")
        for ent, ids in sorted(ents.items(), key=lambda kv: -len(kv[1]))[:10]:
            print(f"  {ent:<50} {len(ids)} events")
    if a.labels:
        labels = {x["event_id"]: x for x in _read_jsonl(a.labels)}
        s = detect.score(hits, labels)
        print("\nscore vs ground truth:", json.dumps(s, indent=2))
        if a.strict and (s["campaign_recall"] != 1.0 or (s["precision"] or 0) < 0.99):
            print("detect: STRICT check failed", file=sys.stderr)
            return 1
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="synthlog", description="Deterministic synthetic auth/API security telemetry")
    p.add_argument("--version", action="version", version=f"synthlog {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate", help="generate events (JSON Lines, ECS-style)")
    g.add_argument("--seed", type=int, default=1337)
    g.add_argument("--start", default=DEFAULT_START, help="UTC start, ISO-8601 (default %(default)s)")
    g.add_argument("--hours", type=int, default=24)
    g.add_argument("--users", type=int, default=200)
    g.add_argument("--scenarios", default=",".join(ALL_SCENARIOS),
                   help=f"comma list from: {', '.join(ALL_SCENARIOS)}")
    g.add_argument("--out", default="data/events.jsonl", help="'-' for stdout")
    g.add_argument("--labels", default="data/labels.jsonl", help="ground-truth file ('' to skip)")
    g.add_argument("--manifest", default="data/manifest.json", help="run manifest ('' to skip)")
    g.set_defaults(fn=cmd_generate)

    s = sub.add_parser("summarize", help="print telemetry statistics")
    s.add_argument("events")
    s.add_argument("--labels")
    s.set_defaults(fn=cmd_summarize)

    d = sub.add_parser("detect", help="run reference detections (realism check)")
    d.add_argument("events")
    d.add_argument("--labels")
    d.add_argument("--strict", action="store_true", help="exit 1 unless recall=1.0 and precision>=0.99")
    d.set_defaults(fn=cmd_detect)

    a = p.parse_args(argv)
    try:
        return a.fn(a)
    except (ValueError, OSError) as e:
        print(f"synthlog: error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
