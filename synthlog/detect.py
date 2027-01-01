"""Reference detections used to *verify* telemetry realism.

If the generator is realistic, these simple SIEM-style correlation rules
should flag every attack campaign and (almost) nothing in the baseline.
Each rule mirrors a query you would write in Splunk / Elastic / Sentinel.
"""
from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime

OBJECT_PREFIXES = ("/api/v1/orders/", "/api/v1/invoices/", "/api/v1/users/")

RULES = {
    "R1_bruteforce_single_account": "≥10 failed logins for ONE account from ONE IP within 10 min",
    "R2_spray_or_stuffing_many_accounts": "failed logins against ≥10 DISTINCT accounts from ONE IP within 60 min",
    "R3_idor_object_enumeration": "≥20 object-endpoint 403/404 responses in ONE session within 10 min",
    "R4_success_after_failures": "successful login from an IP already flagged by R1/R2 (possible compromise)",
}


def _ms(ts: str) -> int:
    return int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)


def run(events: list[dict]) -> dict[str, dict[str, set[str]]]:
    """Returns {rule: {entity: set(event_ids that contributed)}}."""
    hits: dict[str, dict[str, set[str]]] = {r: defaultdict(set) for r in RULES}
    fail_by_ip_user: dict[tuple, deque] = defaultdict(deque)
    fail_by_ip: dict[str, deque] = defaultdict(deque)
    deny_by_session: dict[str, deque] = defaultdict(deque)

    for e in events:
        t = _ms(e["@timestamp"])
        eid, ip = e["event"]["id"], e["source"]["ip"]
        action, outcome = e["event"]["action"], e["event"]["outcome"]
        user = e["user"]["name"]

        if action == "user_login" and outcome == "failure":
            q = fail_by_ip_user[(ip, user)]
            q.append((t, eid))
            while t - q[0][0] > 10 * 60_000:
                q.popleft()
            if len(q) >= 10:
                hits["R1_bruteforce_single_account"][ip].update(x[1] for x in q)

            q2 = fail_by_ip[ip]
            q2.append((t, eid, user))
            while t - q2[0][0] > 60 * 60_000:
                q2.popleft()
            if len({x[2] for x in q2}) >= 10:
                hits["R2_spray_or_stuffing_many_accounts"][ip].update(x[1] for x in q2)

        if action == "user_login" and outcome == "success":
            if ip in hits["R1_bruteforce_single_account"] or ip in hits["R2_spray_or_stuffing_many_accounts"]:
                hits["R4_success_after_failures"][f"{ip} -> {user}"].add(eid)

        sess = e["session"]["id"]
        status = e["http"]["response"]["status_code"]
        if sess and status in (403, 404) and e["url"]["path"].startswith(OBJECT_PREFIXES):
            q3 = deny_by_session[sess]
            q3.append((t, eid))
            while t - q3[0][0] > 10 * 60_000:
                q3.popleft()
            if len(q3) >= 20:
                hits["R3_idor_object_enumeration"][f"{sess} ({user})"].update(x[1] for x in q3)

    return {r: dict(v) for r, v in hits.items()}


def score(hits: dict, labels: dict[str, dict]) -> dict:
    """Event-level precision per rule + campaign-level recall."""
    flagged = set().union(*[ids for rule in hits.values() for ids in rule.values()]) if any(hits.values()) else set()
    campaigns = {lb["campaign_id"] for lb in labels.values() if lb["campaign_id"]}
    detected = {labels[i]["campaign_id"] for i in flagged if i in labels and labels[i]["campaign_id"]}
    fp = sorted(i for i in flagged if i in labels and not labels[i]["malicious"])
    return {
        "flagged_events": len(flagged),
        "false_positive_events": len(fp),
        "precision": round(1 - len(fp) / len(flagged), 4) if flagged else None,
        "campaigns_total": sorted(campaigns),
        "campaigns_detected": sorted(detected),
        "campaign_recall": round(len(detected) / len(campaigns), 4) if campaigns else None,
    }
