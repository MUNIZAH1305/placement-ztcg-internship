"""Event emitter + scenarios (baseline and attacks).

Determinism contract: output depends ONLY on (seed, start, hours, users,
scenarios). No wall clock, no os.urandom, no set/dict-hash iteration order.
Each scenario gets its own RNG stream derived from the seed, so adding a
scenario never changes the events of another one.
"""
from __future__ import annotations

import hashlib
import json
import math
import random
import uuid
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from . import SCHEMA_VERSION, __version__
from .world import (ATTACKER_COUNTRIES, BROWSER_UAS, HOSTING_ISPS, PROXY_ISP, TOOL_UAS,
                    User, World, build_world)

DEFAULT_START = "2027-01-04T00:00:00Z"
MIN = 60_000
HOUR = 60 * MIN

# Auth-service policy that the telemetry reflects (documented in README).
LOCKOUT_THRESHOLD = 10          # failed logins per account ...
LOCKOUT_WINDOW = 15 * MIN       # ... within this window
LOCKOUT_DURATION = 15 * MIN
IP_RATE_LIMIT = 20              # login attempts per IP per minute -> 429

ALL_SCENARIOS = ("baseline", "brute_force", "password_spray", "credential_stuffing", "idor_probe")

TECHNIQUES = {
    "baseline": None,
    "brute_force": "T1110.001 Brute Force: Password Guessing",
    "password_spray": "T1110.003 Brute Force: Password Spraying",
    "credential_stuffing": "T1110.004 Brute Force: Credential Stuffing",
    "idor_probe": "OWASP API1:2023 BOLA / CWE-639 (IDOR)",
    "account_takeover": "T1078 Valid Accounts (post-compromise)",
}


@dataclass
class Src:
    ip: str
    country: str
    isp: str


def parse_start(s: str) -> datetime:
    dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class Emitter:
    def __init__(self, start: datetime, window_ms: int):
        self.start = start
        self.window_ms = window_ms
        self.rows: list[tuple[int, str, dict, dict]] = []

    def ts(self, t: int) -> str:
        dt = self.start + timedelta(milliseconds=t)
        return f"{dt:%Y-%m-%dT%H:%M:%S}.{t % 1000:03d}Z"

    def emit(self, rng: random.Random, t: int, *, scenario: str, campaign: str | None,
             malicious: bool, service: str, action: str, category: str, etype: str,
             outcome: str, status: int, method: str, path: str, src: Src, ua: str,
             user: User | None = None, user_name: str | None = None,
             session: str | None = None, reason: str | None = None,
             auth_method: str | None = None, latency: int | None = None,
             resp_bytes: int | None = None, technique: str | None = None) -> None:
        if not 0 <= t < self.window_ms:
            return
        eid = str(uuid.UUID(int=rng.getrandbits(128), version=4))
        rec = {
            "@timestamp": self.ts(t),
            "event": {
                "id": eid,
                "kind": "event",
                "category": [category],
                "type": [etype],
                "action": action,
                "outcome": outcome,
                "dataset": f"{service}.access",
            },
            "service": {"name": service},
            "source": {"ip": src.ip, "geo": {"country_iso_code": src.country},
                       "as": {"organization": {"name": src.isp}}},
            "user": {"name": user.email if user else user_name,
                     "id": str(user.uid) if user else None},
            "user_agent": {"original": ua},
            "http": {"request": {"method": method, "id": f"req-{rng.getrandbits(48):012x}"},
                     "response": {"status_code": status,
                                  "body": {"bytes": resp_bytes if resp_bytes is not None
                                           else _bytes(rng, status)}}},
            "url": {"path": path},
            "trace": {"id": f"{rng.getrandbits(128):032x}"},
            "session": {"id": session},
            "auth": {"method": auth_method, "failure_reason": reason},
            "latency_ms": latency if latency is not None else _latency(rng, status),
            "labels": {"env": "lab", "schema_version": SCHEMA_VERSION},
        }
        label = {"event_id": eid, "scenario": scenario, "campaign_id": campaign,
                 "malicious": malicious, "technique": technique or TECHNIQUES.get(scenario)}
        self.rows.append((t, eid, rec, label))


def _latency(rng: random.Random, status: int) -> int:
    median = 35 if status in (401, 403, 404, 423, 429) else 110
    return max(2, int(rng.lognormvariate(math.log(median), 0.55)))


def _bytes(rng: random.Random, status: int) -> int:
    if status == 204:
        return 0
    if status >= 400:
        return rng.randint(60, 180)
    return max(120, int(rng.lognormvariate(math.log(1400), 0.8)))


def _sid(rng: random.Random) -> str:
    return f"sess-{rng.getrandbits(80):020x}"


def _attacker_src(world: World, rng: random.Random, isp: str | None = None) -> Src:
    return Src(world.take_ip(), rng.choice(ATTACKER_COUNTRIES), isp or rng.choice(HOSTING_ISPS))


def _user_src(u: User) -> Src:
    return Src(u.ip, u.country, u.isp)


# ============================================================== shared flows
def login(em: Emitter, rng: random.Random, t: int, *, src: Src, ua: str, scenario: str,
          campaign: str | None, malicious: bool, user: User | None = None,
          user_name: str | None = None, success: bool, reason: str | None = None,
          status: int | None = None, session: str | None = None, technique: str | None = None) -> None:
    em.emit(rng, t, scenario=scenario, campaign=campaign, malicious=malicious,
            service="auth-svc", action="user_login", category="authentication", etype="start",
            outcome="success" if success else "failure",
            status=status or (200 if success else 401), method="POST", path="/v1/auth/login",
            src=src, ua=ua, user=user, user_name=user_name, session=session if success else None,
            reason=None if success else (reason or "invalid_password"), auth_method="password",
            technique=technique)


def mfa(em, rng, t, *, src, ua, user, session, scenario, campaign, malicious, success, technique=None):
    em.emit(rng, t, scenario=scenario, campaign=campaign, malicious=malicious,
            service="auth-svc", action="mfa_verify", category="authentication", etype="info",
            outcome="success" if success else "failure", status=200 if success else 401,
            method="POST", path="/v1/auth/mfa/verify", src=src, ua=ua, user=user,
            session=session, reason=None if success else "invalid_otp", auth_method="totp",
            technique=technique)


def api(em, rng, t, *, src, ua, user, session, scenario, campaign, malicious, method, path,
        status, action, technique=None):
    em.emit(rng, t, scenario=scenario, campaign=campaign, malicious=malicious,
            service="orders-api", action=action, category="web", etype="access",
            outcome="success" if status < 400 else "failure", status=status, method=method,
            path=path, src=src, ua=ua, user=user, session=session, auth_method="bearer",
            technique=technique)


# ============================================================== baseline
DIURNAL = [1, 1, 1, 1, 1, 2, 4, 7, 10, 12, 12, 11, 9, 10, 11, 11, 10, 8, 7, 8, 9, 8, 5, 2]


def _session_starts(rng: random.Random, u: User, window_ms: int) -> list[int]:
    days = max(1, math.ceil(window_ms / (24 * HOUR)))
    starts = []
    for d in range(-1, days + 1):
        n = int(u.sessions_per_day) + (rng.random() < u.sessions_per_day % 1)
        for _ in range(n):
            local_hour = rng.choices(range(24), weights=DIURNAL, k=1)[0]
            utc_hour = local_hour - u.tz
            t = (d * 24 + utc_hour) * HOUR + rng.randint(0, HOUR - 1)
            if 0 <= t < window_ms:
                starts.append(t)
    return sorted(starts)


def scenario_baseline(em: Emitter, world: World, seed: int) -> None:
    rng = random.Random(f"{seed}:baseline")
    S = dict(scenario="baseline", campaign=None, malicious=False)
    for u in world.users:
        for t in _session_starts(rng, u, em.window_ms):
            src, ua, sess = _user_src(u), u.ua, _sid(rng)
            r = rng.random()
            if r < 0.004:                                    # forgot password: fails, then resets
                for _ in range(rng.randint(3, 6)):
                    login(em, rng, t, src=src, ua=ua, user=u, success=False, **S)
                    t += rng.randint(4_000, 25_000)
                em.emit(rng, t, service="auth-svc", action="password_reset_request",
                        category="iam", etype="change", outcome="success", status=202,
                        method="POST", path="/v1/auth/password/reset", src=src, ua=ua,
                        user=u, **S)
                t += rng.randint(2 * MIN, 8 * MIN)
            elif r < 0.07:                                   # typo, then success
                for _ in range(1 + (rng.random() < 0.15)):
                    login(em, rng, t, src=src, ua=ua, user=u, success=False, **S)
                    t += rng.randint(3_000, 20_000)
            login(em, rng, t, src=src, ua=ua, user=u, success=True, session=sess, **S)
            if u.mfa:
                t += rng.randint(6_000, 40_000)
                if rng.random() < 0.02:
                    mfa(em, rng, t, src=src, ua=ua, user=u, session=sess, success=False, **S)
                    t += rng.randint(5_000, 20_000)
                mfa(em, rng, t, src=src, ua=ua, user=u, session=sess, success=True, **S)
            _browse(em, rng, t, world, u, src, ua, sess, S, n=rng.randint(3, 18))


def _browse(em, rng, t, world, u, src, ua, sess, S, n, technique=None):
    session_start = t
    refreshed = False
    for _ in range(n):
        t += int(rng.lognormvariate(math.log(15_000), 0.9))
        if not refreshed and t - session_start > 15 * MIN:
            em.emit(rng, t, service="auth-svc", action="token_refresh", category="authentication",
                    etype="info", outcome="success", status=200, method="POST",
                    path="/v1/auth/token/refresh", src=src, ua=ua, user=u, session=sess,
                    auth_method="refresh_token", technique=technique, **S)
            refreshed = True
            continue
        r = rng.random()
        own = rng.choice(u.orders) if u.orders else None
        if r < 0.22:
            api(em, rng, t, method="GET", path=f"/api/v1/users/{u.uid}/profile", status=200,
                action="profile_read", src=src, ua=ua, user=u, session=sess, technique=technique, **S)
        elif r < 0.45:
            api(em, rng, t, method="GET", path=f"/api/v1/orders?page={rng.randint(1, 3)}",
                status=200, action="order_list", src=src, ua=ua, user=u, session=sess,
                technique=technique, **S)
        elif r < 0.62 and own:
            api(em, rng, t, method="GET", path=f"/api/v1/orders/{own}",
                status=rng.choice([200] * 9 + [304]), action="order_read", src=src, ua=ua,
                user=u, session=sess, technique=technique, **S)
        elif r < 0.70 and own:
            api(em, rng, t, method="GET", path=f"/api/v1/invoices/{own}", status=200,
                action="invoice_read", src=src, ua=ua, user=u, session=sess, technique=technique, **S)
        elif r < 0.88:
            api(em, rng, t, method="GET", path=f"/api/v1/products/{rng.choice(world.product_ids)}",
                status=200, action="product_read", src=src, ua=ua, user=u, session=sess,
                technique=technique, **S)
        elif r < 0.93:
            api(em, rng, t, method="POST", path="/api/v1/orders", status=rng.choice([201] * 19 + [422]),
                action="order_create", src=src, ua=ua, user=u, session=sess, technique=technique, **S)
        elif r < 0.96:
            api(em, rng, t, method="PATCH", path=f"/api/v1/users/{u.uid}/profile", status=200,
                action="profile_update", src=src, ua=ua, user=u, session=sess, technique=technique, **S)
        elif r < 0.975:                                      # stale bookmark / deleted order
            api(em, rng, t, method="GET", path=f"/api/v1/orders/{rng.randint(48_000, world.max_order_id)}",
                status=404, action="order_read", src=src, ua=ua, user=u, session=sess,
                technique=technique, **S)
        elif r < 0.985:                                      # shared link to someone else's order
            other = rng.choice(list(world.order_owner))
            status = 200 if world.order_owner[other] == u.uid else 403
            api(em, rng, t, method="GET", path=f"/api/v1/orders/{other}", status=status,
                action="order_read", src=src, ua=ua, user=u, session=sess, technique=technique, **S)
        else:                                                # transient backend errors
            api(em, rng, t, method="GET", path="/api/v1/orders?page=1", status=rng.choice([500, 502, 503]),
                action="order_list", src=src, ua=ua, user=u, session=sess, technique=technique, **S)
    if rng.random() < 0.4:
        t += rng.randint(5_000, 60_000)
        em.emit(rng, t, service="auth-svc", action="user_logout", category="authentication",
                etype="end", outcome="success", status=204, method="POST", path="/v1/auth/logout",
                src=src, ua=ua, user=u, session=sess, technique=technique, **S)


def scenario_uptime_monitor(em: Emitter, world: World, seed: int) -> None:
    """Benign high-volume, fixed-interval traffic (part of baseline)."""
    rng = random.Random(f"{seed}:monitor")
    src = Src(world.take_ip(), "US", "Example Monitoring SaaS")
    S = dict(scenario="baseline", campaign=None, malicious=False)
    for t in range(rng.randint(0, MIN), em.window_ms, MIN):
        for svc, path in (("auth-svc", "/healthz"), ("orders-api", "/healthz")):
            status = 200 if rng.random() > 0.002 else 503
            em.emit(rng, t + rng.randint(0, 900), service=svc, action="health_check", category="web",
                    etype="access", outcome="success" if status == 200 else "failure", status=status,
                    method="GET", path=path, src=src, ua="ExampleUptimeBot/2.1 (+https://monitor.example.net)",
                    resp_bytes=15, **S)


# ============================================================== attacks
def _campaign_start(rng: random.Random, window_ms: int, lo=0.15, hi=0.75) -> int:
    return int(window_ms * rng.uniform(lo, hi))


def scenario_brute_force(em: Emitter, world: World, seed: int) -> None:
    """Two single-IP password-guessing campaigns against one account each.
    #1 gives up after lockouts; #2 succeeds and performs account takeover."""
    for idx, succeed in ((1, False), (2, True)):
        rng = random.Random(f"{seed}:brute_force:{idx}")
        camp = f"cmp-bf-{idx:02d}"
        S = dict(scenario="brute_force", campaign=camp, malicious=True)
        pool = [u for u in world.users if not u.mfa] if succeed else world.users
        victim = rng.choice(pool)
        src, ua = _attacker_src(world, rng), rng.choice(TOOL_UAS)
        t = _campaign_start(rng, em.window_ms)
        fails: deque[int] = deque()
        locked_until, locked_hits = -1, 0
        attempts = rng.randint(60, 140)
        for i in range(attempts):
            t += rng.randint(400, 2_500)
            last = succeed and i == attempts - 1
            if last and t < locked_until:
                t = locked_until + rng.randint(1_000, 9_000)
            if t < locked_until:
                login(em, rng, t, src=src, ua=ua, user=victim, success=False, reason="account_locked",
                      status=423, **S)
                locked_hits += 1
                if locked_hits >= 3:                       # attacker learns to wait out the lock
                    t = locked_until + rng.randint(2_000, 60_000)
                    locked_hits = 0
                continue
            if last:
                sess = _sid(rng)
                login(em, rng, t, src=src, ua=ua, user=victim, success=True, session=sess, **S)
                _account_takeover(em, rng, t, victim, src, ua, sess, camp)
                break
            login(em, rng, t, src=src, ua=ua, user=victim, success=False, **S)
            fails.append(t)
            while fails and t - fails[0] > LOCKOUT_WINDOW:
                fails.popleft()
            if len(fails) >= LOCKOUT_THRESHOLD:
                locked_until, fails = t + LOCKOUT_DURATION, deque()


def _account_takeover(em, rng, t, victim, src, ua, sess, camp):
    S = dict(scenario="brute_force", campaign=camp, malicious=True,
             technique=TECHNIQUES["account_takeover"])
    steps = [("GET", f"/api/v1/users/{victim.uid}/profile", 200, "profile_read"),
             ("GET", "/api/v1/orders?page=1", 200, "order_list"),
             ("GET", "/api/v1/orders?page=2", 200, "order_list")]
    steps += [("GET", f"/api/v1/invoices/{o}", 200, "invoice_read") for o in victim.orders]
    steps += [("PATCH", f"/api/v1/users/{victim.uid}/profile", 200, "profile_update"),   # email change
              ("POST", "/api/v1/orders", 201, "order_create")]
    for method, path, status, action in steps:
        t += rng.randint(300, 4_000)
        api(em, rng, t, method=method, path=path, status=status, action=action, src=src, ua=ua,
            user=victim, session=sess, **S)


def _fake_identity(rng: random.Random, domains=("example.net", "example.org", "example.com")) -> str:
    from .world import FIRST, LAST
    style = rng.random()
    f, l = rng.choice(FIRST), rng.choice(LAST)
    local = (f"{f}.{l}{rng.randint(1, 99)}" if style < 0.4 else
             f"{f[0]}{l}{rng.randint(70, 99)}" if style < 0.7 else
             rng.choice(["admin", "test", "support", "info", "root", "sales", "hr", "it.helpdesk"]))
    return f"{local}@{rng.choice(domains)}"


def scenario_password_spray(em: Emitter, world: World, seed: int) -> None:
    """Low-and-slow: 1 password x many accounts, 2 rounds, 3 rotating IPs."""
    rng = random.Random(f"{seed}:password_spray")
    camp = "cmp-ps-01"
    S = dict(scenario="password_spray", campaign=camp, malicious=True)
    srcs = [_attacker_src(world, rng) for _ in range(3)]
    ua = rng.choice(BROWSER_UAS)
    real = rng.sample(world.users, k=min(60, len(world.users)))
    fake = [_fake_identity(rng, ("example.com",)) for _ in range(30)]
    targets = [(u, None) for u in real] + [(None, n) for n in fake]
    weak = real[rng.randrange(len(real))]              # exactly one account has the sprayed password
    t0 = _campaign_start(rng, em.window_ms, 0.05, 0.45)
    for rnd in range(2):
        rng.shuffle(targets)
        t = t0 + rnd * 3 * HOUR
        for i, (u, name) in enumerate(targets):
            t += rng.randint(15_000, 75_000)
            src = srcs[i % len(srcs)]
            if u is not None and u is weak and rnd == 0:
                sess = _sid(rng)
                login(em, rng, t, src=src, ua=ua, user=u, success=True, session=sess, **S)
                if u.mfa:
                    mfa(em, rng, t + rng.randint(3_000, 9_000), src=src, ua=ua, user=u, session=sess,
                        success=False, **S)
                continue
            login(em, rng, t, src=src, ua=ua, user=u, user_name=name, success=False,
                  reason="invalid_password" if u else "user_not_found", **S)


def scenario_credential_stuffing(em: Emitter, world: World, seed: int) -> None:
    """Burst of leaked email:password combos through a residential proxy botnet."""
    rng = random.Random(f"{seed}:credential_stuffing")
    camp = "cmp-cs-01"
    S = dict(scenario="credential_stuffing", campaign=camp, malicious=True)
    srcs = [_attacker_src(world, rng, isp=PROXY_ISP) for _ in range(rng.randint(40, 70))]
    src_ua = {s.ip: rng.choice(BROWSER_UAS) for s in srcs}
    combos: list[tuple[User | None, str | None]] = []
    for _ in range(rng.randint(350, 500)):
        if rng.random() < 0.08:
            combos.append((rng.choice(world.users), None))
        else:
            combos.append((None, _fake_identity(rng)))
    recent: dict[str, deque] = {s.ip: deque() for s in srcs}
    t = _campaign_start(rng, em.window_ms, 0.3, 0.8)
    for u, name in combos:
        t += rng.randint(60, 900)
        src = rng.choice(srcs)
        q = recent[src.ip]
        while q and t - q[0] > MIN:
            q.popleft()
        q.append(t)
        ua = src_ua[src.ip]
        if len(q) > IP_RATE_LIMIT:
            login(em, rng, t, src=src, ua=ua, user=u, user_name=name, success=False,
                  reason="rate_limited", status=429, **S)
            continue
        if u is not None and rng.random() < 0.15:          # password reuse hit
            sess = _sid(rng)
            login(em, rng, t, src=src, ua=ua, user=u, success=True, session=sess, **S)
            if u.mfa:
                mfa(em, rng, t + rng.randint(2_000, 6_000), src=src, ua=ua, user=u, session=sess,
                    success=False, **S)
            else:
                for path, action in ((f"/api/v1/users/{u.uid}/profile", "profile_read"),
                                     ("/api/v1/orders?page=1", "order_list")):
                    api(em, rng, t + rng.randint(500, 3_000), method="GET", path=path, status=200,
                        action=action, src=src, ua=ua, user=u, session=sess,
                        technique=TECHNIQUES["account_takeover"], **S)
            continue
        login(em, rng, t, src=src, ua=ua, user=u, user_name=name, success=False,
              reason="invalid_password" if u else "user_not_found", **S)


def scenario_idor_probe(em: Emitter, world: World, seed: int) -> None:
    """A legitimately registered user enumerates object IDs (BOLA/IDOR).
    Orders endpoint enforces ownership (403); legacy invoices endpoint does
    NOT (200 = real data exposure); users endpoint enforces (403)."""
    rng = random.Random(f"{seed}:idor_probe")
    camp = "cmp-idor-01"
    S = dict(scenario="idor_probe", campaign=camp, malicious=True)
    attacker = User(uid=world.users[-1].uid + 97, email="qa.freelance77@example.net",
                    ip=world.take_ip(), country=rng.choice(ATTACKER_COUNTRIES),
                    isp="Sample Broadband", ua=BROWSER_UAS[3], tz=0, mfa=False, sessions_per_day=0)
    own = max(world.order_owner) + 1            # their own freshly created order
    src = _user_src(attacker)
    sess = _sid(rng)
    t = _campaign_start(rng, em.window_ms, 0.2, 0.6)

    # Phase 0: looks like a normal new customer.
    login(em, rng, t, src=src, ua=attacker.ua, user=attacker, success=True, session=sess, **S)
    for method, path, status, action in (("GET", f"/api/v1/users/{attacker.uid}/profile", 200, "profile_read"),
                                         ("POST", "/api/v1/orders", 201, "order_create"),
                                         ("GET", f"/api/v1/orders/{own}", 200, "order_read"),
                                         ("GET", f"/api/v1/invoices/{own}", 200, "invoice_read")):
        t += rng.randint(5_000, 40_000)
        api(em, rng, t, method=method, path=path, status=status, action=action, src=src,
            ua=attacker.ua, user=attacker, session=sess, **S)

    # Phase 1: token copied into a script; walk order IDs downward.
    script_ua = "python-requests/2.32.3"
    t += rng.randint(2 * MIN, 6 * MIN)
    existing = []
    for oid in range(own - 1, own - rng.randint(90, 160), -1):
        t += rng.randint(250, 1_400)
        status = 403 if oid in world.order_owner else 404
        if status == 403:
            existing.append(oid)
        api(em, rng, t, method="GET", path=f"/api/v1/orders/{oid}", status=status, action="order_read",
            src=src, ua=script_ua, user=attacker, session=sess, **S)

    # Phase 2: pivot to legacy invoices endpoint -> broken authorization.
    t += rng.randint(MIN, 4 * MIN)
    for oid in existing:
        t += rng.randint(300, 1_600)
        api(em, rng, t, method="GET", path=f"/api/v1/invoices/{oid}", status=200, action="invoice_read",
            src=src, ua=script_ua, user=attacker, session=sess, **S)

    # Phase 3: try user profiles by ID.
    t += rng.randint(MIN, 3 * MIN)
    known = {u.uid for u in world.users}
    first = attacker.uid - 97 - rng.randint(150, 300)
    for uid in range(first, first + rng.randint(40, 80)):
        t += rng.randint(300, 1_500)
        api(em, rng, t, method="GET", path=f"/api/v1/users/{uid}/profile",
            status=403 if uid in known else 404, action="profile_read", src=src, ua=script_ua,
            user=attacker, session=sess, **S)


SCENARIO_FUNCS = {
    "baseline": (scenario_baseline, scenario_uptime_monitor),
    "brute_force": (scenario_brute_force,),
    "password_spray": (scenario_password_spray,),
    "credential_stuffing": (scenario_credential_stuffing,),
    "idor_probe": (scenario_idor_probe,),
}


# ============================================================== driver
@dataclass
class Result:
    events: list[dict]
    labels: list[dict]
    manifest: dict


def dumps(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def generate(seed: int = 1337, start: str = DEFAULT_START, hours: int = 24, users: int = 200,
             scenarios: tuple[str, ...] = ALL_SCENARIOS) -> Result:
    if hours < 1 or hours > 24 * 14:
        raise ValueError("hours must be between 1 and 336")
    unknown = set(scenarios) - set(ALL_SCENARIOS)
    if unknown:
        raise ValueError(f"unknown scenario(s): {sorted(unknown)}")
    start_dt = parse_start(start)
    world = build_world(seed, users)
    em = Emitter(start_dt, hours * HOUR)
    for name in ALL_SCENARIOS:                # fixed order, independent of CLI order
        if name in scenarios:
            for fn in SCENARIO_FUNCS[name]:
                fn(em, world, seed)
    em.rows.sort(key=lambda r: (r[0], r[1]))
    events = [r[2] for r in em.rows]
    labels = [r[3] for r in em.rows]
    digest = hashlib.sha256()
    for e in events:
        digest.update(dumps(e).encode() + b"\n")
    by_scn = Counter(lb["scenario"] for lb in labels)
    manifest = {
        "generator": "synthlog",
        "generator_version": __version__,
        "schema_version": SCHEMA_VERSION,
        "seed": seed,
        "start": em.ts(0),
        "hours": hours,
        "users": users,
        "scenarios": [s for s in ALL_SCENARIOS if s in scenarios],
        "event_count": len(events),
        "malicious_event_count": sum(lb["malicious"] for lb in labels),
        "events_by_scenario": dict(sorted(by_scn.items())),
        "campaigns": sorted({lb["campaign_id"] for lb in labels if lb["campaign_id"]}),
        "events_sha256": digest.hexdigest(),
    }
    return Result(events, labels, manifest)
