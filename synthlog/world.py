"""Static world model: users, devices, IPs, object ownership.

All network identifiers are reserved for documentation so the data can never
point at a real host or person:
  IPv4  RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
  IPv6  RFC 3849: 2001:db8::/32
  DNS   RFC 2606: example.com / example.net / example.org
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field

FIRST = [
    "aisha", "omar", "fatima", "bilal", "sara", "hamza", "zainab", "ali", "maria", "james",
    "li", "wei", "priya", "arjun", "elena", "lucas", "amara", "kwame", "yuki", "hiro",
    "noor", "hassan", "ayesha", "usman", "emma", "noah", "sofia", "mateo", "chen", "ananya",
    "david", "grace", "ibrahim", "mariam", "tariq", "leila", "daniel", "hana", "rafael", "nadia",
]
LAST = [
    "khan", "ahmed", "malik", "hussain", "raza", "smith", "garcia", "chen", "wang", "patel",
    "sharma", "ivanova", "silva", "okafor", "mensah", "tanaka", "sato", "qureshi", "butt", "iqbal",
    "johnson", "lopez", "kim", "nguyen", "rossi", "muller", "haddad", "farooq", "siddiqui", "mirza",
]

BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
]
MOBILE_UAS = [
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "ShopLabApp/4.12.0 (iOS 18.1; iPhone15,2)",
    "ShopLabApp/4.12.0 (Android 14; SM-S918B)",
]
TOOL_UAS = [
    "python-requests/2.32.3",
    "Mozilla/4.0 (compatible; Hydra)",
    "Go-http-client/1.1",
    "curl/8.7.1",
]

HOME_ISPS = ["Example Fiber", "Sample Broadband", "Demo Cable Co", "TestNet Mobile"]
HOSTING_ISPS = ["Example VPS Hosting", "Sample Cloud Compute", "Demo Bulletproof Hosting"]
PROXY_ISP = "Example Residential Proxy Net"

USER_COUNTRIES = [("PK", 5), ("AE", 2), ("GB", 2), ("US", 2), ("DE", 1), ("SG", 1)]
ATTACKER_COUNTRIES = ["US", "NL", "DE", "SG", "BR", "VN", "FR", "IN", "GB", "PK"]
TZ_BY_COUNTRY = {"PK": 5, "AE": 4, "GB": 0, "US": -5, "DE": 1, "SG": 8}


def _weighted(rng: random.Random, pairs):
    vals, weights = zip(*pairs)
    return rng.choices(vals, weights=weights, k=1)[0]


@dataclass
class User:
    uid: int
    email: str
    ip: str
    country: str
    isp: str
    ua: str
    tz: int
    mfa: bool
    sessions_per_day: float
    orders: list[int] = field(default_factory=list)


@dataclass
class World:
    users: list[User]
    order_owner: dict[int, int]          # order_id -> uid (existing orders only)
    product_ids: list[int]
    free_ips: list[str]                  # unused addresses for attackers / services
    max_order_id: int

    def take_ip(self) -> str:
        return self.free_ips.pop()

    def user_by_uid(self) -> dict[int, User]:
        return {u.uid: u for u in self.users}


def _ipv4_pool(rng: random.Random) -> list[str]:
    pool = [f"{net}.{h}" for net in ("192.0.2", "198.51.100", "203.0.113") for h in range(1, 255)]
    rng.shuffle(pool)
    return pool


def build_world(seed: int, n_users: int) -> World:
    if not 10 <= n_users <= 400:
        raise ValueError("users must be between 10 and 400 (limited by RFC 5737 address space)")
    rng = random.Random(f"{seed}:world")
    pool = _ipv4_pool(rng)

    users: list[User] = []
    seen: set[str] = set()
    for i in range(n_users):
        base = f"{rng.choice(FIRST)}.{rng.choice(LAST)}"
        name, n = base, 1
        while name in seen:
            n += 1
            name = f"{base}{n}"
        seen.add(name)
        country = _weighted(rng, USER_COUNTRIES)
        mobile = rng.random() < 0.35
        ip = f"2001:db8:{rng.randint(1, 0xffff):x}::{rng.randint(1, 0xffff):x}" if mobile and rng.random() < 0.4 else pool.pop()
        users.append(User(
            uid=10_000 + i * 7 + rng.randint(0, 6),       # non-contiguous, like real autoincrement gaps
            email=f"{name}@example.com",
            ip=ip,
            country=country,
            isp="TestNet Mobile" if mobile else rng.choice(HOME_ISPS[:3]),
            ua=rng.choice(MOBILE_UAS if mobile else BROWSER_UAS),
            tz=TZ_BY_COUNTRY[country],
            mfa=rng.random() < 0.7,
            sessions_per_day=rng.choice([0.3, 0.6, 1, 1, 1.5, 2, 3]),
        ))

    # Orders: global sequential IDs with deletion gaps (-> realistic 404s).
    order_owner: dict[int, int] = {}
    oid = 48_211
    for u in users:
        for _ in range(rng.choice([0, 1, 1, 2, 2, 3, 4, 5, 8])):
            oid += 1 + (rng.random() < 0.08)
            order_owner[oid] = u.uid
    # Shuffle ownership so a user's orders are interleaved with others'.
    ids = list(order_owner)
    owners = [order_owner[i] for i in ids]
    rng.shuffle(owners)
    order_owner = dict(zip(ids, owners))
    by_uid = {u.uid: u for u in users}
    for order_id, uid in order_owner.items():
        by_uid[uid].orders.append(order_id)

    return World(
        users=users,
        order_owner=order_owner,
        product_ids=[rng.randint(1000, 9999) for _ in range(120)],
        free_ips=pool,
        max_order_id=oid,
    )
