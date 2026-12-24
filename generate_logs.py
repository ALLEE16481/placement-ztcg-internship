#!/usr/bin/env python3
"""Deterministic synthetic SIEM log generator for security lab practice."""
import json
import random
import datetime
import argparse
from pathlib import Path

SEED = 42
random.seed(SEED)

USERS = ["alice", "bob", "carol", "dave", "eve", "frank"]
IPS = ["10.0.1.15", "10.0.1.22", "192.168.1.50"]
ATTACKER_IPS = ["203.0.113.9", "198.51.100.7"]
ENDPOINTS = ["/api/users/{id}", "/api/orders/{id}", "/api/profile/{id}"]


def ts(offset_seconds: int) -> str:
    base = datetime.datetime(2025, 1, 15, 9, 0, 0, tzinfo=datetime.timezone.utc)
    return (base + datetime.timedelta(seconds=offset_seconds)).isoformat()


def make_event(i: int, kind: str) -> dict:
    common = {
        "event_id": f"evt-{i:05d}",
        "timestamp": ts(i * 7),
        "source": "synthetic-lab",
    }
    if kind == "auth_fail":
        return {**common,
                "event_type": "auth_failure",
                "user": random.choice(USERS),
                "src_ip": random.choice(ATTACKER_IPS),
                "reason": random.choice(["bad_password", "unknown_user",
                                         "account_locked"]),
                "severity": "medium"}
    if kind == "idor_probe":
        victim = random.randint(1, 5)
        attacker = victim + random.randint(1, 50)
        return {**common,
                "event_type": "api_access_denied",
                "user": f"user_{attacker}",
                "src_ip": random.choice(ATTACKER_IPS),
                "endpoint": random.choice(ENDPOINTS).format(id=victim),
                "reason": "idor_attempt",
                "status_code": 403,
                "severity": "high"}
    if kind == "normal":
        return {**common,
                "event_type": "auth_success",
                "user": random.choice(USERS),
                "src_ip": random.choice(IPS),
                "endpoint": "/api/login",
                "status_code": 200,
                "severity": "info"}
    raise ValueError(kind)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=200)
    ap.add_argument("--out", type=Path, default=Path("logs/synthetic.jsonl"))
    args = ap.parse_args()

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w") as f:
        for i in range(args.count):
            r = random.random()
            kind = "normal" if r < 0.70 else "auth_fail" if r < 0.90 else "idor_probe"
            f.write(json.dumps(make_event(i, kind)) + "\n")
    print(f"Wrote {args.count} events to {args.out}")


if __name__ == "__main__":
    main()
