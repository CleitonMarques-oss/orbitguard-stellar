#!/usr/bin/env python3
"""OrbitGuard — policy firewall for AI-agent payments on Stellar.

An autonomous agent proposes a payment; OrbitGuard evaluates it against a
human-set policy (per-transaction cap, daily cap, counterparty allowlist,
velocity limit, memo requirement) and returns APPROVE / REVIEW / DENY with
machine-readable reasons. Every decision is appended to a SHA-256 hash chain
and can be anchored on Stellar testnet via a ManageData entry, so a human
auditor can later prove what the agent was allowed to do, and when.
"""
from __future__ import annotations
import hashlib, json, math, time
from dataclasses import dataclass, field, asdict

@dataclass
class Policy:
    per_tx_cap_xlm: float = 50.0
    daily_cap_xlm: float = 200.0
    review_above_xlm: float = 20.0
    max_tx_per_hour: int = 10
    require_memo: bool = True
    allowlist: list = field(default_factory=list)  # empty = any counterparty

@dataclass
class Proposal:
    destination: str
    amount_xlm: float
    memo: str = ""
    agent_id: str = "agent-1"
    purpose: str = ""

class OrbitGuard:
    def __init__(self, policy: Policy):
        self.policy = policy
        self.chain: list[dict] = []
        self._spent_today = 0.0
        self._spent_day: int | None = None  # UTC day index of _spent_today
        self._tx_times: list[float] = []

    def evaluate(self, p: Proposal, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        day = int(now // 86400)
        if self._spent_day != day:  # daily cap resets at UTC midnight
            self._spent_day = day
            self._spent_today = 0.0
        reasons, decision = [], "APPROVE"
        if not math.isfinite(p.amount_xlm):
            reasons.append("non_finite_amount"); decision = "DENY"
        if not p.destination or not p.destination.strip():
            reasons.append("missing_destination"); decision = "DENY"
        if p.amount_xlm <= 0:
            decision = "DENY"; reasons.append("non_positive_amount")
        if p.amount_xlm > self.policy.per_tx_cap_xlm:
            decision = "DENY"; reasons.append("over_per_tx_cap")
        if self._spent_today + p.amount_xlm > self.policy.daily_cap_xlm:
            decision = "DENY"; reasons.append("over_daily_cap")
        self._tx_times = [t for t in self._tx_times if now - t < 3600]
        recent = self._tx_times
        if len(recent) >= self.policy.max_tx_per_hour:
            decision = "DENY"; reasons.append("velocity_limit")
        if self.policy.allowlist and p.destination not in self.policy.allowlist:
            decision = "DENY"; reasons.append("destination_not_allowlisted")
        if self.policy.require_memo and not p.memo.strip():
            if decision != "DENY": decision = "REVIEW"
            reasons.append("missing_memo")
        if decision == "APPROVE" and p.amount_xlm > self.policy.review_above_xlm:
            decision = "REVIEW"; reasons.append("above_review_threshold")
        if not reasons:
            reasons.append("within_policy")
        record = {"ts": int(now), "agent_id": p.agent_id, "destination": p.destination,
                  "amount_xlm": p.amount_xlm, "memo": p.memo, "purpose": p.purpose,
                  "decision": decision, "reasons": reasons}
        prev = self.chain[-1]["hash"] if self.chain else "0" * 64
        record["prev_hash"] = prev
        record["hash"] = hashlib.sha256(
            (prev + json.dumps(record, sort_keys=True)).encode()).hexdigest()
        self.chain.append(record)
        if decision == "APPROVE":
            self._spent_today += p.amount_xlm
            self._tx_times.append(now)
        return record

    def verify_chain(self) -> bool:
        prev = "0" * 64
        for r in self.chain:
            body = {k: v for k, v in r.items() if k != "hash"}
            if r["prev_hash"] != prev: return False
            if hashlib.sha256((prev + json.dumps(body, sort_keys=True)).encode()).hexdigest() != r["hash"]:
                return False
            prev = r["hash"]
        return True

def anchor_on_testnet(decision_hash: str, secret: str) -> str:
    """Anchor a decision hash on Stellar testnet; returns the tx hash."""
    from stellar_sdk import Keypair, Network, Server, TransactionBuilder
    server = Server("https://horizon-testnet.stellar.org")
    kp = Keypair.from_secret(secret)
    account = server.load_account(kp.public_key)
    tx = (TransactionBuilder(account, Network.TESTNET_NETWORK_PASSPHRASE, base_fee=100)
          .append_manage_data_op(data_name="orbitguard", data_value=bytes.fromhex(decision_hash)[:64])
          .set_timeout(60).build())
    tx.sign(kp)
    return server.submit_transaction(tx)["hash"]

if __name__ == "__main__":
    g = OrbitGuard(Policy(allowlist=["GDEMOCOUNTERPARTY"]))
    demos = [
        Proposal("GDEMOCOUNTERPARTY", 5, "api-credits", purpose="buy inference credits"),
        Proposal("GDEMOCOUNTERPARTY", 35, "bulk-data", purpose="dataset purchase"),
        Proposal("GDEMOCOUNTERPARTY", 500, "yolo", purpose="over cap"),
        Proposal("GSTRANGER", 1, "hi", purpose="not allowlisted"),
        Proposal("GDEMOCOUNTERPARTY", 2, "", purpose="no memo"),
    ]
    for d in demos:
        r = g.evaluate(d)
        print(f"{r['decision']:7s} {r['amount_xlm']:>6} XLM  {','.join(r['reasons'])}  #{r['hash'][:12]}")
    print("chain valid:", g.verify_chain())
