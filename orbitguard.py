#!/usr/bin/env python3
"""OrbitGuard — policy firewall for AI-agent payments on Stellar.

An autonomous agent proposes a payment; OrbitGuard evaluates it against a
human-set policy (per-transaction cap, daily cap, counterparty allowlist,
velocity limit, memo requirement) and returns APPROVE / REVIEW / DENY with
machine-readable reasons. Every decision is appended to a SHA-256 hash chain
and can be anchored on Stellar testnet via a ManageData entry, so a human
auditor can later prove what the agent was allowed to do, and when.

Hardening notes (fail closed, never crash on agent-supplied input):
- Amounts are accounted in integer stroops (1 XLM = 10^7 stroops), so float
  rounding can neither smuggle an over-cap payment through nor deny a
  legitimate one. Amounts that are not exactly representable in stroops
  (sub-stroop, >7 decimal places, non-finite, bool/str/None, beyond the
  int64 stroop range Stellar itself uses) are DENIED, not approximated.
- Destinations must be real Stellar account addresses (StrKey: version byte
  + CRC16-XModem checksum), not just strings starting with "G".
- The policy itself is validated at construction: NaN/inf/negative caps,
  a string allowlist (substring-matching trap), or a non-positive velocity
  limit raise ValueError immediately instead of silently approving.
- Clock rollback is denied and never resets the daily cap; oscillating the
  supplied timestamp cannot mint a fresh daily budget.
- Optional proposal_id gives idempotency: a retried/duplicated proposal is
  denied instead of double-approved.
- REVIEW is not a loophole: confirm_review() re-checks the daily cap and
  velocity at human-confirmation time before counting the spend.
- evaluate() is lock-guarded, so concurrent agent threads cannot race the
  daily cap.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import math
import threading
import time
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation

STROOPS_PER_XLM = 10_000_000
MAX_STROOPS = 2**63 - 1  # Stellar amounts are int64 stroops
MAX_MEMO_BYTES = 28  # Stellar text memo limit
MAX_PURPOSE_CHARS = 256
MAX_AGENT_ID_CHARS = 64
MAX_PROPOSAL_ID_CHARS = 128
REVIEW_TTL_SECONDS = 86_400


def _crc16_xmodem(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def is_valid_stellar_address(address: object) -> bool:
    """True only for a checksummed Stellar account StrKey (G..., 56 chars)."""
    if not isinstance(address, str) or len(address) != 56:
        return False
    try:
        raw = base64.b32decode(address)
    except Exception:
        return False
    if len(raw) != 35 or raw[0] != 0x30:  # 0x30 = account-id version byte
        return False
    checksum = int.from_bytes(raw[-2:], "little")
    return _crc16_xmodem(raw[:-2]) == checksum


def _amount_to_stroops(amount: object) -> tuple[int | None, str | None]:
    """Exact amount -> stroops, or (None, deny_reason). Never approximates."""
    if isinstance(amount, bool) or not isinstance(amount, (int, float, Decimal)):
        return None, "invalid_amount_type"
    if isinstance(amount, float) and not math.isfinite(amount):
        # NaN comparisons are all False: without this, NaN would APPROVE
        # and poison the daily total, disabling the cap thereafter.
        return None, "non_finite_amount"
    if isinstance(amount, Decimal) and not amount.is_finite():
        return None, "non_finite_amount"
    if isinstance(amount, int) and amount.bit_length() > 63:
        return None, "amount_out_of_range"
    if isinstance(amount, Decimal) and amount.adjusted() > 18:
        return None, "amount_out_of_range"
    try:
        # str(float) is the shortest round-trip decimal: 0.1 -> Decimal('0.1')
        dec = amount if isinstance(amount, Decimal) else Decimal(str(amount))
        stroops = dec * STROOPS_PER_XLM
    except (InvalidOperation, ValueError, OverflowError):
        return None, "invalid_amount"
    if stroops != stroops.to_integral_value():
        return None, "amount_precision"  # not representable in stroops
    value = int(stroops)
    if abs(value) > MAX_STROOPS:
        return None, "amount_out_of_range"
    return value, None


def _cap_to_stroops(name: str, value: object, *, allow_zero: bool = False) -> int:
    stroops, reason = _amount_to_stroops(value)
    if stroops is None or stroops < 0 or (stroops == 0 and not allow_zero):
        raise ValueError(f"policy {name} must be a finite positive amount, got {value!r} ({reason})")
    return stroops


@dataclass(frozen=True)
class Policy:
    """Human-set policy. Frozen and validated: a compromised or buggy agent
    process cannot quietly lower a cap or widen the allowlist at runtime,
    and a misconfigured policy fails loudly at startup, not open."""

    per_tx_cap_xlm: float = 50.0
    daily_cap_xlm: float = 200.0
    review_above_xlm: float = 20.0
    max_tx_per_hour: int = 10
    require_memo: bool = True
    allowlist: tuple = field(default_factory=tuple)  # empty = any counterparty

    def __post_init__(self) -> None:
        object.__setattr__(self, "_per_tx_stroops", _cap_to_stroops("per_tx_cap_xlm", self.per_tx_cap_xlm))
        object.__setattr__(self, "_daily_stroops", _cap_to_stroops("daily_cap_xlm", self.daily_cap_xlm))
        object.__setattr__(
            self, "_review_stroops",
            _cap_to_stroops("review_above_xlm", self.review_above_xlm, allow_zero=True),
        )
        if isinstance(self.max_tx_per_hour, bool) or not isinstance(self.max_tx_per_hour, int) \
                or self.max_tx_per_hour < 1:
            raise ValueError(f"policy max_tx_per_hour must be an int >= 1, got {self.max_tx_per_hour!r}")
        if not isinstance(self.require_memo, bool):
            raise ValueError(f"policy require_memo must be bool, got {self.require_memo!r}")
        if isinstance(self.allowlist, (str, bytes)) or not isinstance(
                self.allowlist, (list, tuple, set, frozenset)):
            # A string allowlist would turn membership into substring matching.
            raise ValueError("policy allowlist must be a list/tuple/set of Stellar addresses")
        cleaned = tuple(dict.fromkeys(self.allowlist))  # dedupe, keep order
        for entry in cleaned:
            if not is_valid_stellar_address(entry):
                raise ValueError(f"policy allowlist entry is not a valid Stellar address: {entry!r}")
        object.__setattr__(self, "allowlist", cleaned)


@dataclass
class Proposal:
    destination: str
    amount_xlm: float
    memo: str = ""
    agent_id: str = "agent-1"
    purpose: str = ""
    proposal_id: str = ""  # optional idempotency key; reuse is denied


def _safe_str(value: object, limit: int) -> str:
    if isinstance(value, str):
        text = value
    elif isinstance(value, int) and value.bit_length() > 4096:
        text = f"<int with {value.bit_length()} bits>"
    else:
        try:
            text = repr(value)
        except Exception:
            text = f"<{type(value).__name__}>"
    # Lone surrogates cannot be UTF-8 encoded for the hash chain; replace
    # them instead of crashing on agent-supplied garbage.
    text = text.encode("utf-8", "replace").decode("utf-8")
    return text[:limit]


class OrbitGuard:
    def __init__(self, policy: Policy, review_token: str | None = None):
        if not isinstance(policy, Policy):
            raise TypeError(f"OrbitGuard requires a Policy, got {type(policy).__name__}")
        if review_token is not None and (not isinstance(review_token, str) or len(review_token) < 16):
            raise ValueError("review_token must be a string of at least 16 characters")
        self.policy = policy
        # Production deployments MUST set review_token and keep it out of
        # the agent process: without it confirm_review() is unauthenticated
        # (demo mode only). The token is never written to the chain.
        self._review_token = review_token
        self.chain: list[dict] = []
        self._spent_today_stroops = 0
        self._spent_day: int | None = None  # UTC day index of the daily total
        self._tx_times: list[float] = []
        self._last_now: float | None = None
        self._seen_proposal_ids: set[str] = set()
        self._pending_reviews: dict[str, dict] = {}
        self._lock = threading.RLock()

    @property
    def spent_today_xlm(self) -> float:
        return self._spent_today_stroops / STROOPS_PER_XLM

    @staticmethod
    def _checked_now(now: float | None) -> float:
        value = time.time() if now is None else now
        if isinstance(value, bool) or not isinstance(value, (int, float)) \
                or not math.isfinite(value) or value < 0:
            raise ValueError(f"now must be a finite non-negative timestamp, got {value!r}")
        return float(value)

    def evaluate(self, p: Proposal, now: float | None = None) -> dict:
        """Evaluate a proposal. `now` is a trusted-host clock injection
        for tests/replay only — never let the agent supply it in
        production, or it can mint a fresh daily budget."""
        if not isinstance(p, Proposal):
            raise TypeError(f"evaluate requires a Proposal, got {type(p).__name__}")
        now = self._checked_now(now)
        with self._lock:
            return self._evaluate_locked(p, now)

    def _evaluate_locked(self, p: Proposal, now: float) -> dict:
        day = int(now // 86400)
        deny: list[str] = []
        review: list[str] = []

        # Tolerate small NTP-style clock adjustments, but a rollback that
        # crosses back over a UTC day (or jumps far back) is denied and
        # never resets the daily budget.
        clock_rollback = self._last_now is not None and (
            now < self._last_now - 300
            or (self._spent_day is not None and day < self._spent_day))
        if clock_rollback:
            deny.append("clock_rollback")
        else:
            self._last_now = max(now, self._last_now or now)
            if self._spent_day is None or day > self._spent_day:
                self._spent_day = day  # daily cap resets at UTC midnight
                self._spent_today_stroops = 0

        stroops, amount_reason = _amount_to_stroops(p.amount_xlm)
        if amount_reason:
            deny.append(amount_reason)
        elif stroops <= 0:
            deny.append("non_positive_amount")

        if not isinstance(p.destination, str) or not p.destination.strip():
            deny.append("missing_destination")
        elif not is_valid_stellar_address(p.destination):
            deny.append("invalid_destination")
        elif self.policy.allowlist and p.destination not in self.policy.allowlist:
            deny.append("destination_not_allowlisted")

        if not isinstance(p.memo, str) or any(0xD800 <= ord(c) <= 0xDFFF for c in p.memo):
            deny.append("invalid_memo")
        elif len(p.memo.encode("utf-8", "replace")) > MAX_MEMO_BYTES:
            deny.append("memo_too_long")
        elif self.policy.require_memo and not p.memo.strip():
            review.append("missing_memo")

        if not isinstance(p.agent_id, str) or not p.agent_id.strip() \
                or len(p.agent_id) > MAX_AGENT_ID_CHARS \
                or not isinstance(p.purpose, str) or len(p.purpose) > MAX_PURPOSE_CHARS:
            deny.append("invalid_metadata")

        proposal_id = p.proposal_id
        if not isinstance(proposal_id, str) or len(proposal_id) > MAX_PROPOSAL_ID_CHARS:
            deny.append("invalid_proposal_id")
            proposal_id = ""
        elif proposal_id:
            if proposal_id in self._seen_proposal_ids:
                deny.append("duplicate_proposal")
            else:
                self._seen_proposal_ids.add(proposal_id)

        self._tx_times = [t for t in self._tx_times if now - t < 3600]
        if stroops is not None and stroops > 0:
            if stroops > self.policy._per_tx_stroops:
                deny.append("over_per_tx_cap")
            if self._spent_today_stroops + stroops > self.policy._daily_stroops:
                deny.append("over_daily_cap")
            if len(self._tx_times) >= self.policy.max_tx_per_hour:
                deny.append("velocity_limit")
            if stroops > self.policy._review_stroops and not deny:
                review.append("above_review_threshold")

        decision = "DENY" if deny else ("REVIEW" if review else "APPROVE")
        reasons = deny + review or ["within_policy"]
        record = {
            "ts": int(now),
            "agent_id": _safe_str(p.agent_id, MAX_AGENT_ID_CHARS),
            "destination": _safe_str(p.destination, 56),
            # Numeric only when exactly representable; otherwise a bounded
            # string, so the record is always strict-JSON serializable
            # (no NaN/Infinity literals) for external auditors.
            "amount_xlm": (stroops / STROOPS_PER_XLM) if stroops is not None
                          else _safe_str(p.amount_xlm, 64),
            "amount_stroops": stroops,
            "memo": _safe_str(p.memo, MAX_MEMO_BYTES * 4),
            "purpose": _safe_str(p.purpose, MAX_PURPOSE_CHARS),
            "proposal_id": proposal_id,
            "decision": decision,
            "reasons": reasons,
        }
        record = self._append(record)
        if decision == "APPROVE":
            self._spent_today_stroops += stroops
            self._tx_times.append(now)
        elif decision == "REVIEW":
            self._pending_reviews[record["hash"]] = copy.deepcopy(record)
        return copy.deepcopy(record)

    def _review_authorized(self, token: str | None) -> bool:
        if self._review_token is None:
            return True  # demo mode; see __init__ warning
        return isinstance(token, str) and hmac.compare_digest(token, self._review_token)

    def confirm_review(self, decision_hash: str, now: float | None = None,
                       token: str | None = None) -> dict:
        """Human confirms a REVIEW. Caps and velocity are re-checked now,
        so a queue of REVIEWs cannot collectively exceed the daily cap.
        When review_token is configured, the caller must present it."""
        now = self._checked_now(now)
        with self._lock:
            if not self._review_authorized(token):
                return copy.deepcopy(self._append(self._review_record(
                    now, decision_hash, "DENY", ["review_not_authorized"],
                    self._pending_reviews.get(decision_hash))))
            pending = self._pending_reviews.get(decision_hash)
            if pending is None:
                return copy.deepcopy(self._append(self._review_record(
                    now, decision_hash, "DENY", ["unknown_or_settled_review"], None)))
            if now < pending["ts"] or now - pending["ts"] > REVIEW_TTL_SECONDS:
                del self._pending_reviews[decision_hash]
                return copy.deepcopy(self._append(self._review_record(
                    now, decision_hash, "DENY", ["review_expired"], pending)))
            if self._last_now is not None and now < self._last_now:
                return copy.deepcopy(self._append(self._review_record(
                    now, decision_hash, "DENY", ["clock_rollback"], pending)))
            self._last_now = now
            day = int(now // 86400)
            if self._spent_day is None or day > self._spent_day:
                self._spent_day, self._spent_today_stroops = day, 0
            self._tx_times = [t for t in self._tx_times if now - t < 3600]
            stroops = pending["amount_stroops"]
            deny = []
            if self._spent_today_stroops + stroops > self.policy._daily_stroops:
                deny.append("over_daily_cap")
            if len(self._tx_times) >= self.policy.max_tx_per_hour:
                deny.append("velocity_limit")
            if deny:
                return copy.deepcopy(self._append(self._review_record(now, decision_hash, "DENY", deny, pending)))
            del self._pending_reviews[decision_hash]
            self._spent_today_stroops += stroops
            self._tx_times.append(now)
            return copy.deepcopy(self._append(self._review_record(
                now, decision_hash, "APPROVE", ["human_review_confirmed"], pending)))

    def reject_review(self, decision_hash: str, now: float | None = None,
                      token: str | None = None) -> dict:
        now = self._checked_now(now)
        with self._lock:
            if not self._review_authorized(token):
                return copy.deepcopy(self._append(self._review_record(
                    now, decision_hash, "DENY", ["review_not_authorized"],
                    self._pending_reviews.get(decision_hash))))
            pending = self._pending_reviews.pop(decision_hash, None)
            reasons = ["human_review_rejected"] if pending else ["unknown_or_settled_review"]
            return copy.deepcopy(self._append(
                self._review_record(now, decision_hash, "DENY", reasons, pending)))

    @staticmethod
    def _review_record(now, decision_hash, decision, reasons, pending) -> dict:
        return {
            "ts": int(now),
            "agent_id": pending["agent_id"] if pending else "",
            "destination": pending["destination"] if pending else "",
            "amount_xlm": pending["amount_xlm"] if pending else 0,
            "amount_stroops": pending["amount_stroops"] if pending else None,
            "memo": pending["memo"] if pending else "",
            "purpose": pending["purpose"] if pending else "",
            "proposal_id": pending["proposal_id"] if pending else "",
            "confirms": _safe_str(decision_hash, 64),
            "decision": decision,
            "reasons": reasons,
        }

    def _append(self, record: dict) -> dict:
        prev = self.chain[-1]["hash"] if self.chain else "0" * 64
        record["prev_hash"] = prev
        record["hash"] = hashlib.sha256(
            (prev + json.dumps(record, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False, allow_nan=False)).encode("utf-8")
        ).hexdigest()
        self.chain.append(record)
        return record

    def chain_head(self) -> tuple[int, str]:
        """(length, head hash) — anchor both: a hash alone cannot detect
        truncation of the last records, length + head together can."""
        with self._lock:
            return len(self.chain), (self.chain[-1]["hash"] if self.chain else "0" * 64)

    def verify_chain(self, expected_head: str | None = None,
                     expected_length: int | None = None) -> bool:
        with self._lock:
            if expected_length is not None and len(self.chain) != expected_length:
                return False
            if expected_head is not None and self.chain_head()[1] != expected_head:
                return False
            prev = "0" * 64
            for record in self.chain:
                if not isinstance(record, dict) or record.get("prev_hash") != prev:
                    return False
                body = {k: v for k, v in record.items() if k != "hash"}
                try:
                    digest = hashlib.sha256(
                        (prev + json.dumps(body, sort_keys=True, separators=(",", ":"),
                                           ensure_ascii=False, allow_nan=False)).encode("utf-8")
                    ).hexdigest()
                except (TypeError, ValueError):
                    return False
                if digest != record.get("hash"):
                    return False
                prev = record["hash"]
            return True


def anchor_on_testnet(decision_hash: str, secret: str) -> str:
    """Anchor a decision hash on Stellar testnet; returns the tx hash."""
    if not isinstance(decision_hash, str) or len(decision_hash) != 64:
        raise ValueError("decision_hash must be a 64-char hex SHA-256 digest")
    try:
        raw = bytes.fromhex(decision_hash)
    except ValueError as exc:
        raise ValueError("decision_hash must be hex") from exc
    if not isinstance(secret, str) or not secret:
        raise ValueError("secret must be a non-empty testnet account secret")
    from stellar_sdk import Keypair, Network, Server, TransactionBuilder
    server = Server("https://horizon-testnet.stellar.org")
    kp = Keypair.from_secret(secret)
    account = server.load_account(kp.public_key)
    tx = (TransactionBuilder(account, Network.TESTNET_NETWORK_PASSPHRASE, base_fee=100)
          .append_manage_data_op(data_name="orbitguard", data_value=raw)
          .set_timeout(60).build())
    tx.sign(kp)
    return server.submit_transaction(tx)["hash"]


if __name__ == "__main__":
    # Public testnet addresses from the proof files (no secrets involved).
    counterparty = "GBPPQYPB3JUTMB7YRB7D3H4II56FKH2W4VTWFAGJ5I3FDAS72AZ4POSI"
    stranger = "GAJ4NHHA6UDMHRA3XEX3DM5BYCFJ3DOAI32PP3RSP3OCPU4RM33Z6NRF"
    guard = OrbitGuard(Policy(allowlist=[counterparty]))
    demos = [
        Proposal(counterparty, 5, "api-credits", purpose="buy inference credits",
                 proposal_id="demo-1"),
        Proposal(counterparty, 35, "bulk-data", purpose="dataset purchase"),
        Proposal(counterparty, 500, "yolo", purpose="over cap"),
        Proposal(stranger, 1, "hi", purpose="not allowlisted"),
        Proposal(counterparty, 2, "", purpose="no memo"),
        Proposal(counterparty, float("nan"), "glitch", purpose="non-finite amount"),
        Proposal(counterparty, 5, "api-credits", purpose="retry of demo-1",
                 proposal_id="demo-1"),
    ]
    for proposal in demos:
        r = guard.evaluate(proposal)
        amount = f"{r['amount_xlm']:g}" if isinstance(r["amount_xlm"], (int, float)) \
            else str(r["amount_xlm"])
        print(f"{r['decision']:7s} {amount:>6} XLM  {','.join(r['reasons'])}  #{r['hash'][:12]}")
    length, head = guard.chain_head()
    print("chain valid:", guard.verify_chain(expected_head=head, expected_length=length))
