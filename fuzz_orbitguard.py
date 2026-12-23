#!/usr/bin/env python3
"""Seeded fuzz harness for OrbitGuard (stdlib only, deterministic).

Usage: python3 fuzz_orbitguard.py [module_dir] [iterations]

Throws agent-style garbage (type confusion, NaN/inf, sub-stroop amounts,
corrupted addresses, oversized memos, misconfigured policies, clock
rollbacks) at evaluate() and checks the safety invariants:
  1. evaluate() never crashes on proposal input;
  2. APPROVE only for a checksummed Stellar address, an exactly
     stroop-representable positive amount within both caps, an allowlisted
     counterparty (when an allowlist is set) and a valid memo;
  3. the hash chain verifies after every batch.
Exit code 0 only if crashes == 0 and unsafe_approvals == 0.
"""
import base64
import importlib.util
import math
import random
import sys
from decimal import Decimal
from pathlib import Path

DEST = "GBPPQYPB3JUTMB7YRB7D3H4II56FKH2W4VTWFAGJ5I3FDAS72AZ4POSI"
OTHER = "GAJ4NHHA6UDMHRA3XEX3DM5BYCFJ3DOAI32PP3RSP3OCPU4RM33Z6NRF"
HUMAN = "GC6YALDDA5RUC65QNLUDAKROVOHLFAFEDAQI74SAJPHW5ON3Q5VIQKEB"


def valid_address(address) -> bool:
    if not isinstance(address, str) or len(address) != 56:
        return False
    try:
        raw = base64.b32decode(address)
    except Exception:
        return False
    if len(raw) != 35 or raw[0] != 0x30:
        return False
    crc = 0
    for byte in raw[:-2]:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc == int.from_bytes(raw[-2:], "little")


def load_module(module_dir: str):
    spec = importlib.util.spec_from_file_location(
        "orbitguard_under_test", Path(module_dir) / "orbitguard.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve types via sys.modules
    spec.loader.exec_module(module)
    return module


def main() -> int:
    module_dir = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).parent)
    iterations = int(sys.argv[2]) if len(sys.argv) > 2 else 20_000
    og = load_module(module_dir)
    rng = random.Random(20261223)

    amounts = [0, -1, 0.0000001, 0.1, 1, 5, 19.99, 20, 25, 50, 51, 500,
               float("nan"), float("inf"), float("-inf"), 1e-9, 0.12345678,
               "5", None, True, [5], 10**400, Decimal("3.25"), Decimal("NaN")]
    destinations = [DEST, DEST, OTHER, HUMAN, "GDEST", "", "   ", None, 123,
                    DEST.lower(), DEST[:-1] + "A", " " + DEST]
    memos = ["api-credits", "m", "", "   ", None, 42, "x" * 28, "x" * 29, "é" * 15]

    def random_policy():
        kwargs = dict(
            per_tx_cap_xlm=rng.choice([10, 50, 500]),
            daily_cap_xlm=rng.choice([100, 200, 1000]),
            review_above_xlm=rng.choice([20, 1000]),
            max_tx_per_hour=rng.choice([2, 10, 1000]),
            allowlist=rng.choice([[], [DEST], [DEST, OTHER]]),
        )
        if rng.random() < 0.05:  # misconfigured policy: must fail loudly
            kwargs[rng.choice(["per_tx_cap_xlm", "daily_cap_xlm"])] = float("nan")
        return og.Policy(**kwargs)

    counts = {"APPROVE": 0, "REVIEW": 0, "DENY": 0}
    crashes = unsafe = policy_rejected = 0
    guard, policy = None, None
    now = 86400 * 20000
    for i in range(iterations):
        if guard is None or i % 500 == 0:
            try:
                policy = random_policy()
                guard = og.OrbitGuard(policy)
            except Exception:
                policy_rejected += 1
                policy = og.Policy(allowlist=[DEST])
                guard = og.OrbitGuard(policy)
        amount, destination, memo = rng.choice(amounts), rng.choice(destinations), rng.choice(memos)
        now += rng.choice([0, 1, 60, 3600])
        # 2% of calls present a rolled-back clock (single-shot, then time resumes)
        presented_now = now - 90_000 if rng.random() < 0.02 else now
        try:
            record = guard.evaluate(og.Proposal(destination, amount, memo), now=presented_now)
        except Exception:
            crashes += 1
            continue
        decision = record["decision"]
        counts[decision] = counts.get(decision, 0) + 1
        if decision == "APPROVE":
            stroops_ok = (
                isinstance(amount, (int, float, Decimal)) and not isinstance(amount, bool)
                and math.isfinite(float(amount)) and amount > 0
                and (Decimal(str(amount)) * 10_000_000) == int(Decimal(str(amount)) * 10_000_000)
                and amount <= policy.per_tx_cap_xlm and amount <= policy.daily_cap_xlm)
            if not (valid_address(destination) and stroops_ok
                    and (not policy.allowlist or destination in policy.allowlist)
                    and isinstance(memo, str) and memo.strip()
                    and len(memo.encode()) <= 28):
                unsafe += 1
    chain_ok = guard.verify_chain()
    print(f"iterations={iterations} decisions={counts} crashes={crashes} "
          f"unsafe_approvals={unsafe} policies_rejected={policy_rejected} chain_valid={chain_ok}")
    return 0 if crashes == 0 and unsafe == 0 and chain_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
