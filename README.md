# OrbitGuard — a policy firewall for AI-agent payments on Stellar

AI agents are starting to pay for APIs, data and compute on their own
(x402-style agent payments). Nobody sane hands an agent an unbounded wallet.

OrbitGuard sits between the agent and its Stellar account: the agent
*proposes* a payment, OrbitGuard evaluates it against a human-set policy and
returns **APPROVE / REVIEW / DENY** with machine-readable reasons. Every
decision is appended to a SHA-256 hash chain, and the decision hash can be
anchored on Stellar testnet (proof below; mainnet not deployed) with a `ManageData` entry — so an
auditor can later prove exactly what the agent was allowed to do, and when,
without trusting the agent's own logs.

Two enforcement layers, deliberately not conflated:

1. **Policy engine (cooperative, rich rules).** Per-transaction and daily
   caps, review threshold, counterparty allowlist, velocity limit and memo
   requirement, evaluated before anything is signed.
2. **Network-enforced multisig (non-bypassable, coarse rule).** Native
   Stellar thresholds make human co-approval a network rule: an agent that
   skips OrbitGuard entirely still cannot pay alone, and cannot rewrite the
   signer set to remove the guard. Proven on testnet (proofs below).

## Judge quickstart (60 seconds, no secrets, no network)

```bash
python3 orbitguard.py              # demo: 7 proposals, mixed decisions, chain check
python3 -m pytest -q               # 25 tests (pip install pytest)
python3 fuzz_orbitguard.py         # 20,000 seeded adversarial inputs, invariant check
```

The core engine is **stdlib-only**; `stellar-sdk` is needed only for the
optional testnet anchoring / multisig proof scripts
(`pip install -r requirements.txt`).

Expected demo output (hashes vary, decisions and reasons are exact):

```
APPROVE      5 XLM  within_policy
REVIEW      35 XLM  above_review_threshold
DENY       500 XLM  over_per_tx_cap,over_daily_cap
DENY         1 XLM  destination_not_allowlisted
REVIEW       2 XLM  missing_memo
DENY       nan XLM  non_finite_amount
DENY         5 XLM  duplicate_proposal
chain valid: True
```

## How it works

```
agent ──Proposal(destination, amount, memo, proposal_id)──▶ OrbitGuard
                                                              │ policy checks
                            ┌─────────────────────────────────┤ (stroop-exact)
                            ▼                                 ▼
                     APPROVE / REVIEW / DENY          hash-chained record
                            │                                 │
              REVIEW ──▶ human confirm_review()      anchor head+length
                         (caps re-checked)           via ManageData
                                                              │
                     payment signed agent+human ◀── multisig threshold 3
                     (agent alone = op_bad_auth)      (network-enforced)
```

Policy checks (all fail closed; agent-supplied garbage is DENIED with a
reason, never an exception and never an approval):

- Per-transaction cap and daily cap (UTC-midnight reset), accounted in
  **integer stroops** — float rounding can neither smuggle an over-cap
  payment through nor deny a legitimate 0.1 + 0.1 + 0.1 = 0.3 XLM sequence.
  Amounts not exactly representable in stroops (sub-stroop, >7 decimals,
  NaN/inf, bool/str/None, beyond int64 stroops) are denied, not approximated.
- Human-review threshold; `confirm_review()` **re-checks daily cap and
  velocity at confirmation time**, so a queue of REVIEWs cannot collectively
  exceed the cap. Reviews expire after 24h; double-confirm is denied.
  Production deployments must construct `OrbitGuard(policy, review_token=...)`
  and keep that token out of the agent process — without it, review
  confirmation is unauthenticated demo mode. Likewise `evaluate(now=...)`
  is a trusted-host clock injection for tests/replay, never agent input.
- Counterparty allowlist; destinations must be **checksummed Stellar
  addresses** (StrKey version byte + CRC16), not just strings starting "G".
- Velocity limit (approved payments per rolling hour).
- Memo requirement, bounded to Stellar's 28-byte text-memo limit.
- **Idempotency:** an optional `proposal_id` makes agent retries/replays a
  DENY instead of a double approval.
- **Clock-rollback defense:** rolling the supplied timestamp back across a
  UTC day is denied and never mints a fresh daily budget.
- **Misconfiguration fails loudly:** NaN/inf/negative caps, a string
  allowlist (substring-matching trap), or a non-positive velocity limit
  raise `ValueError` at policy construction; the policy object is frozen.
- Thread-safe `evaluate()` — concurrent agents cannot race the daily cap.
- Records are strict JSON (no NaN/Infinity literals), so external auditors
  in any language can recompute the chain. `chain_head()` returns
  `(length, head_hash)`; anchor both, because a bare hash cannot detect
  truncation of the last records.

Adversarial evidence, reproducible with the command above: the seeded fuzz
harness throws 20,000 type-confused / non-finite / corrupted-address /
oversized-memo / clock-rollback inputs at the engine and asserts no crashes
and no unsafe approvals. Current result: **0 crashes, 0 unsafe approvals under the harness invariants (a tested-set result, not a guarantee)**
(531 APPROVE / 471 REVIEW / 18,998 DENY, chain valid). The same harness
against the pre-hardening build found 9,327 crashes and 1,217 unsafe
approvals — that diff is the hardening, kept honest in the open.

## Anchor a decision on Stellar testnet

```python
from orbitguard import OrbitGuard, Policy, Proposal, anchor_on_testnet

g = OrbitGuard(Policy())
r = g.evaluate(Proposal("G...", 5, "api-credits", purpose="buy inference credits"))
tx_hash = anchor_on_testnet(r["hash"], secret="<testnet account secret>")
print(tx_hash)  # verify on https://stellar.expert/explorer/testnet
```

Testnet proof-of-life from the hackathon build is recorded in
`TESTNET_PROOF.md` (public account + transaction hash; the secret is never
committed).

## Who it's for

Teams letting agents spend stablecoins/XLM on Stellar — API marketplaces,
data buyers, autonomous storefronts — who need budget guardrails and an
auditable trail before finance signs off. The integration is one function
call in front of signing; the policy is a frozen, human-owned object; the
audit trail is verifiable without trusting the agent.

## On-chain enforcement (beyond anchoring)

`onchain_guard.py` applies a guard rule enforced by the Stellar network
itself, using native multisig thresholds: agent key weight 1, human
co-signer weight 2, medium/high threshold 3. A payment signed by the agent
alone is rejected by the network (`op_bad_auth`); agent + human together
can pay — the human-approval rule is non-bypassable even if the agent
skips OrbitGuard. Proven on testnet with fresh Friendbot accounts;
public keys and transaction hashes are in `ONCHAIN_GUARD_PROOF.json`
(secrets are generated per run and never written to disk).

The agent also cannot rewrite the guard itself: `SetOptions` is a
high-threshold operation and the high threshold is 3, so agent-only
attempts to lower thresholds or add an attacker signer are rejected by
the network (`op_bad_auth`) with the account state unchanged, while a
a co-signed `SetOptions` (home-domain change) succeeds — proven on testnet by `signer_guard.py`,
proof in `SIGNER_GUARD_PROOF.json`. This covers signer/threshold
governance on the guarded account; it does not stop a human co-signer
from approving a bad change.

Per-transaction/daily caps, allowlists, velocity and memo rules remain
policy-engine checks anchored via ManageData. The network enforces only
that a payment (and signer/threshold changes) carry enough signature
weight; it does not check the amount against any cap, so a co-signed
payment above the cap would still settle. Encoding caps in a Soroban
policy contract is future work, not claimed here.

## Threat model (what this does and does not stop)

1. **Policy-engine checks (cooperative).** When the agent routes a proposal
   through OrbitGuard, it stops overspending per transaction or per day,
   paying a counterparty a human never approved, bursting transactions,
   paying without a stated purpose, replaying a proposal, and exploiting
   float/NaN/type-confusion/clock tricks — by returning DENY/REVIEW before
   anything is signed. Quietly rewriting the decision log is detectable
   (the SHA-256 chain breaks; anchored head+length detects truncation).
   These value limits are only as strong as the routing: OrbitGuard cannot
   measure a payment it never sees, and the Stellar network does not
   enforce the caps.
2. **Network-enforced multisig (non-bypassable).** With the native-multisig
   guard applied, an agent that never calls OrbitGuard still cannot pay
   alone (agent weight 1, human weight 2, threshold 3; agent-only payment
   rejected with `op_bad_auth`, proven in `ONCHAIN_GUARD_PROOF.json`), and
   cannot alone change signers/thresholds to remove that guard (high
   threshold 3, network-rejected, proven in `SIGNER_GUARD_PROOF.json`).
   What the network enforces is signature weight, not amount: it does not
   stop a co-signed payment that exceeds the caps.

Does not stop: a compromised policy file or host process, a human
approving a bad REVIEW, or a human co-signing an over-cap payment.
Caps/allowlist enforcement stays cooperative until the Soroban policy
contract roadmap item lands.

## Honest status

Working policy engine + hash-chained audit log + testnet anchoring +
native-multisig on-chain co-approval, built during the hackathon.
Tests: **25/25 pass** (original 7 scenarios plus type confusion, stroop
precision, address checksum, memo bounds, policy misconfiguration, clock
rollback, idempotency, review-confirmation re-checks, chain truncation,
strict-JSON records, concurrent-cap race) — plus the 20,000-case fuzz
harness above.

Mocked/not yet: mainnet deployment, Soroban policy contract for caps,
dashboard UI, multi-asset (USDC) caps, persistent storage (chain and
counters are in-memory; anchor head+length externally for audit).
MIT licence.

## Testnet proofs (verify them yourself)

| Claim | Proof |
| --- | --- |
| Decision hash anchored via ManageData | [tx 1f3bc25c…](https://stellar.expert/explorer/testnet/tx/1f3bc25c9de6cb4d995ea39677deef18715416a6def5b9455b97246abf8ce2ef) (`TESTNET_PROOF.md`) |
| Agent alone cannot pay; agent+human can | [co-signed payment tx 301c3223…](https://stellar.expert/explorer/testnet/tx/301c3223caff3cf06ad9d863fa97faea566cea7cf7eba0ac2bbd1b8ea780cd62) (`ONCHAIN_GUARD_PROOF.json`) |
| Agent alone cannot lower thresholds or add a signer | [co-signed SetOptions tx 9d3a307f…](https://stellar.expert/explorer/testnet/tx/9d3a307f099f5d9d54bc8e60af31f0f2d835a1013cdcfbbdc081782c41f5ef88) (`SIGNER_GUARD_PROOF.json`) |

Rejected agent-only attempts return `op_bad_auth` and leave account
state unchanged; the JSON proof files record the before/after state.
