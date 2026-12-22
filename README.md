# OrbitGuard — a policy firewall for AI-agent payments on Stellar

AI agents are starting to pay for APIs, data and compute on their own
(x402-style agent payments). Nobody sane hands an agent an unbounded wallet.
OrbitGuard sits between the agent and its Stellar account: the agent
*proposes* a payment, OrbitGuard evaluates it against a human-set policy and
returns **APPROVE / REVIEW / DENY** with machine-readable reasons. Every
decision is appended to a SHA-256 hash chain, and the decision hash can be
anchored on Stellar (testnet or mainnet) with a `ManageData` entry — so an
auditor can later prove exactly what the agent was allowed to do, and when,
without trusting the agent's own logs.

## Policy checks (policy-engine, cooperative)
These are evaluated by OrbitGuard when the agent routes a proposal through
it. They are not checked by the Stellar network: a payment that never goes
through OrbitGuard is not measured against them (see "Threat model").
- Per-transaction cap and daily cap (XLM)
- Human-review threshold (large payments pause for a person)
- Counterparty allowlist
- Velocity limit (max transactions per hour)
- Memo requirement (every payment must say why)

## Run it
```bash
pip install stellar-sdk pytest
python3 orbitguard.py        # demo: 5 proposals, mixed decisions, chain check
python3 -m pytest -q         # 7 tests
```

## Anchor a decision on Stellar testnet
```python
from orbitguard import OrbitGuard, Policy, Proposal, anchor_on_testnet
g = OrbitGuard(Policy())
r = g.evaluate(Proposal("G...", 5, "api-credits", purpose="buy inference credits"))
tx_hash = anchor_on_testnet(r["hash"], secret="S...")  # testnet account secret
print(tx_hash)  # verify on https://stellar.expert/explorer/testnet
```
Testnet proof-of-life from the hackathon build is recorded in `TESTNET_PROOF.md`
(public account + transaction hash; the secret is never committed).

## Who it's for
Teams letting agents spend stablecoins/XLM on Stellar — API marketplaces,
data buyers, autonomous storefronts — who need budget guardrails and an
auditable trail before finance signs off.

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
co-signed `SetOptions` succeeds — proven on testnet by
`signer_guard.py`, proof in `SIGNER_GUARD_PROOF.json`. This covers
signer/threshold governance on the guarded account; it does not stop a
human co-signer from approving a bad change.
Per-transaction/daily caps, allowlists, velocity and memo rules remain
policy-engine checks anchored via ManageData. The network enforces only
that a payment (and signer/threshold changes) carry enough signature
weight; it does not check the amount against any cap, so a co-signed
payment above the cap would still settle. Encoding caps in a Soroban
policy contract is future work, not claimed here.

## Honest status
Working policy engine + hash-chained audit log + testnet anchoring +
native-multisig on-chain co-approval, built during the hackathon.
Mocked/not yet: mainnet deployment, Soroban policy contract for caps,
dashboard UI, multi-asset (USDC) caps. MIT licence.

## Threat model (what this does and does not stop)

Two different layers, do not conflate them:

1. **Policy-engine checks (cooperative).** When the agent routes a
proposal through OrbitGuard, it stops the agent overspending per
transaction or per day, paying a counterparty a human never approved,
bursting transactions, and paying without a stated purpose — by
returning DENY/REVIEW before anything is signed. It also makes quietly
rewriting the decision log detectable (the SHA-256 chain breaks and
`verify_chain()` fails; the anchored ManageData hash lets an auditor
compare against Stellar, not the agent). These value limits are only
as strong as the routing: OrbitGuard cannot measure a payment it never
sees, and the Stellar network does not enforce the caps.

2. **Network-enforced multisig (non-bypassable).** With the
native-multisig guard applied, an agent that never calls OrbitGuard
still cannot pay alone — co-approval is enforced on-chain today
(agent weight 1, human weight 2, threshold 3; agent-only payment
rejected with `op_bad_auth`, proven in `ONCHAIN_GUARD_PROOF.json`) —
and neither can the agent alone change the account's signers or
thresholds to remove that guard (high threshold 3, network-rejected,
proven in `SIGNER_GUARD_PROOF.json`). What the network enforces is
signature weight, not amount: it does not stop a co-signed payment
that exceeds the caps.

Does not stop: a compromised policy file, a human approving a bad
REVIEW, or a human co-signing an over-cap payment. Caps/allowlist
enforcement stays cooperative until the Soroban policy contract
roadmap item lands.

## Expected demo output

`python3 orbitguard.py` evaluates 5 proposals and prints mixed
APPROVE / REVIEW / DENY decisions with reasons (each line also ends
with the decision hash, omitted here), then verifies the hash chain:

```
APPROVE      5 XLM  within_policy
REVIEW      35 XLM  above_review_threshold
DENY       500 XLM  over_per_tx_cap,over_daily_cap
DENY         1 XLM  destination_not_allowlisted
REVIEW       2 XLM  missing_memo
chain valid: True
```

## Testnet proofs (verify them yourself)

| Claim | Proof |
|---|---|
| Decision hash anchored via ManageData | [tx 1f3bc25c…](https://stellar.expert/explorer/testnet/tx/1f3bc25c9de6cb4d995ea39677deef18715416a6def5b9455b97246abf8ce2ef) (`TESTNET_PROOF.md`) |
| Agent alone cannot pay; agent+human can | [co-signed payment tx 301c3223…](https://stellar.expert/explorer/testnet/tx/301c3223caff3cf06ad9d863fa97faea566cea7cf7eba0ac2bbd1b8ea780cd62) (`ONCHAIN_GUARD_PROOF.json`) |
| Agent alone cannot lower thresholds or add a signer | [co-signed SetOptions tx 9d3a307f…](https://stellar.expert/explorer/testnet/tx/9d3a307f099f5d9d54bc8e60af31f0f2d835a1013cdcfbbdc081782c41f5ef88) (`SIGNER_GUARD_PROOF.json`) |

Rejected agent-only attempts return `op_bad_auth` and leave account
state unchanged; the JSON proof files record the before/after state. Tests: 7/7 pass (approve, deny by cap, non-finite amount / missing destination denied, review by memo,
allowlist/velocity, tampered chain detected, daily cap resets at UTC midnight) — run with pytest
installed, as in "Run it" above.
