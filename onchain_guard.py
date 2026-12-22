#!/usr/bin/env python3
"""OrbitGuard on-chain enforcement proof (Stellar testnet, zero cost).

Beyond ManageData anchoring, this applies a guard rule enforced by the
Stellar network itself: native multisig thresholds on the agent account.

Setup (fresh Friendbot-funded testnet accounts, generated per run;
secrets are never written to disk):
  - agent account: master key weight 1
  - human co-signer: weight 2
  - thresholds: low=1, medium=3, high=3
A payment is a medium-threshold operation, so the agent alone (weight 1)
cannot move funds: the network rejects the tx with tx_bad_auth.
Agent + human together (weight 3) can pay. This is the REVIEW rule
(human approval for spending) enforced on-chain, not cooperatively.

Run: .venv/bin/python onchain_guard_test.py
Writes onchain_guard_proof.json (public keys + tx hashes only).
"""
import json, urllib.request
from stellar_sdk import Keypair, Network, Server, TransactionBuilder
from stellar_sdk.exceptions import BadRequestError

HORIZON = "https://horizon-testnet.stellar.org"
server = Server(HORIZON)

def friendbot(pub):
    import requests
    r = requests.get("https://friendbot.stellar.org/", params={"addr": pub}, timeout=60)
    return r.status_code

def build(source_pub, ops):
    acct = server.load_account(source_pub)
    tb = TransactionBuilder(acct, Network.TESTNET_NETWORK_PASSPHRASE, base_fee=200)
    for op in ops:
        op(tb)
    return tb.set_timeout(60).build()

agent, human, dest = Keypair.random(), Keypair.random(), Keypair.random()
for kp in (agent, human, dest):
    print("friendbot", kp.public_key[:8], friendbot(kp.public_key))

# 1) Apply the guard: human co-signer weight 2, medium/high threshold 3.
from stellar_sdk import Signer
tx = build(agent.public_key, [lambda tb: tb.append_set_options_op(
    signer=Signer.ed25519_public_key(human.public_key, 2),
    master_weight=1, low_threshold=1, med_threshold=3, high_threshold=3)])
tx.sign(agent)  # still single-sig at setup time
setup_hash = server.submit_transaction(tx)["hash"]
print("guard applied, setup tx:", setup_hash)

# 2) Agent tries to pay alone -> network must reject (weight 1 < 3).
tx = build(agent.public_key, [lambda tb: tb.append_payment_op(
    destination=dest.public_key, asset=__import__("stellar_sdk").Asset.native(), amount="5")])
tx.sign(agent)
blocked = None
try:
    server.submit_transaction(tx)
    blocked = "NOT BLOCKED (unexpected)"
except BadRequestError as e:
    codes = (e.extras or {}).get("result_codes", {})
    blocked = codes
print("agent-only payment result:", blocked)

# 3) Agent + human co-sign -> payment succeeds (weight 3 >= 3).
tx = build(agent.public_key, [lambda tb: tb.append_payment_op(
    destination=dest.public_key, asset=__import__("stellar_sdk").Asset.native(), amount="5")])
tx.sign(agent); tx.sign(human)
pay_hash = server.submit_transaction(tx)["hash"]
print("co-signed payment tx:", pay_hash)

proof = {
    "network": "stellar-testnet",
    "rule": "native multisig: agent weight 1, human weight 2, medium threshold 3; payment requires human co-signature, enforced by the network",
    "agent_account": agent.public_key,
    "human_cosigner": human.public_key,
    "destination": dest.public_key,
    "setup_tx": setup_hash,
    "agent_only_payment": {"amount_xlm": "5", "result": blocked},
    "cosigned_payment_tx": pay_hash,
    "explorer": f"https://stellar.expert/explorer/testnet/tx/{pay_hash}",
}
with open("onchain_guard_proof.json", "w") as f:
    json.dump(proof, f, indent=2)
print(json.dumps(proof, indent=2))
assert isinstance(blocked, dict) and "op_bad_auth" in blocked.get("operations", []), blocked
print("PASS: agent-only payment blocked on-chain; co-signed payment succeeded")
