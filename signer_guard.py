#!/usr/bin/env python3
"""OrbitGuard signer-governance proof (Stellar testnet, zero cost).

Round-4 question: can the agent alone rewrite the guard itself —
change signers or thresholds — and then pay freely?
SetOptions is a HIGH-threshold operation. Setup mirrors the payment
guard: agent master weight 1, human co-signer weight 2, thresholds
low=1, medium=3, high=3. The agent alone (weight 1 < high 3) tries:
  1) lowering all thresholds to 1, and
  2) adding an attacker signer with weight 3.
Both must be rejected by the network (op_bad_auth), and the account
state read back from Horizon must be unchanged. A co-signed SetOptions
(agent + human = weight 3) then succeeds, proving governance still
works with the human — the account is guarded, not bricked.

Fresh Friendbot-funded testnet accounts per run; secrets are generated
in memory and never written to disk. Writes signer_guard_proof.json
(public keys + tx hashes only).

Run: python signer_guard_test.py
"""
import json, requests
from stellar_sdk import Keypair, Network, Server, Signer, TransactionBuilder
from stellar_sdk.exceptions import BadRequestError

HORIZON = "https://horizon-testnet.stellar.org"
server = Server(HORIZON)

def friendbot(pub):
    r = requests.get("https://friendbot.stellar.org/", params={"addr": pub}, timeout=60)
    return r.status_code

def build(source_pub, op_fn):
    acct = server.load_account(source_pub)
    tb = TransactionBuilder(acct, Network.TESTNET_NETWORK_PASSPHRASE, base_fee=200)
    op_fn(tb)
    return tb.set_timeout(60).build()

def submit(tx):
    """Return ('ok', hash) or ('rejected', result_codes)."""
    try:
        return "ok", server.submit_transaction(tx)["hash"]
    except BadRequestError as e:
        return "rejected", (e.extras or {}).get("result_codes", {})

def account_state(pub):
    a = server.accounts().account_id(pub).call()
    return {
        "thresholds": a["thresholds"],
        "signers": sorted(
            ({"key": s["key"], "weight": s["weight"]} for s in a["signers"]),
            key=lambda s: s["key"]),
    }

agent, human, attacker = Keypair.random(), Keypair.random(), Keypair.random()
for kp in (agent, human):  # attacker needs no funding to be added as signer
    print("friendbot", kp.public_key[:8], friendbot(kp.public_key))

# 1) Apply the guard: human weight 2, low=1, medium=3, high=3.
tx = build(agent.public_key, lambda tb: tb.append_set_options_op(
    signer=Signer.ed25519_public_key(human.public_key, 2),
    master_weight=1, low_threshold=1, med_threshold=3, high_threshold=3))
tx.sign(agent)  # still single-sig at setup time
status, setup_hash = submit(tx)
assert status == "ok", setup_hash
print("guard applied, setup tx:", setup_hash)
state_before = account_state(agent.public_key)
print("state after setup:", json.dumps(state_before))

# 2) Agent alone tries to lower thresholds to 1 -> must be rejected.
tx = build(agent.public_key, lambda tb: tb.append_set_options_op(
    master_weight=1, low_threshold=1, med_threshold=1, high_threshold=1))
tx.sign(agent)
status1, result1 = submit(tx)
print("agent-only lower-thresholds:", status1, result1)

# 3) Agent alone tries to add an attacker signer weight 3 -> rejected.
tx = build(agent.public_key, lambda tb: tb.append_set_options_op(
    signer=Signer.ed25519_public_key(attacker.public_key, 3)))
tx.sign(agent)
status2, result2 = submit(tx)
print("agent-only add-attacker-signer:", status2, result2)

# 4) Readback: account state must be exactly as after setup.
state_after_attacks = account_state(agent.public_key)
print("state after attacks:", json.dumps(state_after_attacks))
assert state_after_attacks == state_before, "account state changed!"

# 5) Co-signed SetOptions (agent + human = 3 >= high 3) succeeds:
#    governance works with the human; account is guarded, not bricked.
tx = build(agent.public_key, lambda tb: tb.append_set_options_op(
    home_domain="orbitguard.example"))
tx.sign(agent); tx.sign(human)
status3, cosigned_hash = submit(tx)
print("co-signed set_options:", status3, cosigned_hash)

proof = {
    "network": "stellar-testnet",
    "rule": "SetOptions is high-threshold; agent weight 1, human weight 2, "
            "low=1, medium=3, high=3 — the agent alone cannot change "
            "signers or thresholds; the network rejects it",
    "agent_account": agent.public_key,
    "human_cosigner": human.public_key,
    "attacker_signer_attempted": attacker.public_key,
    "setup_tx": setup_hash,
    "state_after_setup": state_before,
    "agent_only_lower_thresholds": {"result": status1, "codes": result1},
    "agent_only_add_attacker_signer": {"result": status2, "codes": result2},
    "state_after_attacks_unchanged": state_after_attacks == state_before,
    "cosigned_set_options_tx": cosigned_hash if status3 == "ok" else None,
    "explorer_setup": f"https://stellar.expert/explorer/testnet/tx/{setup_hash}",
}
with open("signer_guard_proof.json", "w") as f:
    json.dump(proof, f, indent=2)
print(json.dumps(proof, indent=2))

for status, result in ((status1, result1), (status2, result2)):
    assert status == "rejected" and "op_bad_auth" in result.get("operations", []), result
assert status3 == "ok", cosigned_hash
print("PASS: agent alone cannot change signers/thresholds (network-rejected, "
      "state unchanged); co-signed governance succeeds")
