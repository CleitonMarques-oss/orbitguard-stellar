from orbitguard import OrbitGuard, Policy, Proposal

def test_approve_within_policy():
    g = OrbitGuard(Policy())
    assert g.evaluate(Proposal("GDEST", 5, "memo"))["decision"] == "APPROVE"

def test_deny_over_cap():
    g = OrbitGuard(Policy(per_tx_cap_xlm=10))
    r = g.evaluate(Proposal("GDEST", 11, "memo"))
    assert r["decision"] == "DENY" and "over_per_tx_cap" in r["reasons"]

def test_review_threshold_and_missing_memo():
    g = OrbitGuard(Policy(review_above_xlm=20))
    assert g.evaluate(Proposal("GDEST", 25, "memo"))["decision"] == "REVIEW"
    assert g.evaluate(Proposal("GDEST", 1, ""))["decision"] == "REVIEW"

def test_allowlist_and_velocity():
    g = OrbitGuard(Policy(allowlist=["GOK"], max_tx_per_hour=2))
    assert g.evaluate(Proposal("GBAD", 1, "m"))["decision"] == "DENY"
    g.evaluate(Proposal("GOK", 1, "m"), now=1000)
    g.evaluate(Proposal("GOK", 1, "m"), now=1001)
    assert g.evaluate(Proposal("GOK", 1, "m"), now=1002)["decision"] == "DENY"

def test_non_finite_amount_and_missing_destination_denied():
    g = OrbitGuard(Policy())
    for amount in (float("nan"), float("inf"), float("-inf")):
        r = g.evaluate(Proposal("GDEST", amount, "memo"))
        assert r["decision"] == "DENY" and "non_finite_amount" in r["reasons"]
    assert g.evaluate(Proposal("GDEST", 5, "memo"))["decision"] == "APPROVE"
    r = g.evaluate(Proposal("   ", 5, "memo"))
    assert r["decision"] == "DENY" and "missing_destination" in r["reasons"]


def test_chain_tamper_evident():
    g = OrbitGuard(Policy())
    g.evaluate(Proposal("GDEST", 5, "memo"))
    g.evaluate(Proposal("GDEST", 6, "memo"))
    assert g.verify_chain()
    g.chain[0]["amount_xlm"] = 999
    assert not g.verify_chain()

def test_daily_cap_resets_next_utc_day():
    g = OrbitGuard(Policy(per_tx_cap_xlm=500, daily_cap_xlm=100,
                           review_above_xlm=1000))
    day1 = 86400 * 20000 + 3600
    assert g.evaluate(Proposal("GDEST", 90, "m"), now=day1)["decision"] == "APPROVE"
    assert g.evaluate(Proposal("GDEST", 20, "m"), now=day1 + 60)["decision"] == "DENY"
    assert g.evaluate(Proposal("GDEST", 20, "m"), now=day1 + 86400)["decision"] == "APPROVE"
