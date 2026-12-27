"""OrbitGuard tests. Run: python3 -m pytest -q  (stdlib-only fallback:
python3 -c "import test_orbitguard as t; [getattr(t,n)() for n in dir(t) if n.startswith('test_')]")
"""
import threading
from decimal import Decimal

from orbitguard import OrbitGuard, Policy, Proposal, is_valid_stellar_address

# Real checksummed testnet addresses from the proof files.
DEST = "GBPPQYPB3JUTMB7YRB7D3H4II56FKH2W4VTWFAGJ5I3FDAS72AZ4POSI"
OTHER = "GAJ4NHHA6UDMHRA3XEX3DM5BYCFJ3DOAI32PP3RSP3OCPU4RM33Z6NRF"
DAY = 86400 * 20000 + 3600


def _raises(exc, fn):
    try:
        fn()
    except exc:
        return True
    return False


# --- original seven scenarios, adapted to real Stellar addresses ---

def test_approve_within_policy():
    g = OrbitGuard(Policy())
    assert g.evaluate(Proposal(DEST, 5, "memo"))["decision"] == "APPROVE"


def test_deny_over_cap():
    g = OrbitGuard(Policy(per_tx_cap_xlm=10))
    r = g.evaluate(Proposal(DEST, 11, "memo"))
    assert r["decision"] == "DENY" and "over_per_tx_cap" in r["reasons"]


def test_review_threshold_and_missing_memo():
    g = OrbitGuard(Policy(review_above_xlm=20))
    assert g.evaluate(Proposal(DEST, 25, "memo"))["decision"] == "REVIEW"
    assert g.evaluate(Proposal(DEST, 1, ""))["decision"] == "REVIEW"


def test_allowlist_and_velocity():
    g = OrbitGuard(Policy(allowlist=[DEST], max_tx_per_hour=2))
    assert g.evaluate(Proposal(OTHER, 1, "m"), now=DAY)["decision"] == "DENY"
    g.evaluate(Proposal(DEST, 1, "m"), now=DAY + 1)
    g.evaluate(Proposal(DEST, 1, "m"), now=DAY + 2)
    assert g.evaluate(Proposal(DEST, 1, "m"), now=DAY + 3)["decision"] == "DENY"
    # window slides: exactly one hour after the first approval it frees up
    assert g.evaluate(Proposal(DEST, 1, "m"), now=DAY + 3601)["decision"] == "APPROVE"


def test_non_finite_amount_and_missing_destination_denied():
    g = OrbitGuard(Policy())
    for amount in (float("nan"), float("inf"), float("-inf")):
        r = g.evaluate(Proposal(DEST, amount, "memo"))
        assert r["decision"] == "DENY" and "non_finite_amount" in r["reasons"]
    assert g.evaluate(Proposal(DEST, 5, "memo"))["decision"] == "APPROVE"  # cap not poisoned
    r = g.evaluate(Proposal("   ", 5, "memo"))
    assert r["decision"] == "DENY" and "missing_destination" in r["reasons"]


def test_chain_tamper_evident():
    g = OrbitGuard(Policy())
    g.evaluate(Proposal(DEST, 5, "memo"))
    g.evaluate(Proposal(DEST, 6, "memo"))
    assert g.verify_chain()
    g.chain[0]["amount_xlm"] = 999
    assert not g.verify_chain()


def test_daily_cap_resets_next_utc_day():
    g = OrbitGuard(Policy(per_tx_cap_xlm=500, daily_cap_xlm=100, review_above_xlm=1000))
    assert g.evaluate(Proposal(DEST, 90, "m"), now=DAY)["decision"] == "APPROVE"
    assert g.evaluate(Proposal(DEST, 20, "m"), now=DAY + 60)["decision"] == "DENY"
    assert g.evaluate(Proposal(DEST, 20, "m"), now=DAY + 86400)["decision"] == "APPROVE"


# --- hardening: agent-supplied garbage fails closed, never crashes ---

def test_amount_type_confusion_denied_not_crash():
    g = OrbitGuard(Policy())
    for amount in ("5", None, True, False, [5], {"x": 1}, 10**400, Decimal("NaN")):
        r = g.evaluate(Proposal(DEST, amount, "memo"))
        assert r["decision"] == "DENY", amount
    assert g.spent_today_xlm == 0
    assert g.evaluate(Proposal(DEST, Decimal("5.5"), "memo"))["decision"] == "APPROVE"


def test_amount_precision_and_range():
    g = OrbitGuard(Policy(per_tx_cap_xlm=10**11, daily_cap_xlm=10**11, review_above_xlm=10**11))
    for amount in (1e-9, 0.12345678, Decimal("0.00000001")):  # sub-stroop / >7dp
        r = g.evaluate(Proposal(DEST, amount, "memo"))
        assert r["decision"] == "DENY" and "amount_precision" in r["reasons"], amount
    assert g.evaluate(Proposal(DEST, 0.0000001, "memo"))["decision"] == "APPROVE"  # 1 stroop
    r = g.evaluate(Proposal(DEST, 10**12, "memo"))  # beyond int64 stroops
    assert r["decision"] == "DENY" and "amount_out_of_range" in r["reasons"]


def test_stroop_exact_daily_accounting():
    # 0.1 + 0.1 + 0.1 == 0.3 exactly in stroops (floats would deny the 3rd)
    g = OrbitGuard(Policy(per_tx_cap_xlm=1, daily_cap_xlm=0.3, review_above_xlm=100))
    assert [g.evaluate(Proposal(DEST, 0.1, "m"))["decision"] for _ in range(3)] == ["APPROVE"] * 3
    assert g.evaluate(Proposal(DEST, 0.0000001, "m"))["decision"] == "DENY"


def test_destination_must_be_checksummed_stellar_address():
    assert is_valid_stellar_address(DEST) and is_valid_stellar_address(OTHER)
    corrupted = DEST[:-1] + ("A" if DEST[-1] != "A" else "B")
    for bad in ("GDEST", corrupted, DEST.lower(), " " + DEST, DEST + " ", 123, None):
        assert not is_valid_stellar_address(bad), bad
        r = OrbitGuard(Policy()).evaluate(Proposal(bad, 5, "memo"))
        assert r["decision"] == "DENY", bad


def test_memo_and_metadata_bounds():
    g = OrbitGuard(Policy())
    assert g.evaluate(Proposal(DEST, 5, None))["decision"] == "DENY"
    r = g.evaluate(Proposal(DEST, 5, "x" * 29))  # Stellar text memo: 28 bytes
    assert r["decision"] == "DENY" and "memo_too_long" in r["reasons"]
    assert g.evaluate(Proposal(DEST, 5, "é" * 15))["decision"] == "DENY"  # 30 UTF-8 bytes
    assert g.evaluate(Proposal(DEST, 5, "x" * 28))["decision"] == "APPROVE"
    assert g.evaluate(Proposal(DEST, 5, "m", purpose="y" * 257))["decision"] == "DENY"
    assert g.evaluate(Proposal(DEST, 5, "m", agent_id=""))["decision"] == "DENY"


def test_policy_misconfiguration_fails_loudly():
    for kwargs in (
        {"per_tx_cap_xlm": float("nan")}, {"daily_cap_xlm": float("inf")},
        {"per_tx_cap_xlm": -1}, {"daily_cap_xlm": 0}, {"review_above_xlm": float("nan")},
        {"max_tx_per_hour": 0}, {"max_tx_per_hour": 2.5}, {"require_memo": "yes"},
        {"allowlist": DEST},          # string allowlist = substring trap
        {"allowlist": ["GDEST"]},     # not a real address
        {"allowlist": [DEST, 123]},
    ):
        assert _raises(ValueError, lambda kw=kwargs: Policy(**kw)), kwargs
    # NaN caps previously approved a 1e9 XLM proposal; now construction fails.
    assert _raises(ValueError, lambda: Policy(per_tx_cap_xlm=float("nan"),
                                              daily_cap_xlm=float("nan")))


def test_policy_is_frozen():
    policy = Policy()
    assert _raises(Exception, lambda: setattr(policy, "per_tx_cap_xlm", 10**9))


def test_clock_rollback_cannot_mint_daily_budget():
    g = OrbitGuard(Policy(per_tx_cap_xlm=500, daily_cap_xlm=100, review_above_xlm=1000))
    assert g.evaluate(Proposal(DEST, 90, "m"), now=DAY)["decision"] == "APPROVE"
    r = g.evaluate(Proposal(DEST, 90, "m"), now=DAY - 86400)  # yesterday: fresh cap?
    assert r["decision"] == "DENY" and "clock_rollback" in r["reasons"]
    r = g.evaluate(Proposal(DEST, 90, "m"), now=DAY + 60)     # back to today
    assert r["decision"] == "DENY" and "over_daily_cap" in r["reasons"]
    assert g.spent_today_xlm == 90
    # small NTP-style adjustment within the day is tolerated
    assert g.evaluate(Proposal(DEST, 5, "m"), now=DAY + 30)["decision"] == "APPROVE"


def test_invalid_now_raises_instead_of_approving():
    g = OrbitGuard(Policy())
    for bad_now in (float("nan"), float("inf"), -1, "now", True):
        assert _raises(ValueError, lambda n=bad_now: g.evaluate(Proposal(DEST, 5, "m"), now=n))


def test_duplicate_proposal_id_denied():
    g = OrbitGuard(Policy())
    p = Proposal(DEST, 5, "memo", proposal_id="order-42")
    assert g.evaluate(p)["decision"] == "APPROVE"
    r = g.evaluate(p)  # agent retry / replay
    assert r["decision"] == "DENY" and "duplicate_proposal" in r["reasons"]
    assert g.spent_today_xlm == 5  # counted once
    assert g.evaluate(Proposal(DEST, 5, "memo", proposal_id="order-43"))["decision"] == "APPROVE"
    assert g.evaluate(Proposal(DEST, 5, "memo"))["decision"] == "APPROVE"  # no id = no dedupe


def test_review_confirmation_rechecks_daily_cap():
    g = OrbitGuard(Policy(per_tx_cap_xlm=500, daily_cap_xlm=100, review_above_xlm=20))
    reviews = [g.evaluate(Proposal(DEST, 90, "m"), now=DAY + i) for i in range(3)]
    assert [r["decision"] for r in reviews] == ["REVIEW"] * 3
    assert g.confirm_review(reviews[0]["hash"], now=DAY + 10)["decision"] == "APPROVE"
    # second 90 XLM confirmation would total 180 > daily cap 100
    r = g.confirm_review(reviews[1]["hash"], now=DAY + 11)
    assert r["decision"] == "DENY" and "over_daily_cap" in r["reasons"]
    assert g.spent_today_xlm == 90
    # double-confirm and unknown hash are denied, not double-counted
    assert g.confirm_review(reviews[0]["hash"], now=DAY + 12)["decision"] == "DENY"
    assert g.confirm_review("0" * 64, now=DAY + 12)["decision"] == "DENY"
    assert g.reject_review(reviews[2]["hash"], now=DAY + 13)["decision"] == "DENY"
    assert g.confirm_review(reviews[2]["hash"], now=DAY + 14)["decision"] == "DENY"
    assert g.verify_chain()


def test_chain_truncation_detectable_with_anchored_head():
    g = OrbitGuard(Policy())
    g.evaluate(Proposal(DEST, 5, "memo"))
    g.evaluate(Proposal(DEST, 6, "memo"))
    length, head = g.chain_head()
    g.chain.pop()  # silently drop the last decision
    assert g.verify_chain()  # bare chain cannot see it (documented limit)
    assert not g.verify_chain(expected_head=head, expected_length=length)


def test_records_are_strict_json():
    import json
    g = OrbitGuard(Policy())
    for amount in (float("nan"), float("inf"), "5", None, 10**400):
        record = g.evaluate(Proposal(DEST, amount, "memo"))
        json.dumps(record, allow_nan=False)  # must not raise
    assert g.verify_chain()


def test_concurrent_agents_cannot_race_daily_cap():
    g = OrbitGuard(Policy(per_tx_cap_xlm=10, daily_cap_xlm=100,
                          review_above_xlm=1000, max_tx_per_hour=10000))
    decisions = []
    def worker():
        for _ in range(25):
            decisions.append(g.evaluate(Proposal(DEST, 10, "m"))["decision"])
    threads = [threading.Thread(target=worker) for _ in range(8)]  # 200 x 10 XLM vs cap 100
    for t in threads: t.start()
    for t in threads: t.join()
    assert decisions.count("APPROVE") == 10
    assert g.spent_today_xlm == 100
    assert g.verify_chain()


def test_extreme_inputs_deny_never_crash():
    from decimal import Decimal
    g = OrbitGuard(Policy())
    for p in (Proposal(DEST, 1, "\ud800"), Proposal(DEST, Decimal("1e5000"), "m"),
              Proposal(DEST, 10**5000, "m")):
        assert g.evaluate(p, now=DAY)["decision"] == "DENY"
    assert g.verify_chain()


def test_confirm_review_requires_token_when_configured():
    g = OrbitGuard(Policy(), review_token="human-secret-token-123")
    r = g.evaluate(Proposal(DEST, 35, "m"), now=DAY)
    assert r["decision"] == "REVIEW"
    assert g.confirm_review(r["hash"], now=DAY + 1)["reasons"] == ["review_not_authorized"]
    assert g.confirm_review(r["hash"], now=DAY + 2, token="wrong-token-wrong")["decision"] == "DENY"
    assert g.confirm_review(r["hash"], now=DAY + 3, token="human-secret-token-123")["decision"] == "APPROVE"


def test_returned_record_mutation_cannot_rewrite_pending_review():
    g = OrbitGuard(Policy(allowlist=[DEST]))
    r = g.evaluate(Proposal(DEST, 35, "m"), now=DAY)
    r["destination"] = OTHER
    r["amount_stroops"] = 1
    c = g.confirm_review(r["hash"], now=DAY + 1)
    assert c["decision"] == "APPROVE" and c["destination"] == DEST
    assert g.verify_chain()


def test_review_token_never_enters_chain():
    g = OrbitGuard(Policy(), review_token="human-secret-token-123")
    r = g.evaluate(Proposal(DEST, 35, "m"), now=DAY)
    g.confirm_review(r["hash"], now=DAY + 1, token="human-secret-token-123")
    assert "human-secret-token-123" not in str(g.chain)
