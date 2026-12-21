from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import sqlite3
import uuid
import hashlib
from threading import Event
import pytest
from agentguard.authorization import EVMAuthorizationBinding
from agentguard.chains.transactions import EVMTransaction
from agentguard.intent import ActionIntent
from agentguard.policy import Decision, DecisionReason, Policy, policy_fingerprint
from agentguard.storage import IdempotencyConflict, SQLitePolicyStore

def make_policy(daily_limit="500.75"):
    return Policy("100.50", daily_limit, ["Alice", "Bob"])

def test_create_and_get_policy(tmp_path):
    store=SQLitePolicyStore(tmp_path/"p.db"); pid=store.create_policy(make_policy()); p=store.get_policy(pid)
    assert p is not None and p.max_transaction==Decimal("100.50")
    assert p.daily_limit==Decimal("500.75") and p.allowed_recipients==frozenset({"alice","bob"})

def test_policy_persists_after_reopening_store(tmp_path):
    path=tmp_path/"p.db"; pid=SQLitePolicyStore(path).create_policy(make_policy())
    assert SQLitePolicyStore(path).get_policy(pid).max_transaction==Decimal("100.50")

def test_each_policy_gets_a_unique_id(tmp_path):
    s=SQLitePolicyStore(tmp_path/"p.db"); assert s.create_policy(make_policy())!=s.create_policy(make_policy())

def test_unknown_policy_returns_none(tmp_path):
    assert SQLitePolicyStore(tmp_path/"p.db").get_policy("unknown") is None

def test_allowed_amount_is_reserved_and_persists(tmp_path):
    path=tmp_path/"p.db"; s=SQLitePolicyStore(path); pid=s.create_policy(make_policy("100"))
    assert s.evaluate_and_reserve(pid,"60","Alice","r1").allowed
    second=SQLitePolicyStore(path).evaluate_and_reserve(pid,"50","Bob","r2")
    assert not second.allowed and second.reason_code is DecisionReason.DAILY_LIMIT_EXCEEDED

def test_denied_requests_do_not_consume_daily_budget(tmp_path):
    s=SQLitePolicyStore(tmp_path/"p.db"); pid=s.create_policy(make_policy("100"))
    assert not s.evaluate_and_reserve(pid,"10","Mallory","bad").allowed
    assert s.evaluate_and_reserve(pid,"100","Alice","good").allowed

def test_idempotent_retry_does_not_reserve_twice(tmp_path):
    s=SQLitePolicyStore(tmp_path/"p.db"); pid=s.create_policy(make_policy("100"))
    first=s.evaluate_and_reserve(pid,"60","Alice","same")
    assert first==s.evaluate_and_reserve(pid,"60","Alice","same")
    assert not s.evaluate_and_reserve(pid,"50","Bob","next").allowed

def test_reusing_key_with_different_payload_conflicts(tmp_path):
    s=SQLitePolicyStore(tmp_path/"p.db"); pid=s.create_policy(make_policy())
    s.evaluate_and_reserve(pid,"10","Alice","same")
    with pytest.raises(IdempotencyConflict): s.evaluate_and_reserve(pid,"11","Alice","same")

def test_idempotency_replays_across_utc_day_boundary(tmp_path):
    s=SQLitePolicyStore(tmp_path/"p.db"); pid=s.create_policy(make_policy())
    d1=datetime(2026,11,3,23,59,tzinfo=timezone.utc); d2=datetime(2026,11,4,0,1,tzinfo=timezone.utc)
    first=s.evaluate_and_reserve(pid,"10","Alice","key",now=d1)
    assert first==s.evaluate_and_reserve(pid,"10","Alice","key",now=d2)
    assert s.evaluate_and_reserve(pid,"10","Alice","new",now=d2).allowed

def test_usage_resets_at_utc_midnight(tmp_path):
    s=SQLitePolicyStore(tmp_path/"p.db"); pid=s.create_policy(make_policy("100"))
    d1=datetime(2026,11,3,23,59,tzinfo=timezone.utc); d2=datetime(2026,11,4,0,1,tzinfo=timezone.utc)
    assert s.evaluate_and_reserve(pid,"100","Alice","d1",now=d1).allowed
    assert s.evaluate_and_reserve(pid,"100","Alice","d2",now=d2).allowed

def test_concurrent_requests_cannot_over_reserve(tmp_path):
    s=SQLitePolicyStore(tmp_path/"p.db"); pid=s.create_policy(make_policy("100"))
    def reserve(i): return s.evaluate_and_reserve(pid,"60","Alice",f"parallel-{i}")
    with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(reserve,range(8)))
    assert sum(x.allowed for x in results if x is not None)==1

def test_concurrent_retries_with_same_request_id_reserve_budget_once(tmp_path):
    store = SQLitePolicyStore(tmp_path / "p.db")
    policy_id = store.create_policy(make_policy("100"))

    def reserve(_):
        return store.evaluate_and_reserve(policy_id, "60", "Alice", "same-request")

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(reserve, range(8)))

    assert all(result == results[0] for result in results)
    assert results[0].allowed

    # A replay must not create another reservation: only 60 of the 100
    # daily units are reserved, so a further request for 50 must be denied.
    next_request = store.evaluate_and_reserve(
        policy_id, "50", "Bob", "after-replay"
    )
    assert not next_request.allowed
    assert next_request.reason_code is DecisionReason.DAILY_LIMIT_EXCEEDED


def test_evm_chain_id_and_canonical_allowlist_persist(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm.db")
    address = "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01"
    policy_id = store.create_policy(
        Policy("100", "200", [address], chain_id="eip155:8453")
    )

    loaded = store.get_policy(policy_id)

    assert loaded is not None
    assert loaded.chain_id == "eip155:8453"
    assert loaded.allowed_recipients == frozenset({address.lower()})


def test_evm_idempotency_compares_canonical_addresses(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm.db")
    address = "0x" + "ab" * 20
    token = "evm-canonical-address-token"
    policy_id = store.create_policy(
        Policy("60", "42109", [address], chain_id="eip155:11155111", max_gas_cost=21_000, max_gas_limit=21_000, max_fee_per_gas=1),
        hashlib.sha256(token.encode()).hexdigest(),
    )

    def make_transaction(recipient):
        return EVMTransaction(
            from_address="0x" + "cd" * 20,
            to=recipient,
            nonce=1,
            max_priority_fee_per_gas=1,
            max_fee_per_gas=1,
            gas_limit=21_000,
            value=60,
        )

    first = store.begin_evm_gateway_operation(
        policy_id, make_transaction(address), token, "same"
    )
    replay = store.begin_evm_gateway_operation(
        policy_id, make_transaction("0x" + "AB" * 20), token, "same"
    )
    next_tx = EVMTransaction(
        from_address="0x" + "cd" * 20,
        to=address,
        nonce=2,
        max_priority_fee_per_gas=1,
        max_fee_per_gas=1,
        gas_limit=21_000,
        value=50,
    )
    next_request = store.begin_evm_gateway_operation(
        policy_id, next_tx, token, "after-replay"
    )

    assert first is not None and replay is not None and next_request is not None
    assert first["operation_id"] == replay["operation_id"]
    assert first["allowed"] is True
    assert next_request["allowed"] is False
    assert next_request["reason_code"] == DecisionReason.DAILY_LIMIT_EXCEEDED.value


def test_evm_transaction_rejects_malformed_recipient_before_reserving(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm.db")
    address = "0x" + "ab" * 20
    token = "evm-malformed-recipient-token"
    policy_id = store.create_policy(
        Policy("100", "1000000", [address], chain_id="eip155:11155111", max_gas_cost=21_000, max_gas_limit=21_000, max_fee_per_gas=1),
        hashlib.sha256(token.encode()).hexdigest(),
    )

    with pytest.raises(ValueError, match="20-byte hexadecimal"):
        EVMTransaction(
            from_address="0x" + "cd" * 20,
            to="Alice",
            nonce=1,
            max_priority_fee_per_gas=1,
            max_fee_per_gas=1,
            gas_limit=21_000,
            value=10,
        )

    valid = EVMTransaction(
        from_address="0x" + "cd" * 20,
        to=address,
        nonce=1,
        max_priority_fee_per_gas=1,
        max_fee_per_gas=1,
        gas_limit=21_000,
        value=10,
    )
    allowed = store.begin_evm_gateway_operation(
        policy_id, valid, token, "invalid"
    )
    assert allowed is not None and allowed["allowed"] is True


def test_existing_schema_migrates_chain_id_as_legacy(tmp_path):
    import sqlite3

    path = tmp_path / "before-chain-id.db"
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            """CREATE TABLE policies (
                policy_id TEXT PRIMARY KEY,
                max_transaction TEXT NOT NULL,
                daily_limit TEXT NOT NULL,
                allowed_recipients TEXT NOT NULL,
                created_at TEXT NOT NULL,
                agent_token_hash TEXT
            )"""
        )
        connection.execute(
            "INSERT INTO policies VALUES (?, ?, ?, ?, ?, ?)",
            ("legacy-policy", "100", "200", '["alice"]', "2026-11-07T00:00:00+00:00", None),
        )
        connection.commit()
    finally:
        connection.close()

    migrated = SQLitePolicyStore(path)
    policy = migrated.get_policy("legacy-policy")

    assert policy is not None
    assert policy.chain_id is None
    assert migrated.evaluate_and_reserve(
        "legacy-policy", "10", "ALICE", "legacy"
    ).allowed


def test_authenticated_reservation_checks_current_token_inside_transaction(tmp_path):
    import hashlib

    store = SQLitePolicyStore(tmp_path / "authenticated.db")
    old_token = "old-agent-token"
    new_token = "new-agent-token"
    policy_id = store.create_policy(
        make_policy("100"),
        hashlib.sha256(old_token.encode("utf-8")).hexdigest(),
    )

    first = store.evaluate_and_reserve_authenticated(
        policy_id, old_token, "60", "Alice", "authenticated"
    )
    assert first is not None and first.allowed

    assert store.rotate_agent_token(
        policy_id, hashlib.sha256(new_token.encode("utf-8")).hexdigest()
    )

    # A request arriving with the revoked token after rotation cannot reserve.
    assert store.evaluate_and_reserve_authenticated(
        policy_id, old_token, "10", "Alice", "revoked"
    ) is None

    # The replacement token remains usable and prior reservations still count.
    denied = store.evaluate_and_reserve_authenticated(
        policy_id, new_token, "50", "Bob", "new-token-request"
    )
    assert denied is not None
    assert denied.allowed is False
    assert denied.reason_code is DecisionReason.DAILY_LIMIT_EXCEEDED


def test_authenticated_idempotent_retry_requires_current_token(tmp_path):
    import hashlib

    store = SQLitePolicyStore(tmp_path / "authenticated-retry.db")
    old_token = "old-agent-token"
    new_token = "new-agent-token"
    policy_id = store.create_policy(
        make_policy("100"),
        hashlib.sha256(old_token.encode("utf-8")).hexdigest(),
    )

    first = store.evaluate_and_reserve_authenticated(
        policy_id, old_token, "60", "Alice", "same-request"
    )
    replay = store.evaluate_and_reserve_authenticated(
        policy_id, old_token, "60", "Alice", "same-request"
    )
    assert first == replay

    store.rotate_agent_token(
        policy_id, hashlib.sha256(new_token.encode("utf-8")).hexdigest()
    )
    assert store.evaluate_and_reserve_authenticated(
        policy_id, old_token, "60", "Alice", "same-request"
    ) is None
    assert store.evaluate_and_reserve_authenticated(
        policy_id, new_token, "60", "Alice", "same-request"
    ) == first


def test_concurrent_rotation_and_authenticated_reservation_are_serialized(tmp_path):
    import hashlib
    from threading import Barrier

    store = SQLitePolicyStore(tmp_path / "rotation-race.db")
    old_token = "old-agent-token"
    new_token = "new-agent-token"
    policy_id = store.create_policy(
        make_policy("500"),
        hashlib.sha256(old_token.encode("utf-8")).hexdigest(),
    )
    start = Barrier(3)

    def reserve_with_old_token():
        start.wait()
        return store.evaluate_and_reserve_authenticated(
            policy_id, old_token, "10", "Alice", "racing-request"
        )

    def rotate():
        start.wait()
        return store.rotate_agent_token(
            policy_id, hashlib.sha256(new_token.encode("utf-8")).hexdigest()
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        reserve_future = pool.submit(reserve_with_old_token)
        rotate_future = pool.submit(rotate)
        start.wait()
        reservation = reserve_future.result()
        assert rotate_future.result() is True

    # The in-flight request either committed before rotation or observed the
    # replacement token. Once rotation returns, the old token must always fail.
    assert reservation is None or reservation.allowed
    assert store.evaluate_and_reserve_authenticated(
        policy_id, old_token, "10", "Alice", "after-rotation-old"
    ) is None
    assert store.evaluate_and_reserve_authenticated(
        policy_id, new_token, "10", "Alice", "after-rotation-new"
    ) is not None


def test_in_memory_database_is_rejected():
    with pytest.raises(ValueError, match="file-based database path"):
        SQLitePolicyStore(":memory:")


def test_path_object_for_in_memory_database_is_rejected():
    from pathlib import Path

    with pytest.raises(ValueError, match="file-based database path"):
        SQLitePolicyStore(Path(":memory:"))



@pytest.mark.parametrize("amount", [0.1, 1.5, True, False])
def test_storage_rejects_float_and_boolean_amounts_before_reserving(tmp_path, amount):
    store = SQLitePolicyStore(tmp_path / "strict-decimal.db")
    policy_id = store.create_policy(make_policy("100"))

    with pytest.raises(ValueError, match="Decimal or decimal string"):
        store.evaluate_and_reserve(policy_id, amount, "Alice", "invalid-number")

    # Reusing the same key with a valid decimal proves the rejected input
    # did not create an idempotency reservation.
    decision = store.evaluate_and_reserve(
        policy_id, "10", "Alice", "invalid-number"
    )
    assert decision.allowed is True



def test_daily_reservation_aggregation_does_not_round_away_prior_spending(tmp_path):
    store = SQLitePolicyStore(tmp_path / "exact-daily-total.db")
    policy_id = store.create_policy(
        Policy("1E+28", "10000000000000000000000000001", ["Alice"])
    )

    first = store.evaluate_and_reserve(policy_id, "1E+28", "Alice", "large")
    second = store.evaluate_and_reserve(policy_id, "1", "Alice", "small-1")
    third = store.evaluate_and_reserve(policy_id, "1", "Alice", "small-2")

    assert first.allowed is True
    assert second.allowed is True
    assert third.allowed is False
    assert third.reason_code is DecisionReason.DAILY_LIMIT_EXCEEDED



def test_exact_aggregate_at_daily_limit_is_denied_without_validation_error(tmp_path):
    store = SQLitePolicyStore(tmp_path / "aggregate-coefficient-boundary.db")
    policy_id = store.create_policy(Policy("1", "1", ["Alice"]))

    almost_one = "0." + "9" * 128
    first = store.evaluate_and_reserve(policy_id, almost_one, "Alice", "almost-one")
    second = store.evaluate_and_reserve(policy_id, "1E-128", "Alice", "complete-one")
    third = store.evaluate_and_reserve(policy_id, "1E-128", "Alice", "over-limit")

    assert first.allowed is True
    assert second.allowed is True
    assert third.allowed is False
    assert third.reason_code is DecisionReason.DAILY_LIMIT_EXCEEDED


def test_gateway_audit_events_record_each_state_transition_atomically(tmp_path):
    import hashlib
    from agentguard.intent import ActionIntent

    store = SQLitePolicyStore(tmp_path / "audit.db")
    token = "audit-agent-token"
    policy_id = store.create_policy(
        Policy("100", "200", ["Alice"]),
        hashlib.sha256(token.encode()).hexdigest(),
    )
    operation = store.begin_gateway_operation(
        ActionIntent(policy_id, "10", "Alice"), token, "audit-key"
    )
    assert [event["new_status"] for event in store.list_gateway_operation_events(operation["operation_id"])] == ["APPROVED"]
    assert store.claim_gateway_operation(operation["operation_id"], token) is True
    assert store.complete_gateway_operation(operation["operation_id"], "SUCCEEDED", "Execution completed.") is True
    events = store.list_gateway_operation_events(operation["operation_id"])
    assert [(event["previous_status"], event["new_status"]) for event in events] == [
        (None, "APPROVED"), ("APPROVED", "EXECUTING"),
        ("EXECUTING", "SUCCEEDED"), ("SUCCEEDED", "SUCCEEDED"),
    ]
    integrity = store.verify_gateway_operation_events(operation["operation_id"])
    assert integrity is not None
    assert integrity["valid"] is True
    assert integrity["event_count"] == 4


def test_gateway_audit_insert_failure_rolls_back_operation_and_reservation(tmp_path, monkeypatch):
    import hashlib
    from agentguard.intent import ActionIntent

    store = SQLitePolicyStore(tmp_path / "audit-atomic.db")
    token = "audit-agent-token"
    policy_id = store.create_policy(Policy("100", "200", ["Alice"]), hashlib.sha256(token.encode()).hexdigest())
    original = store._insert_gateway_event
    monkeypatch.setattr(store, "_insert_gateway_event", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("audit insert failed")))
    with pytest.raises(RuntimeError, match="audit insert failed"):
        store.begin_gateway_operation(ActionIntent(policy_id, "10", "Alice"), token, "audit-rollback")
    monkeypatch.setattr(store, "_insert_gateway_event", original)
    connection = store._connect()
    try:
        assert connection.execute("SELECT COUNT(*) FROM gateway_operations").fetchone()[0] == 0
        assert connection.execute("SELECT COUNT(*) FROM daily_reservations").fetchone()[0] == 0
    finally:
        connection.close()


def test_owner_reconciliation_records_reason_and_never_retries(tmp_path):
    import hashlib
    from agentguard.intent import ActionIntent

    store = SQLitePolicyStore(tmp_path / "audit-reconcile.db")
    token = "audit-agent-token"
    policy_id = store.create_policy(Policy("100", "200", ["Alice"]), hashlib.sha256(token.encode()).hexdigest())
    operation = store.begin_gateway_operation(ActionIntent(policy_id, "10", "Alice"), token, "reconcile-key")
    assert store.claim_gateway_operation(operation["operation_id"], token) is True
    assert store.reconcile_gateway_operation_unknown(operation["operation_id"], "owner", "Process restarted; outcome unknown.") is True
    assert store.reconcile_gateway_operation_unknown(operation["operation_id"], "owner", "Duplicate reconciliation.") is False
    assert store.claim_gateway_operation(operation["operation_id"], token) is False
    events = store.list_gateway_operation_events(operation["operation_id"])
    assert events[-1]["event_type"] == "MANUAL_RECONCILIATION"
    assert events[-1]["actor_type"] == "owner"
    assert events[-1]["reason"] == "Process restarted; outcome unknown."


def test_reconciliation_requires_bounded_nonempty_reason(tmp_path):
    store = SQLitePolicyStore(tmp_path / "audit-reason.db")
    with pytest.raises(ValueError, match="reason"):
        store.reconcile_gateway_operation_unknown("missing", "owner", "  ")
    with pytest.raises(ValueError, match="reason"):
        store.reconcile_gateway_operation_unknown("missing", "owner", "x" * 501)


def test_concurrent_owner_reconciliation_creates_only_one_event(tmp_path):
    import hashlib
    from agentguard.intent import ActionIntent

    store = SQLitePolicyStore(tmp_path / "audit-race.db")
    token = "audit-agent-token"
    policy_id = store.create_policy(Policy("100", "200", ["Alice"]), hashlib.sha256(token.encode()).hexdigest())
    operation = store.begin_gateway_operation(ActionIntent(policy_id, "10", "Alice"), token, "reconcile-race")
    store.claim_gateway_operation(operation["operation_id"], token)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(
            lambda i: store.reconcile_gateway_operation_unknown(operation["operation_id"], "owner", f"Operator review {i}."),
            range(8),
        ))
    assert sum(results) == 1
    events = store.list_gateway_operation_events(operation["operation_id"])
    assert sum(event["event_type"] == "MANUAL_RECONCILIATION" for event in events) == 1


def test_gateway_success_settles_reservation_and_keeps_daily_usage(tmp_path):
    import hashlib
    from agentguard.intent import ActionIntent
    store = SQLitePolicyStore(tmp_path / "settle-success.db")
    token = "settle-token"
    policy_id = store.create_policy(Policy("100", "20", ["Alice"]), hashlib.sha256(token.encode()).hexdigest())
    operation = store.begin_gateway_operation(ActionIntent(policy_id, "10", "Alice"), token, "settle-success")
    assert operation["reservation_status"] == "RESERVED"
    assert store.claim_gateway_operation(operation["operation_id"], token)
    assert store.complete_gateway_operation(operation["operation_id"], "SUCCEEDED", "Execution completed.")
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    assert inspected["reservation_status"] == "SETTLED"
    denied = store.begin_gateway_operation(ActionIntent(policy_id, "11", "Alice"), token, "after-settlement")
    assert denied["status"] == "DENIED"
    assert store.list_gateway_operation_events(operation["operation_id"])[-1]["event_type"] == "RESERVATION_SETTLED"


def test_verified_failure_releases_reservation_and_allows_new_budget(tmp_path):
    import hashlib
    from agentguard.intent import ActionIntent
    store = SQLitePolicyStore(tmp_path / "release-failure.db")
    token = "release-token"
    policy_id = store.create_policy(Policy("100", "20", ["Alice"]), hashlib.sha256(token.encode()).hexdigest())
    operation = store.begin_gateway_operation(ActionIntent(policy_id, "10", "Alice"), token, "release-failure")
    assert store.claim_gateway_operation(operation["operation_id"], token)
    assert store.complete_gateway_operation(operation["operation_id"], "FAILED", "Trusted executor confirmed no side effect occurred.", no_side_effect_confirmed=True)
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    assert inspected["status"] == "FAILED" and inspected["reservation_status"] == "RELEASED"
    next_operation = store.begin_gateway_operation(ActionIntent(policy_id, "15", "Alice"), token, "after-release")
    assert next_operation["status"] == "APPROVED"


def test_released_gateway_budget_is_available_to_legacy_endpoint(tmp_path):
    import hashlib
    from agentguard.intent import ActionIntent
    store = SQLitePolicyStore(tmp_path / "legacy-after-release.db")
    token = "legacy-release-token"
    policy_id = store.create_policy(Policy("100", "20", ["Alice"]), hashlib.sha256(token.encode()).hexdigest())
    operation = store.begin_gateway_operation(ActionIntent(policy_id, "10", "Alice"), token, "legacy-release")
    store.claim_gateway_operation(operation["operation_id"], token)
    assert store.complete_gateway_operation(operation["operation_id"], "FAILED", no_side_effect_confirmed=True)
    decision = store.evaluate_and_reserve(policy_id, "15", "Alice", "legacy-after-release")
    assert decision.allowed is True

def test_failed_status_requires_explicit_no_side_effect_confirmation(tmp_path):
    import hashlib
    from agentguard.intent import ActionIntent
    store = SQLitePolicyStore(tmp_path / "failed-proof-required.db")
    token = "proof-token"
    policy_id = store.create_policy(Policy("100", "20", ["Alice"]), hashlib.sha256(token.encode()).hexdigest())
    operation = store.begin_gateway_operation(ActionIntent(policy_id, "10", "Alice"), token, "proof-required")
    store.claim_gateway_operation(operation["operation_id"], token)
    with pytest.raises(ValueError, match="no side effect"):
        store.complete_gateway_operation(operation["operation_id"], "FAILED")
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    assert inspected["status"] == "EXECUTING" and inspected["reservation_status"] == "RESERVED"


def test_unknown_keeps_reservation_active(tmp_path):
    import hashlib
    from agentguard.intent import ActionIntent
    store = SQLitePolicyStore(tmp_path / "unknown-reservation.db")
    token = "unknown-token"
    policy_id = store.create_policy(Policy("100", "20", ["Alice"]), hashlib.sha256(token.encode()).hexdigest())
    operation = store.begin_gateway_operation(ActionIntent(policy_id, "10", "Alice"), token, "unknown-reservation")
    store.claim_gateway_operation(operation["operation_id"], token)
    assert store.complete_gateway_operation(operation["operation_id"], "UNKNOWN")
    assert store.get_gateway_operation_by_id(operation["operation_id"])["reservation_status"] == "RESERVED"


def test_gateway_completion_is_atomic_with_audit_and_reservation(tmp_path, monkeypatch):
    import hashlib
    from agentguard.intent import ActionIntent
    store = SQLitePolicyStore(tmp_path / "completion-rollback.db")
    token = "rollback-token"
    policy_id = store.create_policy(Policy("100", "20", ["Alice"]), hashlib.sha256(token.encode()).hexdigest())
    operation = store.begin_gateway_operation(ActionIntent(policy_id, "10", "Alice"), token, "completion-rollback")
    store.claim_gateway_operation(operation["operation_id"], token)
    monkeypatch.setattr(store, "_insert_gateway_event", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("audit write failed")))
    with pytest.raises(RuntimeError, match="audit write failed"):
        store.complete_gateway_operation(operation["operation_id"], "SUCCEEDED")
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    assert inspected["status"] == "EXECUTING" and inspected["reservation_status"] == "RESERVED"


def test_concurrent_completion_settles_reservation_once(tmp_path):
    import hashlib
    from agentguard.intent import ActionIntent
    store = SQLitePolicyStore(tmp_path / "completion-race.db")
    token = "race-token"
    policy_id = store.create_policy(Policy("100", "20", ["Alice"]), hashlib.sha256(token.encode()).hexdigest())
    operation = store.begin_gateway_operation(ActionIntent(policy_id, "10", "Alice"), token, "completion-race")
    store.claim_gateway_operation(operation["operation_id"], token)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: store.complete_gateway_operation(operation["operation_id"], "SUCCEEDED"), range(8)))
    assert sum(results) == 1
    events = store.list_gateway_operation_events(operation["operation_id"])
    assert sum(event["event_type"] == "RESERVATION_SETTLED" for event in events) == 1
    assert store.get_gateway_operation_by_id(operation["operation_id"])["reservation_status"] == "SETTLED"


def test_old_reservation_schema_migrates_conservatively(tmp_path):
    import sqlite3
    path = tmp_path / "old-reservations.db"
    connection = sqlite3.connect(path)
    try:
        connection.execute("CREATE TABLE policies (policy_id TEXT PRIMARY KEY, max_transaction TEXT NOT NULL, daily_limit TEXT NOT NULL, allowed_recipients TEXT NOT NULL, created_at TEXT NOT NULL, chain_id TEXT, agent_token_hash TEXT)")
        connection.execute("INSERT INTO policies VALUES (?, ?, ?, ?, ?, ?, ?)", ("policy", "100", "200", '["alice"]', "2026-11-11T00:00:00+00:00", None, None))
        connection.execute("CREATE TABLE daily_reservations (policy_id TEXT NOT NULL, request_id TEXT NOT NULL, utc_day TEXT NOT NULL, amount TEXT NOT NULL, recipient TEXT NOT NULL, allowed INTEGER NOT NULL, reason_code TEXT NOT NULL, reason TEXT NOT NULL, PRIMARY KEY (policy_id, request_id))")
        connection.execute("INSERT INTO daily_reservations VALUES ('policy', 'gateway:pending-op', '2026-11-11', '10', 'alice', 1, 'allowed', 'ok')")
        connection.execute("INSERT INTO daily_reservations VALUES ('policy', 'legacy-check', '2026-11-11', '5', 'alice', 1, 'allowed', 'ok')")
        connection.execute("CREATE TABLE gateway_operations (operation_id TEXT PRIMARY KEY, policy_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, canonical_intent TEXT NOT NULL, status TEXT NOT NULL, allowed INTEGER NOT NULL, reason_code TEXT NOT NULL, reason TEXT NOT NULL, result TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE (idempotency_key))")
        connection.execute("INSERT INTO gateway_operations VALUES ('pending-op', 'policy', 'pending-key', '{}', 'EXECUTING', 1, 'allowed', 'ok', NULL, '2026-11-11T00:00:00+00:00', '2026-11-11T00:00:00+00:00')")
        connection.execute(
            """CREATE TABLE gateway_operation_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation_id TEXT NOT NULL,
                previous_status TEXT,
                new_status TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor_type TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"""
        )
        connection.execute(
            """INSERT INTO gateway_operation_events (
                operation_id, previous_status, new_status, event_type,
                actor_type, actor_id, reason, created_at
            ) VALUES ('pending-op', NULL, 'EXECUTING', 'LEGACY_EVENT',
                      'system', 'old-version', 'Existing event before hash migration.',
                      '2026-11-11T00:00:00+00:00')"""
        )
        connection.commit()
    finally:
        connection.close()
    migrated = SQLitePolicyStore(path)
    connection = migrated._connect()
    try:
        states = {row["request_id"]: row["reservation_status"] for row in connection.execute("SELECT request_id, reservation_status FROM daily_reservations")}
    finally:
        connection.close()
    assert states == {"gateway:pending-op": "RESERVED", "legacy-check": "SETTLED"}
    integrity = migrated.verify_gateway_operation_events("pending-op")
    assert integrity is not None and integrity["valid"] is True
    events = migrated.list_gateway_operation_events("pending-op")
    assert events is not None and events[0]["event_hash"]


def _create_executing_gateway_operation(store, token, key):
    import hashlib
    from agentguard.intent import ActionIntent
    policy_id = store.create_policy(
        Policy("100", "100", ["Alice"]),
        hashlib.sha256(token.encode()).hexdigest(),
    )
    operation = store.begin_gateway_operation(
        ActionIntent(policy_id, "10", "Alice"), token, key
    )
    assert operation["status"] == "APPROVED"
    assert store.claim_gateway_operation(operation["operation_id"], token) is True
    return operation["operation_id"]


def test_stale_recovery_marks_only_old_executing_operations_unknown(tmp_path):
    from datetime import timedelta
    store = SQLitePolicyStore(tmp_path / "stale-recovery.db")
    now = datetime(2026, 11, 11, 18, 0, tzinfo=timezone.utc)
    stale_id = _create_executing_gateway_operation(store, "stale-token", "stale-old")
    recent_id = _create_executing_gateway_operation(store, "recent-token", "stale-recent")
    connection = store._connect()
    try:
        connection.execute("UPDATE gateway_operations SET updated_at = ? WHERE operation_id = ?", ((now - timedelta(minutes=10)).isoformat(), stale_id))
        connection.execute("UPDATE gateway_operations SET updated_at = ? WHERE operation_id = ?", ((now - timedelta(seconds=30)).isoformat(), recent_id))
        connection.commit()
    finally:
        connection.close()
    recovered = store.recover_stale_gateway_operations(300, now=now, reason="Process restarted; inspect external outcome.")
    assert recovered == [stale_id]
    assert store.get_gateway_operation_by_id(stale_id)["status"] == "UNKNOWN"
    assert store.get_gateway_operation_by_id(stale_id)["reservation_status"] == "RESERVED"
    assert store.get_gateway_operation_by_id(recent_id)["status"] == "EXECUTING"
    events = store.list_gateway_operation_events(stale_id)
    assert events[-1]["event_type"] == "STALE_OPERATION_RECOVERY"


def test_stale_recovery_is_idempotent_and_respects_batch_limit(tmp_path):
    from datetime import timedelta
    store = SQLitePolicyStore(tmp_path / "stale-batch.db")
    now = datetime(2026, 11, 11, 18, 0, tzinfo=timezone.utc)
    ids = [_create_executing_gateway_operation(store, f"token-{i}", f"stale-{i}") for i in range(3)]
    connection = store._connect()
    try:
        connection.execute("UPDATE gateway_operations SET updated_at = ?", ((now - timedelta(hours=1)).isoformat(),))
        connection.commit()
    finally:
        connection.close()
    first = store.recover_stale_gateway_operations(300, limit=2, now=now)
    second = store.recover_stale_gateway_operations(300, limit=2, now=now)
    assert len(first) == 2 and len(second) == 1
    assert set(first + second) == set(ids)
    assert store.recover_stale_gateway_operations(300, limit=2, now=now) == []


def test_stale_recovery_audit_failure_rolls_back_status(tmp_path, monkeypatch):
    from datetime import timedelta
    store = SQLitePolicyStore(tmp_path / "stale-rollback.db")
    now = datetime(2026, 11, 11, 18, 0, tzinfo=timezone.utc)
    operation_id = _create_executing_gateway_operation(store, "rollback-token", "stale-rollback")
    connection = store._connect()
    try:
        connection.execute("UPDATE gateway_operations SET updated_at = ? WHERE operation_id = ?", ((now - timedelta(hours=1)).isoformat(), operation_id))
        connection.commit()
    finally:
        connection.close()
    monkeypatch.setattr(store, "_insert_gateway_event", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("audit write failed")))
    with pytest.raises(RuntimeError, match="audit write failed"):
        store.recover_stale_gateway_operations(300, now=now)
    assert store.get_gateway_operation_by_id(operation_id)["status"] == "EXECUTING"


def test_stale_recovery_racing_completion_has_one_terminal_winner(tmp_path):
    from datetime import timedelta
    store = SQLitePolicyStore(tmp_path / "stale-race.db")
    now = datetime(2026, 11, 11, 18, 0, tzinfo=timezone.utc)
    operation_id = _create_executing_gateway_operation(store, "race-recovery-token", "stale-race")
    connection = store._connect()
    try:
        connection.execute("UPDATE gateway_operations SET updated_at = ? WHERE operation_id = ?", ((now - timedelta(hours=1)).isoformat(), operation_id))
        connection.commit()
    finally:
        connection.close()
    with ThreadPoolExecutor(max_workers=2) as pool:
        recovery = pool.submit(store.recover_stale_gateway_operations, 300, now=now)
        completion = pool.submit(store.complete_gateway_operation, operation_id, "SUCCEEDED")
        recovered_ids = recovery.result()
        completed = completion.result()
    operation = store.get_gateway_operation_by_id(operation_id)
    assert (operation["status"] == "UNKNOWN" and recovered_ids == [operation_id] and not completed) or (operation["status"] == "SUCCEEDED" and recovered_ids == [] and completed)
    assert operation["reservation_status"] == ("RESERVED" if operation["status"] == "UNKNOWN" else "SETTLED")


def test_stale_recovery_validates_bounds_and_timezone(tmp_path):
    store = SQLitePolicyStore(tmp_path / "stale-validation.db")
    with pytest.raises(ValueError, match="stale_after_seconds"):
        store.recover_stale_gateway_operations(30)
    with pytest.raises(ValueError, match="limit"):
        store.recover_stale_gateway_operations(300, limit=101)
    with pytest.raises(ValueError, match="timezone-aware"):
        store.recover_stale_gateway_operations(300, now=datetime(2026, 11, 11))



def test_worker_migration_backfills_only_legacy_approved_operations(tmp_path):
    import sqlite3
    import hashlib

    path = tmp_path / "before-worker-outbox.db"
    store = SQLitePolicyStore(path)
    token = "legacy-worker-token"
    policy_id = store.create_policy(
        Policy("100", "1000", ["Alice"]),
        hashlib.sha256(token.encode("utf-8")).hexdigest(),
    )

    approved = store.begin_gateway_operation(
        ActionIntent(
            policy_id, "10", "Alice"
        ),
        token,
        "legacy-approved",
    )
    executing = store.begin_gateway_operation(
        ActionIntent(
            policy_id, "10", "Alice"
        ),
        token,
        "legacy-executing",
    )
    unknown = store.begin_gateway_operation(
        ActionIntent(
            policy_id, "10", "Alice"
        ),
        token,
        "legacy-unknown",
    )
    succeeded = store.begin_gateway_operation(
        ActionIntent(
            policy_id, "10", "Alice"
        ),
        token,
        "legacy-succeeded",
    )
    failed = store.begin_gateway_operation(
        ActionIntent(policy_id, "10", "Alice"),
        token,
        "legacy-failed",
    )
    denied = store.begin_gateway_operation(
        ActionIntent(policy_id, "200", "Alice"),
        token,
        "legacy-denied",
    )
    disallowed_approved = store.begin_gateway_operation(
        ActionIntent(policy_id, "200", "Alice"),
        token,
        "legacy-disallowed-approved",
    )
    assert all(item is not None for item in (
        approved, executing, unknown, succeeded, failed, denied, disallowed_approved
    ))

    # Recreate the pre-outbox database shape: operations and their existing
    # audit history remain, but the durable worker outbox table does not.
    connection = sqlite3.connect(path)
    try:
        connection.execute("DROP TABLE gateway_execution_jobs")
        connection.execute(
            "UPDATE gateway_operations SET status = 'EXECUTING' WHERE operation_id = ?",
            (executing["operation_id"],),
        )
        connection.execute(
            "UPDATE gateway_operations SET status = 'UNKNOWN' WHERE operation_id = ?",
            (unknown["operation_id"],),
        )
        connection.execute(
            "UPDATE gateway_operations SET status = 'SUCCEEDED' WHERE operation_id = ?",
            (succeeded["operation_id"],),
        )
        connection.execute(
            "UPDATE gateway_operations SET status = 'FAILED' WHERE operation_id = ?",
            (failed["operation_id"],),
        )
        connection.execute(
            "UPDATE gateway_operations SET status = 'APPROVED', allowed = 0 WHERE operation_id = ?",
            (disallowed_approved["operation_id"],),
        )
        connection.commit()
    finally:
        connection.close()

    migrated = SQLitePolicyStore(path)

    assert migrated.get_gateway_execution_status(approved["operation_id"]) == "QUEUED"
    assert migrated.get_gateway_execution_status(executing["operation_id"]) is None
    assert migrated.get_gateway_execution_status(unknown["operation_id"]) is None
    assert migrated.get_gateway_execution_status(succeeded["operation_id"]) is None
    assert migrated.get_gateway_execution_status(failed["operation_id"]) is None
    assert migrated.get_gateway_execution_status(denied["operation_id"]) is None
    assert migrated.get_gateway_execution_status(disallowed_approved["operation_id"]) is None

    replay = migrated.begin_gateway_operation(
        ActionIntent(policy_id, "10", "Alice"), token, "legacy-approved"
    )
    assert replay is not None
    assert replay["operation_id"] == approved["operation_id"]
    assert replay["execution_status"] == "QUEUED"

    connection = sqlite3.connect(path)
    try:
        events = connection.execute(
            """SELECT event_type, previous_status, new_status
            FROM gateway_operation_events
            WHERE operation_id = ?
            ORDER BY event_id""",
            (approved["operation_id"],),
        ).fetchall()
        assert events == [
            ("OPERATION_CREATED", None, "APPROVED"),
            ("EXECUTION_JOB_BACKFILL", "APPROVED", "APPROVED"),
        ]
    finally:
        connection.close()

    # Reopening the store must not duplicate the job or migration audit event.
    SQLitePolicyStore(path)
    connection = sqlite3.connect(path)
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM gateway_execution_jobs WHERE operation_id = ?",
            (approved["operation_id"],),
        ).fetchone()[0] == 1
        assert connection.execute(
            """SELECT COUNT(*) FROM gateway_operation_events
            WHERE operation_id = ? AND event_type = 'EXECUTION_JOB_BACKFILL'""",
            (approved["operation_id"],),
        ).fetchone()[0] == 1
    finally:
        connection.close()


@pytest.mark.parametrize("reservation_path", ["legacy", "gateway"])
def test_reservation_day_is_sampled_after_acquiring_write_lock(
    tmp_path, monkeypatch, reservation_path
):
    import agentguard.storage as storage_module

    token = "cross-midnight-agent-token"
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    store = SQLitePolicyStore(tmp_path / f"{reservation_path}.db")
    policy_id = store.create_policy(make_policy("100"), token_hash)
    intent = ActionIntent(policy_id, "10", "Alice")
    original_connect = store._connect
    lock_connection = original_connect()
    lock_connection.execute("BEGIN IMMEDIATE")
    begin_attempted = Event()
    lock_acquired = Event()

    class LockAwareDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            assert lock_acquired.is_set(), "clock sampled before BEGIN IMMEDIATE"
            return datetime(2026, 11, 4, 0, 0, 1, tzinfo=timezone.utc)

    class ConnectionProxy:
        def __init__(self, connection):
            self._connection = connection

        def execute(self, sql, *args):
            if sql.strip().upper() == "BEGIN IMMEDIATE":
                begin_attempted.set()
            result = self._connection.execute(sql, *args)
            if sql.strip().upper() == "BEGIN IMMEDIATE":
                lock_acquired.set()
            return result

        def __getattr__(self, name):
            return getattr(self._connection, name)

    def tracked_connect():
        return ConnectionProxy(original_connect())

    monkeypatch.setattr(store, "_connect", tracked_connect)
    monkeypatch.setattr(storage_module, "datetime", LockAwareDateTime)

    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            if reservation_path == "legacy":
                future = pool.submit(
                    store.evaluate_and_reserve,
                    policy_id,
                    "10",
                    "Alice",
                    "cross-midnight",
                )
            else:
                future = pool.submit(
                    store.begin_gateway_operation,
                    intent,
                    token,
                    "cross-midnight",
                )
            assert begin_attempted.wait(timeout=3)
            lock_connection.commit()
            result = future.result(timeout=10)
    finally:
        if lock_connection.in_transaction:
            lock_connection.rollback()
        lock_connection.close()

    if reservation_path == "legacy":
        assert result is not None and result.allowed
        request_id = "cross-midnight"
    else:
        assert result is not None and result["allowed"]
        request_id = f"gateway:{result['operation_id']}"

    connection = original_connect()
    try:
        row = connection.execute(
            "SELECT utc_day FROM daily_reservations WHERE policy_id = ? AND request_id = ?",
            (policy_id, request_id),
        ).fetchone()
    finally:
        connection.close()

    assert row["utc_day"] == "2026-11-04"



def test_foreign_keys_are_enabled_and_enforced_on_each_connection(tmp_path):
    store = SQLitePolicyStore(tmp_path / "foreign-keys.db")

    connection = store._connect()
    try:
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """INSERT INTO daily_reservations (
                    policy_id, request_id, utc_day, amount, recipient,
                    allowed, reason_code, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                ("missing-policy", "request-1", "2026-11-12", "1", "Alice", 1, "ALLOW", "Allowed"),
            )

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """INSERT INTO gateway_operations (
                    operation_id, policy_id, idempotency_key, canonical_intent,
                    status, allowed, reason_code, reason, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                ("missing-operation", "missing-policy", "key-1", "{}", "APPROVED", 1,
                 "ALLOW", "Allowed", "2026-11-12T00:00:00+00:00", "2026-11-12T00:00:00+00:00"),
            )

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """INSERT INTO gateway_operation_events (
                    operation_id, new_status, event_type, actor_type,
                    actor_id, reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                ("missing-operation", "APPROVED", "TEST", "SYSTEM", "test", "test",
                 "2026-11-12T00:00:00+00:00"),
            )

        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                """INSERT INTO gateway_execution_jobs (
                    operation_id, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?)""",
                ("missing-operation", "QUEUED", "2026-11-12T00:00:00+00:00",
                 "2026-11-12T00:00:00+00:00"),
            )
    finally:
        connection.close()

    second_connection = store._connect()
    try:
        assert second_connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    finally:
        second_connection.close()



def test_existing_execution_job_table_migrates_to_support_cancelled(tmp_path):
    path = tmp_path / "legacy-jobs.db"
    store = SQLitePolicyStore(path)
    token = "legacy-agent-token"
    policy_id = store.create_policy(
        make_policy("100"),
        hashlib.sha256(token.encode("utf-8")).hexdigest(),
    )
    operation = store.begin_gateway_operation(
        ActionIntent(policy_id, "10", "Alice"), token, "legacy-job"
    )
    assert operation is not None

    # Recreate the pre-CANCELLED table shape to exercise an actual upgrade.
    connection = sqlite3.connect(path)
    try:
        connection.execute("DROP INDEX idx_gateway_execution_jobs_claim")
        connection.execute(
            "ALTER TABLE gateway_execution_jobs RENAME TO gateway_execution_jobs_new"
        )
        connection.execute(
            """CREATE TABLE gateway_execution_jobs (
                operation_id TEXT PRIMARY KEY,
                status TEXT NOT NULL CHECK (status IN (
                    'QUEUED', 'LEASED', 'DISPATCH_STARTED', 'COMPLETED', 'UNKNOWN'
                )),
                fencing_token INTEGER NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
                worker_id TEXT,
                lease_expires_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (operation_id) REFERENCES gateway_operations(operation_id)
            )"""
        )
        connection.execute(
            """INSERT INTO gateway_execution_jobs
            SELECT operation_id, status, fencing_token, worker_id,
                   lease_expires_at, created_at, updated_at
            FROM gateway_execution_jobs_new"""
        )
        connection.execute("DROP TABLE gateway_execution_jobs_new")
        connection.execute(
            """CREATE INDEX idx_gateway_execution_jobs_claim
            ON gateway_execution_jobs(status, lease_expires_at, created_at)"""
        )
        connection.commit()
    finally:
        connection.close()

    upgraded = SQLitePolicyStore(path)
    schema = sqlite3.connect(path)
    try:
        table_sql = schema.execute(
            """SELECT sql FROM sqlite_master
            WHERE type = 'table' AND name = 'gateway_execution_jobs'"""
        ).fetchone()[0]
    finally:
        schema.close()

    assert "'CANCELLED'" in table_sql
    assert upgraded.rotate_agent_token(
        policy_id, hashlib.sha256(b"upgraded-token").hexdigest()
    ) is True
    assert upgraded.get_gateway_execution_status(operation["operation_id"]) == "CANCELLED"


def test_gateway_event_hash_chain_verifies_and_detects_event_tampering(tmp_path):
    store = SQLitePolicyStore(tmp_path / "audit-hash-tamper.db")
    token = "audit-agent-token"
    policy_id = store.create_policy(
        Policy("100", "200", ["Alice"]),
        hashlib.sha256(token.encode()).hexdigest(),
    )
    operation = store.begin_gateway_operation(
        ActionIntent(policy_id, "10", "Alice"), token, "audit-hash-tamper"
    )
    operation_id = operation["operation_id"]

    result = store.verify_gateway_operation_events(operation_id)
    assert result is not None
    assert result["valid"] is True
    assert result["event_count"] == 1

    connection = store._connect()
    try:
        connection.execute(
            "UPDATE gateway_operation_events SET reason = ? WHERE operation_id = ?",
            ("tampered reason", operation_id),
        )
        connection.commit()
    finally:
        connection.close()

    result = store.verify_gateway_operation_events(operation_id)
    assert result is not None
    assert result["valid"] is False
    assert result["reason_code"] == "EVENT_HASH_MISMATCH"


def test_gateway_event_hash_chain_detects_deleted_middle_event(tmp_path):
    store = SQLitePolicyStore(tmp_path / "audit-hash-middle.db")
    token = "audit-agent-token"
    policy_id = store.create_policy(
        Policy("100", "200", ["Alice"]),
        hashlib.sha256(token.encode()).hexdigest(),
    )
    operation = store.begin_gateway_operation(
        ActionIntent(policy_id, "10", "Alice"), token, "audit-hash-middle"
    )
    operation_id = operation["operation_id"]
    assert store.claim_gateway_operation(operation_id, token) is True
    assert store.complete_gateway_operation(
        operation_id, "SUCCEEDED", "Execution completed."
    ) is True
    events = store.list_gateway_operation_events(operation_id)
    assert events is not None and len(events) >= 3

    connection = store._connect()
    try:
        connection.execute(
            "DELETE FROM gateway_operation_events WHERE event_id = ?",
            (events[1]["event_id"],),
        )
        connection.commit()
    finally:
        connection.close()

    result = store.verify_gateway_operation_events(operation_id)
    assert result is not None
    assert result["valid"] is False
    assert result["reason_code"] == "PREVIOUS_HASH_MISMATCH"


def test_gateway_event_hash_chain_detects_deleted_tail_event(tmp_path):
    store = SQLitePolicyStore(tmp_path / "audit-hash-tail.db")
    token = "audit-agent-token"
    policy_id = store.create_policy(
        Policy("100", "200", ["Alice"]),
        hashlib.sha256(token.encode()).hexdigest(),
    )
    operation = store.begin_gateway_operation(
        ActionIntent(policy_id, "10", "Alice"), token, "audit-hash-tail"
    )
    operation_id = operation["operation_id"]

    connection = store._connect()
    try:
        event = connection.execute(
            """SELECT event_id FROM gateway_operation_events
            WHERE operation_id = ? ORDER BY event_id DESC LIMIT 1""",
            (operation_id,),
        ).fetchone()
        connection.execute(
            "DELETE FROM gateway_operation_events WHERE event_id = ?",
            (event["event_id"],),
        )
        connection.commit()
    finally:
        connection.close()

    result = store.verify_gateway_operation_events(operation_id)
    assert result is not None
    assert result["valid"] is False
    assert result["reason_code"] == "EVENT_COUNT_MISMATCH"


def test_gateway_event_verification_rejects_malformed_hash_text(tmp_path):
    store = SQLitePolicyStore(tmp_path / "audit-hash-malformed.db")
    token = "audit-agent-token"
    policy_id = store.create_policy(
        Policy("100", "200", ["Alice"]),
        hashlib.sha256(token.encode()).hexdigest(),
    )
    operation = store.begin_gateway_operation(
        ActionIntent(policy_id, "10", "Alice"), token, "audit-hash-malformed"
    )

    connection = store._connect()
    try:
        connection.execute(
            "UPDATE gateway_operation_events SET event_hash = ? WHERE operation_id = ?",
            ("not-a-valid-hash-🔒", operation["operation_id"]),
        )
        connection.commit()
    finally:
        connection.close()

    result = store.verify_gateway_operation_events(operation["operation_id"])
    assert result is not None
    assert result["valid"] is False
    assert result["reason_code"] == "EVENT_HASH_MISMATCH"


def test_installation_id_is_created_once_and_persists_after_reopening(tmp_path):
    path = tmp_path / "installation-id.db"

    first_store = SQLitePolicyStore(path)
    first_id = first_store.get_installation_id()

    assert str(uuid.UUID(first_id)) == first_id
    assert SQLitePolicyStore(path).get_installation_id() == first_id


def test_existing_database_migration_creates_installation_id(tmp_path):
    path = tmp_path / "legacy-installation.db"
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            """CREATE TABLE policies (
                policy_id TEXT PRIMARY KEY,
                max_transaction TEXT NOT NULL,
                daily_limit TEXT NOT NULL,
                allowed_recipients TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"""
        )
        connection.execute(
            "INSERT INTO policies VALUES (?, ?, ?, ?, ?)",
            ("legacy-policy", "100", "200", '["alice"]', "2026-11-01T00:00:00+00:00"),
        )
        connection.commit()
    finally:
        connection.close()

    migrated = SQLitePolicyStore(path)

    assert str(uuid.UUID(migrated.get_installation_id())) == migrated.get_installation_id()
    assert migrated.get_policy("legacy-policy") is not None


def test_missing_installation_id_fails_closed(tmp_path):
    path = tmp_path / "missing-installation-id.db"
    SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "DELETE FROM agentguard_metadata WHERE key = 'installation_id'"
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="Installation ID is missing"):
        SQLitePolicyStore(path)


def test_missing_installation_metadata_table_fails_closed(tmp_path):
    path = tmp_path / "missing-installation-table.db"
    SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        connection.execute("DROP TABLE agentguard_metadata")
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="metadata table is missing"):
        SQLitePolicyStore(path)



def _create_evm_operation_for_storage(
    store, *, token="evm-storage-agent-token", max_fee_per_gas=10**15,
    remove_authorization=True,
):
    recipient = "0x" + "11" * 20
    sender = "0x" + "22" * 20
    transaction = EVMTransaction(
        from_address=sender,
        to=recipient,
        nonce=3,
        max_priority_fee_per_gas=1,
        max_fee_per_gas=max_fee_per_gas,
        gas_limit=21_000,
        value=100,
    )
    policy = Policy(
        str(transaction.value),
        str(transaction.maximum_debit),
        [recipient],
        chain_id="eip155:11155111",
        max_gas_cost=transaction.maximum_gas_cost,
        max_gas_limit=transaction.gas_limit,
        max_fee_per_gas=transaction.max_fee_per_gas,
    )
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    policy_id = store.create_policy(policy, token_hash)
    operation = store.begin_evm_gateway_operation(
        policy_id,
        transaction,
        token,
        "evm-storage-idempotency-key",
    )
    assert operation is not None and operation["allowed"] is True
    decision = Decision(
        True,
        DecisionReason.ALLOWED,
        "EVM transaction is allowed by the policy.",
    )
    binding = EVMAuthorizationBinding(
        operation["operation_id"], policy_id, transaction, decision
    )
    if remove_authorization:
        connection = store._connect()
        try:
            connection.execute(
                "DELETE FROM evm_nonce_occupancies WHERE operation_id = ?",
                (operation["operation_id"],),
            )
            connection.execute(
                "DELETE FROM evm_authorizations WHERE operation_id = ?",
                (operation["operation_id"],),
            )
            connection.commit()
        finally:
            connection.close()
    return operation, binding


def test_evm_authorization_is_persisted_with_uint256_values_as_text(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-authorization.db")
    operation, binding = _create_evm_operation_for_storage(store)

    connection = store._connect()
    try:
        connection.execute("BEGIN IMMEDIATE")
        store._insert_evm_authorization(
            connection, binding, "2026-12-06T12:00:00+00:00"
        )
        connection.commit()
        raw = connection.execute(
            """SELECT value_wei, maximum_gas_cost_wei, maximum_debit_wei
            FROM evm_authorizations WHERE operation_id = ?""",
            (operation["operation_id"],),
        ).fetchone()
        assert all(isinstance(value, str) for value in raw)
    finally:
        connection.close()

    stored = store.get_evm_authorization(operation["operation_id"])
    assert stored is not None
    assert stored["policy_id"] == binding.policy_id
    assert stored["chain_id"] == "11155111"
    assert stored["sender"] == binding.sender
    assert stored["recipient"] == binding.recipient
    assert stored["tx_digest"] == binding.tx_digest
    assert stored["value_wei"] == str(binding.value_wei)
    assert stored["maximum_gas_cost_wei"] == str(binding.maximum_gas_cost_wei)
    assert stored["maximum_debit_wei"] == str(binding.maximum_debit_wei)
    assert stored["canonical_json"] == binding.canonical_json
    assert int(stored["maximum_debit_wei"]) > 2**63 - 1


def test_evm_authorization_insert_rejects_mismatched_reservation(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-authorization-mismatch.db")
    operation, binding = _create_evm_operation_for_storage(store)
    changed_transaction = EVMTransaction(
        from_address=binding.sender,
        to=binding.recipient,
        nonce=4,
        max_priority_fee_per_gas=1,
        max_fee_per_gas=10**15,
        gas_limit=21_000,
        value=101,
    )
    changed_binding = EVMAuthorizationBinding(
        operation["operation_id"],
        binding.policy_id,
        changed_transaction,
        binding.decision,
    )

    connection = store._connect()
    try:
        connection.execute("BEGIN IMMEDIATE")
        with pytest.raises(ValueError, match="canonical gateway intent"):
            store._insert_evm_authorization(
                connection, changed_binding, "2026-12-06T12:00:00+00:00"
            )
        connection.rollback()
    finally:
        connection.close()

    assert store.get_evm_authorization(operation["operation_id"]) is None


def test_evm_authorization_insert_is_rolled_back_with_caller_transaction(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-authorization-rollback.db")
    operation, binding = _create_evm_operation_for_storage(store)

    connection = store._connect()
    try:
        connection.execute("BEGIN IMMEDIATE")
        store._insert_evm_authorization(
            connection, binding, "2026-12-06T12:00:00+00:00"
        )
        connection.rollback()
    finally:
        connection.close()

    assert store.get_evm_authorization(operation["operation_id"]) is None


def test_evm_authorization_is_unique_per_operation(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-authorization-unique.db")
    operation, binding = _create_evm_operation_for_storage(store)

    connection = store._connect()
    try:
        connection.execute("BEGIN IMMEDIATE")
        store._insert_evm_authorization(
            connection, binding, "2026-12-06T12:00:00+00:00"
        )
        with pytest.raises(sqlite3.IntegrityError):
            store._insert_evm_authorization(
                connection, binding, "2026-12-06T12:01:00+00:00"
            )
        connection.rollback()
    finally:
        connection.close()

    assert store.get_evm_authorization(operation["operation_id"]) is None



def test_evm_authorization_insert_requires_active_sqlite_transaction(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-authorization-no-transaction.db")
    _, binding = _create_evm_operation_for_storage(store)

    connection = store._connect()
    try:
        with pytest.raises(RuntimeError, match="inside the caller's SQLite transaction"):
            store._insert_evm_authorization(
                connection, binding, "2026-12-06T12:00:00+00:00"
            )
    finally:
        connection.close()



def test_evm_authorization_rejects_boolean_intent_version(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-authorization-version.db")
    operation, binding = _create_evm_operation_for_storage(store)
    connection = store._connect()
    try:
        connection.execute(
            "UPDATE gateway_operations SET canonical_intent = ? WHERE operation_id = ?",
            (
                '{"amount":"' + str(binding.maximum_debit_wei)
                + '","chain_id":"eip155:11155111","policy_id":"'
                + binding.policy_id + '","recipient":"' + binding.recipient
                + '","version":true}',
                operation["operation_id"],
            ),
        )
        connection.commit()
        connection.execute("BEGIN IMMEDIATE")
        with pytest.raises(ValueError, match="canonical gateway intent"):
            store._insert_evm_authorization(
                connection, binding, "2026-12-06T12:00:00+00:00"
            )
        connection.rollback()
    finally:
        connection.close()



def test_begin_evm_gateway_operation_atomically_persists_authorization_and_reservation(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-gateway-atomic.db")
    operation, binding = _create_evm_operation_for_storage(
        store, remove_authorization=False
    )

    stored = store.get_evm_authorization(operation["operation_id"])
    assert operation["status"] == "APPROVED"
    assert operation["execution_status"] is None
    assert operation["reservation_status"] == "RESERVED"
    assert stored is not None
    assert stored["canonical_json"] == binding.canonical_json
    assert stored["maximum_debit_wei"] == str(binding.maximum_debit_wei)
    assert store.get_gateway_execution_status(operation["operation_id"]) is None


def test_evm_gateway_idempotency_binds_every_transaction_field(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-gateway-idempotency.db")
    operation, binding = _create_evm_operation_for_storage(
        store, remove_authorization=False
    )
    repeated = store.begin_evm_gateway_operation(
        binding.policy_id,
        binding.transaction,
        "evm-storage-agent-token",
        "evm-storage-idempotency-key",
    )
    assert repeated is not None
    assert repeated["operation_id"] == operation["operation_id"]

    changed = EVMTransaction(
        from_address=binding.sender,
        to=binding.recipient,
        nonce=binding.transaction.nonce + 1,
        max_priority_fee_per_gas=binding.transaction.max_priority_fee_per_gas,
        max_fee_per_gas=binding.transaction.max_fee_per_gas,
        gas_limit=binding.transaction.gas_limit,
        value=binding.transaction.value,
    )
    with pytest.raises(IdempotencyConflict):
        store.begin_evm_gateway_operation(
            binding.policy_id,
            changed,
            "evm-storage-agent-token",
            "evm-storage-idempotency-key",
        )


def test_evm_gateway_daily_limit_reserves_value_plus_maximum_gas(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-gateway-daily.db")
    token = "evm-daily-token"
    recipient = "0x" + "11" * 20
    transaction = EVMTransaction(
        from_address="0x" + "22" * 20,
        to=recipient,
        nonce=1,
        max_priority_fee_per_gas=1,
        max_fee_per_gas=10,
        gas_limit=21_000,
        value=100,
    )
    policy = Policy("100", str(transaction.maximum_debit), [recipient], "eip155:11155111", max_gas_cost=transaction.maximum_gas_cost, max_gas_limit=transaction.gas_limit, max_fee_per_gas=transaction.max_fee_per_gas)
    policy_id = store.create_policy(
        policy, hashlib.sha256(token.encode()).hexdigest()
    )
    first = store.begin_evm_gateway_operation(
        policy_id, transaction, token, "first-evm-spend"
    )
    second_tx = EVMTransaction(
        from_address=transaction.from_address,
        to=recipient,
        nonce=2,
        max_priority_fee_per_gas=1,
        max_fee_per_gas=10,
        gas_limit=21_000,
        value=0,
    )
    second = store.begin_evm_gateway_operation(
        policy_id, second_tx, token, "second-evm-spend"
    )

    assert first is not None and first["allowed"] is True
    assert second is not None and second["allowed"] is False
    assert second["reason_code"] == DecisionReason.DAILY_LIMIT_EXCEEDED.value
    assert store.get_evm_authorization(first["operation_id"]) is not None
    assert store.get_evm_authorization(second["operation_id"]) is None


def test_generic_reservation_paths_reject_evm_policies(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-generic-block.db")
    token = "evm-generic-token"
    recipient = "0x" + "11" * 20
    policy_id = store.create_policy(
        Policy("100", "1000000", [recipient], "eip155:11155111"),
        hashlib.sha256(token.encode()).hexdigest(),
    )
    with pytest.raises(ValueError, match="EVM transaction evaluation"):
        store.evaluate_and_reserve_authenticated(
            policy_id, token, "1", recipient, "legacy-check"
        )
    intent = ActionIntent(policy_id, "1", recipient, chain_id="eip155:11155111")
    with pytest.raises(ValueError, match="begin_evm_gateway_operation"):
        store.begin_gateway_operation(intent, token, "legacy-gateway")


def test_evm_gateway_rejects_ambiguous_legacy_reservations(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-legacy-reservation.db")
    token = "evm-legacy-token"
    recipient = "0x" + "11" * 20
    policy_id = store.create_policy(
        Policy("100", "1000000", [recipient], "eip155:11155111", max_gas_cost=210_000, max_gas_limit=21_000, max_fee_per_gas=10),
        hashlib.sha256(token.encode()).hexdigest(),
    )
    connection = store._connect()
    try:
        connection.execute(
            """INSERT INTO daily_reservations
            (policy_id, request_id, utc_day, amount, recipient, allowed,
             reason_code, reason, reservation_status)
            VALUES (?, ?, ?, ?, ?, 1, 'allowed', 'legacy reservation', 'SETTLED')""",
            (policy_id, "legacy-request", "2026-12-06", "1", recipient),
        )
        connection.commit()
    finally:
        connection.close()

    transaction = EVMTransaction(
        from_address="0x" + "22" * 20,
        to=recipient,
        nonce=1,
        max_priority_fee_per_gas=1,
        max_fee_per_gas=10,
        gas_limit=21_000,
        value=0,
    )
    with pytest.raises(ValueError, match="ambiguous wei accounting"):
        store.begin_evm_gateway_operation(
            policy_id, transaction, token, "new-evm-request",
            now=datetime(2026, 12, 6, tzinfo=timezone.utc),
        )



def test_evm_gateway_rolls_back_operation_and_reservation_if_binding_insert_fails(
    tmp_path, monkeypatch
):
    store = SQLitePolicyStore(tmp_path / "evm-gateway-rollback.db")
    token = "evm-rollback-token"
    recipient = "0x" + "11" * 20
    transaction = EVMTransaction(
        from_address="0x" + "22" * 20,
        to=recipient,
        nonce=1,
        max_priority_fee_per_gas=1,
        max_fee_per_gas=10,
        gas_limit=21_000,
        value=100,
    )
    policy_id = store.create_policy(
        Policy("100", str(transaction.maximum_debit), [recipient], "eip155:11155111", max_gas_cost=transaction.maximum_gas_cost, max_gas_limit=transaction.gas_limit, max_fee_per_gas=transaction.max_fee_per_gas),
        hashlib.sha256(token.encode()).hexdigest(),
    )

    def fail_insert(*args, **kwargs):
        raise RuntimeError("simulated binding persistence failure")

    monkeypatch.setattr(store, "_insert_evm_authorization", fail_insert)
    with pytest.raises(RuntimeError, match="simulated binding persistence failure"):
        store.begin_evm_gateway_operation(
            policy_id, transaction, token, "evm-rollback"
        )

    connection = store._connect()
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM gateway_operations WHERE policy_id = ?",
            (policy_id,),
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM daily_reservations WHERE policy_id = ?",
            (policy_id,),
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_authorizations WHERE policy_id = ?",
            (policy_id,),
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM gateway_operation_events"
        ).fetchone()[0] == 0
    finally:
        connection.close()



def test_legacy_evm_operations_cannot_be_dispatched_by_generic_gateway_or_worker(
    tmp_path
):
    store = SQLitePolicyStore(tmp_path / "legacy-evm-worker.db")
    token = "legacy-evm-worker-token"
    recipient = "0x" + "11" * 20
    policy_id = store.create_policy(
        Policy("100", "1000000", [recipient], "eip155:11155111"),
        hashlib.sha256(token.encode()).hexdigest(),
    )
    operation_id = str(uuid.uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()
    connection = store._connect()
    try:
        connection.execute(
            """INSERT INTO gateway_operations (
                operation_id, policy_id, idempotency_key, canonical_intent,
                status, allowed, reason_code, reason, created_at, updated_at
            ) VALUES (?, ?, ?, '{}', 'APPROVED', 1, 'allowed', 'legacy', ?, ?)""",
            (operation_id, policy_id, "legacy-evm-job", timestamp, timestamp),
        )
        connection.execute(
            """INSERT INTO gateway_execution_jobs (
                operation_id, status, fencing_token, worker_id,
                lease_expires_at, created_at, updated_at
            ) VALUES (?, 'QUEUED', 0, NULL, NULL, ?, ?)""",
            (operation_id, timestamp, timestamp),
        )
        connection.commit()
    finally:
        connection.close()

    assert store.claim_execution_job("generic-worker") is None
    assert store.claim_gateway_operation(operation_id, token) is False

    connection = store._connect()
    try:
        connection.execute(
            """UPDATE gateway_execution_jobs
            SET status = 'LEASED', fencing_token = 1, worker_id = 'old-worker',
                lease_expires_at = ?, updated_at = ?
            WHERE operation_id = ?""",
            (
                (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat(),
                timestamp,
                operation_id,
            ),
        )
        connection.commit()
    finally:
        connection.close()

    assert store.start_execution_job(operation_id, "old-worker", 1) is False
    assert store.get_gateway_operation_by_id(operation_id)["status"] == "APPROVED"



def test_evm_gas_caps_round_trip_through_policy_storage(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-gas-policy.db")
    recipient = "0x" + "11" * 20
    policy = Policy(
        "100",
        "100000",
        [recipient],
        chain_id="eip155:11155111",
        max_gas_cost=42_000,
        max_gas_limit=21_000,
        max_fee_per_gas=2,
    )
    policy_id = store.create_policy(policy)
    loaded = store.get_policy(policy_id)

    assert loaded is not None
    assert loaded.max_gas_cost == 42_000
    assert loaded.max_gas_limit == 21_000
    assert loaded.max_fee_per_gas == 2
    assert policy_fingerprint(loaded) == policy_fingerprint(policy)



def test_evm_gateway_fails_closed_for_legacy_policy_without_gas_caps(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-legacy-no-caps.db")
    token = "legacy-evm-no-caps-token"
    recipient = "0x" + "11" * 20
    policy_id = store.create_policy(
        Policy("100", "1000000", [recipient], chain_id="eip155:11155111"),
        hashlib.sha256(token.encode()).hexdigest(),
    )
    transaction = EVMTransaction(
        from_address="0x" + "22" * 20,
        to=recipient,
        nonce=1,
        max_priority_fee_per_gas=1,
        max_fee_per_gas=10,
        gas_limit=21_000,
        value=1,
    )

    with pytest.raises(ValueError, match="missing required gas caps"):
        store.begin_evm_gateway_operation(
            policy_id, transaction, token, "legacy-without-gas-caps"
        )
