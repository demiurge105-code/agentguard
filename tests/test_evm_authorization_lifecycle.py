from concurrent.futures import ThreadPoolExecutor
import hashlib
import sqlite3
from datetime import datetime, timezone
import uuid

import pytest
from httpx import ASGITransport, AsyncClient

from agentguard.api import create_app
from agentguard.policy import Policy
from agentguard.storage import SQLitePolicyStore


RECIPIENT = "0x" + "11" * 20
SENDER = "0x" + "22" * 20
ADMIN_TOKEN = "test-admin-token"
AGENT_TOKEN = "evm-lifecycle-agent-token"


def make_store(path, daily_limit="500000"):
    store = SQLitePolicyStore(path)
    policy_id = store.create_policy(
        Policy(
            "200",
            daily_limit,
            [RECIPIENT],
            chain_id="eip155:11155111",
            max_gas_cost=21_000 * 10,
            max_gas_limit=21_000,
            max_fee_per_gas=10,
        ),
        hashlib.sha256(AGENT_TOKEN.encode("utf-8")).hexdigest(),
    )
    return store, policy_id


def make_transaction(**overrides):
    from agentguard.chains.transactions import EVMTransaction

    values = {
        "from_address": SENDER,
        "to": RECIPIENT,
        "nonce": 1,
        "max_priority_fee_per_gas": 1,
        "max_fee_per_gas": 10,
        "gas_limit": 21_000,
        "value": 100,
    }
    values.update(overrides)
    return EVMTransaction(**values)


def submit(store, policy_id, key="lifecycle", *, now=None, nonce=1, sender=SENDER):
    return store.begin_evm_gateway_operation(
        policy_id,
        make_transaction(nonce=nonce, from_address=sender),
        AGENT_TOKEN,
        key,
        now=now or datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc),
    )


def test_revocation_releases_budget_and_records_audit_event(tmp_path):
    store, policy_id = make_store(tmp_path / "revoke.db")
    operation = submit(store, policy_id)

    assert operation is not None and operation["allowed"] is True
    assert operation["reservation_status"] == "RESERVED"

    result = store.revoke_evm_authorization(
        operation["operation_id"],
        "Owner cancelled the pending transaction.",
        now=datetime(2026, 12, 7, 12, 1, tzinfo=timezone.utc),
    )

    assert result == {
        "operation_id": operation["operation_id"],
        "revoked_at": "2026-12-07T12:01:00+00:00",
        "already_revoked": False,
    }
    authorization = store.get_evm_authorization(operation["operation_id"])
    assert authorization is not None
    assert authorization["revoked_at"] == result["revoked_at"]

    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    assert inspected["status"] == "APPROVED"
    assert inspected["reservation_status"] == "RELEASED"

    events = store.list_gateway_operation_events(operation["operation_id"])
    assert events[-1]["event_type"] == "EVM_AUTHORIZATION_REVOKED"
    assert events[-1]["reason"] == "Owner cancelled the pending transaction."
    integrity = store.verify_gateway_operation_events(operation["operation_id"])
    assert integrity is not None and integrity["valid"] is True

    # The released maximum-debit reservation no longer blocks the next valid
    # transaction in the same UTC day.
    retry = submit(store, policy_id)
    assert retry is not None
    assert retry["operation_id"] == operation["operation_id"]
    assert retry["authorization_status"] == "REVOKED"
    assert retry["reservation_status"] == "RELEASED"

    next_operation = submit(store, policy_id, "after-revoke")
    assert next_operation is not None and next_operation["allowed"] is True


def test_revocation_is_idempotent_and_concurrent_calls_append_one_event(tmp_path):
    store, policy_id = make_store(tmp_path / "revoke-race.db")
    operation = submit(store, policy_id)

    def revoke(index):
        return store.revoke_evm_authorization(
            operation["operation_id"],
            f"Owner revocation request {index}.",
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(revoke, range(8)))

    assert sum(result["already_revoked"] is False for result in results) == 1
    assert sum(result["already_revoked"] is True for result in results) == 7
    events = store.list_gateway_operation_events(operation["operation_id"])
    assert sum(event["event_type"] == "EVM_AUTHORIZATION_REVOKED" for event in events) == 1


def test_revocation_audit_failure_rolls_back_authorization_and_reservation(
    tmp_path, monkeypatch
):
    store, policy_id = make_store(tmp_path / "revoke-rollback.db")
    operation = submit(store, policy_id)

    def fail_audit(*args, **kwargs):
        raise RuntimeError("audit write failed")

    monkeypatch.setattr(store, "_insert_gateway_event", fail_audit)
    with pytest.raises(RuntimeError, match="audit write failed"):
        store.revoke_evm_authorization(
            operation["operation_id"],
            "Owner requested revocation.",
        )

    authorization = store.get_evm_authorization(operation["operation_id"])
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    connection = store._connect()
    try:
        occupancy = connection.execute(
            "SELECT status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
    finally:
        connection.close()
    assert authorization["revoked_at"] is None
    assert inspected["reservation_status"] == "RESERVED"
    assert occupancy["status"] == "RESERVED"
    assert len(store.list_gateway_operation_events(operation["operation_id"])) == 1


def test_revocation_rejects_invalid_reason_and_unknown_authorization(tmp_path):
    store, policy_id = make_store(tmp_path / "revoke-validation.db")

    with pytest.raises(ValueError, match="Revocation reason"):
        store.revoke_evm_authorization(str(uuid.uuid4()), "   ")

    assert store.revoke_evm_authorization(
        str(uuid.uuid4()),
        "No such authorization.",
    ) is None


@pytest.mark.anyio
async def test_evm_authorization_revocation_endpoint_is_owner_only_and_idempotent(
    tmp_path,
):
    store, policy_id = make_store(tmp_path / "revoke-api.db")
    app = create_app(store, ADMIN_TOKEN)
    operation = submit(store, policy_id)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        path = (
            f"/gateway/evm/operations/{operation['operation_id']}"
            "/revoke-authorization"
        )
        agent = await client.post(
            path,
            json={"reason": "Owner cancelled this operation."},
            headers={"Authorization": f"Bearer {AGENT_TOKEN}"},
        )
        owner_headers = {"Authorization": f"Bearer {ADMIN_TOKEN}"}
        first = await client.post(
            path,
            json={"reason": "Owner cancelled this operation."},
            headers=owner_headers,
        )
        retry = await client.post(
            path,
            json={"reason": "Repeated owner request."},
            headers=owner_headers,
        )
        events = await client.get(
            f"/gateway/operations/{operation['operation_id']}/events",
            headers=owner_headers,
        )
        inspected = await client.get(
            f"/gateway/operations/{operation['operation_id']}",
            headers=owner_headers,
        )

    assert agent.status_code == 401
    assert first.status_code == retry.status_code == 200
    assert first.json()["authorization_status"] == "REVOKED"
    assert first.json()["already_revoked"] is False
    assert retry.json()["already_revoked"] is True
    assert inspected.status_code == 200
    assert inspected.json()["authorization_status"] == "REVOKED"
    assert inspected.json()["reservation_status"] == "RELEASED"
    assert sum(
        event["event_type"] == "EVM_AUTHORIZATION_REVOKED"
        for event in events.json()["events"]
    ) == 1


@pytest.mark.anyio
async def test_evm_authorization_revocation_endpoint_validates_reason_and_not_found(
    tmp_path,
):
    store, policy_id = make_store(tmp_path / "revoke-api-validation.db")
    app = create_app(store, ADMIN_TOKEN)
    headers = {"Authorization": f"Bearer {ADMIN_TOKEN}"}

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://test",
    ) as client:
        invalid = await client.post(
            f"/gateway/evm/operations/{uuid.uuid4()}/revoke-authorization",
            json={"reason": "   "},
            headers=headers,
        )
        missing = await client.post(
            f"/gateway/evm/operations/{uuid.uuid4()}/revoke-authorization",
            json={"reason": "No such authorization."},
            headers=headers,
        )

    assert invalid.status_code == 422
    assert missing.status_code == 404

def test_outstanding_evm_reservation_counts_after_utc_midnight(tmp_path):
    store, policy_id = make_store(
        tmp_path / "cross-midnight.db",
        daily_limit="300000",
    )
    first = submit(
        store,
        policy_id,
        "before-midnight",
        now=datetime(2026, 12, 7, 23, 59, tzinfo=timezone.utc),
    )
    assert first is not None and first["allowed"] is True
    assert first["reservation_status"] == "RESERVED"

    second = submit(
        store,
        policy_id,
        "after-midnight",
        now=datetime(2026, 12, 8, 0, 1, tzinfo=timezone.utc),
        nonce=2,
    )

    assert second is not None and second["allowed"] is False
    assert second["reason_code"] == "daily_limit_exceeded"
    assert second["reservation_status"] == "NOT_RESERVED"


def test_revoked_prior_day_evm_reservation_does_not_reduce_new_day_budget(tmp_path):
    store, policy_id = make_store(
        tmp_path / "cross-midnight-revoked.db",
        daily_limit="300000",
    )
    first = submit(
        store,
        policy_id,
        "before-midnight",
        now=datetime(2026, 12, 7, 23, 59, tzinfo=timezone.utc),
    )
    assert first is not None and first["allowed"] is True

    store.revoke_evm_authorization(
        first["operation_id"],
        "Owner cancelled before signing.",
        now=datetime(2026, 12, 8, 0, 0, tzinfo=timezone.utc),
    )
    second = submit(
        store,
        policy_id,
        "after-revoke",
        now=datetime(2026, 12, 8, 0, 1, tzinfo=timezone.utc),
    )

    assert second is not None and second["allowed"] is True
    assert second["reservation_status"] == "RESERVED"



def test_authorization_expires_at_exact_boundary_and_releases_reservation(tmp_path):
    store, policy_id = make_store(tmp_path / "expiry-boundary.db")
    issued_at = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
    operation = submit(store, policy_id, now=issued_at)

    authorization = store.get_evm_authorization(operation["operation_id"])
    assert authorization["expires_at"] == "2026-12-07T12:05:00+00:00"
    assert authorization["expired_at"] is None
    assert store.expire_evm_authorizations(
        datetime(2026, 12, 7, 12, 4, 59, 999999, tzinfo=timezone.utc)
    ) == 0
    assert store.get_gateway_operation_by_id(operation["operation_id"])["reservation_status"] == "RESERVED"

    assert store.expire_evm_authorizations(
        datetime(2026, 12, 7, 12, 5, tzinfo=timezone.utc)
    ) == 1
    expired = store.get_evm_authorization(operation["operation_id"])
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    assert expired["expired_at"] == "2026-12-07T12:05:00+00:00"
    assert inspected["authorization_status"] == "EXPIRED"
    assert inspected["reservation_status"] == "RELEASED"
    connection = store._connect()
    try:
        occupancy = connection.execute(
            "SELECT status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
        assert occupancy["status"] == "RELEASED"
    finally:
        connection.close()
    events = store.list_gateway_operation_events(operation["operation_id"])
    assert [event["event_type"] for event in events].count("EVM_AUTHORIZATION_EXPIRED") == 1
    integrity = store.verify_gateway_operation_events(operation["operation_id"])
    assert integrity is not None and integrity["valid"] is True


def test_expiry_is_idempotent_under_concurrent_calls(tmp_path):
    store, policy_id = make_store(tmp_path / "expiry-race.db")
    operation = submit(store, policy_id)
    expiry_time = datetime(2026, 12, 7, 12, 5, tzinfo=timezone.utc)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: store.expire_evm_authorizations(expiry_time), range(8)))

    assert sum(results) == 1
    events = store.list_gateway_operation_events(operation["operation_id"])
    assert sum(event["event_type"] == "EVM_AUTHORIZATION_EXPIRED" for event in events) == 1
    assert store.get_gateway_operation_by_id(operation["operation_id"])["reservation_status"] == "RELEASED"


def test_expiry_audit_failure_rolls_back_expiration_and_reservation(tmp_path, monkeypatch):
    store, policy_id = make_store(tmp_path / "expiry-rollback.db")
    operation = submit(store, policy_id)

    def fail_audit(*args, **kwargs):
        raise RuntimeError("audit write failed")

    monkeypatch.setattr(store, "_insert_gateway_event", fail_audit)
    with pytest.raises(RuntimeError, match="audit write failed"):
        store.expire_evm_authorizations(
            datetime(2026, 12, 7, 12, 5, tzinfo=timezone.utc)
        )

    authorization = store.get_evm_authorization(operation["operation_id"])
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    connection = store._connect()
    try:
        occupancy = connection.execute(
            "SELECT status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
    finally:
        connection.close()
    assert authorization["expired_at"] is None
    assert inspected["reservation_status"] == "RESERVED"
    assert occupancy["status"] == "RESERVED"
    assert len(store.list_gateway_operation_events(operation["operation_id"])) == 1


def test_claimed_authorization_is_not_expired_or_released(tmp_path):
    store, policy_id = make_store(tmp_path / "claimed-expiry.db")
    operation = submit(store, policy_id)
    store.claim_evm_authorization(
        operation["operation_id"], str(uuid.uuid4()), "test-signer",
        now=datetime(2026, 12, 7, 12, 1, tzinfo=timezone.utc),
    )

    assert store.expire_evm_authorizations(
        datetime(2026, 12, 7, 12, 10, tzinfo=timezone.utc)
    ) == 0
    authorization = store.get_evm_authorization(operation["operation_id"])
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    connection = store._connect()
    try:
        occupancy = connection.execute(
            "SELECT status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
    finally:
        connection.close()
    assert authorization["expired_at"] is None
    assert inspected["authorization_status"] == "CLAIMED"
    assert inspected["reservation_status"] == "RESERVED"
    assert occupancy["status"] == "CLAIMED"


def test_expired_idempotent_retry_does_not_reissue_or_extend_authorization(tmp_path):
    store, policy_id = make_store(tmp_path / "expiry-idempotency.db")
    operation = submit(store, policy_id)
    original = store.get_evm_authorization(operation["operation_id"])

    retry = submit(
        store,
        policy_id,
        now=datetime(2026, 12, 7, 12, 6, tzinfo=timezone.utc),
    )
    current = store.get_evm_authorization(operation["operation_id"])

    assert retry["operation_id"] == operation["operation_id"]
    assert retry["authorization_status"] == "EXPIRED"
    assert current["expires_at"] == original["expires_at"]
    assert current["expired_at"] == "2026-12-07T12:06:00+00:00"
    assert retry["reservation_status"] == "RELEASED"


def test_claimed_authorization_cannot_be_revoked(tmp_path):
    store, policy_id = make_store(tmp_path / "claimed-revoke.db")
    operation = submit(store, policy_id)
    store.claim_evm_authorization(
        operation["operation_id"], str(uuid.uuid4()), "test-signer",
        now=datetime(2026, 12, 7, 12, 1, tzinfo=timezone.utc),
    )

    with pytest.raises(RuntimeError, match="Claimed EVM authorization"):
        store.revoke_evm_authorization(
            operation["operation_id"],
            "Attempted cancellation after claim.",
            now=datetime(2026, 12, 7, 12, 2, tzinfo=timezone.utc),
        )
    authorization = store.get_evm_authorization(operation["operation_id"])
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    connection = store._connect()
    try:
        occupancy = connection.execute(
            "SELECT status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
    finally:
        connection.close()
    assert authorization["revoked_at"] is None
    assert inspected["reservation_status"] == "RESERVED"
    assert occupancy["status"] == "CLAIMED"



def _downgrade_evm_authorizations_to_legacy_schema(path):
    """Recreate the pre-expiration authorization table for migration tests."""
    connection = sqlite3.connect(path)
    try:
        connection.execute("PRAGMA foreign_keys = OFF")
        connection.execute("DROP TABLE IF EXISTS evm_nonce_occupancies")
        connection.execute(
            """CREATE TABLE evm_authorizations_legacy (
                operation_id TEXT PRIMARY KEY,
                policy_id TEXT NOT NULL,
                version INTEGER NOT NULL CHECK (version = 1),
                chain_id TEXT NOT NULL,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                tx_digest TEXT NOT NULL,
                value_wei TEXT NOT NULL,
                maximum_gas_cost_wei TEXT NOT NULL,
                maximum_debit_wei TEXT NOT NULL,
                canonical_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                revoked_at TEXT,
                FOREIGN KEY (operation_id) REFERENCES gateway_operations(operation_id),
                FOREIGN KEY (policy_id) REFERENCES policies(policy_id)
            )"""
        )
        connection.execute(
            """INSERT INTO evm_authorizations_legacy (
                operation_id, policy_id, version, chain_id, sender, recipient,
                tx_digest, value_wei, maximum_gas_cost_wei, maximum_debit_wei,
                canonical_json, created_at, revoked_at
            )
            SELECT operation_id, policy_id, version, chain_id, sender, recipient,
                   tx_digest, value_wei, maximum_gas_cost_wei, maximum_debit_wei,
                   canonical_json, created_at, revoked_at
            FROM evm_authorizations"""
        )
        connection.execute("DROP TABLE evm_authorizations")
        connection.execute(
            "ALTER TABLE evm_authorizations_legacy RENAME TO evm_authorizations"
        )
        connection.commit()
    finally:
        connection.close()


def test_legacy_authorization_migration_backfills_original_expiry_once(tmp_path):
    path = tmp_path / "legacy-authorization-migration.db"
    store, policy_id = make_store(path)
    issued_at = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
    operation = submit(store, policy_id, now=issued_at)
    operation_id = operation["operation_id"]

    _downgrade_evm_authorizations_to_legacy_schema(path)

    migrated_store = SQLitePolicyStore(path)
    authorization = migrated_store.get_evm_authorization(operation_id)
    assert authorization["created_at"] == "2026-12-07T12:00:00+00:00"
    assert authorization["expires_at"] == "2026-12-07T12:05:00+00:00"
    assert authorization["expired_at"] is None
    assert authorization["claimed_at"] is None
    assert authorization["claim_id"] is None
    assert authorization["claimed_by"] is None
    assert authorization["policy_version"] == 1
    assert len(authorization["policy_hash"]) == 64
    assert migrated_store.get_gateway_operation_by_id(operation_id)["reservation_status"] == "RESERVED"
    occupancy = migrated_store._connect()
    try:
        row = occupancy.execute(
            "SELECT chain_id, sender, nonce, status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation_id,),
        ).fetchone()
        assert tuple(row) == ("11155111", SENDER, "1", "RESERVED")
    finally:
        occupancy.close()

    # A restart must preserve the backfilled deadline rather than renew it.
    restarted_store = SQLitePolicyStore(path)
    restarted = restarted_store.get_evm_authorization(operation_id)
    assert restarted["expires_at"] == "2026-12-07T12:05:00+00:00"
    assert restarted["created_at"] == authorization["created_at"]


@pytest.mark.parametrize(
    "created_at",
    [
        "not-a-timestamp",
        "2026-12-07T12:00:00",  # naive timestamp
    ],
)
def test_legacy_authorization_migration_fails_closed_and_preserves_legacy_row(
    tmp_path, created_at
):
    path = tmp_path / "invalid-legacy-authorization.db"
    store, policy_id = make_store(path)
    operation = submit(store, policy_id)
    operation_id = operation["operation_id"]

    _downgrade_evm_authorizations_to_legacy_schema(path)
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "UPDATE evm_authorizations SET created_at = ? WHERE operation_id = ?",
            (created_at, operation_id),
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="Legacy EVM authorization"):
        SQLitePolicyStore(path)

    # The failed migration must not partially add/backfill expiration columns
    # or discard the original authorization row.
    connection = sqlite3.connect(path)
    try:
        columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(evm_authorizations)")
        }
        assert "expires_at" not in columns
        assert "expired_at" not in columns
        assert "claimed_at" not in columns
        row = connection.execute(
            "SELECT created_at FROM evm_authorizations WHERE operation_id = ?",
            (operation_id,),
        ).fetchone()
        assert row == (created_at,)
    finally:
        connection.close()


CLAIM_NOW = datetime(2026, 12, 7, 12, 1, tzinfo=timezone.utc)


def test_claim_persists_identity_audit_and_retains_reservation(tmp_path):
    store, policy_id = make_store(tmp_path / "claim-success.db")
    operation = submit(store, policy_id)
    claim_id = str(uuid.uuid4())

    result = store.claim_evm_authorization(
        operation["operation_id"],
        claim_id,
        "uid:1001",
        now=datetime(2026, 12, 7, 12, 1, tzinfo=timezone.utc),
    )

    assert result == {
        "operation_id": operation["operation_id"],
        "status": "CLAIMED",
        "claim_id": claim_id,
        "claimed_by": "uid:1001",
        "claimed_at": "2026-12-07T12:01:00+00:00",
        "already_claimed": False,
    }
    authorization = store.get_evm_authorization(operation["operation_id"])
    assert authorization["claim_id"] == claim_id
    assert authorization["claimed_by"] == "uid:1001"
    assert authorization["claimed_at"] == result["claimed_at"]
    assert authorization["policy_version"] == 1
    assert len(authorization["policy_hash"]) == 64

    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    assert inspected["authorization_status"] == "CLAIMED"
    assert inspected["reservation_status"] == "RESERVED"
    events = store.list_gateway_operation_events(operation["operation_id"])
    assert events[-1]["event_type"] == "EVM_AUTHORIZATION_CLAIMED"
    assert events[-1]["actor_type"] == "signer"
    assert events[-1]["actor_id"] == "uid:1001"
    assert sum(event["event_type"] == "EVM_AUTHORIZATION_CLAIMED" for event in events) == 1


def test_claim_retry_is_idempotent_without_duplicate_audit_event(tmp_path):
    store, policy_id = make_store(tmp_path / "claim-idempotent.db")
    operation = submit(store, policy_id)
    claim_id = str(uuid.uuid4())
    now = datetime(2026, 12, 7, 12, 1, tzinfo=timezone.utc)

    first = store.claim_evm_authorization(operation["operation_id"], claim_id, "signer-a", now=now)
    retry = store.claim_evm_authorization(
        operation["operation_id"],
        claim_id,
        "signer-a",
        now=datetime(2026, 12, 7, 12, 2, tzinfo=timezone.utc),
    )

    assert first["already_claimed"] is False
    assert retry["already_claimed"] is True
    assert retry["claimed_at"] == first["claimed_at"]
    assert len(store.list_gateway_operation_events(operation["operation_id"])) == 2


@pytest.mark.parametrize(
    ("retry_signer", "retry_claim_id"),
    [
        ("signer-a", "different"),
        ("signer-b", "same"),
        ("signer-b", "different"),
    ],
)
def test_claim_rejects_different_claim_or_signer_identity(
    tmp_path, retry_signer, retry_claim_id
):
    store, policy_id = make_store(tmp_path / f"claim-conflict-{retry_signer}-{retry_claim_id}.db")
    operation = submit(store, policy_id)
    claim_id = str(uuid.uuid4())
    store.claim_evm_authorization(
        operation["operation_id"], claim_id, "signer-a", now=CLAIM_NOW
    )

    requested_claim_id = claim_id if retry_claim_id == "same" else str(uuid.uuid4())
    with pytest.raises(RuntimeError, match="already been claimed"):
        store.claim_evm_authorization(
            operation["operation_id"], requested_claim_id, retry_signer, now=CLAIM_NOW
        )

    assert len(store.list_gateway_operation_events(operation["operation_id"])) == 2


def test_claim_id_cannot_be_reused_for_another_authorization(tmp_path):
    store, policy_id = make_store(tmp_path / "claim-id-global-unique.db")
    first = submit(store, policy_id, "claim-one", nonce=1)
    second = submit(store, policy_id, "claim-two", nonce=2)
    claim_id = str(uuid.uuid4())

    store.claim_evm_authorization(first["operation_id"], claim_id, "signer-a", now=CLAIM_NOW)
    with pytest.raises(RuntimeError, match="claim_id has already been used"):
        store.claim_evm_authorization(second["operation_id"], claim_id, "signer-a", now=CLAIM_NOW)

    assert store.get_evm_authorization(second["operation_id"])["claimed_at"] is None


def test_claim_is_idempotent_under_concurrent_same_signer_retries(tmp_path):
    store, policy_id = make_store(tmp_path / "claim-concurrent-retry.db")
    operation = submit(store, policy_id)
    claim_id = str(uuid.uuid4())

    def claim(_):
        return store.claim_evm_authorization(
            operation["operation_id"], claim_id, "signer-a", now=CLAIM_NOW
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(claim, range(8)))

    assert sum(result["already_claimed"] is False for result in results) == 1
    assert sum(result["already_claimed"] is True for result in results) == 7
    events = store.list_gateway_operation_events(operation["operation_id"])
    assert sum(event["event_type"] == "EVM_AUTHORIZATION_CLAIMED" for event in events) == 1


def test_claim_racing_with_revoke_has_one_winner(tmp_path):
    store, policy_id = make_store(tmp_path / "claim-revoke-race.db")
    operation = submit(store, policy_id)
    claim_id = str(uuid.uuid4())

    def do_claim():
        try:
            return store.claim_evm_authorization(
                operation["operation_id"], claim_id, "signer-a", now=CLAIM_NOW
            )
        except RuntimeError:
            return None

    def do_revoke():
        try:
            return store.revoke_evm_authorization(
                operation["operation_id"], "Owner cancelled the authorization.", now=CLAIM_NOW
            )
        except RuntimeError:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda fn: fn(), (do_claim, do_revoke)))

    authorization = store.get_evm_authorization(operation["operation_id"])
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    events = store.list_gateway_operation_events(operation["operation_id"])
    if authorization["claimed_at"] is not None:
        assert authorization["revoked_at"] is None
        assert inspected["reservation_status"] == "RESERVED"
        assert sum(event["event_type"] == "EVM_AUTHORIZATION_CLAIMED" for event in events) == 1
        assert sum(event["event_type"] == "EVM_AUTHORIZATION_REVOKED" for event in events) == 0
    else:
        assert authorization["revoked_at"] is not None
        assert inspected["reservation_status"] == "RELEASED"
        assert sum(event["event_type"] == "EVM_AUTHORIZATION_REVOKED" for event in events) == 1
        assert sum(event["event_type"] == "EVM_AUTHORIZATION_CLAIMED" for event in events) == 0


def test_claim_at_expiry_boundary_expires_and_releases_reservation(tmp_path):
    store, policy_id = make_store(tmp_path / "claim-expired.db")
    operation = submit(store, policy_id)
    result = store.claim_evm_authorization(
        operation["operation_id"],
        str(uuid.uuid4()),
        "signer-a",
        now=datetime(2026, 12, 7, 12, 5, tzinfo=timezone.utc),
    )

    assert result == {"operation_id": operation["operation_id"], "status": "EXPIRED"}
    authorization = store.get_evm_authorization(operation["operation_id"])
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    assert authorization["claimed_at"] is None
    assert authorization["expired_at"] == "2026-12-07T12:05:00+00:00"
    assert inspected["reservation_status"] == "RELEASED"
    events = store.list_gateway_operation_events(operation["operation_id"])
    assert sum(event["event_type"] == "EVM_AUTHORIZATION_EXPIRED" for event in events) == 1
    assert sum(event["event_type"] == "EVM_AUTHORIZATION_CLAIMED" for event in events) == 0


def test_claim_audit_failure_rolls_back_claim_and_keeps_reservation(tmp_path, monkeypatch):
    store, policy_id = make_store(tmp_path / "claim-audit-rollback.db")
    operation = submit(store, policy_id)

    def fail_audit(*args, **kwargs):
        raise RuntimeError("audit write failed")

    monkeypatch.setattr(store, "_insert_gateway_event", fail_audit)
    with pytest.raises(RuntimeError, match="audit write failed"):
        store.claim_evm_authorization(
            operation["operation_id"], str(uuid.uuid4()), "signer-a", now=CLAIM_NOW
        )

    authorization = store.get_evm_authorization(operation["operation_id"])
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    assert authorization["claimed_at"] is None
    assert authorization["claim_id"] is None
    assert authorization["claimed_by"] is None
    assert inspected["reservation_status"] == "RESERVED"
    assert len(store.list_gateway_operation_events(operation["operation_id"])) == 1


def test_claim_rejects_policy_revision_mismatch(tmp_path):
    store, policy_id = make_store(tmp_path / "claim-policy-stale.db")
    operation = submit(store, policy_id)
    connection = store._connect()
    try:
        connection.execute(
            "UPDATE policies SET max_transaction = ? WHERE policy_id = ?",
            ("199", policy_id),
        )
        connection.commit()
    finally:
        connection.close()

    result = store.claim_evm_authorization(
        operation["operation_id"], str(uuid.uuid4()), "signer-a", now=CLAIM_NOW
    )
    assert result == {"operation_id": operation["operation_id"], "status": "POLICY_STALE"}
    authorization = store.get_evm_authorization(operation["operation_id"])
    assert authorization["claimed_at"] is None


def test_claim_rejects_invalid_claim_and_signer_identifiers(tmp_path):
    store, policy_id = make_store(tmp_path / "claim-validation.db")
    operation = submit(store, policy_id)

    with pytest.raises(ValueError, match="UUID v4"):
        store.claim_evm_authorization(operation["operation_id"], "not-a-uuid", "signer-a")
    with pytest.raises(ValueError, match="signer_id"):
        store.claim_evm_authorization(operation["operation_id"], str(uuid.uuid4()), " signer-a")
    with pytest.raises(ValueError, match="signer_id"):
        store.claim_evm_authorization(
            operation["operation_id"], str(uuid.uuid4()), "signer" + chr(10)
        )




def test_legacy_claimed_at_without_claim_identity_fails_closed(tmp_path):
    path = tmp_path / "legacy-unattributed-claim.db"
    store, policy_id = make_store(path)
    operation = submit(store, policy_id)
    _downgrade_evm_authorizations_to_legacy_schema(path)
    connection = sqlite3.connect(path)
    try:
        connection.execute("ALTER TABLE evm_authorizations ADD COLUMN claimed_at TEXT")
        connection.execute(
            "UPDATE evm_authorizations SET claimed_at = ? WHERE operation_id = ?",
            ("2026-12-07T12:01:00+00:00", operation["operation_id"]),
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="no claim identity"):
        SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(evm_authorizations)")}
        assert "claim_id" not in columns
        assert "claimed_by" not in columns
        row = connection.execute(
            "SELECT claimed_at FROM evm_authorizations WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
        assert row == ("2026-12-07T12:01:00+00:00",)
    finally:
        connection.close()


def test_claim_identity_fields_are_atomic_and_immutable(tmp_path):
    store, policy_id = make_store(tmp_path / "claim-field-invariants.db")
    operation = submit(store, policy_id)

    connection = store._connect()
    try:
        with pytest.raises(sqlite3.IntegrityError, match="claim identity"):
            connection.execute(
                "UPDATE evm_authorizations SET claimed_at = ? WHERE operation_id = ?",
                ("2026-12-07T12:01:00+00:00", operation["operation_id"]),
            )
    finally:
        connection.close()

    store.claim_evm_authorization(
        operation["operation_id"], str(uuid.uuid4()), "signer-a", now=CLAIM_NOW
    )
    authorization = store.get_evm_authorization(operation["operation_id"])
    connection = store._connect()
    try:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            connection.execute(
                "UPDATE evm_authorizations SET claim_id = ? WHERE operation_id = ?",
                (str(uuid.uuid4()), operation["operation_id"]),
            )
    finally:
        connection.close()

    unchanged = store.get_evm_authorization(operation["operation_id"])
    assert unchanged["claim_id"] == authorization["claim_id"]
    assert unchanged["claimed_by"] == "signer-a"



def test_claim_fails_closed_when_legacy_policy_has_no_gas_caps(tmp_path):
    store, policy_id = make_store(tmp_path / "claim-legacy-no-gas-caps.db")
    operation = submit(store, policy_id)

    connection = store._connect()
    try:
        connection.execute(
            """UPDATE policies
            SET max_gas_cost = NULL, max_gas_limit = NULL, max_fee_per_gas = NULL
            WHERE policy_id = ?""",
            (policy_id,),
        )
        connection.commit()
    finally:
        connection.close()

    result = store.claim_evm_authorization(
        operation["operation_id"], str(uuid.uuid4()), "signer-a", now=CLAIM_NOW
    )
    assert result == {"operation_id": operation["operation_id"], "status": "POLICY_STALE"}
    authorization = store.get_evm_authorization(operation["operation_id"])
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    assert authorization["claimed_at"] is None
    assert inspected["reservation_status"] == "RESERVED"



def test_claim_retry_does_not_return_claim_after_gas_caps_are_removed(tmp_path):
    store, policy_id = make_store(tmp_path / "claim-retry-legacy-gas-caps.db")
    operation = submit(store, policy_id)
    claim_id = str(uuid.uuid4())
    first = store.claim_evm_authorization(
        operation["operation_id"], claim_id, "signer-a", now=CLAIM_NOW
    )
    assert first["status"] == "CLAIMED"

    connection = store._connect()
    try:
        connection.execute(
            """UPDATE policies
            SET max_gas_cost = NULL, max_gas_limit = NULL, max_fee_per_gas = NULL
            WHERE policy_id = ?""",
            (policy_id,),
        )
        connection.commit()
    finally:
        connection.close()

    retry = store.claim_evm_authorization(
        operation["operation_id"], claim_id, "signer-a", now=CLAIM_NOW
    )
    assert retry == {"operation_id": operation["operation_id"], "status": "POLICY_STALE"}


def test_nonce_occupancy_blocks_duplicate_and_releases_only_before_claim(tmp_path):
    store, policy_id = make_store(tmp_path / "nonce-occupancy-revoke.db")
    first = submit(store, policy_id, "nonce-first")
    assert first is not None and first["allowed"] is True

    duplicate = submit(store, policy_id, "nonce-duplicate")
    assert duplicate is not None and duplicate["allowed"] is False
    assert duplicate["reason_code"] == "nonce_already_reserved"
    assert duplicate["reservation_status"] == "NOT_RESERVED"
    assert store.get_evm_authorization(duplicate["operation_id"]) is None

    store.revoke_evm_authorization(
        first["operation_id"], "Owner cancelled before Claim.", now=CLAIM_NOW
    )
    released = store._connect()
    try:
        row = released.execute(
            "SELECT status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (first["operation_id"],),
        ).fetchone()
        assert row["status"] == "RELEASED"
    finally:
        released.close()

    retry = submit(store, policy_id, "nonce-after-release")
    assert retry is not None and retry["allowed"] is True


def test_claim_marks_nonce_occupied_and_blocks_a_second_authorization(tmp_path):
    store, policy_id = make_store(tmp_path / "nonce-occupancy-claim.db")
    first = submit(store, policy_id, "nonce-claim")
    store.claim_evm_authorization(
        first["operation_id"], str(uuid.uuid4()), "signer-a", now=CLAIM_NOW
    )

    connection = store._connect()
    try:
        row = connection.execute(
            "SELECT status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (first["operation_id"],),
        ).fetchone()
        assert row["status"] == "CLAIMED"
    finally:
        connection.close()

    duplicate = submit(store, policy_id, "nonce-after-claim")
    assert duplicate is not None and duplicate["allowed"] is False
    assert duplicate["reason_code"] == "nonce_already_reserved"


def test_claim_audit_failure_rolls_back_nonce_occupancy_transition(tmp_path, monkeypatch):
    store, policy_id = make_store(tmp_path / "nonce-occupancy-claim-rollback.db")
    operation = submit(store, policy_id, "nonce-claim-rollback")

    def fail_audit(*args, **kwargs):
        raise RuntimeError("audit write failed")

    monkeypatch.setattr(store, "_insert_gateway_event", fail_audit)
    with pytest.raises(RuntimeError, match="audit write failed"):
        store.claim_evm_authorization(
            operation["operation_id"], str(uuid.uuid4()), "signer-a", now=CLAIM_NOW
        )

    authorization = store.get_evm_authorization(operation["operation_id"])
    connection = store._connect()
    try:
        occupancy = connection.execute(
            "SELECT status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
    finally:
        connection.close()
    assert authorization["claimed_at"] is None
    assert occupancy["status"] == "RESERVED"


def test_concurrent_nonce_submissions_allow_exactly_one_authorization(tmp_path):
    path = tmp_path / "nonce-occupancy-concurrent.db"
    store, policy_id = make_store(path)
    stores = [store] + [SQLitePolicyStore(path) for _ in range(5)]

    def submit_from(index):
        return submit(stores[index % len(stores)], policy_id, f"nonce-race-{index}", nonce=77)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(submit_from, range(8)))

    assert sum(result["allowed"] is True for result in results) == 1
    assert sum(result["reason_code"] == "nonce_already_reserved" for result in results) == 7


def test_nonce_migration_fails_closed_on_duplicate_outstanding_nonces(tmp_path):
    path = tmp_path / "nonce-occupancy-duplicate-migration.db"
    store, policy_id = make_store(path)
    first = submit(store, policy_id, "migration-first", nonce=1)
    second = submit(store, policy_id, "migration-second", nonce=2)
    assert first["allowed"] is True and second["allowed"] is True

    connection = sqlite3.connect(path)
    try:
        row = connection.execute(
            "SELECT canonical_json FROM evm_authorizations WHERE operation_id = ?",
            (second["operation_id"],),
        ).fetchone()
        canonical = row[0].replace('"nonce":2', '"nonce":1')
        connection.execute(
            "UPDATE evm_authorizations SET canonical_json = ? WHERE operation_id = ?",
            (canonical, second["operation_id"]),
        )
        connection.commit()
    finally:
        connection.close()

    _downgrade_evm_authorizations_to_legacy_schema(path)
    with pytest.raises(RuntimeError, match="Duplicate outstanding EVM nonce"):
        SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert "evm_nonce_occupancies" not in tables
        assert connection.execute("SELECT COUNT(*) FROM evm_authorizations").fetchone()[0] == 2
    finally:
        connection.close()


def test_same_nonce_is_allowed_for_a_different_sender(tmp_path):
    store, policy_id = make_store(tmp_path / "nonce-different-sender.db")
    first = submit(store, policy_id, "nonce-sender-a", nonce=9, sender=SENDER)
    second_sender = "0x" + "33" * 20
    second = submit(
        store, policy_id, "nonce-sender-b", nonce=9, sender=second_sender
    )
    assert first["allowed"] is True
    assert second["allowed"] is True


def test_max_uint256_nonce_is_persisted_as_exact_decimal_text(tmp_path):
    store, policy_id = make_store(tmp_path / "nonce-uint256-max.db")
    maximum_nonce = (1 << 256) - 1
    operation = submit(store, policy_id, "nonce-uint256-max", nonce=maximum_nonce)
    assert operation["allowed"] is True

    connection = store._connect()
    try:
        row = connection.execute(
            "SELECT nonce FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
        assert row["nonce"] == str(maximum_nonce)
    finally:
        connection.close()


@pytest.mark.parametrize("action", ["claim", "revoke", "expire"])
@pytest.mark.parametrize("corruption", ["missing", "identity"])
def test_lifecycle_fails_closed_on_missing_or_corrupt_nonce_occupancy(
    tmp_path, action, corruption
):
    store, policy_id = make_store(
        tmp_path / f"nonce-occupancy-{action}-{corruption}.db"
    )
    operation = submit(store, policy_id, f"{action}-{corruption}")
    connection = store._connect()
    try:
        if corruption == "missing":
            connection.execute(
                "DELETE FROM evm_nonce_occupancies WHERE operation_id = ?",
                (operation["operation_id"],),
            )
        else:
            connection.execute(
                """UPDATE evm_nonce_occupancies SET nonce = '2'
                WHERE operation_id = ?""",
                (operation["operation_id"],),
            )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="nonce occupancy|nonce identity"):
        if action == "claim":
            store.claim_evm_authorization(
                operation["operation_id"], str(uuid.uuid4()), "signer-a", now=CLAIM_NOW
            )
        elif action == "revoke":
            store.revoke_evm_authorization(
                operation["operation_id"], "Owner requested revocation.", now=CLAIM_NOW
            )
        else:
            store.expire_evm_authorizations(
                datetime(2026, 12, 7, 12, 5, tzinfo=timezone.utc)
            )

    authorization = store.get_evm_authorization(operation["operation_id"])
    inspected = store.get_gateway_operation_by_id(operation["operation_id"])
    assert authorization["claimed_at"] is None
    assert authorization["revoked_at"] is None
    assert authorization["expired_at"] is None
    assert inspected["reservation_status"] == "RESERVED"
    assert len(store.list_gateway_operation_events(operation["operation_id"])) == 1


@pytest.mark.parametrize("corruption", ["missing", "identity"])
def test_new_authorization_fails_closed_when_wallet_occupancy_is_inconsistent(
    tmp_path, corruption
):
    store, policy_id = make_store(
        tmp_path / f"nonce-occupancy-new-request-{corruption}.db"
    )
    first = submit(store, policy_id, "first-wallet-authorization")
    connection = store._connect()
    try:
        if corruption == "missing":
            connection.execute(
                "DELETE FROM evm_nonce_occupancies WHERE operation_id = ?",
                (first["operation_id"],),
            )
        else:
            connection.execute(
                """UPDATE evm_nonce_occupancies SET nonce = '2'
                WHERE operation_id = ?""",
                (first["operation_id"],),
            )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="nonce occupancy|nonce identity"):
        submit(store, policy_id, "second-wallet-authorization")

    connection = store._connect()
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM gateway_operations"
        ).fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM daily_reservations"
        ).fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_authorizations"
        ).fetchone()[0] == 1
    finally:
        connection.close()


def test_startup_does_not_silently_recreate_a_missing_existing_nonce_occupancy(tmp_path):
    path = tmp_path / "nonce-occupancy-missing-on-restart.db"
    store, policy_id = make_store(path)
    operation = submit(store, policy_id, "existing-occupancy")
    connection = store._connect()
    try:
        connection.execute(
            "DELETE FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="missing its nonce occupancy"):
        SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_nonce_occupancies"
        ).fetchone()[0] == 0
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_authorizations"
        ).fetchone()[0] == 1
    finally:
        connection.close()


def test_legacy_migration_preserves_released_nonce_history_and_allows_safe_reuse(tmp_path):
    path = tmp_path / "legacy-revoked-nonce-migration.db"
    store, policy_id = make_store(path)
    operation = submit(store, policy_id, "legacy-revoked")
    store.revoke_evm_authorization(
        operation["operation_id"], "Owner cancelled before Claim.", now=CLAIM_NOW
    )

    _downgrade_evm_authorizations_to_legacy_schema(path)
    migrated_store = SQLitePolicyStore(path)

    connection = migrated_store._connect()
    try:
        occupancy = connection.execute(
            "SELECT nonce, status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
        assert tuple(occupancy) == ("1", "RELEASED")
    finally:
        connection.close()

    retry = submit(migrated_store, policy_id, "after-legacy-revoke")
    assert retry is not None and retry["allowed"] is True
    assert (
        migrated_store.get_gateway_operation_by_id(retry["operation_id"])[
            "authorization_status"
        ]
        == "ACTIVE"
    )


def test_nonce_migration_backfills_claimed_authorization_as_permanently_occupied(tmp_path):
    path = tmp_path / "claimed-nonce-occupancy-migration.db"
    store, policy_id = make_store(path)
    operation = submit(store, policy_id, "claimed-before-occupancy-migration")
    claim_id = str(uuid.uuid4())
    claimed = store.claim_evm_authorization(
        operation["operation_id"], claim_id, "signer-a", now=CLAIM_NOW
    )
    assert claimed["status"] == "CLAIMED"

    connection = store._connect()
    try:
        connection.execute("DROP TABLE evm_nonce_occupancies")
        connection.commit()
    finally:
        connection.close()

    migrated_store = SQLitePolicyStore(path)
    connection = migrated_store._connect()
    try:
        occupancy = connection.execute(
            "SELECT nonce, status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
        assert tuple(occupancy) == ("1", "CLAIMED")
    finally:
        connection.close()

    retry = migrated_store.claim_evm_authorization(
        operation["operation_id"], claim_id, "signer-a", now=CLAIM_NOW
    )
    assert retry["status"] == "CLAIMED"
    assert retry["already_claimed"] is True


@pytest.mark.parametrize("corruption", ["missing", "identity"])
def test_evm_idempotent_retry_fails_closed_on_inconsistent_nonce_occupancy(
    tmp_path, corruption
):
    store, policy_id = make_store(
        tmp_path / f"nonce-occupancy-idempotent-{corruption}.db"
    )
    operation = submit(store, policy_id, "same-idempotency-key")
    connection = store._connect()
    try:
        if corruption == "missing":
            connection.execute(
                "DELETE FROM evm_nonce_occupancies WHERE operation_id = ?",
                (operation["operation_id"],),
            )
        else:
            connection.execute(
                """UPDATE evm_nonce_occupancies SET nonce = '2'
                WHERE operation_id = ?""",
                (operation["operation_id"],),
            )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="nonce occupancy|nonce identity"):
        submit(store, policy_id, "same-idempotency-key")

    connection = store._connect()
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM gateway_operations"
        ).fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM daily_reservations"
        ).fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_authorizations"
        ).fetchone()[0] == 1
    finally:
        connection.close()


def test_startup_rejects_a_wrong_index_using_the_nonce_invariant_name(tmp_path):
    path = tmp_path / "nonce-occupancy-wrong-index.db"
    store, policy_id = make_store(path)
    operation = submit(store, policy_id, "wrong-index")
    connection = store._connect()
    try:
        connection.execute("DROP INDEX idx_evm_nonce_occupancy_active")
        connection.execute(
            "CREATE INDEX idx_evm_nonce_occupancy_active "
            "ON evm_nonce_occupancies(nonce)"
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="uniqueness index is missing or invalid"):
        SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        index = connection.execute(
            """SELECT sql FROM sqlite_master
            WHERE type = 'index' AND name = 'idx_evm_nonce_occupancy_active'"""
        ).fetchone()
        assert index is not None
        assert "CREATE INDEX" in index[0]
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_authorizations WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()[0] == 1
    finally:
        connection.close()
