from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from agentguard.chains.rpc import (
    ChainStateVerifier,
    ProviderIdentity,
    RPCBlock,
    RPCReceipt,
    RPCTransaction,
    VerifierConfig,
    RPCErrorCode,
    RPCProviderError,
)
from agentguard.chains.transactions import EVMTransaction
from agentguard.policy import Policy
from agentguard.storage import IdempotencyConflict, SQLitePolicyStore
from agentguard.chains.watcher import EVMFinalityWatcher
from agentguard.api import create_app


SENDER = "0x" + "11" * 20
RECIPIENT = "0x" + "22" * 20
AGENT_TOKEN = "settlement-test-agent-token"
TX_HASH = "0x" + "c" * 64
CHECKPOINT_HASH = "0x" + "a" * 64
INCLUSION_HASH = "0x" + "b" * 64
MAX_FEE = 3_000_000_000
GAS_LIMIT = 21_000
MAX_GAS_COST = MAX_FEE * GAS_LIMIT


class FakeProvider:
    def __init__(self, provider_id, transaction, receipt, *, timestamp=None, mismatch_block=False, checkpoint_hash=CHECKPOINT_HASH):
        self.identity = ProviderIdentity(provider_id)
        self.transaction = transaction
        self.receipt = receipt
        self.timestamp = int(datetime.now(timezone.utc).timestamp()) - 5 if timestamp is None else timestamp
        self.mismatch_block = mismatch_block
        self.checkpoint_hash = checkpoint_hash

    def get_chain_id(self, timeout=None):
        return 11155111

    def get_finalized_block(self, timeout=None):
        return RPCBlock(100, self.checkpoint_hash, self.timestamp)

    def get_block(self, number, timeout=None):
        block_hash = self.checkpoint_hash if number == 100 else INCLUSION_HASH
        if self.mismatch_block and number == self.receipt.block_number:
            block_hash = CHECKPOINT_HASH
        return RPCBlock(number, block_hash, self.timestamp)

    def get_transaction(self, tx_hash, timeout=None):
        return self.transaction

    def get_transaction_receipt(self, tx_hash, timeout=None):
        return self.receipt


def make_transaction(**overrides):
    values = {
        "from_address": SENDER,
        "to": RECIPIENT,
        "nonce": 7,
        "max_priority_fee_per_gas": 1_000_000_000,
        "max_fee_per_gas": MAX_FEE,
        "gas_limit": GAS_LIMIT,
        "value": 123,
    }
    values.update(overrides)
    return EVMTransaction(**values)


def make_store(path, *, daily_limit="100000000000000"):
    store = SQLitePolicyStore(path)
    policy_id = store.create_policy(
        Policy(
            "1000000000000000000",
            daily_limit,
            [RECIPIENT],
            chain_id="eip155:11155111",
            max_gas_cost=MAX_GAS_COST,
            max_gas_limit=GAS_LIMIT,
            max_fee_per_gas=MAX_FEE,
        ),
        hashlib.sha256(AGENT_TOKEN.encode("utf-8")).hexdigest(),
    )
    return store, policy_id


def submit_and_claim(store, policy_id, *, nonce=7, key="settlement", now=None):
    operation = store.begin_evm_gateway_operation(
        policy_id,
        make_transaction(nonce=nonce),
        AGENT_TOKEN,
        key,
        now=now,
    )
    assert operation is not None and operation["allowed"] is True
    claimed = store.claim_evm_authorization(
        operation["operation_id"], str(uuid.uuid4()), "test-signer", now=now
    )
    assert claimed is not None and claimed["status"] == "CLAIMED"
    return operation


def make_verifier(*, status=1, gas_used=21_000, gas_price=1_000_000_000,
                  mismatch_block=False, checkpoint_hash=CHECKPOINT_HASH):
    timestamp = int(datetime.now(timezone.utc).timestamp()) - 60
    transaction = RPCTransaction(
        transaction_hash=TX_HASH,
        block_number=90,
        block_hash=INCLUSION_HASH,
        sender=SENDER,
        recipient=RECIPIENT,
        nonce=7,
        value=123,
        transaction_type=2,
        gas_limit=GAS_LIMIT,
        max_fee_per_gas=MAX_FEE,
        max_priority_fee_per_gas=1_000_000_000,
        data="0x",
        access_list=(),
    )
    receipt = RPCReceipt(
        transaction_hash=TX_HASH,
        block_number=90,
        block_hash=INCLUSION_HASH,
        status=status,
        gas_used=gas_used,
        effective_gas_price=gas_price,
    )
    primary = FakeProvider(
        "primary", transaction, receipt, timestamp=timestamp,
        mismatch_block=mismatch_block, checkpoint_hash=checkpoint_hash,
    )
    secondary = FakeProvider(
        "secondary", transaction, receipt, timestamp=timestamp,
        mismatch_block=mismatch_block, checkpoint_hash=checkpoint_hash,
    )
    verifier = ChainStateVerifier(
        primary, secondary, VerifierConfig(max_provider_lag_blocks=32)
    )
    verifier.expected_inclusion_day = datetime.fromtimestamp(
        timestamp, timezone.utc
    ).date().isoformat()
    return verifier


def test_settlement_replaces_maximum_hold_with_actual_spend_and_is_idempotent(tmp_path):
    store, policy_id = make_store(tmp_path / "settlement.db")
    reservation_time = datetime.now(timezone.utc) - timedelta(days=1)
    operation = submit_and_claim(store, policy_id, now=reservation_time)
    verifier = make_verifier()

    first = store.settle_evm_authorization(operation["operation_id"], TX_HASH, verifier)
    second = store.settle_evm_authorization(operation["operation_id"], TX_HASH, verifier)

    assert first is not None and first["already_settled"] is False
    assert second is not None and second["already_settled"] is True
    assert second["settlement_id"] == first["settlement_id"]
    assert first["actual_debit_wei"] == str(123 + 21_000 * 1_000_000_000)

    connection = store._connect()
    try:
        reservation = connection.execute(
            """SELECT utc_day, amount, reservation_status FROM daily_reservations
            WHERE policy_id = ? AND request_id = ?""",
            (policy_id, f"gateway:{operation['operation_id']}"),
        ).fetchone()
        occupancy = connection.execute(
            "SELECT status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
        settlement = connection.execute(
            "SELECT * FROM evm_settlements WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
    finally:
        connection.close()

    assert reservation["reservation_status"] == "SETTLED"
    assert reservation["utc_day"] == reservation_time.date().isoformat()
    assert settlement["reservation_utc_day"] == reservation_time.date().isoformat()
    assert settlement["inclusion_utc_day"] == verifier.expected_inclusion_day
    assert reservation["amount"] == str(make_transaction().maximum_debit)
    assert occupancy["status"] == "CONSUMED"
    assert settlement["actual_debit_wei"] == first["actual_debit_wei"]
    events = store.list_gateway_operation_events(operation["operation_id"])
    assert sum(event["event_type"] == "EVM_SETTLEMENT_ACCEPTED" for event in events) == 1


def test_reverted_transaction_settles_fee_but_not_transfer_value(tmp_path):
    store, policy_id = make_store(tmp_path / "reverted.db")
    operation = submit_and_claim(store, policy_id, key="reverted")
    result = store.settle_evm_authorization(
        operation["operation_id"],
        TX_HASH,
        make_verifier(status=0, gas_used=21_000, gas_price=2_000_000_000),
    )

    assert result is not None
    assert result["actual_debit_wei"] == str(21_000 * 2_000_000_000)
    connection = store._connect()
    try:
        row = connection.execute(
            "SELECT value_wei, gas_fee_wei, receipt_status FROM evm_settlements WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
    finally:
        connection.close()
    assert row["receipt_status"] == 0
    assert row["value_wei"] == "0"
    assert row["gas_fee_wei"] == str(21_000 * 2_000_000_000)


def test_settlement_audit_failure_rolls_back_all_local_state(tmp_path, monkeypatch):
    store, policy_id = make_store(tmp_path / "rollback.db")
    operation = submit_and_claim(store, policy_id, key="rollback")

    def fail_audit(*args, **kwargs):
        raise RuntimeError("audit write failed")

    monkeypatch.setattr(store, "_insert_gateway_event", fail_audit)
    with pytest.raises(RuntimeError, match="audit write failed"):
        store.settle_evm_authorization(
            operation["operation_id"], TX_HASH, make_verifier()
        )

    connection = store._connect()
    try:
        settlement_count = connection.execute(
            "SELECT COUNT(*) FROM evm_settlements"
        ).fetchone()[0]
        reservation = connection.execute(
            "SELECT reservation_status FROM daily_reservations WHERE request_id = ?",
            (f"gateway:{operation['operation_id']}",),
        ).fetchone()
        occupancy = connection.execute(
            "SELECT status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
    finally:
        connection.close()
    assert settlement_count == 0
    assert reservation["reservation_status"] == "RESERVED"
    assert occupancy["status"] == "CLAIMED"


def test_concurrent_settlement_from_separate_store_instances_accepts_one_record(tmp_path):
    database = tmp_path / "settlement-race.db"
    store, policy_id = make_store(database)
    operation = submit_and_claim(store, policy_id, key="race")
    other_store = SQLitePolicyStore(database)

    def settle(target):
        return target.settle_evm_authorization(
            operation["operation_id"], TX_HASH, make_verifier()
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(settle, (store, other_store)))

    assert sum(result["already_settled"] is False for result in results) == 1
    assert sum(result["already_settled"] is True for result in results) == 1
    connection = store._connect()
    try:
        count = connection.execute(
            "SELECT COUNT(*) FROM evm_settlements WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()[0]
    finally:
        connection.close()
    assert count == 1



def test_daily_budget_uses_actual_settled_debit_not_original_maximum_hold(tmp_path):
    store, policy_id = make_store(
        tmp_path / "actual-spend-budget.db",
        daily_limit="100000000000000",
    )
    first = submit_and_claim(store, policy_id, key="first")
    store.settle_evm_authorization(
        first["operation_id"], TX_HASH, make_verifier(gas_price=1_000_000_000)
    )

    second = store.begin_evm_gateway_operation(
        policy_id,
        make_transaction(nonce=8),
        AGENT_TOKEN,
        "second",
    )

    # Actual first spend (~21e12 wei) plus the next max hold (~63e12)
    # fits the 100e12 limit. Counting the original first max hold would not.
    assert second is not None and second["allowed"] is True


def test_fee_above_authorized_cap_does_not_release_reservation_or_nonce(tmp_path):
    store, policy_id = make_store(tmp_path / "fee-cap.db")
    operation = submit_and_claim(store, policy_id, key="fee-cap")

    with pytest.raises(ValueError, match="effective gas price exceeds"):
        store.settle_evm_authorization(
            operation["operation_id"],
            TX_HASH,
            make_verifier(gas_price=MAX_FEE + 1),
        )

    connection = store._connect()
    try:
        reservation = connection.execute(
            "SELECT reservation_status FROM daily_reservations WHERE request_id = ?",
            (f"gateway:{operation['operation_id']}",),
        ).fetchone()
        occupancy = connection.execute(
            "SELECT status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
        settlement_count = connection.execute(
            "SELECT COUNT(*) FROM evm_settlements"
        ).fetchone()[0]
    finally:
        connection.close()
    assert reservation["reservation_status"] == "RESERVED"
    assert occupancy["status"] == "CLAIMED"
    assert settlement_count == 0

def test_canonical_block_disagreement_pauses_chain_and_blocks_new_authorizations(tmp_path):
    store, policy_id = make_store(tmp_path / "pause.db")
    operation = submit_and_claim(store, policy_id, key="pause")

    with pytest.raises(RPCProviderError) as error:
        store.settle_evm_authorization(
            operation["operation_id"], TX_HASH,
            make_verifier(mismatch_block=True),
        )
    assert error.value.code is RPCErrorCode.BLOCK_HASH_MISMATCH

    connection = store._connect()
    try:
        pause = connection.execute(
            "SELECT pause_reason FROM evm_chain_pauses WHERE chain_id = '11155111'"
        ).fetchone()
        incident_count = connection.execute(
            "SELECT COUNT(*) FROM evm_chain_incidents"
        ).fetchone()[0]
    finally:
        connection.close()
    assert pause["pause_reason"] == RPCErrorCode.BLOCK_HASH_MISMATCH.value
    assert incident_count == 1

    denied = store.begin_evm_gateway_operation(
        policy_id, make_transaction(nonce=8), AGENT_TOKEN, "after-pause"
    )
    assert denied is not None and denied["allowed"] is False
    assert denied["reason_code"] == "chain_paused"



def test_finality_watcher_uses_latest_same_tx_reinclusion_revision(tmp_path):
    store, policy_id = make_store(tmp_path / "watcher-latest-revision.db")
    operation = submit_and_claim(store, policy_id, key="watcher-latest-revision")
    accepted_verifier = _make_previous_day_verifier()
    settlement = store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, accepted_verifier
    )
    assert settlement is not None
    incident = store.record_evm_finality_incident(
        settlement["settlement_id"],
        "SETTLEMENT_INCLUSION_CHANGED",
        {"error_code": "BLOCK_HASH_MISMATCH"},
    )
    candidate_timestamp = int(datetime.now(timezone.utc).timestamp()) - 20
    candidate_verifier = _make_reincluded_verifier(block_timestamp=candidate_timestamp)
    store.resolve_evm_same_tx_reinclusion(
        settlement["settlement_id"],
        incident["incident_id"],
        candidate_verifier,
        "owner-api",
        "watcher-latest-revision-resolution",
    )

    rows = store.get_evm_settlements_for_watch()
    assert len(rows) == 1
    assert rows[0]["revision_number"] == 1
    assert rows[0]["receipt_block_number"] == 95
    assert rows[0]["receipt_block_hash"] == "0x" + "d" * 64

    result = EVMFinalityWatcher(
        store, _make_reincluded_verifier(block_timestamp=candidate_timestamp)
    ).run_once()
    assert result.checked_count == 1
    assert result.incident_ids == ()
    state = store.get_evm_finality_control_state()
    assert state["incident_count"] == 1


def test_finality_watcher_fails_closed_on_broken_revision_chain(tmp_path):
    store, policy_id = make_store(tmp_path / "watcher-broken-revision.db")
    operation = submit_and_claim(store, policy_id, key="watcher-broken-revision")
    settlement = store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, _make_previous_day_verifier()
    )
    assert settlement is not None
    incident = store.record_evm_finality_incident(
        settlement["settlement_id"],
        "SETTLEMENT_INCLUSION_CHANGED",
        {"error_code": "BLOCK_HASH_MISMATCH"},
    )
    store.resolve_evm_same_tx_reinclusion(
        settlement["settlement_id"],
        incident["incident_id"],
        _make_reincluded_verifier(),
        "owner-api",
        "watcher-broken-revision-resolution",
    )

    connection = store._connect()
    try:
        connection.execute("DROP TRIGGER trg_evm_settlement_revisions_no_update")
        connection.execute(
            "UPDATE evm_settlement_revisions SET evidence_json = '{' "
            "WHERE settlement_id = ? AND revision_number = 0",
            (settlement["settlement_id"],),
        )
        connection.commit()
    finally:
        connection.close()

    rows = store.get_evm_settlements_for_watch()
    assert rows[0]["snapshot_error"] == "invalid_persisted_revision_chain"
    assert rows[0]["receipt_block_number"] == 90
    result = EVMFinalityWatcher(store, _make_reincluded_verifier()).run_once()
    assert len(result.incident_ids) == 1
    state = store.get_evm_finality_control_state()
    assert state["incident_count"] == 2


def test_finality_watcher_detects_changed_inclusion_and_pauses_chain(tmp_path):
    store, policy_id = make_store(tmp_path / "watcher-reorg.db")
    operation = submit_and_claim(store, policy_id, key="watcher-reorg")
    store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, make_verifier()
    )

    watcher = EVMFinalityWatcher(
        store, make_verifier(mismatch_block=True), batch_size=10
    )
    result = watcher.run_once()

    assert result.checked_count == 1
    assert len(result.incident_ids) == 1
    assert result.has_more is False
    connection = store._connect()
    try:
        pause = connection.execute(
            "SELECT incident_id FROM evm_chain_pauses WHERE chain_id = '11155111'"
        ).fetchone()
        incident = connection.execute(
            "SELECT evidence_json FROM evm_chain_incidents"
        ).fetchone()
        incident_count = connection.execute(
            "SELECT COUNT(*) FROM evm_chain_incidents"
        ).fetchone()[0]
    finally:
        connection.close()
    assert pause["incident_id"] == result.incident_ids[0]
    assert incident_count == 1
    evidence = json.loads(incident["evidence_json"])
    provider_observations = json.loads(evidence["provider_observations"])
    assert {item["provider_id"] for item in provider_observations} == {"primary", "secondary"}


def test_finality_watcher_repeated_observation_is_idempotent(tmp_path):
    store, policy_id = make_store(tmp_path / "watcher-idempotent.db")
    operation = submit_and_claim(store, policy_id, key="watcher-idempotent")
    store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, make_verifier()
    )
    watcher = EVMFinalityWatcher(
        store, make_verifier(mismatch_block=True), batch_size=10
    )

    first = watcher.run_once()
    second = watcher.run_once()

    assert first.incident_ids == second.incident_ids
    connection = store._connect()
    try:
        incident_count = connection.execute(
            "SELECT COUNT(*) FROM evm_chain_incidents"
        ).fetchone()[0]
        event_count = connection.execute(
            """SELECT COUNT(*) FROM gateway_operation_events
            WHERE operation_id = ? AND event_type = 'EVM_FINALITY_INCIDENT'""",
            (operation["operation_id"],),
        ).fetchone()[0]
    finally:
        connection.close()
    assert incident_count == 1
    assert event_count == 1


def test_finality_watcher_keeps_chain_unpaused_when_reverification_succeeds(tmp_path):
    store, policy_id = make_store(tmp_path / "watcher-healthy.db")
    operation = submit_and_claim(store, policy_id, key="watcher-healthy")
    store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, make_verifier()
    )

    result = EVMFinalityWatcher(
        store, make_verifier(), batch_size=10
    ).run_once()

    assert result.checked_count == 1
    assert result.incident_ids == ()
    connection = store._connect()
    try:
        pause_count = connection.execute(
            "SELECT COUNT(*) FROM evm_chain_pauses"
        ).fetchone()[0]
    finally:
        connection.close()
    assert pause_count == 0



def test_finality_watcher_detects_change_to_previously_accepted_checkpoint(tmp_path):
    store, policy_id = make_store(tmp_path / "watcher-checkpoint.db")
    operation = submit_and_claim(store, policy_id, key="watcher-checkpoint")
    store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, make_verifier()
    )

    changed_checkpoint_hash = "0x" + "d" * 64
    result = EVMFinalityWatcher(
        store, make_verifier(checkpoint_hash=changed_checkpoint_hash), batch_size=10
    ).run_once()

    assert result.checked_count == 1
    assert len(result.incident_ids) == 1
    connection = store._connect()
    try:
        incident = connection.execute(
            "SELECT evidence_json FROM evm_chain_incidents"
        ).fetchone()
    finally:
        connection.close()
    evidence = json.loads(incident["evidence_json"])
    observations = json.loads(evidence["provider_observations"])
    assert {item["block_hash"] for item in observations} == {changed_checkpoint_hash}


def _pause_settled_operation_for_reconciliation(store, operation):
    connection = store._connect()
    try:
        settlement = connection.execute(
            "SELECT settlement_id FROM evm_settlements WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
    finally:
        connection.close()
    assert settlement is not None
    EVMFinalityWatcher(
        store, make_verifier(mismatch_block=True), batch_size=10
    ).run_once()
    state = store.get_evm_finality_control_state(limit=10)
    assert state["active_pause"] is not None
    return settlement["settlement_id"], state["active_pause"]["incident_id"]



def _append_test_incident_resolution(store, settlement_id, incident_id):
    """Append a synthetic, structurally valid resolution link for snapshot tests."""
    connection = store._connect()
    try:
        latest = connection.execute(
            """SELECT * FROM evm_settlement_revisions
            WHERE settlement_id = ? ORDER BY revision_number DESC LIMIT 1""",
            (settlement_id,),
        ).fetchone()
        assert latest is not None
        values = dict(latest)
        resolution_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        values.update({
            "revision_id": f"test-resolution-revision:{resolution_id}",
            "revision_number": latest["revision_number"] + 1,
            "previous_revision_id": latest["revision_id"],
            "resolution_type": "ORIGINAL_STILL_CANONICAL",
            "incident_id": incident_id,
            "resolution_id": resolution_id,
            "operator_principal": "owner-api",
            "accepted_at": timestamp,
            "created_at": timestamp,
            "idempotency_key": f"test-resolution-revision:{resolution_id}",
        })
        columns = list(values)
        connection.execute(
            f"INSERT INTO evm_settlement_revisions ({', '.join(columns)}) "
            f"VALUES ({', '.join('?' for _ in columns)})",
            [values[column] for column in columns],
        )
        connection.execute(
            """INSERT INTO evm_incident_resolutions (
                resolution_id, incident_id, chain_id, settlement_id, revision_id,
                resolution_type, evidence_digest, operator_principal,
                idempotency_key, resolved_at
            ) VALUES (?, ?, '11155111', ?, ?, 'ORIGINAL_STILL_CANONICAL',
                      ?, 'owner-api', ?, ?)""",
            (
                resolution_id, incident_id, settlement_id, values["revision_id"],
                hashlib.sha256(values["evidence_json"].encode("utf-8")).hexdigest(),
                f"test-resolution-link:{resolution_id}", timestamp,
            ),
        )
        connection.commit()
        return resolution_id
    except Exception:
        if connection.in_transaction:
            connection.rollback()
        raise
    finally:
        connection.close()


def test_original_still_canonical_resolution_releases_exact_pause_and_is_idempotent(tmp_path):
    store, policy_id = make_store(tmp_path / "original-canonical-resolution.db")
    operation = submit_and_claim(store, policy_id, key="original-canonical-resolution")
    settlement = store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, make_verifier()
    )
    assert settlement is not None
    settlement_id, incident_id = _pause_settled_operation_for_reconciliation(store, operation)

    result = store.resolve_evm_original_still_canonical(
        settlement_id, incident_id, make_verifier(),
        "owner-api", "original-canonical-resolution-key",
    )
    assert result["already_resolved"] is False
    assert result["chain_paused"] is False

    state = store.get_evm_finality_control_state()
    incident = next(item for item in state["incidents"] if item["incident_id"] == incident_id)
    assert incident["resolved"] is True
    assert state["active_pause"] is None

    connection = store._connect()
    try:
        revisions = connection.execute(
            "SELECT * FROM evm_settlement_revisions WHERE settlement_id = ? ORDER BY revision_number",
            (settlement_id,),
        ).fetchall()
        reservation = connection.execute(
            "SELECT reservation_status FROM daily_reservations WHERE request_id = ?",
            (f"gateway:{operation['operation_id']}",),
        ).fetchone()
        occupancy = connection.execute(
            "SELECT status FROM evm_nonce_occupancies WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()
        accounting = connection.execute(
            "SELECT COUNT(*) AS count FROM evm_accounting_entries WHERE settlement_id = ?",
            (settlement_id,),
        ).fetchone()["count"]
    finally:
        connection.close()
    assert len(revisions) == 2
    assert revisions[-1]["resolution_type"] == "ORIGINAL_STILL_CANONICAL"
    assert revisions[-1]["receipt_block_hash"] == revisions[0]["receipt_block_hash"]
    assert reservation["reservation_status"] == "SETTLED"
    assert occupancy["status"] == "CONSUMED"
    assert accounting == 0

    retry = store.resolve_evm_original_still_canonical(
        settlement_id, incident_id, make_verifier(),
        "owner-api", "original-canonical-resolution-key",
    )
    assert retry["already_resolved"] is True
    assert retry["chain_paused"] is False
    state_after_retry = store.get_evm_finality_control_state()
    assert state_after_retry["incident_count"] == 1


def test_original_canonical_resolution_keeps_pause_for_another_incident(tmp_path):
    store, policy_id = make_store(tmp_path / "original-canonical-second-incident.db")
    operation = submit_and_claim(store, policy_id, key="original-canonical-second-incident")
    verifier = make_verifier()
    settlement = store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, verifier
    )
    assert settlement is not None
    settlement_id, first_incident_id = _pause_settled_operation_for_reconciliation(
        store, operation
    )
    second = store.record_evm_finality_incident(
        settlement_id,
        "FINALITY_RECHECK_FAILED",
        {"error_code": "SECOND_UNRESOLVED_INCIDENT"},
    )
    assert second["incident_id"] != first_incident_id

    first_result = store.resolve_evm_original_still_canonical(
        settlement_id, first_incident_id, verifier,
        "owner-api", "resolve-first-canonical-incident",
    )
    assert first_result["chain_paused"] is True
    state = store.get_evm_finality_control_state()
    assert state["active_pause"]["incident_id"] == second["incident_id"]

    second_result = store.resolve_evm_original_still_canonical(
        settlement_id, second["incident_id"], verifier,
        "owner-api", "resolve-second-canonical-incident",
    )
    assert second_result["chain_paused"] is False
    assert store.get_evm_finality_control_state()["active_pause"] is None


def test_original_canonical_resolution_api_rejects_caller_evidence(tmp_path):
    store, policy_id = make_store(tmp_path / "original-canonical-api.db")
    operation = submit_and_claim(store, policy_id, key="original-canonical-api")
    settlement = store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, make_verifier()
    )
    assert settlement is not None
    settlement_id, incident_id = _pause_settled_operation_for_reconciliation(store, operation)
    app = create_app(store, "owner-admin-token", make_verifier())

    with TestClient(app) as client:
        response = client.post(
            "/gateway/evm/finality/resolve-original-canonical",
            json={
                "settlement_id": settlement_id,
                "incident_id": incident_id,
                "idempotency_key": "api-canonical-resolution",
                "transaction_hash": TX_HASH,
                "receipt": {"status": 1},
                "provider_ids": ["attacker-provider-a", "attacker-provider-b"],
            },
            headers={"Authorization": "Bearer owner-admin-token"},
        )
    assert response.status_code == 422
    state = store.get_evm_finality_control_state()
    assert state["active_pause"]["incident_id"] == incident_id


def test_original_canonical_operation_rejects_same_transaction_reinclusion(tmp_path):
    store, policy_id = make_store(tmp_path / "original-canonical-reject-reinclusion.db")
    operation = submit_and_claim(store, policy_id, key="original-canonical-reject-reinclusion")
    settlement = store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, make_verifier()
    )
    assert settlement is not None
    settlement_id, incident_id = _pause_settled_operation_for_reconciliation(store, operation)

    with pytest.raises(RuntimeError, match="ORIGINAL_STILL_CANONICAL"):
        store.resolve_evm_original_still_canonical(
            settlement_id, incident_id, _make_reincluded_verifier(),
            "owner-api", "reject-reinclusion-key",
        )
    state = store.get_evm_finality_control_state()
    assert state["active_pause"]["incident_id"] == incident_id
    incident = next(item for item in state["incidents"] if item["incident_id"] == incident_id)
    assert incident["resolved"] is False


def test_incident_resolution_records_are_included_in_snapshot_digest(tmp_path):
    store, policy_id = make_store(tmp_path / "resolution-snapshot.db")
    operation = submit_and_claim(store, policy_id, key="resolution-snapshot")
    store.settle_evm_authorization(operation["operation_id"], TX_HASH, make_verifier())
    settlement_id, pause_incident_id = _pause_settled_operation_for_reconciliation(
        store, operation
    )

    before = store.get_evm_finality_reconciliation_snapshot()
    unresolved_state = store.get_evm_finality_control_state()
    unresolved_incident = next(
        item for item in unresolved_state["incidents"]
        if item["incident_id"] == pause_incident_id
    )
    assert unresolved_incident["resolved"] is False
    assert unresolved_incident["resolution"] is None

    resolution_id = _append_test_incident_resolution(
        store, settlement_id, pause_incident_id
    )
    after = store.get_evm_finality_reconciliation_snapshot()

    assert before["snapshot_digest"] != after["snapshot_digest"]
    assert resolution_id
    state = store.get_evm_finality_control_state()
    assert state["active_pause"]["incident_id"] == pause_incident_id
    resolved_incident = next(
        item for item in state["incidents"]
        if item["incident_id"] == pause_incident_id
    )
    assert resolved_incident["resolved"] is True
    assert resolved_incident["resolution"]["resolution_id"] == resolution_id



def test_snapshot_rejects_incident_resolution_evidence_digest_mismatch(tmp_path):
    store, policy_id = make_store(tmp_path / "resolution-digest-mismatch.db")
    operation = submit_and_claim(store, policy_id, key="resolution-digest-mismatch")
    store.settle_evm_authorization(operation["operation_id"], TX_HASH, make_verifier())
    settlement_id, pause_incident_id = _pause_settled_operation_for_reconciliation(
        store, operation
    )
    resolution_id = _append_test_incident_resolution(
        store, settlement_id, pause_incident_id
    )

    connection = store._connect()
    try:
        connection.execute("DROP TRIGGER trg_evm_incident_resolutions_no_update")
        connection.execute(
            "UPDATE evm_incident_resolutions SET evidence_digest = ? "
            "WHERE resolution_id = ?",
            ("b" * 64, resolution_id),
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="orphaned, malformed, or inconsistently linked"):
        store.get_evm_finality_reconciliation_snapshot()


def test_legacy_manual_finality_completion_is_disabled_and_keeps_pause(tmp_path):
    store, policy_id = make_store(tmp_path / "manual-reconciliation-disabled.db")
    operation = submit_and_claim(store, policy_id, key="manual-reconciliation-disabled")
    store.settle_evm_authorization(operation["operation_id"], TX_HASH, make_verifier())
    _, pause_incident_id = _pause_settled_operation_for_reconciliation(store, operation)
    snapshot = store.get_evm_finality_reconciliation_snapshot()

    with pytest.raises(RuntimeError, match="Generic EVM finality pause release is disabled"):
        store.complete_evm_finality_reconciliation(
            expected_pause_incident_id=pause_incident_id,
            expected_snapshot_digest=snapshot["snapshot_digest"],
            expected_incident_watermark=snapshot["incident_watermark"],
            reconciliation_id=uuid.uuid4().hex,
            verified_settlement_count=1,
            actor_id="owner-api",
            reason="Attempt legacy generic pause release.",
        )

    assert store.get_evm_finality_control_state()["active_pause"]["incident_id"] == pause_incident_id

def test_new_incident_during_manual_reconciliation_prevents_resume(tmp_path):
    store, policy_id = make_store(tmp_path / "manual-reconciliation-race.db")
    operation = submit_and_claim(store, policy_id, key="manual-reconciliation-race")
    store.settle_evm_authorization(operation["operation_id"], TX_HASH, make_verifier())
    settlement_id, pause_incident_id = _pause_settled_operation_for_reconciliation(
        store, operation
    )
    snapshot = store.get_evm_finality_reconciliation_snapshot()
    reconciliation_id = uuid.uuid4().hex

    store.record_evm_finality_incident(
        settlement_id,
        "FINALITY_RECHECK_FAILED",
        {
            "error_code": "RPC_TIMEOUT",
            "settlement_id": settlement_id,
            "transaction_hash": TX_HASH,
            "accepted_checkpoint_number": "100",
            "accepted_checkpoint_hash": CHECKPOINT_HASH,
            "provider_observations": "[]",
            "observed_at": datetime.now(timezone.utc).isoformat(),
        },
    )

    with pytest.raises(RuntimeError, match="new chain incident"):
        store.record_evm_finality_reconciliation_check(
            reconciliation_id=reconciliation_id,
            settlement_id=settlement_id,
            expected_pause_incident_id=pause_incident_id,
            expected_snapshot_digest=snapshot["snapshot_digest"],
            expected_incident_watermark=snapshot["incident_watermark"],
            evidence={"transaction_hash": TX_HASH},
        )

    assert store.get_evm_finality_control_state()["active_pause"] is not None


def test_owner_api_cannot_use_legacy_generic_reconciliation_to_unpause(tmp_path):
    store, policy_id = make_store(tmp_path / "manual-reconciliation-api-disabled.db")
    operation = submit_and_claim(store, policy_id, key="manual-reconciliation-api-disabled")
    store.settle_evm_authorization(operation["operation_id"], TX_HASH, make_verifier())
    _, pause_incident_id = _pause_settled_operation_for_reconciliation(store, operation)
    app = create_app(store, "owner-admin-token", make_verifier())

    with TestClient(app) as client:
        denied = client.post(
            "/gateway/evm/finality/reconcile",
            json={"incident_id": pause_incident_id, "reason": "Legacy path test."},
        )
        retired = client.post(
            "/gateway/evm/finality/reconcile",
            json={"incident_id": pause_incident_id, "reason": "Legacy path test."},
            headers={"Authorization": "Bearer owner-admin-token"},
        )

    assert denied.status_code == 401
    assert retired.status_code == 409
    assert "disabled" in retired.json()["detail"]
    assert store.get_evm_finality_control_state()["active_pause"]["incident_id"] == pause_incident_id

def test_durable_finality_watcher_persists_cursor_and_fences_concurrent_workers(tmp_path):
    store, policy_id = make_store(tmp_path / "durable-watcher.db")
    operation = submit_and_claim(store, policy_id, key="durable-watcher")
    store.settle_evm_authorization(operation["operation_id"], TX_HASH, make_verifier())
    watcher = EVMFinalityWatcher(store, make_verifier(), batch_size=1)
    base = datetime.now(timezone.utc)

    first = watcher.run_durable_once("watcher-a", lease_seconds=60, now=base)
    blocked = watcher.run_durable_once(
        "watcher-b", lease_seconds=60, now=base + timedelta(seconds=1)
    )
    resumed = watcher.run_durable_once(
        "watcher-b", lease_seconds=60, now=base + timedelta(seconds=61)
    )

    assert first is not None and first.checked_count == 1
    assert first.has_more is True
    assert blocked is None
    assert resumed is not None and resumed.checked_count == 0
    assert resumed.has_more is False
    connection = store._connect()
    try:
        state = connection.execute(
            "SELECT * FROM evm_finality_watch_state WHERE chain_id = '11155111'"
        ).fetchone()
    finally:
        connection.close()
    assert state["cursor_rowid"] == 0
    assert state["scan_watermark_rowid"] is None
    assert state["lease_owner"] is None


def test_durable_finality_watcher_does_not_advance_cursor_after_unexpected_failure(tmp_path):
    store, policy_id = make_store(tmp_path / "durable-watcher-failure.db")
    operation = submit_and_claim(store, policy_id, key="durable-watcher-failure")
    store.settle_evm_authorization(operation["operation_id"], TX_HASH, make_verifier())

    class BrokenVerifier:
        overall_timeout_seconds = 10.0

        def verify_persisted_settlement(self, *args):
            raise RuntimeError("unexpected verifier failure")

    watcher = EVMFinalityWatcher(store, make_verifier(), batch_size=1)
    watcher._verifier = BrokenVerifier()
    base = datetime.now(timezone.utc)
    with pytest.raises(RuntimeError, match="unexpected verifier failure"):
        watcher.run_durable_once("watcher-crashed", lease_seconds=60, now=base)

    connection = store._connect()
    try:
        state = connection.execute(
            "SELECT cursor_rowid, scan_watermark_rowid FROM evm_finality_watch_state "
            "WHERE chain_id = '11155111'"
        ).fetchone()
    finally:
        connection.close()
    assert state["cursor_rowid"] == 0
    assert state["scan_watermark_rowid"] == 1

    # A restarted process receives a healthy verifier and resumes the same batch.
    watcher._verifier = make_verifier()
    recovered = watcher.run_durable_once(
        "watcher-restarted", lease_seconds=60, now=base + timedelta(seconds=61)
    )
    assert recovered is not None
    assert recovered.checked_count == 1
    assert recovered.has_more is True



def _create_settled_snapshot_fixture(tmp_path, key):
    store, policy_id = make_store(tmp_path / f"{key}.db")
    operation = submit_and_claim(store, policy_id, key=key)
    store.settle_evm_authorization(operation["operation_id"], TX_HASH, make_verifier())
    return store, policy_id, operation


def test_reconciliation_snapshot_accepts_consistent_reverted_settlement(tmp_path):
    store, policy_id = make_store(tmp_path / "reverted-snapshot.db")
    operation = submit_and_claim(store, policy_id, key="reverted-snapshot")
    store.settle_evm_authorization(
        operation["operation_id"],
        TX_HASH,
        make_verifier(status=0, gas_used=21_000, gas_price=2_000_000_000),
    )

    snapshot = store.get_evm_finality_reconciliation_snapshot()
    assert snapshot["complete"] is True
    assert snapshot["settlement_count"] == 1


@pytest.mark.parametrize(
    ("table", "sql", "match"),
    [
        (
            "daily_reservations",
            "DELETE FROM daily_reservations WHERE policy_id = ? AND request_id = ?",
            "budget reservation",
        ),
        (
            "evm_nonce_occupancies",
            "DELETE FROM evm_nonce_occupancies WHERE operation_id = ?",
            "nonce occupancy",
        ),
    ],
)
def test_reconciliation_snapshot_fails_closed_when_required_link_is_missing(
    tmp_path, table, sql, match
):
    store, policy_id, operation = _create_settled_snapshot_fixture(
        tmp_path, f"missing-{table}"
    )
    connection = store._connect()
    try:
        connection.execute("PRAGMA foreign_keys = OFF")
        if table == "daily_reservations":
            connection.execute(sql, (policy_id, f"gateway:{operation['operation_id']}"))
        else:
            connection.execute(sql, (operation["operation_id"],))
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match=match):
        store.get_evm_finality_reconciliation_snapshot()


@pytest.mark.parametrize(
    ("table", "sql", "parameters"),
    [
        (
            "daily_reservations",
            """UPDATE daily_reservations SET reason = 'changed'
            WHERE policy_id = ? AND request_id = ?""",
            lambda policy_id, operation: (
                policy_id, f"gateway:{operation['operation_id']}"
            ),
        ),
        (
            "evm_nonce_occupancies",
            """UPDATE evm_nonce_occupancies SET updated_at = '2099-01-01T00:00:00+00:00'
            WHERE operation_id = ?""",
            lambda policy_id, operation: (operation["operation_id"],),
        ),
        (
            "policies",
            "UPDATE policies SET created_at = '2099-01-01T00:00:00+00:00' WHERE policy_id = ?",
            lambda policy_id, operation: (policy_id,),
        ),
        (
            "evm_authorizations",
            "UPDATE evm_authorizations SET expires_at = '2099-01-01T00:00:00+00:00' WHERE operation_id = ?",
            lambda policy_id, operation: (operation["operation_id"],),
        ),
        (
            "gateway_operations",
            "UPDATE gateway_operations SET result = 'changed' WHERE operation_id = ?",
            lambda policy_id, operation: (operation["operation_id"],),
        ),
    ],
)
def test_reconciliation_snapshot_digest_binds_linked_mutable_records(
    tmp_path, table, sql, parameters
):
    store, policy_id, operation = _create_settled_snapshot_fixture(
        tmp_path, f"digest-{table}"
    )
    before = store.get_evm_finality_reconciliation_snapshot()
    connection = store._connect()
    try:
        connection.execute(sql, parameters(policy_id, operation))
        connection.commit()
    finally:
        connection.close()

    after = store.get_evm_finality_reconciliation_snapshot()
    assert after["snapshot_digest"] != before["snapshot_digest"]



def test_reconciliation_snapshot_digest_binds_active_pause_identity(tmp_path):
    store, policy_id, operation = _create_settled_snapshot_fixture(
        tmp_path, "digest-active-pause"
    )
    _, pause_incident_id = _pause_settled_operation_for_reconciliation(store, operation)
    before = store.get_evm_finality_reconciliation_snapshot()

    connection = store._connect()
    try:
        connection.execute(
            """UPDATE evm_chain_pauses SET pause_reason = 'changed'
            WHERE chain_id = '11155111' AND incident_id = ?""",
            (pause_incident_id,),
        )
        connection.commit()
    finally:
        connection.close()

    after = store.get_evm_finality_reconciliation_snapshot()
    assert after["snapshot_digest"] != before["snapshot_digest"]



def test_reconciliation_snapshot_digest_binds_revisions_and_accounting_entries(tmp_path):
    store, policy_id, operation = _create_settled_snapshot_fixture(
        tmp_path, "digest-revisions-accounting"
    )
    initial = store.get_evm_finality_reconciliation_snapshot()
    connection = store._connect()
    try:
        incident_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        connection.execute(
            """INSERT INTO evm_chain_incidents (
                incident_id, chain_id, settlement_id, incident_type,
                evidence_json, detected_at, created_at
            ) VALUES (?, '11155111', ?, 'FINALITY_RECHECK_FAILED', '{}', ?, ?)""",
            (incident_id, initial["settlements"][0]["settlement_id"], timestamp, timestamp),
        )
        revision0 = dict(connection.execute(
            """SELECT * FROM evm_settlement_revisions
            WHERE settlement_id = ? AND revision_number = 0""",
            (initial["settlements"][0]["settlement_id"],),
        ).fetchone())
        revision1 = dict(revision0)
        revision1.update({
            "revision_id": "test-revision-1",
            "revision_number": 1,
            "previous_revision_id": revision0["revision_id"],
            "resolution_type": "SAME_TX_REINCLUDED",
            "incident_id": incident_id,
            "resolution_id": "test-resolution-1",
            "operator_principal": "owner-api",
            "accepted_at": timestamp,
            "created_at": timestamp,
            "idempotency_key": "test-revision-1-idempotency",
        })
        columns = list(revision1)
        connection.execute(
            f"INSERT INTO evm_settlement_revisions ({', '.join(columns)}) "
            f"VALUES ({', '.join('?' for _ in columns)})",
            tuple(revision1[column] for column in columns),
        )
        connection.commit()
    finally:
        connection.close()

    after_revision = store.get_evm_finality_reconciliation_snapshot()
    assert after_revision["snapshot_digest"] != initial["snapshot_digest"]

    connection = store._connect()
    try:
        connection.execute(
            """INSERT INTO evm_accounting_entries (
                entry_id, policy_id, settlement_id, revision_id, incident_id,
                resolution_id, sender, entry_kind, direction, amount_wei,
                budget_utc_day, tx_hash, block_number, block_hash,
                evidence_digest, reverses_revision_id, idempotency_key, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'REINCLUSION_DEBIT', 'DEBIT', ?, ?, ?, ?, ?, ?, NULL, ?, ?)""",
            (
                str(uuid.uuid4()), policy_id, revision1["settlement_id"],
                revision1["revision_id"], incident_id, revision1["resolution_id"],
                revision1["sender"], revision1["actual_debit_wei"],
                revision1["inclusion_utc_day"], revision1["tx_hash"],
                revision1["receipt_block_number"], revision1["receipt_block_hash"],
                "d" * 64, "test-accounting-entry-1", timestamp,
            ),
        )
        connection.commit()
    finally:
        connection.close()

    after_accounting = store.get_evm_finality_reconciliation_snapshot()
    assert after_accounting["snapshot_digest"] != after_revision["snapshot_digest"]

    connection = store._connect()
    try:
        connection.execute(
            """INSERT INTO evm_accounting_entries (
                entry_id, policy_id, settlement_id, revision_id, incident_id,
                resolution_id, sender, entry_kind, direction, amount_wei,
                budget_utc_day, tx_hash, block_number, block_hash,
                evidence_digest, reverses_revision_id, idempotency_key, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'REINCLUSION_DEBIT', 'DEBIT', ?, ?, ?, ?, ?, ?, NULL, ?, ?)""",
            (
                str(uuid.uuid4()), policy_id, revision1["settlement_id"],
                revision1["revision_id"], incident_id, revision1["resolution_id"],
                revision1["sender"], revision1["actual_debit_wei"],
                revision1["inclusion_utc_day"], revision1["tx_hash"],
                revision1["receipt_block_number"], revision1["receipt_block_hash"],
                "d" * 64, "test-accounting-entry-duplicate", timestamp,
            ),
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="Duplicate EVM re-inclusion debit"):
        store.get_evm_finality_reconciliation_snapshot()


def test_reconciliation_snapshot_refuses_more_than_supported_linked_rows(tmp_path):
    store, policy_id, operation = _create_settled_snapshot_fixture(
        tmp_path, "snapshot-row-bound"
    )
    connection = store._connect()
    try:
        settlement_id = connection.execute(
            "SELECT settlement_id FROM evm_settlements WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()["settlement_id"]
        timestamp = datetime.now(timezone.utc).isoformat()
        connection.executemany(
            """INSERT INTO evm_chain_incidents (
                incident_id, chain_id, settlement_id, incident_type,
                evidence_json, detected_at, created_at
            ) VALUES (?, '11155111', ?, 'FINALITY_RECHECK_FAILED', '{}', ?, ?)""",
            [
                (f"snapshot-bound-{index}", settlement_id, timestamp, timestamp)
                for index in range(1000)
            ],
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="1000 linked-row bound"):
        store.get_evm_finality_reconciliation_snapshot()



def test_reconciliation_check_rejects_linked_state_change_after_snapshot(tmp_path):
    store, policy_id = make_store(tmp_path / "snapshot-change-before-check.db")
    operation = submit_and_claim(store, policy_id, key="snapshot-change-before-check")
    store.settle_evm_authorization(operation["operation_id"], TX_HASH, make_verifier())
    settlement_id, pause_incident_id = _pause_settled_operation_for_reconciliation(
        store, operation
    )
    snapshot = store.get_evm_finality_reconciliation_snapshot()

    connection = store._connect()
    try:
        connection.execute(
            """UPDATE evm_nonce_occupancies SET updated_at = '2099-01-01T00:00:00+00:00'
            WHERE operation_id = ?""",
            (operation["operation_id"],),
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="snapshot changed"):
        store.record_evm_finality_reconciliation_check(
            reconciliation_id=uuid.uuid4().hex,
            settlement_id=settlement_id,
            expected_pause_incident_id=pause_incident_id,
            expected_snapshot_digest=snapshot["snapshot_digest"],
            expected_incident_watermark=snapshot["incident_watermark"],
            evidence={"transaction_hash": TX_HASH},
        )
    assert store.get_evm_finality_control_state()["active_pause"] is not None


def test_reconciliation_completion_rejects_linked_state_change_after_check(tmp_path):
    store, policy_id = make_store(tmp_path / "snapshot-change-before-complete.db")
    operation = submit_and_claim(store, policy_id, key="snapshot-change-before-complete")
    store.settle_evm_authorization(operation["operation_id"], TX_HASH, make_verifier())
    settlement_id, pause_incident_id = _pause_settled_operation_for_reconciliation(
        store, operation
    )
    snapshot = store.get_evm_finality_reconciliation_snapshot()
    reconciliation_id = uuid.uuid4().hex
    store.record_evm_finality_reconciliation_check(
        reconciliation_id=reconciliation_id,
        settlement_id=settlement_id,
        expected_pause_incident_id=pause_incident_id,
        expected_snapshot_digest=snapshot["snapshot_digest"],
        expected_incident_watermark=snapshot["incident_watermark"],
        evidence={"transaction_hash": TX_HASH},
    )

    connection = store._connect()
    try:
        connection.execute(
            """UPDATE daily_reservations SET reason = 'changed after check'
            WHERE policy_id = ? AND request_id = ?""",
            (policy_id, f"gateway:{operation['operation_id']}"),
        )
        connection.commit()
    finally:
        connection.close()

    changed_snapshot = store.get_evm_finality_reconciliation_snapshot()
    assert changed_snapshot["snapshot_digest"] != snapshot["snapshot_digest"]

    with pytest.raises(RuntimeError, match="Generic EVM finality pause release is disabled"):
        store.complete_evm_finality_reconciliation(
            expected_pause_incident_id=pause_incident_id,
            expected_snapshot_digest=snapshot["snapshot_digest"],
            expected_incident_watermark=snapshot["incident_watermark"],
            reconciliation_id=reconciliation_id,
            verified_settlement_count=1,
            actor_id="owner-api",
            reason="The linked ledger changed after the operator check.",
        )
    assert store.get_evm_finality_control_state()["active_pause"] is not None


def test_schema_v1_upgrade_backfills_missing_runtime_settlement_baseline(tmp_path):
    db_path = tmp_path / "schema-v1-missing-baseline.db"
    store, policy_id = make_store(db_path)
    operation = submit_and_claim(store, policy_id, key="schema-v1-missing-baseline")
    store.settle_evm_authorization(operation["operation_id"], TX_HASH, make_verifier())

    connection = store._connect()
    try:
        settlement_id = connection.execute(
            "SELECT settlement_id FROM evm_settlements WHERE operation_id = ?",
            (operation["operation_id"],),
        ).fetchone()["settlement_id"]
        connection.execute(
            "DROP TRIGGER trg_evm_settlement_revisions_no_delete"
        )
        connection.execute(
            "DELETE FROM evm_settlement_revisions WHERE settlement_id = ?",
            (settlement_id,),
        )
        connection.execute(
            """CREATE TRIGGER trg_evm_settlement_revisions_no_delete
            BEFORE DELETE ON evm_settlement_revisions
            BEGIN
                SELECT RAISE(ABORT, 'EVM settlement revisions are append-only');
            END"""
        )
        connection.execute("DROP TABLE evm_incident_resolutions")
        connection.execute(
            """UPDATE evm_settlement_schema_versions SET version = 1
            WHERE component = 'evm_reorg_reconciliation'"""
        )
        connection.commit()
    finally:
        connection.close()

    reopened = SQLitePolicyStore(db_path)
    connection = reopened._connect()
    try:
        version = connection.execute(
            """SELECT version FROM evm_settlement_schema_versions
            WHERE component = 'evm_reorg_reconciliation'"""
        ).fetchone()["version"]
        baseline_count = connection.execute(
            """SELECT COUNT(*) FROM evm_settlement_revisions
            WHERE settlement_id = ? AND revision_number = 0""",
            (settlement_id,),
        ).fetchone()[0]
    finally:
        connection.close()

    assert version == 3
    assert baseline_count == 1


def test_finality_watch_and_reconciliation_do_not_skip_missing_authorization_rows(tmp_path):
    store, policy_id = make_store(tmp_path / "missing-authorization.db")
    operation = submit_and_claim(store, policy_id, key="missing-authorization")
    store.settle_evm_authorization(operation["operation_id"], TX_HASH, make_verifier())

    connection = store._connect()
    try:
        connection.execute("PRAGMA foreign_keys = OFF")
        connection.execute(
            "DELETE FROM evm_authorizations WHERE operation_id = ?",
            (operation["operation_id"],),
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="missing or ambiguous authorization/operation"):
        store.get_evm_finality_reconciliation_snapshot()

    watched = EVMFinalityWatcher(
        store, make_verifier(), batch_size=10
    ).run_once()
    assert watched.checked_count == 1
    assert len(watched.incident_ids) == 1
    state = store.get_evm_finality_control_state()
    assert state["active_pause"] is not None
    assert any(
        incident["incident_type"] == "PERSISTED_EVIDENCE_INVALID"
        for incident in state["incidents"]
    )


def _make_previous_day_verifier():
    """Return accepted evidence with yesterday's inclusion and a fresh checkpoint."""
    from agentguard.chains.rpc import RPCBlock

    base = make_verifier()
    timestamp_now = int(datetime.now(timezone.utc).timestamp()) - 30
    providers = []
    for original in base._providers:
        class PreviousDayProvider(FakeProvider):
            def get_block(self, number, timeout=None):
                if number == 100:
                    return RPCBlock(100, CHECKPOINT_HASH, timestamp_now)
                if number == 90:
                    return RPCBlock(90, INCLUSION_HASH, timestamp_now - 86400)
                return RPCBlock(number, INCLUSION_HASH, timestamp_now - 86400)

        providers.append(
            PreviousDayProvider(
                original.identity.provider_id,
                original.transaction,
                original.receipt,
                timestamp=timestamp_now,
                checkpoint_hash=CHECKPOINT_HASH,
            )
        )
    verifier = ChainStateVerifier(
        providers[0], providers[1], VerifierConfig(max_provider_lag_blocks=32)
    )
    return verifier


def _make_reincluded_verifier(*, block_timestamp=None):
    """Return fresh dual-provider evidence for the same tx in a different block."""
    from dataclasses import replace
    from agentguard.chains.rpc import RPCBlock

    base = make_verifier()
    timestamp_now = (
        int(datetime.now(timezone.utc).timestamp()) - 20
        if block_timestamp is None else block_timestamp
    )
    reincluded_hash = "0x" + "d" * 64
    original_transaction = base._providers[0].transaction
    original_receipt = base._providers[0].receipt
    candidate_transaction = replace(
        original_transaction,
        block_number=95,
        block_hash=reincluded_hash,
    )
    candidate_receipt = replace(
        original_receipt,
        block_number=95,
        block_hash=reincluded_hash,
    )
    providers = []
    for original in base._providers:
        class ReincludedProvider(FakeProvider):
            def get_block(self, number, timeout=None):
                if number == 100:
                    return RPCBlock(100, CHECKPOINT_HASH, timestamp_now)
                if number == 95:
                    return RPCBlock(95, reincluded_hash, timestamp_now)
                return RPCBlock(number, reincluded_hash, timestamp_now)

        providers.append(
            ReincludedProvider(
                original.identity.provider_id,
                candidate_transaction,
                candidate_receipt,
                timestamp=timestamp_now,
                checkpoint_hash=CHECKPOINT_HASH,
            )
        )
    return ChainStateVerifier(
        providers[0], providers[1], VerifierConfig(max_provider_lag_blocks=32)
    )


def test_same_tx_reinclusion_appends_atomic_accounting_and_preserves_pause(tmp_path):
    store, policy_id = make_store(
        tmp_path / "same-tx-reinclusion.db",
        daily_limit="80000000000000",
    )
    operation = submit_and_claim(store, policy_id, key="same-tx-reinclusion")
    accepted_verifier = _make_previous_day_verifier()
    settlement = store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, accepted_verifier
    )
    assert settlement is not None

    incident = store.record_evm_finality_incident(
        settlement["settlement_id"],
        "SETTLEMENT_INCLUSION_CHANGED",
        {
            "error_code": "BLOCK_HASH_MISMATCH",
            "observed_checkpoint_hash": "0x" + "e" * 64,
        },
    )
    incident_id = incident["incident_id"]

    candidate_timestamp = int(datetime.now(timezone.utc).timestamp()) - 20
    result = store.resolve_evm_same_tx_reinclusion(
        settlement["settlement_id"],
        incident_id,
        _make_reincluded_verifier(block_timestamp=candidate_timestamp),
        "owner-api",
        "same-tx-reinclusion-resolution-1",
    )
    assert result["already_resolved"] is False
    assert result["chain_paused"] is True
    assert result["actual_debit_wei"] == str(123 + 21_000 * 1_000_000_000)

    replay = store.resolve_evm_same_tx_reinclusion(
        settlement["settlement_id"],
        incident_id,
        _make_reincluded_verifier(block_timestamp=candidate_timestamp),
        "owner-api",
        "same-tx-reinclusion-resolution-1",
    )
    assert replay["already_resolved"] is True
    assert replay["resolution_id"] == result["resolution_id"]

    with pytest.raises(IdempotencyConflict, match="exact stored request and evidence digest"):
        store.resolve_evm_same_tx_reinclusion(
            settlement["settlement_id"],
            incident_id,
            _make_reincluded_verifier(block_timestamp=candidate_timestamp + 1),
            "owner-api",
            "same-tx-reinclusion-resolution-1",
        )

    connection = store._connect()
    try:
        revisions = connection.execute(
            """SELECT revision_number, resolution_type, inclusion_utc_day,
                      actual_debit_wei, receipt_block_number, receipt_block_hash
            FROM evm_settlement_revisions
            WHERE settlement_id = ? ORDER BY revision_number""",
            (settlement["settlement_id"],),
        ).fetchall()
        entries = connection.execute(
            """SELECT entry_kind, direction, amount_wei, budget_utc_day,
                      reverses_revision_id, evidence_digest
            FROM evm_accounting_entries
            WHERE settlement_id = ? ORDER BY entry_kind""",
            (settlement["settlement_id"],),
        ).fetchall()
        reservation = connection.execute(
            """SELECT reservation_status FROM daily_reservations
            WHERE policy_id = ? AND request_id = ?""",
            (policy_id, f"gateway:{operation['operation_id']}"),
        ).fetchone()
        occupancy = connection.execute(
            """SELECT status FROM evm_nonce_occupancies
            WHERE operation_id = ?""",
            (operation["operation_id"],),
        ).fetchone()
        pause = connection.execute(
            "SELECT incident_id FROM evm_chain_pauses WHERE chain_id = '11155111'"
        ).fetchone()
    finally:
        connection.close()

    assert len(revisions) == 2
    assert revisions[1]["revision_number"] == 1
    assert revisions[1]["resolution_type"] == "SAME_TX_REINCLUDED"
    candidate_day = datetime.fromtimestamp(candidate_timestamp, timezone.utc).date().isoformat()
    assert revisions[1]["inclusion_utc_day"] == candidate_day
    assert revisions[1]["receipt_block_number"] == "95"
    assert len(entries) == 2
    by_kind = {entry["entry_kind"]: entry for entry in entries}
    assert by_kind["SETTLEMENT_REVERSAL"]["direction"] == "CREDIT"
    assert by_kind["SETTLEMENT_REVERSAL"]["amount_wei"] == revisions[0]["actual_debit_wei"]
    assert by_kind["SETTLEMENT_REVERSAL"]["budget_utc_day"] == revisions[0]["inclusion_utc_day"]
    assert by_kind["REINCLUSION_DEBIT"]["direction"] == "DEBIT"
    assert by_kind["REINCLUSION_DEBIT"]["amount_wei"] == revisions[1]["actual_debit_wei"]
    assert by_kind["REINCLUSION_DEBIT"]["budget_utc_day"] == revisions[1]["inclusion_utc_day"]
    assert by_kind["REINCLUSION_DEBIT"]["evidence_digest"] == result["evidence_digest"]
    assert reservation["reservation_status"] == "SETTLED"
    assert occupancy["status"] == "CONSUMED"
    assert pause["incident_id"] == incident_id

    # The runtime resolver deliberately leaves the chain paused. Remove the
    # pause here only to exercise the independent daily-limit admission path.
    connection = store._connect()
    try:
        connection.execute(
            "DELETE FROM evm_chain_pauses WHERE chain_id = '11155111'"
        )
        connection.commit()
    finally:
        connection.close()

    next_operation = store.begin_evm_gateway_operation(
        policy_id,
        make_transaction(nonce=8),
        AGENT_TOKEN,
        "daily-limit-after-reinclusion",
        now=datetime.fromtimestamp(candidate_timestamp, timezone.utc),
    )
    assert next_operation is not None
    assert next_operation["allowed"] is False


def test_same_tx_reinclusion_refuses_wrong_active_incident_without_writes(tmp_path):
    store, policy_id = make_store(tmp_path / "same-tx-wrong-incident.db")
    operation = submit_and_claim(store, policy_id, key="same-tx-wrong-incident")
    settlement = store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, _make_previous_day_verifier()
    )
    assert settlement is not None
    incident = store.record_evm_finality_incident(
        settlement["settlement_id"],
        "SETTLEMENT_INCLUSION_CHANGED",
        {"error_code": "BLOCK_HASH_MISMATCH"},
    )
    wrong_incident = str(uuid.uuid4())

    with pytest.raises(RuntimeError, match="exact active Sepolia pause"):
        store.resolve_evm_same_tx_reinclusion(
            settlement["settlement_id"],
            wrong_incident,
            _make_reincluded_verifier(),
            "owner-api",
            "wrong-active-incident",
        )

    connection = store._connect()
    try:
        revisions = connection.execute(
            "SELECT COUNT(*) FROM evm_settlement_revisions WHERE settlement_id = ?",
            (settlement["settlement_id"],),
        ).fetchone()[0]
        entries = connection.execute(
            "SELECT COUNT(*) FROM evm_accounting_entries WHERE settlement_id = ?",
            (settlement["settlement_id"],),
        ).fetchone()[0]
        pause = connection.execute(
            "SELECT incident_id FROM evm_chain_pauses WHERE chain_id = '11155111'"
        ).fetchone()
    finally:
        connection.close()
    assert revisions == 1
    assert entries == 0
    assert pause["incident_id"] == incident["incident_id"]


def test_same_tx_reinclusion_concurrent_same_key_commits_once(tmp_path):
    store, policy_id = make_store(tmp_path / "same-tx-concurrent.db")
    operation = submit_and_claim(store, policy_id, key="same-tx-concurrent")
    settlement = store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, _make_previous_day_verifier()
    )
    assert settlement is not None
    incident = store.record_evm_finality_incident(
        settlement["settlement_id"],
        "SETTLEMENT_INCLUSION_CHANGED",
        {"error_code": "BLOCK_HASH_MISMATCH"},
    )
    verifier = _make_reincluded_verifier()

    def resolve():
        return store.resolve_evm_same_tx_reinclusion(
            settlement["settlement_id"],
            incident["incident_id"],
            verifier,
            "owner-api",
            "concurrent-same-key",
        )

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: resolve(), range(2)))

    assert sorted(result["already_resolved"] for result in results) == [False, True]
    connection = store._connect()
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_settlement_revisions WHERE settlement_id = ?",
            (settlement["settlement_id"],),
        ).fetchone()[0] == 2
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_accounting_entries WHERE settlement_id = ?",
            (settlement["settlement_id"],),
        ).fetchone()[0] == 2
    finally:
        connection.close()


def test_same_tx_reinclusion_rejects_changed_snapshot_after_rpc_verification(tmp_path):
    store, policy_id = make_store(tmp_path / "same-tx-changed-snapshot.db")
    operation = submit_and_claim(store, policy_id, key="same-tx-changed-snapshot")
    settlement = store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, _make_previous_day_verifier()
    )
    assert settlement is not None
    incident = store.record_evm_finality_incident(
        settlement["settlement_id"],
        "SETTLEMENT_INCLUSION_CHANGED",
        {"error_code": "BLOCK_HASH_MISMATCH"},
    )
    verifier = _make_reincluded_verifier()
    provider = verifier._providers[0]
    original_get_transaction = provider.get_transaction
    mutation_done = False

    def mutate_snapshot_during_rpc(tx_hash, timeout=None):
        nonlocal mutation_done
        if not mutation_done:
            mutation_done = True
            store.record_evm_finality_incident(
                settlement["settlement_id"],
                "SETTLEMENT_INCLUSION_CHANGED",
                {
                    "error_code": "RPC_UNAVAILABLE",
                    "provider_observations": "concurrent-incident",
                },
            )
        return original_get_transaction(tx_hash, timeout)

    provider.get_transaction = mutate_snapshot_during_rpc

    with pytest.raises(RuntimeError, match="state changed during external re-inclusion verification"):
        store.resolve_evm_same_tx_reinclusion(
            settlement["settlement_id"],
            incident["incident_id"],
            verifier,
            "owner-api",
            "changed-snapshot",
        )

    connection = store._connect()
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_settlement_revisions WHERE settlement_id = ?",
            (settlement["settlement_id"],),
        ).fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_accounting_entries WHERE settlement_id = ?",
            (settlement["settlement_id"],),
        ).fetchone()[0] == 0
        pause = connection.execute(
            "SELECT incident_id FROM evm_chain_pauses WHERE chain_id = '11155111'"
        ).fetchone()
    finally:
        connection.close()
    assert pause["incident_id"] == incident["incident_id"]


def test_same_tx_reinclusion_rolls_back_revision_and_entries_on_audit_failure(
    tmp_path, monkeypatch
):
    store, policy_id = make_store(tmp_path / "same-tx-rollback.db")
    operation = submit_and_claim(store, policy_id, key="same-tx-rollback")
    settlement = store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, _make_previous_day_verifier()
    )
    assert settlement is not None
    incident = store.record_evm_finality_incident(
        settlement["settlement_id"],
        "SETTLEMENT_INCLUSION_CHANGED",
        {"error_code": "BLOCK_HASH_MISMATCH"},
    )

    def fail_audit(*args, **kwargs):
        raise RuntimeError("simulated audit append failure")

    monkeypatch.setattr(store, "_insert_gateway_event", fail_audit)
    with pytest.raises(RuntimeError, match="simulated audit append failure"):
        store.resolve_evm_same_tx_reinclusion(
            settlement["settlement_id"],
            incident["incident_id"],
            _make_reincluded_verifier(),
            "owner-api",
            "audit-rollback",
        )

    connection = store._connect()
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_settlement_revisions WHERE settlement_id = ?",
            (settlement["settlement_id"],),
        ).fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_accounting_entries WHERE settlement_id = ?",
            (settlement["settlement_id"],),
        ).fetchone()[0] == 0
        pause = connection.execute(
            "SELECT incident_id FROM evm_chain_pauses WHERE chain_id = '11155111'"
        ).fetchone()
    finally:
        connection.close()
    assert pause["incident_id"] == incident["incident_id"]


def test_same_tx_reinclusion_refuses_original_still_canonical_evidence(tmp_path):
    store, policy_id = make_store(tmp_path / "same-tx-still-canonical.db")
    operation = submit_and_claim(store, policy_id, key="same-tx-still-canonical")
    verifier = _make_previous_day_verifier()
    settlement = store.settle_evm_authorization(
        operation["operation_id"], TX_HASH, verifier
    )
    assert settlement is not None
    incident = store.record_evm_finality_incident(
        settlement["settlement_id"],
        "SETTLEMENT_INCLUSION_CHANGED",
        {"error_code": "BLOCK_HASH_MISMATCH"},
    )

    with pytest.raises(
        RuntimeError,
        match="does not prove same-transaction re-inclusion",
    ):
        store.resolve_evm_same_tx_reinclusion(
            settlement["settlement_id"],
            incident["incident_id"],
            verifier,
            "owner-api",
            "still-canonical-must-not-resolve",
        )

    connection = store._connect()
    try:
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_settlement_revisions WHERE settlement_id = ?",
            (settlement["settlement_id"],),
        ).fetchone()[0] == 1
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_accounting_entries WHERE settlement_id = ?",
            (settlement["settlement_id"],),
        ).fetchone()[0] == 0
        pause = connection.execute(
            "SELECT incident_id FROM evm_chain_pauses WHERE chain_id = '11155111'"
        ).fetchone()
    finally:
        connection.close()
    assert pause["incident_id"] == incident["incident_id"]
