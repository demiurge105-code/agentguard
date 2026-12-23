import sqlite3

import pytest

from agentguard.storage import SQLitePolicyStore


UINT256_MAX = "115792089237316195423570985008687907853269984665640564039457584007913129639935"
SETTLEMENT_ID = "settlement-schema-test"
TX_HASH = "0x" + "b" * 64
TX_DIGEST = "0x" + "c" * 64
BLOCK_HASH = "0x" + "d" * 64
CHECKPOINT_HASH = "0x" + "e" * 64


def _seed_v1_settlement_database(path, *, evidence_json='{"source":"test"}'):
    SQLitePolicyStore(path)
    connection = sqlite3.connect(path)
    try:
        connection.execute("PRAGMA foreign_keys = OFF")
        connection.execute("DROP TABLE evm_incident_resolutions")
        connection.execute("DROP TABLE evm_accounting_entries")
        connection.execute("DROP TABLE evm_settlement_revisions")
        connection.execute(
            "DELETE FROM evm_settlement_schema_versions "
            "WHERE component = 'evm_reorg_reconciliation'"
        )
        connection.execute(
            """INSERT INTO evm_settlements (
                settlement_id, operation_id, chain_id, sender, nonce,
                tx_hash, tx_digest, reservation_utc_day, inclusion_utc_day,
                maximum_debit_wei, value_wei, gas_fee_wei, actual_debit_wei,
                receipt_status, gas_used, effective_gas_price_wei,
                receipt_block_number, receipt_block_hash,
                accepted_checkpoint_number, accepted_checkpoint_hash,
                primary_provider_id, secondary_provider_id, verifier_version,
                spec_version, evidence_json, accepted_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                SETTLEMENT_ID, "operation-schema-test", "11155111",
                "0x" + "a" * 40, "7", TX_HASH, TX_DIGEST,
                "2026-12-21", "2026-12-21", "100", "50", "2", "52",
                1, "2", "1", "100", BLOCK_HASH, "110",
                CHECKPOINT_HASH, "primary", "secondary", "verifier-v1",
                1, evidence_json, "2026-12-21T10:00:00+00:00",
                "2026-12-21T10:00:00+00:00",
            ),
        )
        connection.commit()
    finally:
        connection.close()


def _insert_reinclusion_revision(connection):
    connection.row_factory = sqlite3.Row
    connection.execute(
        """INSERT INTO evm_chain_incidents (
            incident_id, chain_id, settlement_id, incident_type,
            evidence_json, detected_at, created_at
        ) VALUES ('incident-1', '11155111', ?, 'SETTLEMENT_INCLUSION_CHANGED', '{}', ?, ?)""",
        (SETTLEMENT_ID, "2026-12-22T10:00:00+00:00", "2026-12-22T10:00:00+00:00"),
    )
    original = connection.execute(
        "SELECT * FROM evm_settlement_revisions WHERE settlement_id = ?",
        (SETTLEMENT_ID,),
    ).fetchone()
    values = dict(original)
    values.update(
        {
            "revision_id": "revision-1",
            "revision_number": 1,
            "previous_revision_id": original["revision_id"],
            "inclusion_utc_day": "2026-12-22",
            "receipt_block_number": "120",
            "receipt_block_hash": "0x" + "f" * 64,
            "accepted_checkpoint_number": "130",
            "accepted_checkpoint_hash": "0x" + "1" * 64,
            "resolution_type": "SAME_TX_REINCLUDED",
            "incident_id": "incident-1",
            "resolution_id": "resolution-1",
            "operator_principal": "owner-api",
            "accepted_at": "2026-12-22T10:00:00+00:00",
            "created_at": "2026-12-22T10:00:00+00:00",
            "idempotency_key": "settlement:revision-1",
        }
    )
    columns = list(values)
    connection.execute(
        f"INSERT INTO evm_settlement_revisions ({', '.join(columns)}) "
        f"VALUES ({', '.join('?' for _ in columns)})",
        [values[column] for column in columns],
    )
    return values


def _accounting_entry(*, entry_id, idempotency_key, amount="52",
                      entry_kind="REINCLUSION_DEBIT", direction="DEBIT",
                      reverses_revision_id=None):
    return {
        "entry_id": entry_id,
        "policy_id": "policy-schema-test",
        "settlement_id": SETTLEMENT_ID,
        "revision_id": "revision-1",
        "incident_id": "incident-1",
        "resolution_id": "resolution-1",
        "sender": "0x" + "a" * 40,
        "entry_kind": entry_kind,
        "direction": direction,
        "amount_wei": amount,
        "budget_utc_day": "2026-12-21" if entry_kind == "SETTLEMENT_REVERSAL" else "2026-12-22",
        "tx_hash": TX_HASH,
        "block_number": "100" if entry_kind == "SETTLEMENT_REVERSAL" else "120",
        "block_hash": BLOCK_HASH if entry_kind == "SETTLEMENT_REVERSAL" else "0x" + "f" * 64,
        "evidence_digest": "a" * 64,
        "reverses_revision_id": reverses_revision_id,
        "idempotency_key": idempotency_key,
        "created_at": "2026-12-22T10:00:00+00:00",
    }


def _insert_entry(connection, values):
    columns = list(values)
    connection.execute(
        f"INSERT INTO evm_accounting_entries ({', '.join(columns)}) "
        f"VALUES ({', '.join('?' for _ in columns)})",
        [values[column] for column in columns],
    )



def _insert_incident_resolution(connection, *, resolution_id="resolution-1",
                                 incident_id="incident-1", idempotency_key="resolution-idem",
                                 evidence_digest="a" * 64):
    values = {
        "resolution_id": resolution_id,
        "incident_id": incident_id,
        "chain_id": "11155111",
        "settlement_id": SETTLEMENT_ID,
        "revision_id": "revision-1",
        "resolution_type": "SAME_TX_REINCLUDED",
        "evidence_digest": evidence_digest,
        "operator_principal": "owner-api",
        "idempotency_key": idempotency_key,
        "resolved_at": "2026-12-22T10:00:00+00:00",
    }
    columns = list(values)
    connection.execute(
        f"INSERT INTO evm_incident_resolutions ({', '.join(columns)}) "
        f"VALUES ({', '.join('?' for _ in columns)})",
        [values[column] for column in columns],
    )
    return values


def test_incident_resolution_ledger_is_append_only_and_outcome_bound(tmp_path):
    path = tmp_path / "incident-resolution-ledger.db"
    _seed_v1_settlement_database(path)
    store = SQLitePolicyStore(path)

    connection = store._connect()
    try:
        _insert_reinclusion_revision(connection)
        _insert_incident_resolution(connection)

        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE evm_incident_resolutions SET operator_principal = 'other' "
                "WHERE resolution_id = 'resolution-1'"
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM evm_incident_resolutions WHERE resolution_id = 'resolution-1'"
            )
        with pytest.raises(sqlite3.IntegrityError):
            _insert_incident_resolution(
                connection,
                resolution_id="resolution-duplicate",
                idempotency_key="resolution-idem-duplicate",
            )
        with pytest.raises(sqlite3.IntegrityError, match="must bind"):
            _insert_incident_resolution(
                connection,
                resolution_id="resolution-orphan",
                incident_id="missing-incident",
                idempotency_key="resolution-orphan",
            )
    finally:
        connection.close()


def test_snapshot_rejects_orphaned_incident_resolution_record(tmp_path):
    path = tmp_path / "orphan-incident-resolution.db"
    _seed_v1_settlement_database(path)
    store = SQLitePolicyStore(path)

    connection = store._connect()
    try:
        connection.execute("PRAGMA foreign_keys = OFF")
        connection.execute("DROP TRIGGER trg_evm_incident_resolutions_binding")
        connection.execute(
            """INSERT INTO evm_incident_resolutions (
                resolution_id, incident_id, chain_id, settlement_id, revision_id,
                resolution_type, evidence_digest, operator_principal,
                idempotency_key, resolved_at
            ) VALUES (
                'orphan-resolution', 'missing-incident', '11155111',
                'missing-settlement', 'missing-revision', 'SAME_TX_REINCLUDED',
                ?, 'owner-api', 'orphan-resolution-key', '2026-12-22T10:00:00+00:00'
            )""",
            ("a" * 64,),
        )
        with pytest.raises(RuntimeError, match="orphaned, malformed, or inconsistently linked"):
            store._evm_finality_snapshot_digest(connection)
    finally:
        connection.close()

def test_v1_settlements_are_backfilled_as_immutable_revision_zero(tmp_path):
    path = tmp_path / "reorg-revision-backfill.db"
    _seed_v1_settlement_database(path)

    SQLitePolicyStore(path)
    SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        version = connection.execute(
            "SELECT version FROM evm_settlement_schema_versions "
            "WHERE component = 'evm_reorg_reconciliation'"
        ).fetchone()
        assert version == (3,)

        rows = connection.execute(
            """SELECT revision_number, previous_revision_id, tx_hash, tx_digest,
                      actual_debit_wei, receipt_block_hash, accepted_checkpoint_hash,
                      resolution_type, idempotency_key
            FROM evm_settlement_revisions WHERE settlement_id = ?""",
            (SETTLEMENT_ID,),
        ).fetchall()
        assert rows == [(
            0, None, TX_HASH, TX_DIGEST, "52", BLOCK_HASH, CHECKPOINT_HASH,
            "INITIAL_SETTLEMENT", f"settlement:{SETTLEMENT_ID}:revision:0",
        )]
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_accounting_entries"
        ).fetchone() == (0,)

        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE evm_settlement_revisions SET actual_debit_wei = '1' "
                "WHERE settlement_id = ?",
                (SETTLEMENT_ID,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM evm_settlement_revisions WHERE settlement_id = ?",
                (SETTLEMENT_ID,),
            )
    finally:
        connection.close()


@pytest.mark.parametrize("amount", ["", "-1", "+1", "01", str(int(UINT256_MAX) + 1)])
def test_accounting_entries_reject_noncanonical_or_over_uint256_amounts(tmp_path, amount):
    path = tmp_path / "reorg-amount-check.db"
    _seed_v1_settlement_database(path)
    SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        _insert_reinclusion_revision(connection)
        entry = _accounting_entry(
            entry_id="invalid-amount",
            idempotency_key=f"invalid-amount:{amount}",
            amount=amount,
        )
        with pytest.raises(sqlite3.IntegrityError):
            _insert_entry(connection, entry)
    finally:
        connection.close()


def test_revision_sequence_and_accounting_idempotency_are_enforced(tmp_path):
    path = tmp_path / "reorg-sequence.db"
    _seed_v1_settlement_database(path)
    SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        original = connection.execute(
            "SELECT * FROM evm_settlement_revisions WHERE settlement_id = ?",
            (SETTLEMENT_ID,),
        ).fetchone()
        columns = [row[1] for row in connection.execute(
            "PRAGMA table_info(evm_settlement_revisions)"
        )]
        values = dict(zip(columns, original))
        values.update({
            "revision_id": "revision-skipped",
            "revision_number": 2,
            "previous_revision_id": "rev0:" + SETTLEMENT_ID,
            "resolution_type": "SAME_TX_REINCLUDED",
            "incident_id": "incident-1",
            "resolution_id": "resolution-skipped",
            "idempotency_key": "skipped-revision",
        })
        with pytest.raises(sqlite3.IntegrityError, match="revision must extend"):
            _insert_values = list(values)
            connection.execute(
                f"INSERT INTO evm_settlement_revisions ({', '.join(_insert_values)}) "
                f"VALUES ({', '.join('?' for _ in _insert_values)})",
                [values[column] for column in _insert_values],
            )

        connection.row_factory = sqlite3.Row
        _insert_reinclusion_revision(connection)
        debit = _accounting_entry(entry_id="debit-1", idempotency_key="debit-idem")
        _insert_entry(connection, debit)

        duplicate = _accounting_entry(
            entry_id="debit-2", idempotency_key="debit-idem"
        )
        with pytest.raises(sqlite3.IntegrityError):
            _insert_entry(connection, duplicate)

        reversal = _accounting_entry(
            entry_id="reversal-1",
            idempotency_key="reversal-idem",
            entry_kind="SETTLEMENT_REVERSAL",
            direction="CREDIT",
            reverses_revision_id="rev0:" + SETTLEMENT_ID,
        )
        _insert_entry(connection, reversal)
        duplicate_reversal = dict(reversal)
        duplicate_reversal.update(
            entry_id="reversal-2", idempotency_key="reversal-idem-2"
        )
        with pytest.raises(sqlite3.IntegrityError):
            _insert_entry(connection, duplicate_reversal)

        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "UPDATE evm_accounting_entries SET amount_wei = '1' WHERE entry_id = 'debit-1'"
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute(
                "DELETE FROM evm_accounting_entries WHERE entry_id = 'debit-1'"
            )
    finally:
        connection.close()


def test_revision_foreign_key_rejects_orphan_settlement(tmp_path):
    path = tmp_path / "reorg-orphan-reference.db"
    _seed_v1_settlement_database(path)
    SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        connection.row_factory = sqlite3.Row
        original = connection.execute(
            "SELECT * FROM evm_settlement_revisions WHERE settlement_id = ?",
            (SETTLEMENT_ID,),
        ).fetchone()
        values = dict(original)
        values.update(
            {
                "revision_id": "orphan-revision",
                "settlement_id": "missing-settlement",
                "idempotency_key": "orphan-revision",
            }
        )
        connection.execute("PRAGMA foreign_keys = ON")
        columns = list(values)
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            connection.execute(
                f"INSERT INTO evm_settlement_revisions ({', '.join(columns)}) "
                f"VALUES ({', '.join('?' for _ in columns)})",
                [values[column] for column in columns],
            )
    finally:
        connection.close()


def test_malformed_legacy_evidence_rolls_back_reorg_schema_migration(tmp_path):
    path = tmp_path / "reorg-migration-rollback.db"
    _seed_v1_settlement_database(path, evidence_json="not-json")

    with pytest.raises(RuntimeError, match="Malformed legacy EVM settlement evidence"):
        SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        tables = {
            row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert "evm_settlement_revisions" not in tables
        assert "evm_accounting_entries" not in tables
        assert "evm_incident_resolutions" not in tables
        assert connection.execute(
            "SELECT COUNT(*) FROM evm_settlement_schema_versions "
            "WHERE component = 'evm_reorg_reconciliation'"
        ).fetchone() == (0,)
        assert connection.execute(
            "SELECT evidence_json FROM evm_settlements WHERE settlement_id = ?",
            (SETTLEMENT_ID,),
        ).fetchone() == ("not-json",)
    finally:
        connection.close()



def test_v2_schema_migrates_to_append_only_incident_resolution_ledger(tmp_path):
    path = tmp_path / "reorg-v2-to-v3.db"
    _seed_v1_settlement_database(path)
    SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        connection.execute("DROP TABLE evm_incident_resolutions")
        connection.execute(
            "UPDATE evm_settlement_schema_versions SET version = 2 "
            "WHERE component = 'evm_reorg_reconciliation'"
        )
        connection.commit()
    finally:
        connection.close()

    SQLitePolicyStore(path)
    connection = sqlite3.connect(path)
    try:
        assert connection.execute(
            "SELECT version FROM evm_settlement_schema_versions "
            "WHERE component = 'evm_reorg_reconciliation'"
        ).fetchone() == (3,)
        columns = {
            row[1] for row in connection.execute(
                "PRAGMA table_info(evm_incident_resolutions)"
            )
        }
        assert {
            "resolution_id", "incident_id", "settlement_id", "revision_id",
            "resolution_type", "evidence_digest", "idempotency_key",
        }.issubset(columns)
    finally:
        connection.close()



def test_unsupported_reorg_schema_version_fails_closed(tmp_path):
    path = tmp_path / "unsupported-reorg-schema.db"
    _seed_v1_settlement_database(path)
    SQLitePolicyStore(path)

    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "UPDATE evm_settlement_schema_versions SET version = 4 "
            "WHERE component = 'evm_reorg_reconciliation'"
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="Unsupported EVM reorg schema version"):
        SQLitePolicyStore(path)
