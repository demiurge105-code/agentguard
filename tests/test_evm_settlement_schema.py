import sqlite3

import pytest

from agentguard.storage import SQLitePolicyStore


def test_evm_settlement_schema_is_versioned_and_idempotent(tmp_path):
    database = tmp_path / "settlement-schema.db"

    SQLitePolicyStore(database)
    SQLitePolicyStore(database)

    connection = sqlite3.connect(database)
    try:
        version = connection.execute(
            "SELECT version FROM evm_settlement_schema_versions "
            "WHERE component = 'evm_settlement'"
        ).fetchone()
        assert version == (1,)

        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
        assert {
            "evm_settlements",
            "evm_chain_incidents",
            "evm_chain_pauses",
        }.issubset(tables)

        columns = {
            row[1]: row[2].upper()
            for row in connection.execute("PRAGMA table_info(evm_settlements)")
        }
        for field in (
            "nonce",
            "maximum_debit_wei",
            "value_wei",
            "gas_fee_wei",
            "actual_debit_wei",
            "gas_used",
            "effective_gas_price_wei",
            "receipt_block_number",
            "accepted_checkpoint_number",
        ):
            assert columns[field] == "TEXT"

        triggers = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'trigger'"
            )
        }
        assert {
            "trg_evm_settlements_no_update",
            "trg_evm_settlements_no_delete",
            "trg_evm_chain_incidents_no_update",
            "trg_evm_chain_incidents_no_delete",
        }.issubset(triggers)
    finally:
        connection.close()


def test_unsupported_evm_settlement_schema_version_fails_closed(tmp_path):
    database = tmp_path / "unsupported-settlement-schema.db"
    SQLitePolicyStore(database)

    connection = sqlite3.connect(database)
    try:
        connection.execute(
            "UPDATE evm_settlement_schema_versions SET version = 2 "
            "WHERE component = 'evm_settlement'"
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="Unsupported EVM settlement schema version"):
        SQLitePolicyStore(database)
