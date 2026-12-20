"""Tests for stable policy version metadata and legacy database migration."""

import json
import sqlite3
import uuid
from datetime import datetime, timezone

import pytest

from agentguard.policy import Policy, policy_fingerprint
from agentguard.storage import SQLitePolicyStore


def test_policy_fingerprint_is_independent_of_decimal_scale_and_recipient_order():
    first = Policy("10.0", "25.00", ["Bob", "Alice"])
    second = Policy("1E+1", "25", ["alice", "bob"])

    assert policy_fingerprint(first) == policy_fingerprint(second)


@pytest.mark.parametrize(
    ("changed",),
    [
        (Policy("11", "25", ["alice", "bob"]),),
        (Policy("10", "26", ["alice", "bob"]),),
        (Policy("10", "25", ["alice"]),),
    ],
)
def test_policy_fingerprint_changes_when_a_decision_rule_changes(changed):
    baseline = Policy("10", "25", ["alice", "bob"])
    assert policy_fingerprint(changed) != policy_fingerprint(baseline)


def test_policy_fingerprint_preserves_differences_beyond_default_decimal_precision():
    first = Policy("123456789012345678901234567890", "25", ["alice"])
    second = Policy("123456789012345678901234567891", "25", ["alice"])

    assert policy_fingerprint(first) != policy_fingerprint(second)


def test_policy_fingerprint_includes_chain_id():
    recipient = "0x" + "1" * 40
    legacy = Policy("10", "25", [recipient])
    chain_bound = Policy("10", "25", [recipient], chain_id="eip155:11155111")

    assert policy_fingerprint(legacy) != policy_fingerprint(chain_bound)


def test_new_policy_persists_version_and_fingerprint(tmp_path):
    store = SQLitePolicyStore(tmp_path / "agentguard.db")
    policy = Policy("10.00", "25.0", ["alice", "bob"])

    policy_id = store.create_policy(policy)

    connection = sqlite3.connect(store.db_path)
    try:
        row = connection.execute(
            "SELECT policy_version, policy_hash FROM policies WHERE policy_id = ?",
            (policy_id,),
        ).fetchone()
    finally:
        connection.close()

    assert row == (1, policy_fingerprint(policy))
    assert store.get_policy(policy_id) == policy


def test_token_rotation_does_not_change_policy_version_or_fingerprint(tmp_path):
    store = SQLitePolicyStore(tmp_path / "agentguard.db")
    policy = Policy("10", "25", ["alice"])
    policy_id = store.create_policy(policy, "old-hash")

    connection = sqlite3.connect(store.db_path)
    try:
        before = connection.execute(
            "SELECT policy_version, policy_hash FROM policies WHERE policy_id = ?",
            (policy_id,),
        ).fetchone()
    finally:
        connection.close()

    assert store.rotate_agent_token(policy_id, "new-hash")

    connection = sqlite3.connect(store.db_path)
    try:
        after = connection.execute(
            "SELECT policy_version, policy_hash FROM policies WHERE policy_id = ?",
            (policy_id,),
        ).fetchone()
    finally:
        connection.close()

    assert after == before


def test_policy_read_fails_closed_when_rules_no_longer_match_fingerprint(tmp_path):
    store = SQLitePolicyStore(tmp_path / "agentguard.db")
    policy_id = store.create_policy(Policy("10", "25", ["alice"]))

    connection = sqlite3.connect(store.db_path)
    try:
        connection.execute(
            "UPDATE policies SET max_transaction = '999' WHERE policy_id = ?",
            (policy_id,),
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="fingerprint"):
        store.get_policy(policy_id)


def test_legacy_policy_rows_are_backfilled_as_version_one(tmp_path):
    db_path = tmp_path / "legacy.db"
    installation_id = str(uuid.uuid4())
    policy_id = "legacy-policy"

    connection = sqlite3.connect(db_path)
    try:
        connection.execute("PRAGMA application_id = 0x41475541")
        connection.execute(
            "CREATE TABLE agentguard_metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO agentguard_metadata (key, value) VALUES ('installation_id', ?)",
            (installation_id,),
        )
        connection.execute(
            """CREATE TABLE policies (
                policy_id TEXT PRIMARY KEY,
                max_transaction TEXT NOT NULL,
                daily_limit TEXT NOT NULL,
                allowed_recipients TEXT NOT NULL,
                created_at TEXT NOT NULL,
                chain_id TEXT,
                agent_token_hash TEXT
            )"""
        )
        connection.execute(
            """INSERT INTO policies (
                policy_id, max_transaction, daily_limit, allowed_recipients,
                created_at, chain_id, agent_token_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                policy_id,
                "10.0",
                "25.00",
                json.dumps(["alice", "bob"]),
                datetime.now(timezone.utc).isoformat(),
                None,
                None,
            ),
        )
        connection.commit()
    finally:
        connection.close()

    store = SQLitePolicyStore(db_path)
    expected = policy_fingerprint(Policy("10", "25", ["alice", "bob"]))

    connection = sqlite3.connect(db_path)
    try:
        row = connection.execute(
            "SELECT policy_version, policy_hash FROM policies WHERE policy_id = ?",
            (policy_id,),
        ).fetchone()
    finally:
        connection.close()

    assert row == (1, expected)
    assert store.get_policy(policy_id) == Policy("10", "25", ["alice", "bob"])



def test_policy_fingerprint_binds_evm_gas_caps_and_detects_tampering(tmp_path):
    store = SQLitePolicyStore(tmp_path / "evm-gas-fingerprint.db")
    policy = Policy(
        "10",
        "100000",
        ["0x" + "11" * 20],
        chain_id="eip155:11155111",
        max_gas_cost=42_000,
        max_gas_limit=21_000,
        max_fee_per_gas=2,
    )
    policy_id = store.create_policy(policy)

    changed = Policy(
        "10",
        "100000",
        ["0x" + "11" * 20],
        chain_id="eip155:11155111",
        max_gas_cost=42_001,
        max_gas_limit=21_000,
        max_fee_per_gas=2,
    )
    assert policy_fingerprint(changed) != policy_fingerprint(policy)

    connection = sqlite3.connect(store.db_path)
    try:
        connection.execute(
            "UPDATE policies SET max_gas_cost = ? WHERE policy_id = ?",
            ("42001", policy_id),
        )
        connection.commit()
    finally:
        connection.close()

    with pytest.raises(RuntimeError, match="fingerprint"):
        store.get_policy(policy_id)
