"""Append-only SQLite schema for EVM settlement evidence revisions and corrections.

This module installs persistence only. It does not execute reconciliation or
change budget, reservation, nonce, watcher, or chain-pause behavior.
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import date, datetime, timezone


_COMPONENT = "evm_reorg_reconciliation"
_SCHEMA_VERSION = 3
_UINT256_MAX = "115792089237316195423570985008687907853269984665640564039457584007913129639935"
_UINT256_FIELDS = (
    "nonce",
    "maximum_debit_wei",
    "value_wei",
    "gas_fee_wei",
    "actual_debit_wei",
    "gas_used",
    "effective_gas_price_wei",
    "receipt_block_number",
    "accepted_checkpoint_number",
)
_HASH_FIELDS = (
    "tx_hash",
    "tx_digest",
    "receipt_block_hash",
    "accepted_checkpoint_hash",
)


def _is_uint256(value: object) -> bool:
    if not isinstance(value, str) or not re.fullmatch(r"(?:0|[1-9][0-9]*)", value):
        return False
    return len(value) < len(_UINT256_MAX) or (
        len(value) == len(_UINT256_MAX) and value <= _UINT256_MAX
    )


def _validate_legacy_settlements(connection: sqlite3.Connection) -> None:
    rows = connection.execute("SELECT * FROM evm_settlements").fetchall()
    for row in rows:
        for field in _UINT256_FIELDS:
            if not _is_uint256(row[field]):
                raise RuntimeError(
                    f"Invalid legacy EVM settlement field {field}; refusing reorg schema migration."
                )
        for field in _HASH_FIELDS:
            value = row[field]
            if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-f]{64}", value):
                raise RuntimeError(
                    f"Invalid legacy EVM settlement field {field}; refusing reorg schema migration."
                )
        if row["chain_id"] != "11155111" or row["receipt_status"] not in (0, 1):
            raise RuntimeError("Invalid legacy EVM settlement metadata; refusing reorg schema migration.")
        if not isinstance(row["sender"], str) or not re.fullmatch(r"0x[0-9a-f]{40}", row["sender"]):
            raise RuntimeError("Invalid legacy EVM settlement sender; refusing reorg schema migration.")
        for field in ("reservation_utc_day", "inclusion_utc_day"):
            try:
                if date.fromisoformat(row[field]).isoformat() != row[field]:
                    raise ValueError
            except (TypeError, ValueError):
                raise RuntimeError(
                    f"Invalid legacy EVM settlement field {field}; refusing reorg schema migration."
                )
        if not all(
            isinstance(row[field], str) and row[field]
            for field in (
                "settlement_id",
                "sender",
                "reservation_utc_day",
                "inclusion_utc_day",
                "primary_provider_id",
                "secondary_provider_id",
                "verifier_version",
                "evidence_json",
                "accepted_at",
                "created_at",
            )
        ):
            raise RuntimeError("Incomplete legacy EVM settlement evidence; refusing reorg schema migration.")
        try:
            evidence = json.loads(row["evidence_json"])
        except (TypeError, ValueError) as error:
            raise RuntimeError(
                "Malformed legacy EVM settlement evidence; refusing reorg schema migration."
            ) from error
        if not isinstance(evidence, dict):
            raise RuntimeError(
                "Legacy EVM settlement evidence must be a JSON object; refusing reorg schema migration."
            )



def ensure_initial_settlement_revision(
    connection: sqlite3.Connection, settlement_id: str
) -> None:
    """Ensure an accepted settlement has its immutable revision-zero baseline."""
    if not isinstance(settlement_id, str) or not settlement_id:
        raise ValueError("settlement_id must be a non-empty string.")
    settlement_rows = connection.execute(
        "SELECT * FROM evm_settlements WHERE settlement_id = ?",
        (settlement_id,),
    ).fetchall()
    if len(settlement_rows) != 1:
        raise RuntimeError("Cannot create an EVM baseline revision for a missing or ambiguous settlement.")
    settlement = settlement_rows[0]
    existing = connection.execute(
        """SELECT * FROM evm_settlement_revisions
        WHERE settlement_id = ? ORDER BY revision_number""",
        (settlement_id,),
    ).fetchall()
    if existing:
        baseline = [row for row in existing if row["revision_number"] == 0]
        if len(baseline) != 1 or existing[0]["revision_number"] != 0:
            raise RuntimeError("EVM settlement has revisions without a unique revision-zero baseline.")
        revision = baseline[0]
        if (
            revision["revision_id"] != f"rev0:{settlement_id}"
            or revision["revision_number"] != 0
            or revision["previous_revision_id"] is not None
            or revision["resolution_type"] != "INITIAL_SETTLEMENT"
            or revision["incident_id"] is not None
            or revision["resolution_id"] is not None
            or revision["operator_principal"] is not None
            or revision["idempotency_key"] != f"settlement:{settlement_id}:revision:0"
        ):
            raise RuntimeError("EVM settlement revision zero metadata is invalid.")
        mirrored_fields = (
            "chain_id", "sender", "nonce", "tx_hash", "tx_digest",
            "reservation_utc_day", "inclusion_utc_day", "maximum_debit_wei",
            "value_wei", "gas_fee_wei", "actual_debit_wei", "receipt_status",
            "gas_used", "effective_gas_price_wei", "receipt_block_number",
            "receipt_block_hash", "accepted_checkpoint_number",
            "accepted_checkpoint_hash", "primary_provider_id",
            "secondary_provider_id", "verifier_version", "spec_version",
            "evidence_json", "accepted_at", "created_at",
        )
        if any(revision[field] != settlement[field] for field in mirrored_fields):
            raise RuntimeError("EVM settlement revision zero does not match its immutable settlement.")
        return

    connection.execute(
        """INSERT INTO evm_settlement_revisions (
            revision_id, settlement_id, revision_number, previous_revision_id,
            chain_id, sender, nonce, tx_hash, tx_digest,
            reservation_utc_day, inclusion_utc_day, maximum_debit_wei,
            value_wei, gas_fee_wei, actual_debit_wei, receipt_status,
            gas_used, effective_gas_price_wei, receipt_block_number,
            receipt_block_hash, accepted_checkpoint_number,
            accepted_checkpoint_hash, primary_provider_id,
            secondary_provider_id, verifier_version, spec_version,
            evidence_json, resolution_type, incident_id, resolution_id,
            operator_principal, accepted_at, created_at, idempotency_key
        )
        SELECT
            'rev0:' || settlement_id, settlement_id, 0, NULL,
            chain_id, sender, nonce, tx_hash, tx_digest,
            reservation_utc_day, inclusion_utc_day, maximum_debit_wei,
            value_wei, gas_fee_wei, actual_debit_wei, receipt_status,
            gas_used, effective_gas_price_wei, receipt_block_number,
            receipt_block_hash, accepted_checkpoint_number,
            accepted_checkpoint_hash, primary_provider_id,
            secondary_provider_id, verifier_version, spec_version,
            evidence_json, 'INITIAL_SETTLEMENT', NULL, NULL,
            NULL, accepted_at, created_at,
            'settlement:' || settlement_id || ':revision:0'
        FROM evm_settlements
        WHERE settlement_id = ?""",
        (settlement_id,),
    )



def _create_incident_resolution_schema(connection: sqlite3.Connection) -> None:
    """Install append-only, outcome-specific incident-to-revision resolution links."""
    connection.execute(
        """CREATE TABLE evm_incident_resolutions (
            resolution_id TEXT PRIMARY KEY CHECK (
                length(resolution_id) BETWEEN 1 AND 128
            ),
            incident_id TEXT NOT NULL UNIQUE CHECK (length(incident_id) BETWEEN 1 AND 128),
            chain_id TEXT NOT NULL CHECK (chain_id = '11155111'),
            settlement_id TEXT NOT NULL CHECK (length(settlement_id) BETWEEN 1 AND 128),
            revision_id TEXT NOT NULL CHECK (length(revision_id) BETWEEN 1 AND 160),
            resolution_type TEXT NOT NULL CHECK (
                resolution_type IN ('ORIGINAL_STILL_CANONICAL', 'SAME_TX_REINCLUDED')
            ),
            evidence_digest TEXT NOT NULL CHECK (
                length(evidence_digest) = 64
                AND evidence_digest NOT GLOB '*[^0-9a-f]*'
            ),
            operator_principal TEXT NOT NULL CHECK (
                length(operator_principal) BETWEEN 1 AND 128
            ),
            idempotency_key TEXT NOT NULL UNIQUE CHECK (
                length(idempotency_key) BETWEEN 1 AND 256
            ),
            resolved_at TEXT NOT NULL CHECK (length(resolved_at) BETWEEN 1 AND 64),
            FOREIGN KEY (incident_id) REFERENCES evm_chain_incidents(incident_id),
            FOREIGN KEY (settlement_id, revision_id)
                REFERENCES evm_settlement_revisions(settlement_id, revision_id)
        )"""
    )
    connection.execute(
        """CREATE INDEX idx_evm_incident_resolutions_settlement
        ON evm_incident_resolutions(settlement_id, resolved_at, resolution_id)"""
    )
    connection.execute(
        """CREATE TRIGGER trg_evm_incident_resolutions_binding
        BEFORE INSERT ON evm_incident_resolutions
        WHEN NOT EXISTS (
            SELECT 1
            FROM evm_chain_incidents AS incident
            JOIN evm_settlement_revisions AS revision
              ON revision.settlement_id = NEW.settlement_id
             AND revision.revision_id = NEW.revision_id
            WHERE incident.incident_id = NEW.incident_id
              AND incident.chain_id = NEW.chain_id
              AND incident.settlement_id = NEW.settlement_id
              AND incident.incident_type IN (
                  'ACCEPTED_CHECKPOINT_CHANGED',
                  'SETTLEMENT_INCLUSION_CHANGED',
                  'FINALITY_RECHECK_FAILED',
                  'PERSISTED_EVIDENCE_INVALID'
              )
              AND revision.chain_id = NEW.chain_id
              AND revision.incident_id = NEW.incident_id
              AND revision.resolution_id = NEW.resolution_id
              AND revision.resolution_type = NEW.resolution_type
              AND NOT EXISTS (
                  SELECT 1 FROM evm_settlement_revisions AS newer
                  WHERE newer.settlement_id = revision.settlement_id
                    AND newer.revision_number > revision.revision_number
              )
        )
        BEGIN
            SELECT RAISE(ABORT, 'EVM incident resolution must bind the incident to its latest matching outcome revision');
        END"""
    )
    connection.execute(
        """CREATE TRIGGER trg_evm_incident_resolutions_no_update
        BEFORE UPDATE ON evm_incident_resolutions
        BEGIN
            SELECT RAISE(ABORT, 'EVM incident resolutions are append-only');
        END"""
    )
    connection.execute(
        """CREATE TRIGGER trg_evm_incident_resolutions_no_delete
        BEFORE DELETE ON evm_incident_resolutions
        BEGIN
            SELECT RAISE(ABORT, 'EVM incident resolutions are append-only');
        END"""
    )


def initialise_evm_reorg_schema(connection: sqlite3.Connection) -> None:
    """Install the revision/accounting schema and backfill immutable revision 0."""
    connection.execute("SAVEPOINT evm_reorg_schema_v1")
    try:
        version_table = connection.execute(
            """SELECT 1 FROM sqlite_master
            WHERE type = 'table' AND name = 'evm_settlement_schema_versions'"""
        ).fetchone()
        if version_table is None:
            raise RuntimeError("Base EVM settlement schema is missing; refusing reorg schema migration.")

        version = connection.execute(
            "SELECT version FROM evm_settlement_schema_versions WHERE component = ?",
            (_COMPONENT,),
        ).fetchone()
        existing_tables = {
            row["name"]
            for row in connection.execute(
                """SELECT name FROM sqlite_master
                WHERE type = 'table'
                  AND name IN ('evm_settlement_revisions', 'evm_accounting_entries', 'evm_incident_resolutions')"""
            ).fetchall()
        }
        expected_tables = {"evm_settlement_revisions", "evm_accounting_entries", "evm_incident_resolutions"}
        if version is not None and version["version"] not in (1, 2, _SCHEMA_VERSION):
            raise RuntimeError("Unsupported EVM reorg schema version; refusing startup.")
        if version is None and existing_tables:
            raise RuntimeError(
                "EVM reorg schema exists without version metadata; refusing startup."
            )

        if version is None:
            _validate_legacy_settlements(connection)
            connection.execute(
                """CREATE TABLE evm_settlement_revisions (
                    revision_id TEXT PRIMARY KEY,
                    settlement_id TEXT NOT NULL,
                    revision_number INTEGER NOT NULL CHECK (revision_number >= 0),
                    previous_revision_id TEXT,
                    chain_id TEXT NOT NULL CHECK (chain_id = '11155111'),
                    sender TEXT NOT NULL CHECK (
                        length(sender) = 42 AND substr(sender, 1, 2) = '0x'
                        AND substr(sender, 3) NOT GLOB '*[^0-9a-f]*'
                    ),
                    nonce TEXT NOT NULL CHECK (
                        nonce <> '' AND nonce NOT GLOB '*[^0-9]*'
                        AND (nonce = '0' OR substr(nonce, 1, 1) <> '0')
                        AND length(nonce) <= 78
                        AND (length(nonce) < 78 OR nonce <= '115792089237316195423570985008687907853269984665640564039457584007913129639935')
                    ),
                    tx_hash TEXT NOT NULL CHECK (
                        length(tx_hash) = 66 AND substr(tx_hash, 1, 2) = '0x'
                        AND substr(tx_hash, 3) NOT GLOB '*[^0-9a-f]*'
                    ),
                    tx_digest TEXT NOT NULL CHECK (
                        length(tx_digest) = 66 AND substr(tx_digest, 1, 2) = '0x'
                        AND substr(tx_digest, 3) NOT GLOB '*[^0-9a-f]*'
                    ),
                    reservation_utc_day TEXT NOT NULL CHECK (
                        length(reservation_utc_day) = 10
                        AND reservation_utc_day GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'
                    ),
                    inclusion_utc_day TEXT NOT NULL CHECK (
                        length(inclusion_utc_day) = 10
                        AND inclusion_utc_day GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'
                    ),
                    maximum_debit_wei TEXT NOT NULL CHECK (
                        maximum_debit_wei <> '' AND maximum_debit_wei NOT GLOB '*[^0-9]*'
                        AND (maximum_debit_wei = '0' OR substr(maximum_debit_wei, 1, 1) <> '0')
                        AND length(maximum_debit_wei) <= 78
                        AND (length(maximum_debit_wei) < 78 OR maximum_debit_wei <= '115792089237316195423570985008687907853269984665640564039457584007913129639935')
                    ),
                    value_wei TEXT NOT NULL CHECK (
                        value_wei <> '' AND value_wei NOT GLOB '*[^0-9]*'
                        AND (value_wei = '0' OR substr(value_wei, 1, 1) <> '0')
                        AND length(value_wei) <= 78
                        AND (length(value_wei) < 78 OR value_wei <= '115792089237316195423570985008687907853269984665640564039457584007913129639935')
                    ),
                    gas_fee_wei TEXT NOT NULL CHECK (
                        gas_fee_wei <> '' AND gas_fee_wei NOT GLOB '*[^0-9]*'
                        AND (gas_fee_wei = '0' OR substr(gas_fee_wei, 1, 1) <> '0')
                        AND length(gas_fee_wei) <= 78
                        AND (length(gas_fee_wei) < 78 OR gas_fee_wei <= '115792089237316195423570985008687907853269984665640564039457584007913129639935')
                    ),
                    actual_debit_wei TEXT NOT NULL CHECK (
                        actual_debit_wei <> '' AND actual_debit_wei NOT GLOB '*[^0-9]*'
                        AND (actual_debit_wei = '0' OR substr(actual_debit_wei, 1, 1) <> '0')
                        AND length(actual_debit_wei) <= 78
                        AND (length(actual_debit_wei) < 78 OR actual_debit_wei <= '115792089237316195423570985008687907853269984665640564039457584007913129639935')
                    ),
                    receipt_status INTEGER NOT NULL CHECK (receipt_status IN (0, 1)),
                    gas_used TEXT NOT NULL CHECK (
                        gas_used <> '' AND gas_used NOT GLOB '*[^0-9]*'
                        AND (gas_used = '0' OR substr(gas_used, 1, 1) <> '0')
                        AND length(gas_used) <= 78
                        AND (length(gas_used) < 78 OR gas_used <= '115792089237316195423570985008687907853269984665640564039457584007913129639935')
                    ),
                    effective_gas_price_wei TEXT NOT NULL CHECK (
                        effective_gas_price_wei <> '' AND effective_gas_price_wei NOT GLOB '*[^0-9]*'
                        AND (effective_gas_price_wei = '0' OR substr(effective_gas_price_wei, 1, 1) <> '0')
                        AND length(effective_gas_price_wei) <= 78
                        AND (length(effective_gas_price_wei) < 78 OR effective_gas_price_wei <= '115792089237316195423570985008687907853269984665640564039457584007913129639935')
                    ),
                    receipt_block_number TEXT NOT NULL CHECK (
                        receipt_block_number <> '' AND receipt_block_number NOT GLOB '*[^0-9]*'
                        AND (receipt_block_number = '0' OR substr(receipt_block_number, 1, 1) <> '0')
                        AND length(receipt_block_number) <= 78
                        AND (length(receipt_block_number) < 78 OR receipt_block_number <= '115792089237316195423570985008687907853269984665640564039457584007913129639935')
                    ),
                    receipt_block_hash TEXT NOT NULL CHECK (
                        length(receipt_block_hash) = 66 AND substr(receipt_block_hash, 1, 2) = '0x'
                        AND substr(receipt_block_hash, 3) NOT GLOB '*[^0-9a-f]*'
                    ),
                    accepted_checkpoint_number TEXT NOT NULL CHECK (
                        accepted_checkpoint_number <> '' AND accepted_checkpoint_number NOT GLOB '*[^0-9]*'
                        AND (accepted_checkpoint_number = '0' OR substr(accepted_checkpoint_number, 1, 1) <> '0')
                        AND length(accepted_checkpoint_number) <= 78
                        AND (length(accepted_checkpoint_number) < 78 OR accepted_checkpoint_number <= '115792089237316195423570985008687907853269984665640564039457584007913129639935')
                    ),
                    accepted_checkpoint_hash TEXT NOT NULL CHECK (
                        length(accepted_checkpoint_hash) = 66 AND substr(accepted_checkpoint_hash, 1, 2) = '0x'
                        AND substr(accepted_checkpoint_hash, 3) NOT GLOB '*[^0-9a-f]*'
                    ),
                    primary_provider_id TEXT NOT NULL CHECK (length(primary_provider_id) > 0),
                    secondary_provider_id TEXT NOT NULL CHECK (length(secondary_provider_id) > 0),
                    verifier_version TEXT NOT NULL CHECK (length(verifier_version) > 0),
                    spec_version INTEGER NOT NULL CHECK (spec_version >= 1),
                    evidence_json TEXT NOT NULL CHECK (length(evidence_json) > 0),
                    resolution_type TEXT NOT NULL CHECK (
                        resolution_type IN ('INITIAL_SETTLEMENT', 'ORIGINAL_STILL_CANONICAL', 'SAME_TX_REINCLUDED')
                    ),
                    incident_id TEXT,
                    resolution_id TEXT,
                    operator_principal TEXT,
                    accepted_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE CHECK (length(idempotency_key) > 0),
                    UNIQUE (settlement_id, revision_number),
                    UNIQUE (settlement_id, revision_id),
                    UNIQUE (previous_revision_id),
                    FOREIGN KEY (settlement_id) REFERENCES evm_settlements(settlement_id),
                    FOREIGN KEY (previous_revision_id) REFERENCES evm_settlement_revisions(revision_id),
                    FOREIGN KEY (incident_id) REFERENCES evm_chain_incidents(incident_id),
                    CHECK (
                        (revision_number = 0 AND previous_revision_id IS NULL
                         AND resolution_type = 'INITIAL_SETTLEMENT'
                         AND incident_id IS NULL AND resolution_id IS NULL)
                        OR
                        (revision_number > 0 AND previous_revision_id IS NOT NULL
                         AND resolution_type IN ('ORIGINAL_STILL_CANONICAL', 'SAME_TX_REINCLUDED')
                         AND incident_id IS NOT NULL AND resolution_id IS NOT NULL
                         AND length(resolution_id) > 0)
                    )
                )"""
            )
            connection.execute(
                """CREATE TRIGGER trg_evm_settlement_revisions_sequence
                BEFORE INSERT ON evm_settlement_revisions
                WHEN
                    (NEW.revision_number = 0 AND EXISTS (
                        SELECT 1 FROM evm_settlement_revisions
                        WHERE settlement_id = NEW.settlement_id
                    ))
                    OR
                    (NEW.revision_number > 0 AND NOT EXISTS (
                        SELECT 1 FROM evm_settlement_revisions AS previous
                        WHERE previous.revision_id = NEW.previous_revision_id
                          AND previous.settlement_id = NEW.settlement_id
                          AND previous.revision_number = NEW.revision_number - 1
                          AND previous.tx_hash = NEW.tx_hash
                          AND previous.tx_digest = NEW.tx_digest
                          AND previous.sender = NEW.sender
                          AND previous.nonce = NEW.nonce
                          AND NOT EXISTS (
                              SELECT 1 FROM evm_settlement_revisions AS newer
                              WHERE newer.settlement_id = previous.settlement_id
                                AND newer.revision_number > previous.revision_number
                          )
                    ))
                BEGIN
                    SELECT RAISE(ABORT, 'EVM settlement revision must extend the latest matching revision');
                END"""
            )
            connection.execute(
                """CREATE TRIGGER trg_evm_settlement_revisions_no_update
                BEFORE UPDATE ON evm_settlement_revisions
                BEGIN
                    SELECT RAISE(ABORT, 'EVM settlement revisions are append-only');
                END"""
            )
            connection.execute(
                """CREATE TRIGGER trg_evm_settlement_revisions_no_delete
                BEFORE DELETE ON evm_settlement_revisions
                BEGIN
                    SELECT RAISE(ABORT, 'EVM settlement revisions are append-only');
                END"""
            )

            connection.execute(
                """CREATE TABLE evm_accounting_entries (
                    entry_id TEXT PRIMARY KEY,
                    policy_id TEXT NOT NULL,
                    settlement_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    resolution_id TEXT NOT NULL CHECK (length(resolution_id) > 0),
                    sender TEXT NOT NULL CHECK (
                        length(sender) = 42 AND substr(sender, 1, 2) = '0x'
                        AND substr(sender, 3) NOT GLOB '*[^0-9a-f]*'
                    ),
                    entry_kind TEXT NOT NULL CHECK (
                        entry_kind IN ('SETTLEMENT_REVERSAL', 'REINCLUSION_DEBIT')
                    ),
                    direction TEXT NOT NULL CHECK (direction IN ('DEBIT', 'CREDIT')),
                    amount_wei TEXT NOT NULL CHECK (
                        amount_wei <> '' AND amount_wei NOT GLOB '*[^0-9]*'
                        AND (amount_wei = '0' OR substr(amount_wei, 1, 1) <> '0')
                        AND length(amount_wei) <= 78
                        AND (length(amount_wei) < 78 OR amount_wei <= '115792089237316195423570985008687907853269984665640564039457584007913129639935')
                    ),
                    budget_utc_day TEXT NOT NULL CHECK (
                        length(budget_utc_day) = 10
                        AND budget_utc_day GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'
                    ),
                    tx_hash TEXT NOT NULL CHECK (
                        length(tx_hash) = 66 AND substr(tx_hash, 1, 2) = '0x'
                        AND substr(tx_hash, 3) NOT GLOB '*[^0-9a-f]*'
                    ),
                    block_number TEXT NOT NULL CHECK (
                        block_number <> '' AND block_number NOT GLOB '*[^0-9]*'
                        AND (block_number = '0' OR substr(block_number, 1, 1) <> '0')
                        AND length(block_number) <= 78
                        AND (length(block_number) < 78 OR block_number <= '115792089237316195423570985008687907853269984665640564039457584007913129639935')
                    ),
                    block_hash TEXT NOT NULL CHECK (
                        length(block_hash) = 66 AND substr(block_hash, 1, 2) = '0x'
                        AND substr(block_hash, 3) NOT GLOB '*[^0-9a-f]*'
                    ),
                    evidence_digest TEXT NOT NULL CHECK (
                        length(evidence_digest) = 64
                        AND evidence_digest NOT GLOB '*[^0-9a-f]*'
                    ),
                    reverses_revision_id TEXT UNIQUE,
                    idempotency_key TEXT NOT NULL UNIQUE CHECK (length(idempotency_key) > 0),
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (policy_id) REFERENCES policies(policy_id),
                    FOREIGN KEY (settlement_id, revision_id)
                        REFERENCES evm_settlement_revisions(settlement_id, revision_id),
                    FOREIGN KEY (incident_id) REFERENCES evm_chain_incidents(incident_id),
                    FOREIGN KEY (settlement_id, reverses_revision_id)
                        REFERENCES evm_settlement_revisions(settlement_id, revision_id),
                    CHECK (
                        (entry_kind = 'SETTLEMENT_REVERSAL' AND direction = 'CREDIT'
                         AND reverses_revision_id IS NOT NULL)
                        OR
                        (entry_kind = 'REINCLUSION_DEBIT'
                         AND direction = 'DEBIT' AND reverses_revision_id IS NULL)
                    )
                )"""
            )
            connection.execute(
                """CREATE TRIGGER trg_evm_accounting_entries_reversal
                BEFORE INSERT ON evm_accounting_entries
                WHEN NEW.entry_kind = 'SETTLEMENT_REVERSAL'
                  AND NOT EXISTS (
                    SELECT 1
                    FROM evm_settlement_revisions AS previous
                    JOIN evm_settlement_revisions AS current
                      ON current.revision_id = NEW.revision_id
                    WHERE previous.revision_id = NEW.reverses_revision_id
                      AND previous.settlement_id = NEW.settlement_id
                      AND current.settlement_id = NEW.settlement_id
                      AND previous.revision_number = current.revision_number - 1
                      AND previous.actual_debit_wei = NEW.amount_wei
                      AND previous.inclusion_utc_day = NEW.budget_utc_day
                      AND previous.tx_hash = NEW.tx_hash
                      AND previous.receipt_block_number = NEW.block_number
                      AND previous.receipt_block_hash = NEW.block_hash
                      AND current.resolution_id = NEW.resolution_id
                      AND current.incident_id = NEW.incident_id
                  )
                BEGIN
                    SELECT RAISE(ABORT, 'Settlement reversal must exactly reference the preceding canonical revision');
                END"""
            )
            connection.execute(
                """CREATE TRIGGER trg_evm_accounting_entries_revision_kind
                BEFORE INSERT ON evm_accounting_entries
                WHEN NEW.entry_kind = 'REINCLUSION_DEBIT'
                  AND NOT EXISTS (
                    SELECT 1 FROM evm_settlement_revisions
                    WHERE revision_id = NEW.revision_id
                      AND settlement_id = NEW.settlement_id
                      AND resolution_type = 'SAME_TX_REINCLUDED'
                      AND resolution_id = NEW.resolution_id
                      AND incident_id = NEW.incident_id
                      AND actual_debit_wei = NEW.amount_wei
                      AND inclusion_utc_day = NEW.budget_utc_day
                      AND tx_hash = NEW.tx_hash
                      AND receipt_block_number = NEW.block_number
                      AND receipt_block_hash = NEW.block_hash
                  )
                BEGIN
                    SELECT RAISE(ABORT, 'Re-inclusion debit must exactly match its accepted evidence revision');
                END"""
            )
            connection.execute(
                """CREATE TRIGGER trg_evm_accounting_entries_no_update
                BEFORE UPDATE ON evm_accounting_entries
                BEGIN
                    SELECT RAISE(ABORT, 'EVM accounting entries are append-only');
                END"""
            )
            connection.execute(
                """CREATE TRIGGER trg_evm_accounting_entries_no_delete
                BEFORE DELETE ON evm_accounting_entries
                BEGIN
                    SELECT RAISE(ABORT, 'EVM accounting entries are append-only');
                END"""
            )

            connection.execute(
                """INSERT INTO evm_settlement_revisions (
                    revision_id, settlement_id, revision_number, previous_revision_id,
                    chain_id, sender, nonce, tx_hash, tx_digest,
                    reservation_utc_day, inclusion_utc_day, maximum_debit_wei,
                    value_wei, gas_fee_wei, actual_debit_wei, receipt_status,
                    gas_used, effective_gas_price_wei, receipt_block_number,
                    receipt_block_hash, accepted_checkpoint_number,
                    accepted_checkpoint_hash, primary_provider_id,
                    secondary_provider_id, verifier_version, spec_version,
                    evidence_json, resolution_type, incident_id, resolution_id,
                    operator_principal, accepted_at, created_at, idempotency_key
                )
                SELECT
                    'rev0:' || settlement_id, settlement_id, 0, NULL,
                    chain_id, sender, nonce, tx_hash, tx_digest,
                    reservation_utc_day, inclusion_utc_day, maximum_debit_wei,
                    value_wei, gas_fee_wei, actual_debit_wei, receipt_status,
                    gas_used, effective_gas_price_wei, receipt_block_number,
                    receipt_block_hash, accepted_checkpoint_number,
                    accepted_checkpoint_hash, primary_provider_id,
                    secondary_provider_id, verifier_version, spec_version,
                    evidence_json, 'INITIAL_SETTLEMENT', NULL, NULL,
                    NULL, accepted_at, created_at,
                    'settlement:' || settlement_id || ':revision:0'
                FROM evm_settlements"""
            )

            connection.execute(
                """INSERT INTO evm_settlement_schema_versions
                (component, version, installed_at) VALUES (?, ?, ?)""",
                (_COMPONENT, 2, datetime.now(timezone.utc).isoformat()),
            )
        elif version["version"] == 1:
            # Version 1 could be installed before runtime settlement creation
            # began writing revision zero. Backfill only settlements with no
            # revision history; a partial history without revision zero is
            # ambiguous and must fail closed.
            _validate_legacy_settlements(connection)
            settlement_ids = connection.execute(
                "SELECT settlement_id FROM evm_settlements ORDER BY settlement_id"
            ).fetchall()
            for row in settlement_ids:
                ensure_initial_settlement_revision(connection, row["settlement_id"])
            connection.execute(
                """UPDATE evm_settlement_schema_versions
                SET version = ?, installed_at = ?
                WHERE component = ? AND version = 1""",
                (2, datetime.now(timezone.utc).isoformat(), _COMPONENT),
            )

        current_version = connection.execute(
            "SELECT version FROM evm_settlement_schema_versions WHERE component = ?",
            (_COMPONENT,),
        ).fetchone()
        if current_version is None:
            raise RuntimeError("EVM reorg schema version metadata is missing; refusing startup.")
        if current_version["version"] == 2:
            existing_resolution_table = connection.execute(
                """SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'evm_incident_resolutions'"""
            ).fetchone()
            if existing_resolution_table is not None:
                raise RuntimeError(
                    "EVM incident-resolution schema exists without version metadata; refusing startup."
                )
            _create_incident_resolution_schema(connection)
            connection.execute(
                """UPDATE evm_settlement_schema_versions
                SET version = ?, installed_at = ?
                WHERE component = ? AND version = 2""",
                (_SCHEMA_VERSION, datetime.now(timezone.utc).isoformat(), _COMPONENT),
            )
        elif current_version["version"] != _SCHEMA_VERSION:
            raise RuntimeError("Unsupported EVM reorg schema version; refusing startup.")

        required = {
            "evm_settlement_revisions": {
                "revision_id", "settlement_id", "revision_number", "previous_revision_id",
                "chain_id", "sender", "nonce", "tx_hash", "tx_digest",
                "reservation_utc_day", "inclusion_utc_day", "maximum_debit_wei",
                "value_wei", "gas_fee_wei", "actual_debit_wei", "receipt_status",
                "gas_used", "effective_gas_price_wei", "receipt_block_number",
                "receipt_block_hash", "accepted_checkpoint_number",
                "accepted_checkpoint_hash", "primary_provider_id",
                "secondary_provider_id", "verifier_version", "spec_version",
                "evidence_json", "resolution_type", "incident_id", "resolution_id",
                "operator_principal", "accepted_at", "created_at", "idempotency_key",
            },
            "evm_accounting_entries": {
                "entry_id", "policy_id", "settlement_id", "revision_id", "incident_id",
                "resolution_id", "sender", "entry_kind", "direction", "amount_wei",
                "budget_utc_day", "tx_hash", "block_number", "block_hash",
                "evidence_digest", "reverses_revision_id", "idempotency_key", "created_at",
            },
            "evm_incident_resolutions": {
                "resolution_id", "incident_id", "chain_id", "settlement_id",
                "revision_id", "resolution_type", "evidence_digest",
                "operator_principal", "idempotency_key", "resolved_at",
            },
        }
        for table, expected_columns in required.items():
            actual_columns = {
                row["name"] for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if not expected_columns.issubset(actual_columns):
                raise RuntimeError(f"EVM reorg schema table {table} is incomplete; refusing startup.")

        required_triggers = {
            "trg_evm_settlement_revisions_sequence",
            "trg_evm_settlement_revisions_no_update",
            "trg_evm_settlement_revisions_no_delete",
            "trg_evm_accounting_entries_reversal",
            "trg_evm_accounting_entries_revision_kind",
            "trg_evm_accounting_entries_no_update",
            "trg_evm_accounting_entries_no_delete",
            "trg_evm_incident_resolutions_binding",
            "trg_evm_incident_resolutions_no_update",
            "trg_evm_incident_resolutions_no_delete",
        }
        actual_triggers = {
            row["name"] for row in connection.execute(
                """SELECT name FROM sqlite_master
                WHERE type = 'trigger' AND name IN (
                    'trg_evm_settlement_revisions_sequence',
                    'trg_evm_settlement_revisions_no_update',
                    'trg_evm_settlement_revisions_no_delete',
                    'trg_evm_accounting_entries_reversal',
                    'trg_evm_accounting_entries_revision_kind',
                    'trg_evm_accounting_entries_no_update',
                    'trg_evm_accounting_entries_no_delete',
                    'trg_evm_incident_resolutions_binding',
                    'trg_evm_incident_resolutions_no_update',
                    'trg_evm_incident_resolutions_no_delete'
                )"""
            ).fetchall()
        }
        if not required_triggers.issubset(actual_triggers):
            raise RuntimeError("EVM reorg schema triggers are incomplete; refusing startup.")

        connection.execute("RELEASE SAVEPOINT evm_reorg_schema_v1")
    except Exception:
        connection.execute("ROLLBACK TO SAVEPOINT evm_reorg_schema_v1")
        connection.execute("RELEASE SAVEPOINT evm_reorg_schema_v1")
        raise
