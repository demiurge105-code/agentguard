"""SQLite persistence for policies and atomic daily-budget reservations."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal, localcontext
from pathlib import Path

from agentguard.chains import normalize_recipient
from agentguard.chains.transactions import EVMTransaction
from agentguard.chains.rpc import (
    ChainStateVerifier,
    RPCErrorCode,
    RPCProviderError,
)
from agentguard.authorization import EVMAuthorizationBinding
from agentguard.evm_reorg_schema import (
    ensure_initial_settlement_revision,
    initialise_evm_reorg_schema,
)
from agentguard.policy import (
    EXACT_ARITHMETIC_PRECISION,
    Decision,
    DecisionReason,
    Policy,
    TransactionRequest,
    check_transaction,
    check_evm_transaction,
    policy_fingerprint,
)


_GATEWAY_EVENT_GENESIS = "0000000000000000000000000000000000000000000000000000000000000000"
_GATEWAY_EVENT_HASH_DOMAIN = b"agentguard.gateway-operation-event.v1:"
_INSTALLATION_APPLICATION_ID = 0x41475541  # "AGUA"


class IdempotencyConflict(ValueError):
    """An idempotency key was reused for a different request."""


class SQLitePolicyStore:
    """Persist policies and serialize daily-budget reservations in SQLite."""

    def __init__(self, db_path: str | Path) -> None:
        if str(db_path) == ":memory:":
            raise ValueError(
                "SQLitePolicyStore requires a file-based database path; "
                "':memory:' is not supported."
            )
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._initialise()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.db_path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def _ensure_installation_identity(self, connection: sqlite3.Connection) -> None:
        """Create the persistent installation identity once, or fail closed."""
        application_id = connection.execute("PRAGMA application_id").fetchone()[0]
        metadata_table = connection.execute(
            """SELECT 1 FROM sqlite_master
            WHERE type = 'table' AND name = 'agentguard_metadata'"""
        ).fetchone()

        if application_id == _INSTALLATION_APPLICATION_ID:
            if metadata_table is None:
                raise RuntimeError(
                    "Installation metadata table is missing; refusing to create a new installation identity."
                )
            row = connection.execute(
                "SELECT value FROM agentguard_metadata WHERE key = 'installation_id'"
            ).fetchone()
            if row is None:
                raise RuntimeError(
                    "Installation ID is missing; refusing to generate a replacement identity."
                )
            try:
                installation_id = str(uuid.UUID(row["value"]))
            except (ValueError, TypeError, AttributeError) as error:
                raise RuntimeError("Installation ID is invalid.") from error
            if installation_id != row["value"]:
                raise RuntimeError("Installation ID is invalid.")
            return

        if application_id != 0:
            raise RuntimeError(
                "Database application_id is already assigned to another application."
            )
        if metadata_table is not None:
            raise RuntimeError(
                "Installation metadata exists without its database marker; refusing to rotate identity."
            )

        installation_id = str(uuid.uuid4())
        connection.execute(
            """CREATE TABLE agentguard_metadata (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )"""
        )
        connection.execute(
            "INSERT INTO agentguard_metadata (key, value) VALUES ('installation_id', ?)",
            (installation_id,),
        )
        connection.execute(f"PRAGMA application_id = {_INSTALLATION_APPLICATION_ID}")

    def _initialise(self) -> None:
        connection = self._connect()
        try:
            # Serialize identity bootstrap so concurrent store initializations
            # cannot create different installation IDs.
            connection.execute("BEGIN IMMEDIATE")
            try:
                self._ensure_installation_identity(connection)
                connection.commit()
            except Exception:
                connection.rollback()
                raise

            with connection:
                # Serialize schema changes and policy backfill as one migration.
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    """CREATE TABLE IF NOT EXISTS policies (
                        policy_id TEXT PRIMARY KEY,
                        max_transaction TEXT NOT NULL,
                        daily_limit TEXT NOT NULL,
                        allowed_recipients TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        chain_id TEXT,
                        agent_token_hash TEXT,
                        policy_version INTEGER NOT NULL DEFAULT 1 CHECK (policy_version >= 1),
                        policy_hash TEXT,
                        max_gas_cost TEXT,
                        max_gas_limit TEXT,
                        max_fee_per_gas TEXT
                    )"""
                )
                # Add nullable columns when upgrading older databases. A missing
                # chain_id keeps an existing policy in backwards-compatible legacy mode.
                columns = {
                    row["name"]
                    for row in connection.execute("PRAGMA table_info(policies)").fetchall()
                }
                if "agent_token_hash" not in columns:
                    connection.execute(
                        "ALTER TABLE policies ADD COLUMN agent_token_hash TEXT"
                    )
                if "chain_id" not in columns:
                    connection.execute(
                        "ALTER TABLE policies ADD COLUMN chain_id TEXT"
                    )
                if "policy_version" not in columns:
                    connection.execute(
                        "ALTER TABLE policies ADD COLUMN policy_version INTEGER NOT NULL DEFAULT 1"
                    )
                if "policy_hash" not in columns:
                    connection.execute(
                        "ALTER TABLE policies ADD COLUMN policy_hash TEXT"
                    )
                for column in ("max_gas_cost", "max_gas_limit", "max_fee_per_gas"):
                    if column not in columns:
                        connection.execute(f"ALTER TABLE policies ADD COLUMN {column} TEXT")

                # Backfill legacy rows inside the same initialization transaction.
                # Invalid legacy rules abort startup rather than receiving a
                # fingerprint for a policy the engine cannot safely load.
                legacy_rows = connection.execute(
                    """SELECT policy_id, max_transaction, daily_limit,
                              allowed_recipients, chain_id, max_gas_cost,
                              max_gas_limit, max_fee_per_gas
                    FROM policies WHERE policy_hash IS NULL"""
                ).fetchall()
                for legacy_row in legacy_rows:
                    legacy_policy = self._policy(legacy_row)
                    connection.execute(
                        "UPDATE policies SET policy_hash = ? WHERE policy_id = ? AND policy_hash IS NULL",
                        (policy_fingerprint(legacy_policy), legacy_row["policy_id"]),
                    )
                # Commit this migration unit before the later job-table migration,
                # which opens its own explicit BEGIN IMMEDIATE transaction.
                connection.commit()

                connection.execute(
                    """CREATE TABLE IF NOT EXISTS daily_reservations (
                        policy_id TEXT NOT NULL,
                        request_id TEXT NOT NULL,
                        utc_day TEXT NOT NULL,
                        amount TEXT NOT NULL,
                        recipient TEXT NOT NULL,
                        allowed INTEGER NOT NULL,
                        reason_code TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        reservation_status TEXT NOT NULL DEFAULT 'SETTLED'
                            CHECK (reservation_status IN ('RESERVED', 'SETTLED', 'RELEASED', 'NOT_RESERVED')),
                        PRIMARY KEY (policy_id, request_id),
                        FOREIGN KEY (policy_id) REFERENCES policies(policy_id)
                    )"""
                )
                connection.execute(
                    """CREATE INDEX IF NOT EXISTS idx_daily_reservations_usage
                    ON daily_reservations(policy_id, utc_day, allowed)"""
                )
                connection.execute(
                    """CREATE TABLE IF NOT EXISTS gateway_operations (
                        operation_id TEXT PRIMARY KEY,
                        policy_id TEXT NOT NULL,
                        idempotency_key TEXT NOT NULL,
                        canonical_intent TEXT NOT NULL,
                        status TEXT NOT NULL,
                        allowed INTEGER NOT NULL,
                        reason_code TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        result TEXT,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        audit_event_count INTEGER NOT NULL DEFAULT 0 CHECK (audit_event_count >= 0),
                        audit_head_hash TEXT NOT NULL DEFAULT '0000000000000000000000000000000000000000000000000000000000000000',
                        UNIQUE (idempotency_key),
                        FOREIGN KEY (policy_id) REFERENCES policies(policy_id)
                    )"""
                )
                # Keep EVM authorization schema changes and timestamp backfill in
                # one explicit transaction. SQLite DDL must roll back together
                # with the data migration when a legacy timestamp is invalid.
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    """CREATE TABLE IF NOT EXISTS evm_authorizations (
                        operation_id TEXT PRIMARY KEY,
                        policy_id TEXT NOT NULL,
                        version INTEGER NOT NULL CHECK (version = 1),
                        chain_id TEXT NOT NULL,
                        sender TEXT NOT NULL,
                        recipient TEXT NOT NULL,
                        tx_digest TEXT NOT NULL CHECK (
                            length(tx_digest) = 66
                            AND substr(tx_digest, 1, 2) = '0x'
                            AND substr(tx_digest, 3) NOT GLOB '*[^0-9a-f]*'
                        ),
                        value_wei TEXT NOT NULL CHECK (
                            value_wei <> '' AND value_wei NOT GLOB '*[^0-9]*'
                            AND (value_wei = '0' OR substr(value_wei, 1, 1) <> '0')
                        ),
                        maximum_gas_cost_wei TEXT NOT NULL CHECK (
                            maximum_gas_cost_wei <> '' AND maximum_gas_cost_wei NOT GLOB '*[^0-9]*'
                            AND (maximum_gas_cost_wei = '0' OR substr(maximum_gas_cost_wei, 1, 1) <> '0')
                        ),
                        maximum_debit_wei TEXT NOT NULL CHECK (
                            maximum_debit_wei <> '' AND maximum_debit_wei NOT GLOB '*[^0-9]*'
                            AND (maximum_debit_wei = '0' OR substr(maximum_debit_wei, 1, 1) <> '0')
                        ),
                        canonical_json TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        revoked_at TEXT,
                        expired_at TEXT,
                        claimed_at TEXT,
                        claim_id TEXT,
                        claimed_by TEXT,
                        policy_version INTEGER,
                        policy_hash TEXT,
                        CHECK (
                            (claimed_at IS NULL AND claim_id IS NULL AND claimed_by IS NULL)
                            OR
                            (claimed_at IS NOT NULL AND claim_id IS NOT NULL AND claimed_by IS NOT NULL)
                        ),
                        FOREIGN KEY (operation_id) REFERENCES gateway_operations(operation_id),
                        FOREIGN KEY (policy_id) REFERENCES policies(policy_id)
                    )"""
                )
                authorization_columns = {
                    row["name"]
                    for row in connection.execute(
                        "PRAGMA table_info(evm_authorizations)"
                    ).fetchall()
                }
                if "revoked_at" not in authorization_columns:
                    connection.execute(
                        "ALTER TABLE evm_authorizations ADD COLUMN revoked_at TEXT"
                    )
                if "expires_at" not in authorization_columns:
                    connection.execute(
                        "ALTER TABLE evm_authorizations ADD COLUMN expires_at TEXT"
                    )
                if "expired_at" not in authorization_columns:
                    connection.execute(
                        "ALTER TABLE evm_authorizations ADD COLUMN expired_at TEXT"
                    )
                if "claimed_at" not in authorization_columns:
                    connection.execute(
                        "ALTER TABLE evm_authorizations ADD COLUMN claimed_at TEXT"
                    )
                if "claim_id" not in authorization_columns:
                    connection.execute(
                        "ALTER TABLE evm_authorizations ADD COLUMN claim_id TEXT"
                    )
                if "claimed_by" not in authorization_columns:
                    connection.execute(
                        "ALTER TABLE evm_authorizations ADD COLUMN claimed_by TEXT"
                    )
                if "policy_version" not in authorization_columns:
                    connection.execute(
                        "ALTER TABLE evm_authorizations ADD COLUMN policy_version INTEGER"
                    )
                if "policy_hash" not in authorization_columns:
                    connection.execute(
                        "ALTER TABLE evm_authorizations ADD COLUMN policy_hash TEXT"
                    )

                # A legacy claimed_at without an authenticated claim identity cannot
                # be safely attributed or retried. Refuse startup instead of inventing
                # a Signer identity or silently reopening the authorization.
                unattributed_claim = connection.execute(
                    """SELECT operation_id FROM evm_authorizations
                    WHERE claimed_at IS NOT NULL
                      AND (claim_id IS NULL OR claimed_by IS NULL)
                    LIMIT 1"""
                ).fetchone()
                if unattributed_claim is not None:
                    raise RuntimeError(
                        "Legacy claimed EVM authorization has no claim identity; refusing migration."
                    )

                # Bind each authorization to the exact policy revision used at
                # issuance. Policy rows are immutable in the current API, but Claim
                # still compares this snapshot before granting the claim.
                legacy_policy_snapshots = connection.execute(
                    """SELECT authorizations.operation_id, policies.max_transaction,
                              policies.daily_limit, policies.allowed_recipients,
                              policies.chain_id, policies.max_gas_cost, policies.max_gas_limit,
                              policies.max_fee_per_gas, policies.policy_version, policies.policy_hash
                    FROM evm_authorizations AS authorizations
                    JOIN policies ON policies.policy_id = authorizations.policy_id
                    WHERE authorizations.policy_version IS NULL
                       OR authorizations.policy_hash IS NULL"""
                ).fetchall()
                for snapshot in legacy_policy_snapshots:
                    policy = self._policy(snapshot)
                    connection.execute(
                        """UPDATE evm_authorizations
                        SET policy_version = ?, policy_hash = ?
                        WHERE operation_id = ?
                          AND (policy_version IS NULL OR policy_hash IS NULL)""",
                        (snapshot["policy_version"], policy_fingerprint(policy), snapshot["operation_id"]),
                    )

                connection.execute(
                    """CREATE UNIQUE INDEX IF NOT EXISTS idx_evm_authorizations_claim_id
                    ON evm_authorizations(claim_id) WHERE claim_id IS NOT NULL"""
                )
                connection.execute(
                    """CREATE TRIGGER IF NOT EXISTS trg_evm_authorizations_claim_fields_insert
                    BEFORE INSERT ON evm_authorizations
                    WHEN NOT (
                        (NEW.claimed_at IS NULL AND NEW.claim_id IS NULL AND NEW.claimed_by IS NULL)
                        OR
                        (NEW.claimed_at IS NOT NULL AND NEW.claim_id IS NOT NULL AND NEW.claimed_by IS NOT NULL)
                    )
                    BEGIN
                        SELECT RAISE(ABORT, 'EVM authorization claim fields must be all NULL or all populated');
                    END"""
                )
                connection.execute(
                    """CREATE TRIGGER IF NOT EXISTS trg_evm_authorizations_claim_fields_update
                    BEFORE UPDATE ON evm_authorizations
                    WHEN NOT (
                        (
                            (NEW.claimed_at IS NULL AND NEW.claim_id IS NULL AND NEW.claimed_by IS NULL)
                            OR
                            (NEW.claimed_at IS NOT NULL AND NEW.claim_id IS NOT NULL AND NEW.claimed_by IS NOT NULL)
                        )
                        AND (
                            OLD.claimed_at IS NULL
                            OR (
                                NEW.claimed_at IS OLD.claimed_at
                                AND NEW.claim_id IS OLD.claim_id
                                AND NEW.claimed_by IS OLD.claimed_by
                            )
                        )
                    )
                    BEGIN
                        SELECT RAISE(ABORT, 'EVM authorization claim identity is immutable once claimed');
                    END"""
                )

                # Preserve original issuance time during migration; never renew TTL.
                legacy_authorizations = connection.execute(
                    """SELECT operation_id, created_at FROM evm_authorizations
                    WHERE expires_at IS NULL"""
                ).fetchall()
                for authorization in legacy_authorizations:
                    try:
                        created_at = datetime.fromisoformat(authorization["created_at"])
                    except (TypeError, ValueError) as error:
                        raise RuntimeError("Legacy EVM authorization has an invalid creation timestamp.") from error
                    if created_at.tzinfo is None or created_at.utcoffset() is None:
                        raise RuntimeError("Legacy EVM authorization creation timestamp must be timezone-aware.")
                    expires_at = (created_at.astimezone(timezone.utc) + timedelta(minutes=5)).isoformat()
                    connection.execute(
                        """UPDATE evm_authorizations SET expires_at = ?
                        WHERE operation_id = ? AND expires_at IS NULL""",
                        (expires_at, authorization["operation_id"]),
                    )
                connection.execute(
                    """CREATE INDEX IF NOT EXISTS idx_evm_authorizations_policy
                    ON evm_authorizations(policy_id, created_at)"""
                )
                connection.execute(
                    """CREATE INDEX IF NOT EXISTS idx_evm_authorizations_expiry
                    ON evm_authorizations(expires_at, expired_at, revoked_at, claimed_at)"""
                )

                nonce_occupancy_table_existed = connection.execute(
                    """SELECT 1 FROM sqlite_master
                    WHERE type = 'table' AND name = 'evm_nonce_occupancies'"""
                ).fetchone() is not None

                # Keep one durable nonce-occupancy record per authorization.
                # Released records remain as history; the partial unique index
                # prevents reuse only while an earlier operation can still
                # consume or conflict with the nonce.
                connection.execute(
                    """CREATE TABLE IF NOT EXISTS evm_nonce_occupancies (
                        occupancy_id TEXT PRIMARY KEY,
                        operation_id TEXT NOT NULL UNIQUE,
                        chain_id TEXT NOT NULL,
                        sender TEXT NOT NULL,
                        nonce TEXT NOT NULL CHECK (
                            nonce <> '' AND nonce NOT GLOB '*[^0-9]*'
                            AND (nonce = '0' OR substr(nonce, 1, 1) <> '0')
                        ),
                        status TEXT NOT NULL CHECK (status IN (
                            'RESERVED', 'CLAIMED', 'SIGNED', 'BROADCAST',
                            'UNKNOWN', 'REORGED', 'CONSUMED', 'RELEASED'
                        )),
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        FOREIGN KEY (operation_id) REFERENCES evm_authorizations(operation_id)
                    )"""
                )
                legacy_nonce_rows = connection.execute(
                    """SELECT operation_id, chain_id, sender, canonical_json,
                              created_at, revoked_at, expired_at, claimed_at
                    FROM evm_authorizations"""
                ).fetchall()
                for authorization in legacy_nonce_rows:
                    existing_occupancy = connection.execute(
                        """SELECT chain_id, sender, nonce, status
                        FROM evm_nonce_occupancies WHERE operation_id = ?""",
                        (authorization["operation_id"],),
                    ).fetchone()
                    try:
                        canonical = json.loads(authorization["canonical_json"])
                        transaction_snapshot = canonical["transaction"]
                        nonce = transaction_snapshot["nonce"]
                        if (
                            type(nonce) is not int
                            or nonce < 0
                            or nonce > (1 << 256) - 1
                            or str(transaction_snapshot["chain_id"]) != authorization["chain_id"]
                            or transaction_snapshot["from_address"] != authorization["sender"]
                        ):
                            raise ValueError("nonce or transaction identity is invalid")
                        nonce_text = str(nonce)
                    except (TypeError, ValueError, KeyError, json.JSONDecodeError) as error:
                        raise RuntimeError(
                            "EVM nonce occupancy migration found an invalid authorization transaction snapshot."
                        ) from error

                    if authorization["claimed_at"] is not None and (
                        authorization["revoked_at"] is not None
                        or authorization["expired_at"] is not None
                    ):
                        raise RuntimeError(
                            "EVM nonce occupancy migration found an authorization both claimed and released."
                        )
                    expected_status = (
                        "RELEASED"
                        if authorization["revoked_at"] is not None or authorization["expired_at"] is not None
                        else "CLAIMED" if authorization["claimed_at"] is not None
                        else "RESERVED"
                    )
                    if existing_occupancy is None:
                        if nonce_occupancy_table_existed:
                            raise RuntimeError(
                                "EVM authorization is missing its nonce occupancy; refusing startup."
                            )
                        connection.execute(
                            """INSERT INTO evm_nonce_occupancies (
                                occupancy_id, operation_id, chain_id, sender, nonce,
                                status, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                            (
                                str(uuid.uuid4()), authorization["operation_id"],
                                authorization["chain_id"], authorization["sender"],
                                nonce_text, expected_status, authorization["created_at"],
                                authorization["created_at"],
                            ),
                        )
                    elif (
                        existing_occupancy["chain_id"] != authorization["chain_id"]
                        or existing_occupancy["sender"] != authorization["sender"]
                        or existing_occupancy["nonce"] != nonce_text
                        or (
                            expected_status == "RELEASED"
                            and existing_occupancy["status"] != "RELEASED"
                        )
                        or (
                            expected_status == "CLAIMED"
                            and existing_occupancy["status"] in ("RESERVED", "RELEASED")
                        )
                        or (
                            expected_status == "RESERVED"
                            and existing_occupancy["status"] != "RESERVED"
                        )
                    ):
                        raise RuntimeError(
                            "EVM nonce occupancy does not match its authorization lifecycle; refusing startup."
                        )
                try:
                    connection.execute(
                        """CREATE UNIQUE INDEX IF NOT EXISTS idx_evm_nonce_occupancy_active
                        ON evm_nonce_occupancies(chain_id, sender, nonce)
                        WHERE status <> 'RELEASED'"""
                    )
                except sqlite3.IntegrityError as error:
                    raise RuntimeError(
                        "Duplicate outstanding EVM nonce occupancies detected; refusing migration."
                    ) from error

                index_row = connection.execute(
                    """SELECT sql FROM sqlite_master
                    WHERE type = 'index' AND name = 'idx_evm_nonce_occupancy_active'"""
                ).fetchone()
                index_metadata = connection.execute(
                    "PRAGMA index_list('evm_nonce_occupancies')"
                ).fetchall()
                active_index = next(
                    (
                        index for index in index_metadata
                        if index["name"] == "idx_evm_nonce_occupancy_active"
                    ),
                    None,
                )
                index_columns = (
                    [
                        column["name"]
                        for column in connection.execute(
                            "PRAGMA index_info('idx_evm_nonce_occupancy_active')"
                        ).fetchall()
                    ]
                    if active_index is not None
                    else []
                )
                normalized_index_sql = (
                    " ".join(index_row["sql"].upper().split())
                    if index_row is not None and isinstance(index_row["sql"], str)
                    else ""
                )
                expected_index_sql = (
                    "CREATE UNIQUE INDEX IDX_EVM_NONCE_OCCUPANCY_ACTIVE "
                    "ON EVM_NONCE_OCCUPANCIES(CHAIN_ID, SENDER, NONCE) "
                    "WHERE STATUS <> 'RELEASED'"
                )
                if (
                    active_index is None
                    or active_index["unique"] != 1
                    or active_index["partial"] != 1
                    or index_columns != ["chain_id", "sender", "nonce"]
                    or normalized_index_sql != expected_index_sql
                ):
                    raise RuntimeError(
                        "EVM nonce occupancy uniqueness index is missing or invalid; refusing startup."
                    )

                missing_nonce_occupancy = connection.execute(
                    """SELECT authorizations.operation_id FROM evm_authorizations AS authorizations
                    LEFT JOIN evm_nonce_occupancies AS occupancies
                      ON occupancies.operation_id = authorizations.operation_id
                    WHERE occupancies.operation_id IS NULL LIMIT 1"""
                ).fetchone()
                if missing_nonce_occupancy is not None:
                    raise RuntimeError("EVM authorization is missing its nonce occupancy record.")
                orphan_nonce_occupancy = connection.execute(
                    """SELECT occupancies.operation_id FROM evm_nonce_occupancies AS occupancies
                    LEFT JOIN evm_authorizations AS authorizations
                      ON authorizations.operation_id = occupancies.operation_id
                    WHERE authorizations.operation_id IS NULL LIMIT 1"""
                ).fetchone()
                if orphan_nonce_occupancy is not None:
                    raise RuntimeError("EVM nonce occupancy has no matching authorization.")

                connection.commit()

                connection.execute(
                    """CREATE INDEX IF NOT EXISTS idx_gateway_operations_status
                    ON gateway_operations(status, updated_at)"""
                )
                connection.execute(
                    """CREATE TABLE IF NOT EXISTS gateway_operation_events (
                        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        operation_id TEXT NOT NULL,
                        previous_status TEXT,
                        new_status TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        actor_type TEXT NOT NULL,
                        actor_id TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        previous_hash TEXT,
                        event_hash TEXT,
                        FOREIGN KEY (operation_id) REFERENCES gateway_operations(operation_id)
                    )"""
                )
                # Upgrade existing databases once. Existing event rows are treated as
                # the initial baseline; this does not prove their pre-migration history.
                operation_columns = {
                    row["name"]
                    for row in connection.execute("PRAGMA table_info(gateway_operations)").fetchall()
                }
                event_columns = {
                    row["name"]
                    for row in connection.execute("PRAGMA table_info(gateway_operation_events)").fetchall()
                }
                audit_migration_required = (
                    "audit_event_count" not in operation_columns
                    or "audit_head_hash" not in operation_columns
                    or "previous_hash" not in event_columns
                    or "event_hash" not in event_columns
                )
                if "audit_event_count" not in operation_columns:
                    connection.execute(
                        "ALTER TABLE gateway_operations ADD COLUMN audit_event_count INTEGER NOT NULL DEFAULT 0"
                    )
                if "audit_head_hash" not in operation_columns:
                    connection.execute(
                        "ALTER TABLE gateway_operations ADD COLUMN audit_head_hash TEXT NOT NULL "
                        "DEFAULT '0000000000000000000000000000000000000000000000000000000000000000'"
                    )
                if "previous_hash" not in event_columns:
                    connection.execute(
                        "ALTER TABLE gateway_operation_events ADD COLUMN previous_hash TEXT"
                    )
                if "event_hash" not in event_columns:
                    connection.execute(
                        "ALTER TABLE gateway_operation_events ADD COLUMN event_hash TEXT"
                    )

                connection.execute(
                    """CREATE INDEX IF NOT EXISTS idx_gateway_operation_events_operation
                    ON gateway_operation_events(operation_id, event_id)"""
                )

                # Trusted local snapshot anchors let the verifier detect omitted
                # operations in an exported document while allowing later writes.
                connection.execute(
                    """CREATE TABLE IF NOT EXISTS gateway_checkpoints (
                        checkpoint_id TEXT PRIMARY KEY,
                        installation_id TEXT NOT NULL,
                        sequence INTEGER NOT NULL CHECK (sequence >= 1),
                        snapshot_event_id INTEGER NOT NULL CHECK (snapshot_event_id >= 0),
                        operation_count INTEGER NOT NULL CHECK (operation_count >= 0),
                        checkpoint_hash TEXT NOT NULL,
                        previous_checkpoint_hash TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )"""
                )
                connection.execute(
                    """CREATE TABLE IF NOT EXISTS gateway_execution_jobs (
                        operation_id TEXT PRIMARY KEY,
                        status TEXT NOT NULL CHECK (status IN (
                            'QUEUED', 'LEASED', 'DISPATCH_STARTED', 'COMPLETED', 'UNKNOWN', 'CANCELLED'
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
                    """CREATE INDEX IF NOT EXISTS idx_gateway_execution_jobs_claim
                    ON gateway_execution_jobs(status, lease_expires_at, created_at)"""
                )
                # Older databases have a CHECK constraint that predates CANCELLED.
                # Rebuild this leaf table transactionally; no table references it.
                job_table = connection.execute(
                    """SELECT sql FROM sqlite_master
                    WHERE type = 'table' AND name = 'gateway_execution_jobs'"""
                ).fetchone()
                if job_table is not None and "'CANCELLED'" not in job_table["sql"]:
                    # DDL is not guaranteed to start a transaction in sqlite3's
                    # legacy transaction mode. Begin explicitly before creating
                    # the replacement table so every migration step rolls back
                    # together if copying or rebuilding fails.
                    connection.execute("BEGIN IMMEDIATE")
                    connection.execute(
                        """CREATE TABLE gateway_execution_jobs_new (
                            operation_id TEXT PRIMARY KEY,
                            status TEXT NOT NULL CHECK (status IN (
                                'QUEUED', 'LEASED', 'DISPATCH_STARTED',
                                'COMPLETED', 'UNKNOWN', 'CANCELLED'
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
                        """INSERT INTO gateway_execution_jobs_new (
                            operation_id, status, fencing_token, worker_id,
                            lease_expires_at, created_at, updated_at
                        )
                        SELECT operation_id, status, fencing_token, worker_id,
                               lease_expires_at, created_at, updated_at
                        FROM gateway_execution_jobs"""
                    )
                    connection.execute("DROP TABLE gateway_execution_jobs")
                    connection.execute(
                        "ALTER TABLE gateway_execution_jobs_new RENAME TO gateway_execution_jobs"
                    )
                    connection.execute(
                        """CREATE INDEX idx_gateway_execution_jobs_claim
                        ON gateway_execution_jobs(status, lease_expires_at, created_at)"""
                    )
                reservation_columns = {
                    row["name"]
                    for row in connection.execute(
                        "PRAGMA table_info(daily_reservations)"
                    ).fetchall()
                }
                if "reservation_status" not in reservation_columns:
                    connection.execute(
                        """ALTER TABLE daily_reservations
                        ADD COLUMN reservation_status TEXT NOT NULL DEFAULT 'SETTLED'
                        CHECK (reservation_status IN (
                            'RESERVED', 'SETTLED', 'RELEASED', 'NOT_RESERVED'
                        ))"""
                    )
                    # Historical FAILED rows remain charged: the old code had no proof contract.
                    connection.execute(
                        """UPDATE daily_reservations AS reservation
                        SET reservation_status = CASE
                            WHEN reservation.allowed = 0 THEN 'NOT_RESERVED'
                            WHEN EXISTS (
                                SELECT 1 FROM gateway_operations AS operation
                                WHERE operation.policy_id = reservation.policy_id
                                  AND reservation.request_id = 'gateway:' || operation.operation_id
                                  AND operation.status IN ('APPROVED', 'EXECUTING', 'UNKNOWN')
                            ) THEN 'RESERVED'
                            ELSE 'SETTLED'
                        END
                        WHERE reservation.request_id LIKE 'gateway:%'"""
                    )

                legacy_operations = connection.execute(
                    """SELECT operations.operation_id, operations.status, operations.updated_at
                    FROM gateway_operations AS operations
                    WHERE NOT EXISTS (
                        SELECT 1 FROM gateway_operation_events AS events
                        WHERE events.operation_id = operations.operation_id
                    )
                    ORDER BY operations.operation_id"""
                ).fetchall()
                for operation in legacy_operations:
                    self._insert_gateway_event(
                        connection, operation["operation_id"], None, operation["status"],
                        "LEGACY_IMPORT", "system", "schema-migration",
                        "Imported existing operation; prior transitions are unavailable.",
                        operation["updated_at"],
                    )

                # Older releases persisted APPROVED operations before durable worker
                # jobs existed. Capture only rows that this migration will enqueue so
                # their audit events are precise even when they already have history.
                connection.execute(
                    """CREATE TEMP TABLE _agentguard_backfilled_jobs AS
                    SELECT operations.operation_id, operations.updated_at
                    FROM gateway_operations AS operations
                    LEFT JOIN gateway_execution_jobs AS jobs
                      ON jobs.operation_id = operations.operation_id
                    WHERE operations.status = 'APPROVED'
                      AND operations.allowed = 1
                      AND jobs.operation_id IS NULL"""
                )
                connection.execute(
                    """INSERT INTO gateway_execution_jobs (
                        operation_id, status, fencing_token, worker_id,
                        lease_expires_at, created_at, updated_at
                    )
                    SELECT operation_id, 'QUEUED', 0, NULL, NULL,
                           updated_at, updated_at
                    FROM _agentguard_backfilled_jobs"""
                )
                backfilled_jobs = connection.execute(
                    """SELECT operation_id, updated_at
                    FROM _agentguard_backfilled_jobs ORDER BY operation_id"""
                ).fetchall()
                for operation in backfilled_jobs:
                    self._insert_gateway_event(
                        connection, operation["operation_id"], "APPROVED", "APPROVED",
                        "EXECUTION_JOB_BACKFILL", "system", "schema-migration",
                        "Queued legacy approved operation during worker outbox migration.",
                        operation["updated_at"],
                    )
                connection.execute("DROP TABLE _agentguard_backfilled_jobs")

                if audit_migration_required:
                    self._backfill_gateway_event_hashes(connection)

                self._initialise_evm_settlement_schema(connection)
        finally:
            connection.close()

    @staticmethod
    def _initialise_evm_settlement_schema(connection: sqlite3.Connection) -> None:
        """Install the EVM-only settlement and incident schema atomically.

        This migration deliberately creates no settlement transitions. It keeps
        EVM wei accounting separate from legacy Decimal daily_reservations.
        """
        connection.execute("SAVEPOINT evm_settlement_schema_v1")
        try:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS evm_settlement_schema_versions (
                    component TEXT PRIMARY KEY,
                    version INTEGER NOT NULL CHECK (version >= 1),
                    installed_at TEXT NOT NULL
                )"""
            )
            version = connection.execute(
                "SELECT version FROM evm_settlement_schema_versions WHERE component = 'evm_settlement'"
            ).fetchone()
            if version is not None and version["version"] != 1:
                raise RuntimeError("Unsupported EVM settlement schema version; refusing startup.")

            connection.execute(
                """CREATE TABLE IF NOT EXISTS evm_settlements (
                    settlement_id TEXT PRIMARY KEY,
                    operation_id TEXT NOT NULL UNIQUE,
                    chain_id TEXT NOT NULL CHECK (chain_id = '11155111'),
                    sender TEXT NOT NULL,
                    nonce TEXT NOT NULL CHECK (
                        nonce <> '' AND nonce NOT GLOB '*[^0-9]*'
                        AND (nonce = '0' OR substr(nonce, 1, 1) <> '0')
                        AND length(nonce) <= 78
                    ),
                    tx_hash TEXT NOT NULL UNIQUE CHECK (
                        length(tx_hash) = 66 AND substr(tx_hash, 1, 2) = '0x'
                        AND substr(tx_hash, 3) NOT GLOB '*[^0-9a-f]*'
                    ),
                    tx_digest TEXT NOT NULL CHECK (
                        length(tx_digest) = 66 AND substr(tx_digest, 1, 2) = '0x'
                        AND substr(tx_digest, 3) NOT GLOB '*[^0-9a-f]*'
                    ),
                    reservation_utc_day TEXT NOT NULL,
                    inclusion_utc_day TEXT NOT NULL,
                    maximum_debit_wei TEXT NOT NULL CHECK (
                        maximum_debit_wei <> '' AND maximum_debit_wei NOT GLOB '*[^0-9]*'
                        AND (maximum_debit_wei = '0' OR substr(maximum_debit_wei, 1, 1) <> '0')
                        AND length(maximum_debit_wei) <= 78
                    ),
                    value_wei TEXT NOT NULL CHECK (
                        value_wei <> '' AND value_wei NOT GLOB '*[^0-9]*'
                        AND (value_wei = '0' OR substr(value_wei, 1, 1) <> '0')
                        AND length(value_wei) <= 78
                    ),
                    gas_fee_wei TEXT NOT NULL CHECK (
                        gas_fee_wei <> '' AND gas_fee_wei NOT GLOB '*[^0-9]*'
                        AND (gas_fee_wei = '0' OR substr(gas_fee_wei, 1, 1) <> '0')
                        AND length(gas_fee_wei) <= 78
                    ),
                    actual_debit_wei TEXT NOT NULL CHECK (
                        actual_debit_wei <> '' AND actual_debit_wei NOT GLOB '*[^0-9]*'
                        AND (actual_debit_wei = '0' OR substr(actual_debit_wei, 1, 1) <> '0')
                        AND length(actual_debit_wei) <= 78
                    ),
                    receipt_status INTEGER NOT NULL CHECK (receipt_status IN (0, 1)),
                    gas_used TEXT NOT NULL CHECK (
                        gas_used <> '' AND gas_used NOT GLOB '*[^0-9]*'
                        AND (gas_used = '0' OR substr(gas_used, 1, 1) <> '0')
                        AND length(gas_used) <= 78
                    ),
                    effective_gas_price_wei TEXT NOT NULL CHECK (
                        effective_gas_price_wei <> '' AND effective_gas_price_wei NOT GLOB '*[^0-9]*'
                        AND (effective_gas_price_wei = '0' OR substr(effective_gas_price_wei, 1, 1) <> '0')
                        AND length(effective_gas_price_wei) <= 78
                    ),
                    receipt_block_number TEXT NOT NULL CHECK (
                        receipt_block_number <> '' AND receipt_block_number NOT GLOB '*[^0-9]*'
                        AND (receipt_block_number = '0' OR substr(receipt_block_number, 1, 1) <> '0')
                        AND length(receipt_block_number) <= 78
                    ),
                    receipt_block_hash TEXT NOT NULL CHECK (
                        length(receipt_block_hash) = 66 AND substr(receipt_block_hash, 1, 2) = '0x'
                        AND substr(receipt_block_hash, 3) NOT GLOB '*[^0-9a-f]*'
                    ),
                    accepted_checkpoint_number TEXT NOT NULL CHECK (
                        accepted_checkpoint_number <> '' AND accepted_checkpoint_number NOT GLOB '*[^0-9]*'
                        AND (accepted_checkpoint_number = '0' OR substr(accepted_checkpoint_number, 1, 1) <> '0')
                        AND length(accepted_checkpoint_number) <= 78
                    ),
                    accepted_checkpoint_hash TEXT NOT NULL CHECK (
                        length(accepted_checkpoint_hash) = 66 AND substr(accepted_checkpoint_hash, 1, 2) = '0x'
                        AND substr(accepted_checkpoint_hash, 3) NOT GLOB '*[^0-9a-f]*'
                    ),
                    primary_provider_id TEXT NOT NULL,
                    secondary_provider_id TEXT NOT NULL,
                    verifier_version TEXT NOT NULL,
                    spec_version INTEGER NOT NULL CHECK (spec_version >= 1),
                    evidence_json TEXT NOT NULL,
                    accepted_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (operation_id) REFERENCES evm_authorizations(operation_id)
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS evm_chain_incidents (
                    incident_id TEXT PRIMARY KEY,
                    chain_id TEXT NOT NULL CHECK (chain_id = '11155111'),
                    settlement_id TEXT,
                    incident_type TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    detected_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (settlement_id) REFERENCES evm_settlements(settlement_id)
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS evm_chain_pauses (
                    chain_id TEXT PRIMARY KEY CHECK (chain_id = '11155111'),
                    incident_id TEXT NOT NULL,
                    pause_reason TEXT NOT NULL,
                    paused_at TEXT NOT NULL,
                    FOREIGN KEY (incident_id) REFERENCES evm_chain_incidents(incident_id)
                )"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS evm_finality_watch_state (
                    chain_id TEXT PRIMARY KEY CHECK (chain_id = '11155111'),
                    cursor_rowid INTEGER NOT NULL DEFAULT 0 CHECK (cursor_rowid >= 0),
                    scan_watermark_rowid INTEGER CHECK (
                        scan_watermark_rowid IS NULL OR scan_watermark_rowid >= cursor_rowid
                    ),
                    lease_owner TEXT,
                    lease_expires_at TEXT,
                    fencing_token INTEGER NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
                    CHECK (
                        (lease_owner IS NULL AND lease_expires_at IS NULL)
                        OR (lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL)
                    )
                )"""
            )
            connection.execute(
                """INSERT OR IGNORE INTO evm_finality_watch_state (chain_id)
                VALUES ('11155111')"""
            )
            connection.execute(
                """CREATE INDEX IF NOT EXISTS idx_evm_settlements_inclusion_day
                ON evm_settlements(chain_id, inclusion_utc_day)"""
            )
            connection.execute(
                """CREATE INDEX IF NOT EXISTS idx_evm_chain_incidents_chain_time
                ON evm_chain_incidents(chain_id, detected_at)"""
            )
            connection.execute(
                """CREATE TRIGGER IF NOT EXISTS trg_evm_settlements_no_update
                BEFORE UPDATE ON evm_settlements
                BEGIN
                    SELECT RAISE(ABORT, 'EVM settlement evidence is append-only');
                END"""
            )
            connection.execute(
                """CREATE TRIGGER IF NOT EXISTS trg_evm_settlements_no_delete
                BEFORE DELETE ON evm_settlements
                BEGIN
                    SELECT RAISE(ABORT, 'EVM settlement evidence is append-only');
                END"""
            )
            connection.execute(
                """CREATE TRIGGER IF NOT EXISTS trg_evm_chain_incidents_no_update
                BEFORE UPDATE ON evm_chain_incidents
                BEGIN
                    SELECT RAISE(ABORT, 'EVM chain incident evidence is append-only');
                END"""
            )
            connection.execute(
                """CREATE TRIGGER IF NOT EXISTS trg_evm_chain_incidents_no_delete
                BEFORE DELETE ON evm_chain_incidents
                BEGIN
                    SELECT RAISE(ABORT, 'EVM chain incident evidence is append-only');
                END"""
            )

            required = {
                "evm_settlements": {
                    "settlement_id", "operation_id", "chain_id", "sender", "nonce",
                    "tx_hash", "tx_digest", "reservation_utc_day", "inclusion_utc_day",
                    "maximum_debit_wei", "value_wei", "gas_fee_wei", "actual_debit_wei",
                    "receipt_status", "gas_used", "effective_gas_price_wei",
                    "receipt_block_number", "receipt_block_hash",
                    "accepted_checkpoint_number", "accepted_checkpoint_hash",
                    "primary_provider_id", "secondary_provider_id", "verifier_version",
                    "spec_version", "evidence_json", "accepted_at", "created_at",
                },
                "evm_chain_incidents": {
                    "incident_id", "chain_id", "settlement_id", "incident_type",
                    "evidence_json", "detected_at", "created_at",
                },
                "evm_chain_pauses": {
                    "chain_id", "incident_id", "pause_reason", "paused_at",
                },
                "evm_finality_watch_state": {
                    "chain_id", "cursor_rowid", "scan_watermark_rowid",
                    "lease_owner", "lease_expires_at", "fencing_token",
                },
            }
            for table, expected_columns in required.items():
                actual_columns = {
                    row["name"] for row in connection.execute(
                        f"PRAGMA table_info({table})"
                    ).fetchall()
                }
                if not expected_columns.issubset(actual_columns):
                    raise RuntimeError(
                        f"EVM settlement schema table {table} is incomplete; refusing startup."
                    )

            if version is None:
                connection.execute(
                    """INSERT INTO evm_settlement_schema_versions
                    (component, version, installed_at) VALUES ('evm_settlement', 1, ?)""",
                    (datetime.now(timezone.utc).isoformat(),),
                )
            initialise_evm_reorg_schema(connection)
            connection.execute("RELEASE SAVEPOINT evm_settlement_schema_v1")
        except Exception:
            connection.execute("ROLLBACK TO SAVEPOINT evm_settlement_schema_v1")
            connection.execute("RELEASE SAVEPOINT evm_settlement_schema_v1")
            raise

    def get_installation_id(self) -> str:
        """Return the stable UUID identifying this database installation."""
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT value FROM agentguard_metadata WHERE key = 'installation_id'"
            ).fetchone()
        finally:
            connection.close()

        if row is None:
            raise RuntimeError("Installation ID is missing.")
        try:
            installation_id = str(uuid.UUID(row["value"]))
        except (ValueError, TypeError, AttributeError) as error:
            raise RuntimeError("Installation ID is invalid.") from error
        if installation_id != row["value"]:
            raise RuntimeError("Installation ID is invalid.")
        return installation_id

    def create_policy(self, policy: Policy, agent_token_hash: str | None = None) -> str:
        """Persist a policy and optional SHA-256 agent-token hash."""
        policy_id = str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()
        recipients = json.dumps(sorted(policy.allowed_recipients), separators=(",", ":"))
        connection = self._connect()
        try:
            with connection:
                connection.execute(
                    """INSERT INTO policies (
                        policy_id, max_transaction, daily_limit,
                        allowed_recipients, created_at, chain_id, agent_token_hash,
                        policy_version, policy_hash, max_gas_cost, max_gas_limit,
                        max_fee_per_gas
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)""",
                    (
                        policy_id,
                        str(policy.max_transaction),
                        str(policy.daily_limit),
                        recipients,
                        created_at,
                        policy.chain_id,
                        agent_token_hash,
                        policy_fingerprint(policy),
                        None if policy.max_gas_cost is None else str(policy.max_gas_cost),
                        None if policy.max_gas_limit is None else str(policy.max_gas_limit),
                        None if policy.max_fee_per_gas is None else str(policy.max_fee_per_gas),
                    ),
                )
        finally:
            connection.close()
        return policy_id

    def authenticate_agent(self, policy_id: str, token: str) -> bool:
        """Check a raw agent token against the hash stored for this policy."""
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT agent_token_hash FROM policies WHERE policy_id = ?",
                (policy_id,),
            ).fetchone()
        finally:
            connection.close()

        if row is None or not row["agent_token_hash"]:
            return False
        supplied_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return hmac.compare_digest(row["agent_token_hash"], supplied_hash)

    def rotate_agent_token(self, policy_id: str, token_hash: str) -> bool:
        """Rotate credentials and cancel all pre-dispatch queued work atomically.

        QUEUED and LEASED jobs are safe to cancel because the executor has not
        crossed DISPATCH_STARTED. Incrementing the fencing token invalidates
        any worker lease that was issued before this transaction.
        """
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            timestamp = datetime.now(timezone.utc).isoformat()
            cursor = connection.execute(
                "UPDATE policies SET agent_token_hash = ? WHERE policy_id = ?",
                (token_hash, policy_id),
            )
            if cursor.rowcount != 1:
                connection.commit()
                return False

            pending = connection.execute(
                """SELECT operations.operation_id, operations.policy_id,
                          jobs.status AS job_status
                FROM gateway_operations AS operations
                JOIN gateway_execution_jobs AS jobs
                  ON jobs.operation_id = operations.operation_id
                WHERE operations.policy_id = ?
                  AND operations.status = 'APPROVED'
                  AND jobs.status IN ('QUEUED', 'LEASED')
                ORDER BY operations.created_at, operations.operation_id""",
                (policy_id,),
            ).fetchall()

            for row in pending:
                operation_id = row["operation_id"]
                job_cursor = connection.execute(
                    """UPDATE gateway_execution_jobs
                    SET status = 'CANCELLED',
                        fencing_token = fencing_token + 1,
                        worker_id = NULL,
                        lease_expires_at = NULL,
                        updated_at = ?
                    WHERE operation_id = ? AND status IN ('QUEUED', 'LEASED')""",
                    (timestamp, operation_id),
                )
                if job_cursor.rowcount != 1:
                    raise RuntimeError("Queued gateway job changed during token rotation.")

                operation_cursor = connection.execute(
                    """UPDATE gateway_operations
                    SET status = 'CANCELLED',
                        result = 'Cancelled because the agent token was rotated before dispatch.',
                        updated_at = ?
                    WHERE operation_id = ? AND policy_id = ? AND status = 'APPROVED'""",
                    (timestamp, operation_id, policy_id),
                )
                if operation_cursor.rowcount != 1:
                    raise RuntimeError("Gateway operation changed during token rotation.")

                reservation = connection.execute(
                    """UPDATE daily_reservations
                    SET reservation_status = 'RELEASED'
                    WHERE policy_id = ? AND request_id = ?
                      AND allowed = 1 AND reservation_status = 'RESERVED'""",
                    (policy_id, f"gateway:{operation_id}"),
                )
                if reservation.rowcount != 1:
                    raise RuntimeError(
                        "Cancelled gateway operation has no active budget reservation to release."
                    )

                self._insert_gateway_event(
                    connection, operation_id, "APPROVED", "CANCELLED",
                    "TOKEN_ROTATION_CANCELLED", "owner", "token-rotation",
                    "Owner rotated the agent token before dispatch started; pending execution was cancelled.",
                    timestamp,
                )
                self._insert_gateway_event(
                    connection, operation_id, "CANCELLED", "CANCELLED",
                    "RESERVATION_RELEASED", "system", "token-rotation",
                    "Budget reservation was released because the operation was cancelled before dispatch.",
                    timestamp,
                )

            connection.commit()
            return True
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _policy(row: sqlite3.Row) -> Policy:
        policy = Policy(
            row["max_transaction"],
            row["daily_limit"],
            json.loads(row["allowed_recipients"]),
            chain_id=row["chain_id"],
            max_gas_cost=(int(row["max_gas_cost"]) if "max_gas_cost" in row.keys() and row["max_gas_cost"] is not None else None),
            max_gas_limit=(int(row["max_gas_limit"]) if "max_gas_limit" in row.keys() and row["max_gas_limit"] is not None else None),
            max_fee_per_gas=(int(row["max_fee_per_gas"]) if "max_fee_per_gas" in row.keys() and row["max_fee_per_gas"] is not None else None),
        )
        # Legacy rows are accepted without metadata only by the migration
        # backfill path. Operational reads must verify the persisted digest.
        keys = set(row.keys())
        has_version = "policy_version" in keys
        has_hash = "policy_hash" in keys
        if has_version != has_hash:
            raise RuntimeError("Stored policy version metadata is incomplete.")
        if has_version:
            version = row["policy_version"]
            stored_hash = row["policy_hash"]
            if (
                type(version) is not int
                or version != 1
                or not isinstance(stored_hash, str)
                or len(stored_hash) != 64
                or not hmac.compare_digest(stored_hash, policy_fingerprint(policy))
            ):
                raise RuntimeError("Stored policy version or fingerprint is invalid.")
        return policy

    @staticmethod
    def _decision(row: sqlite3.Row) -> Decision:
        return Decision(
            bool(row["allowed"]),
            DecisionReason(row["reason_code"]),
            row["reason"],
        )

    def get_policy(self, policy_id: str) -> Policy | None:
        connection = self._connect()
        try:
            row = connection.execute(
                """SELECT max_transaction, daily_limit, allowed_recipients, chain_id, max_gas_cost, max_gas_limit, max_fee_per_gas,
                          policy_version, policy_hash
                FROM policies WHERE policy_id = ?""",
                (policy_id,),
            ).fetchone()
        finally:
            connection.close()
        return None if row is None else self._policy(row)

    def get_policy_authenticated(
        self,
        policy_id: str,
        token: str,
    ) -> Policy | None:
        """Return policy context only for a currently valid agent token.

        This read is used to obtain the stored chain_id before constructing an
        ActionIntent. It is not an execution authorization: the gateway
        reauthenticates inside its atomic reservation transaction and again
        when claiming execution.
        """
        if not isinstance(token, str) or not token or token.strip() != token:
            return None
        connection = self._connect()
        try:
            row = connection.execute(
                """SELECT max_transaction, daily_limit, allowed_recipients,
                          chain_id, max_gas_cost, max_gas_limit, max_fee_per_gas,
                          agent_token_hash, policy_version, policy_hash
                FROM policies WHERE policy_id = ?""",
                (policy_id,),
            ).fetchone()
        finally:
            connection.close()

        if row is None or not row["agent_token_hash"]:
            return None
        supplied_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(row["agent_token_hash"], supplied_hash):
            return None
        return self._policy(row)

    def evaluate_and_reserve(
        self,
        policy_id: str,
        amount: Decimal | str,
        recipient: str,
        request_id: str,
        now: datetime | None = None,
    ) -> Decision | None:
        """Evaluate and reserve for trusted in-process callers.

        API requests must use evaluate_and_reserve_authenticated so token
        verification and reservation share one SQLite write transaction.
        """
        return self._evaluate_and_reserve(
            policy_id, amount, recipient, request_id, now=now
        )

    def evaluate_and_reserve_authenticated(
        self,
        policy_id: str,
        token: str,
        amount: Decimal | str,
        recipient: str,
        request_id: str,
        now: datetime | None = None,
    ) -> Decision | None:
        """Authenticate and reserve atomically; return None for invalid credentials."""
        return self._evaluate_and_reserve(
            policy_id, amount, recipient, request_id, now=now, agent_token=token
        )

    @staticmethod
    def _gateway_operation(row: sqlite3.Row) -> dict[str, object]:
        return {
            "operation_id": row["operation_id"],
            "policy_id": row["policy_id"],
            "idempotency_key": row["idempotency_key"],
            "canonical_intent": row["canonical_intent"],
            "status": row["status"],
            "allowed": bool(row["allowed"]),
            "reason_code": row["reason_code"],
            "reason": row["reason"],
            "result": row["result"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "reservation_status": (
                row["reservation_status"] if "reservation_status" in row.keys() else None
            ),
            "execution_status": (
                row["execution_status"] if "execution_status" in row.keys() else None
            ),
            "authorization_status": (
                "REVOKED"
                if row["evm_authorization_revoked_at"] is not None
                else "EXPIRED"
                if row["evm_authorization_expired_at"] is not None
                else "CLAIMED"
                if row["evm_authorization_claimed_at"] is not None
                else "ACTIVE"
                if row["evm_authorization_id"] is not None
                else "NOT_ISSUED"
            ) if "evm_authorization_id" in row.keys() else None,
        }

    @staticmethod
    def _gateway_event_hash(
        event_id: int,
        operation_id: str,
        previous_status: str | None,
        new_status: str,
        event_type: str,
        actor_type: str,
        actor_id: str,
        reason: str,
        created_at: str,
        previous_hash: str,
    ) -> str:
        canonical_event = json.dumps(
            [
                1,
                event_id,
                operation_id,
                previous_status,
                new_status,
                event_type,
                actor_type,
                actor_id,
                reason,
                created_at,
                previous_hash,
            ],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(_GATEWAY_EVENT_HASH_DOMAIN + canonical_event).hexdigest()

    @classmethod
    def _backfill_gateway_event_hashes(cls, connection: sqlite3.Connection) -> None:
        operations = connection.execute(
            "SELECT operation_id FROM gateway_operations ORDER BY operation_id"
        ).fetchall()
        for operation in operations:
            operation_id = operation["operation_id"]
            rows = connection.execute(
                """SELECT event_id, operation_id, previous_status, new_status,
                          event_type, actor_type, actor_id, reason, created_at
                FROM gateway_operation_events
                WHERE operation_id = ? ORDER BY event_id""",
                (operation_id,),
            ).fetchall()
            previous_hash = _GATEWAY_EVENT_GENESIS
            for row in rows:
                event_hash = cls._gateway_event_hash(
                    row["event_id"], row["operation_id"], row["previous_status"],
                    row["new_status"], row["event_type"], row["actor_type"],
                    row["actor_id"], row["reason"], row["created_at"], previous_hash,
                )
                connection.execute(
                    """UPDATE gateway_operation_events
                    SET previous_hash = ?, event_hash = ? WHERE event_id = ?""",
                    (previous_hash, event_hash, row["event_id"]),
                )
                previous_hash = event_hash
            connection.execute(
                """UPDATE gateway_operations
                SET audit_event_count = ?, audit_head_hash = ?
                WHERE operation_id = ?""",
                (len(rows), previous_hash, operation_id),
            )

    @staticmethod
    def _insert_gateway_event(
        connection: sqlite3.Connection,
        operation_id: str,
        previous_status: str | None,
        new_status: str,
        event_type: str,
        actor_type: str,
        actor_id: str,
        reason: str,
        created_at: str,
    ) -> None:
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
            raise ValueError("Audit reason must contain 1-500 non-whitespace characters.")
        operation = connection.execute(
            """SELECT audit_event_count, audit_head_hash
            FROM gateway_operations WHERE operation_id = ?""",
            (operation_id,),
        ).fetchone()
        if operation is None:
            raise ValueError("Cannot append an audit event for an unknown operation.")

        previous_hash = operation["audit_head_hash"]
        cursor = connection.execute(
            """INSERT INTO gateway_operation_events (
                operation_id, previous_status, new_status, event_type,
                actor_type, actor_id, reason, created_at, previous_hash, event_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)""",
            (operation_id, previous_status, new_status, event_type,
             actor_type, actor_id, reason.strip(), created_at, previous_hash),
        )
        event_id = cursor.lastrowid
        event_hash = SQLitePolicyStore._gateway_event_hash(
            event_id, operation_id, previous_status, new_status, event_type,
            actor_type, actor_id, reason.strip(), created_at, previous_hash,
        )
        connection.execute(
            "UPDATE gateway_operation_events SET event_hash = ? WHERE event_id = ?",
            (event_hash, event_id),
        )
        updated = connection.execute(
            """UPDATE gateway_operations
            SET audit_event_count = audit_event_count + 1, audit_head_hash = ?
            WHERE operation_id = ? AND audit_event_count = ? AND audit_head_hash = ?""",
            (event_hash, operation_id, operation["audit_event_count"], previous_hash),
        )
        if updated.rowcount != 1:
            raise RuntimeError("Gateway audit head changed while appending an event.")

    @staticmethod
    def _insert_evm_authorization(
        connection: sqlite3.Connection,
        binding: EVMAuthorizationBinding,
        created_at: str,
    ) -> None:
        """Insert a binding inside the operation/reservation write transaction.

        This helper deliberately does not open or commit a transaction. The
        caller must invoke it in the same transaction that creates the
        gateway operation and its RESERVED daily-budget row.
        """
        if not connection.in_transaction:
            raise RuntimeError("EVM authorization must be inserted inside the caller's SQLite transaction.")
        if not isinstance(binding, EVMAuthorizationBinding):
            raise ValueError("binding must be a validated EVMAuthorizationBinding.")
        if not isinstance(created_at, str) or not created_at:
            raise ValueError("created_at must be a non-empty timestamp.")

        operation = connection.execute(
            """SELECT operations.policy_id, operations.status, operations.allowed,
                      operations.reason_code, operations.reason, operations.canonical_intent,
                      reservations.amount, reservations.recipient,
                      reservations.reservation_status,
                      policies.policy_version, policies.policy_hash
            FROM gateway_operations AS operations
            JOIN policies ON policies.policy_id = operations.policy_id
            LEFT JOIN daily_reservations AS reservations
              ON reservations.policy_id = operations.policy_id
             AND reservations.request_id = 'gateway:' || operations.operation_id
            WHERE operations.operation_id = ?""",
            (binding.operation_id,),
        ).fetchone()
        if operation is None:
            raise ValueError("EVM authorization requires an existing gateway operation.")
        if operation["policy_id"] != binding.policy_id:
            raise ValueError("EVM authorization policy_id does not match the operation.")
        if operation["status"] != "APPROVED" or operation["allowed"] != 1:
            raise ValueError("EVM authorization requires an approved gateway operation.")
        expected_decision = {
            "allowed": True,
            "reason_code": operation["reason_code"],
            "reason": operation["reason"],
        }
        if (
            operation["reason_code"] != DecisionReason.ALLOWED.value
            or binding.decision.to_dict() != expected_decision
        ):
            raise ValueError("EVM authorization decision does not match the operation.")

        try:
            intent = json.loads(operation["canonical_intent"])
            base_fields = {"amount", "chain_id", "policy_id", "recipient", "version"}
            if (
                not isinstance(intent, dict)
                or set(intent) != base_fields | {"evm_transaction"}
                or not isinstance(intent["amount"], str)
                or not isinstance(intent["chain_id"], str)
            ):
                raise ValueError("Unexpected canonical intent shape.")
            intent_amount = Decimal(intent["amount"])
            intent_chain_id = intent["chain_id"]
            reservation_amount = Decimal(operation["amount"])
            if "evm_transaction" in intent and (
                intent["evm_transaction"] != json.loads(binding.canonical_transaction)
            ):
                raise ValueError("EVM authorization does not match the canonical gateway intent.")
        except (TypeError, ValueError, KeyError, json.JSONDecodeError) as error:
            raise ValueError("Gateway operation does not contain a valid canonical gateway intent or reservation.") from error

        expected_chain_id = f"eip155:{binding.chain_id}"
        expected_debit = Decimal(binding.maximum_debit_wei)
        if (
            type(intent["version"]) is not int
            or intent["version"] != 1
            or intent["policy_id"] != binding.policy_id
            or intent["recipient"] != binding.recipient
            or intent_chain_id != expected_chain_id
            or intent_amount != expected_debit
        ):
            raise ValueError("EVM authorization does not match the canonical gateway intent.")
        if (
            operation["reservation_status"] != "RESERVED"
            or operation["recipient"] != binding.recipient
            or reservation_amount != expected_debit
        ):
            raise ValueError("EVM authorization does not match the active maximum-debit reservation.")

        connection.execute(
            """INSERT INTO evm_authorizations (
                operation_id, policy_id, version, chain_id, sender, recipient,
                tx_digest, value_wei, maximum_gas_cost_wei, maximum_debit_wei,
                canonical_json, created_at, expires_at, policy_version, policy_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                binding.operation_id,
                binding.policy_id,
                binding.version,
                str(binding.chain_id),
                binding.sender,
                binding.recipient,
                binding.tx_digest,
                str(binding.value_wei),
                str(binding.maximum_gas_cost_wei),
                str(binding.maximum_debit_wei),
                binding.canonical_json,
                created_at,
                (datetime.fromisoformat(created_at).astimezone(timezone.utc) + timedelta(minutes=5)).isoformat(),
                operation["policy_version"],
                operation["policy_hash"],
            ),
        )
        connection.execute(
            """INSERT INTO evm_nonce_occupancies (
                occupancy_id, operation_id, chain_id, sender, nonce,
                status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, 'RESERVED', ?, ?)""",
            (
                str(uuid.uuid4()), binding.operation_id, str(binding.chain_id),
                binding.sender, str(binding.transaction.nonce), created_at, created_at,
            ),
        )

    def _expire_evm_authorizations_in_transaction(self, connection: sqlite3.Connection, timestamp: str) -> int:
        """Expire due unclaimed authorizations inside the caller's write transaction."""
        rows = connection.execute(
            """SELECT authorizations.operation_id, authorizations.policy_id
            FROM evm_authorizations AS authorizations
            JOIN gateway_operations AS operations
              ON operations.operation_id = authorizations.operation_id
            WHERE authorizations.expires_at <= ?
              AND authorizations.revoked_at IS NULL
              AND authorizations.expired_at IS NULL
              AND authorizations.claimed_at IS NULL
              AND operations.status = 'APPROVED'
            ORDER BY authorizations.expires_at, authorizations.operation_id""",
            (timestamp,),
        ).fetchall()
        count = 0
        for row in rows:
            operation_id = row["operation_id"]
            self._assert_evm_nonce_occupancy_consistent(
                connection, operation_id
            )
            updated = connection.execute(
                """UPDATE evm_authorizations SET expired_at = ?
                WHERE operation_id = ? AND expires_at <= ?
                  AND revoked_at IS NULL AND expired_at IS NULL AND claimed_at IS NULL""",
                (timestamp, operation_id, timestamp),
            )
            if updated.rowcount != 1:
                continue
            released = connection.execute(
                """UPDATE daily_reservations SET reservation_status = 'RELEASED'
                WHERE policy_id = ? AND request_id = ? AND allowed = 1
                  AND reservation_status = 'RESERVED'""",
                (row["policy_id"], f"gateway:{operation_id}"),
            )
            if released.rowcount != 1:
                raise RuntimeError("Expired EVM authorization has no active reservation to release.")
            occupancy = connection.execute(
                """UPDATE evm_nonce_occupancies SET status = 'RELEASED', updated_at = ?
                WHERE operation_id = ? AND status = 'RESERVED'""",
                (timestamp, operation_id),
            )
            if occupancy.rowcount != 1:
                raise RuntimeError("Expired EVM authorization has no releasable nonce occupancy.")
            changed = connection.execute(
                """UPDATE gateway_operations SET updated_at = ?
                WHERE operation_id = ? AND status = 'APPROVED'""",
                (timestamp, operation_id),
            )
            if changed.rowcount != 1:
                raise RuntimeError("EVM operation changed during authorization expiry.")
            self._insert_gateway_event(
                connection, operation_id, "APPROVED", "APPROVED",
                "EVM_AUTHORIZATION_EXPIRED", "system", "evm-authorization-expiry",
                "Authorization expired before it was claimed; reservation released.",
                timestamp,
            )
            count += 1
        return count

    def expire_evm_authorizations(self, now: datetime | None = None) -> int:
        """Expire due unclaimed authorizations and release reservations atomically."""
        if now is not None and (
            not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
            count = self._expire_evm_authorizations_in_transaction(connection, timestamp)
            connection.commit()
            return count
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def get_evm_settlements_for_watch(
        self,
        limit: int = 100,
        offset: int = 0,
        *,
        after_rowid: int | None = None,
        through_rowid: int | None = None,
    ) -> list[dict[str, object]]:
        """Return a bounded batch, optionally within a stable append-only rowid window."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer between 1 and 1000.")
        if type(offset) is not int or offset < 0 or offset > 10_000_000:
            raise ValueError("offset must be a non-negative bounded integer.")
        if (after_rowid is None) != (through_rowid is None):
            raise ValueError("after_rowid and through_rowid must be provided together.")
        if after_rowid is not None and (
            type(after_rowid) is not int or type(through_rowid) is not int
            or after_rowid < 0 or through_rowid < after_rowid
        ):
            raise ValueError("watch rowid window is invalid.")
        connection = self._connect()
        try:
            if after_rowid is None:
                rows = connection.execute(
                    """SELECT settlements.rowid AS settlement_rowid, settlements.operation_id AS settlement_operation_id, authorizations.*,
                              settlements.settlement_id,
                              settlements.chain_id AS settlement_chain_id,
                              settlements.tx_hash,
                              settlements.receipt_block_number,
                              settlements.receipt_block_hash,
                              settlements.accepted_checkpoint_number,
                              settlements.accepted_checkpoint_hash,
                              settlements.evidence_json
                    FROM evm_settlements AS settlements
                    LEFT JOIN evm_authorizations AS authorizations
                      ON authorizations.operation_id = settlements.operation_id
                    ORDER BY settlements.rowid
                    LIMIT ? OFFSET ?""",
                    (limit, offset),
                ).fetchall()
            else:
                rows = connection.execute(
                    """SELECT settlements.rowid AS settlement_rowid, settlements.operation_id AS settlement_operation_id, authorizations.*,
                              settlements.settlement_id,
                              settlements.chain_id AS settlement_chain_id,
                              settlements.tx_hash,
                              settlements.receipt_block_number,
                              settlements.receipt_block_hash,
                              settlements.accepted_checkpoint_number,
                              settlements.accepted_checkpoint_hash,
                              settlements.evidence_json
                    FROM evm_settlements AS settlements
                    LEFT JOIN evm_authorizations AS authorizations
                      ON authorizations.operation_id = settlements.operation_id
                    WHERE settlements.rowid > ? AND settlements.rowid <= ?
                    ORDER BY settlements.rowid
                    LIMIT ?""",
                    (after_rowid, through_rowid, limit),
                ).fetchall()
            results: list[dict[str, object]] = []
            for row in rows:
                if row["settlement_chain_id"] != "11155111":
                    raise RuntimeError("Stored EVM settlement has an unsupported chain.")
                snapshot_error = None
                try:
                    transaction = self._transaction_from_evm_authorization_snapshot(row)
                except RuntimeError:
                    transaction = None
                    snapshot_error = "invalid_persisted_authorization"
                revision_id = None
                revision_number = None
                if snapshot_error is None:
                    revisions = connection.execute(
                        """SELECT * FROM evm_settlement_revisions
                        WHERE settlement_id = ? ORDER BY revision_number""",
                        (row["settlement_id"],),
                    ).fetchall()
                    if not revisions:
                        snapshot_error = "missing_persisted_revision_chain"
                    else:
                        previous = None
                        invariant_fields = ("chain_id", "sender", "nonce", "tx_hash", "tx_digest")
                        baseline_fields = (
                            "chain_id", "tx_hash", "receipt_block_number",
                            "receipt_block_hash", "accepted_checkpoint_number",
                            "accepted_checkpoint_hash", "evidence_json",
                        )
                        base_mismatch = any(
                            str(revisions[0][field]) != str(row[field])
                            for field in baseline_fields
                        )
                        valid_chain = not base_mismatch
                        for expected_number, revision in enumerate(revisions):
                            if (
                                revision["revision_number"] != expected_number
                                or (expected_number == 0 and (
                                    revision["revision_id"] != f"rev0:{row['settlement_id']}"
                                    or revision["previous_revision_id"] is not None
                                    or revision["resolution_type"] != "INITIAL_SETTLEMENT"
                                ))
                                or (expected_number > 0 and (
                                    revision["previous_revision_id"] != previous["revision_id"]
                                    or revision["revision_id"] == previous["revision_id"]
                                    or revision["resolution_type"] not in (
                                        "ORIGINAL_STILL_CANONICAL", "SAME_TX_REINCLUDED"
                                    )
                                    or not revision["incident_id"]
                                    or not revision["resolution_id"]
                                ))
                                or any(
                                    revision[field] != revisions[0][field]
                                    for field in invariant_fields
                                )
                            ):
                                valid_chain = False
                                break
                            try:
                                persisted_evidence = json.loads(revision["evidence_json"])
                                if not isinstance(persisted_evidence, dict):
                                    valid_chain = False
                                    break
                            except (TypeError, ValueError):
                                valid_chain = False
                                break
                            previous = revision
                        if not valid_chain:
                            snapshot_error = "invalid_persisted_revision_chain"
                        else:
                            latest = revisions[-1]
                            revision_id = latest["revision_id"]
                            revision_number = int(latest["revision_number"])
                            row_checkpoint_number = int(latest["accepted_checkpoint_number"])
                            row_checkpoint_hash = latest["accepted_checkpoint_hash"]
                            row_inclusion_number = int(latest["receipt_block_number"])
                            row_inclusion_hash = latest["receipt_block_hash"]
                if snapshot_error is not None:
                    row_checkpoint_number = int(row["accepted_checkpoint_number"])
                    row_checkpoint_hash = row["accepted_checkpoint_hash"]
                    row_inclusion_number = int(row["receipt_block_number"])
                    row_inclusion_hash = row["receipt_block_hash"]
                results.append({
                    "settlement_rowid": int(row["settlement_rowid"]),
                    "settlement_id": row["settlement_id"],
                    "operation_id": row["settlement_operation_id"],
                    "chain_id": int(row["settlement_chain_id"]),
                    "tx_hash": row["tx_hash"],
                    "receipt_block_number": row_inclusion_number,
                    "receipt_block_hash": row_inclusion_hash,
                    "accepted_checkpoint_number": row_checkpoint_number,
                    "accepted_checkpoint_hash": row_checkpoint_hash,
                    "revision_id": revision_id,
                    "revision_number": revision_number,
                    "transaction": transaction,
                    "snapshot_error": snapshot_error,
                })
            return results
        finally:
            connection.close()

    def claim_evm_finality_watch(
        self,
        worker_id: str,
        *,
        lease_seconds: int = 300,
        now: datetime | None = None,
    ) -> dict[str, object] | None:
        """Claim or resume one durable append-only settlement scan."""
        if not isinstance(worker_id, str) or not worker_id or worker_id.strip() != worker_id or len(worker_id) > 100:
            raise ValueError("worker_id must contain 1-100 non-whitespace characters.")
        if type(lease_seconds) is not int or not 10 <= lease_seconds <= 900:
            raise ValueError("lease_seconds must be between 10 and 900.")
        if now is not None and (
            not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")
        timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        expires_at = (timestamp + timedelta(seconds=lease_seconds)).isoformat()
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            state = connection.execute(
                "SELECT * FROM evm_finality_watch_state WHERE chain_id = '11155111'"
            ).fetchone()
            if state is None:
                raise RuntimeError("EVM finality watcher state is missing.")
            current_expiry = (
                datetime.fromisoformat(state["lease_expires_at"])
                if state["lease_expires_at"] is not None else None
            )
            if (
                state["lease_owner"] is not None
                and state["lease_owner"] != worker_id
                and current_expiry is not None
                and current_expiry > timestamp
            ):
                connection.rollback()
                return None
            # Every successful claim gets a fresh fence, including a second
            # process accidentally configured with the same worker_id.
            fencing_token = int(state["fencing_token"]) + 1
            watermark = state["scan_watermark_rowid"]
            cursor = int(state["cursor_rowid"])
            if watermark is None:
                row = connection.execute(
                    "SELECT COALESCE(MAX(rowid), 0) AS watermark FROM evm_settlements WHERE chain_id = '11155111'"
                ).fetchone()
                watermark = int(row["watermark"])
                cursor = 0
            connection.execute(
                """UPDATE evm_finality_watch_state
                SET cursor_rowid = ?, scan_watermark_rowid = ?,
                    lease_owner = ?, lease_expires_at = ?, fencing_token = ?
                WHERE chain_id = '11155111'""",
                (cursor, watermark, worker_id, expires_at, fencing_token),
            )
            connection.commit()
            return {
                "worker_id": worker_id,
                "fencing_token": fencing_token,
                "cursor_rowid": cursor,
                "scan_watermark_rowid": int(watermark),
                "lease_expires_at": expires_at,
            }
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def advance_evm_finality_watch(
        self,
        worker_id: str,
        fencing_token: int,
        *,
        last_rowid: int | None,
        scan_complete: bool,
        lease_seconds: int = 300,
        now: datetime | None = None,
    ) -> bool:
        """Persist progress only for the current, unexpired watcher lease."""
        if not isinstance(worker_id, str) or not worker_id or type(fencing_token) is not int or fencing_token < 1:
            raise ValueError("watcher lease identity is invalid.")
        if type(scan_complete) is not bool:
            raise ValueError("scan_complete must be a boolean.")
        if last_rowid is not None and (type(last_rowid) is not int or last_rowid < 1):
            raise ValueError("last_rowid must be a positive integer or None.")
        if type(lease_seconds) is not int or not 10 <= lease_seconds <= 900:
            raise ValueError("lease_seconds must be between 10 and 900.")
        if now is not None and (
            not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")
        timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            state = connection.execute(
                "SELECT * FROM evm_finality_watch_state WHERE chain_id = '11155111'"
            ).fetchone()
            if (
                state is None
                or state["lease_owner"] != worker_id
                or int(state["fencing_token"]) != fencing_token
                or state["lease_expires_at"] is None
                or datetime.fromisoformat(state["lease_expires_at"]) <= timestamp
            ):
                connection.rollback()
                return False
            cursor = int(state["cursor_rowid"])
            watermark = int(state["scan_watermark_rowid"])
            if last_rowid is not None:
                exists = connection.execute(
                    """SELECT 1 FROM evm_settlements
                    WHERE rowid = ? AND rowid > ? AND rowid <= ? AND chain_id = '11155111'""",
                    (last_rowid, cursor, watermark),
                ).fetchone()
                if exists is None:
                    raise RuntimeError("Watcher progress does not reference a settlement in the active scan.")
                cursor = last_rowid
            if scan_complete:
                connection.execute(
                    """UPDATE evm_finality_watch_state
                    SET cursor_rowid = 0, scan_watermark_rowid = NULL,
                        lease_owner = NULL, lease_expires_at = NULL
                    WHERE chain_id = '11155111' AND lease_owner = ? AND fencing_token = ?""",
                    (worker_id, fencing_token),
                )
            else:
                connection.execute(
                    """UPDATE evm_finality_watch_state
                    SET cursor_rowid = ?, lease_expires_at = ?
                    WHERE chain_id = '11155111' AND lease_owner = ? AND fencing_token = ?""",
                    (
                        cursor,
                        (timestamp + timedelta(seconds=lease_seconds)).isoformat(),
                        worker_id,
                        fencing_token,
                    ),
                )
            connection.commit()
            return True
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _evm_finality_incident_watermark(connection: sqlite3.Connection) -> int:
        row = connection.execute(
            "SELECT COALESCE(MAX(rowid), 0) AS watermark FROM evm_chain_incidents WHERE chain_id = '11155111'"
        ).fetchone()
        return int(row["watermark"])

    @staticmethod
    def _evm_finality_snapshot_digest(
        connection: sqlite3.Connection,
        incident_watermark: int | None = None,
    ) -> tuple[int, str]:
        """Hash every linked Sepolia accounting and authorization record.

        The caller supplies the incident watermark captured by the initial
        snapshot. Successful reconciliation-check incidents appended after
        that watermark are intentionally excluded; the write path separately
        validates every post-watermark incident against the active session.
        """
        if incident_watermark is None:
            incident_watermark = SQLitePolicyStore._evm_finality_incident_watermark(
                connection
            )
        if type(incident_watermark) is not int or incident_watermark < 0:
            raise ValueError("incident_watermark must be a non-negative integer.")

        settlements = connection.execute(
            """SELECT * FROM evm_settlements
            WHERE chain_id = '11155111'
            ORDER BY settlement_id"""
        ).fetchall()
        material: dict[str, object] = {
            "chain_id": "11155111",
            "incident_watermark": incident_watermark,
            "active_pause": None,
            "incidents": [],
            "settlements": [],
        }
        pause = connection.execute(
            "SELECT * FROM evm_chain_pauses WHERE chain_id = '11155111'"
        ).fetchall()
        if len(pause) > 1:
            raise RuntimeError("Sepolia has ambiguous active pause records.")
        if pause:
            material["active_pause"] = dict(pause[0])

        incidents = connection.execute(
            """SELECT rowid AS incident_rowid, * FROM evm_chain_incidents
            WHERE chain_id = '11155111' AND rowid <= ?
            ORDER BY rowid""",
            (incident_watermark,),
        ).fetchall()
        material["incidents"] = [dict(row) for row in incidents]

        resolution_rows = connection.execute(
            """SELECT resolutions.*,
                      incidents.rowid AS linked_incident_rowid,
                      incidents.chain_id AS linked_incident_chain_id,
                      incidents.settlement_id AS linked_incident_settlement_id,
                      incidents.incident_type AS linked_incident_type,
                      revisions.chain_id AS linked_revision_chain_id,
                      revisions.incident_id AS linked_revision_incident_id,
                      revisions.resolution_id AS linked_revision_resolution_id,
                      revisions.resolution_type AS linked_revision_type,
                      revisions.evidence_json AS linked_revision_evidence_json
            FROM evm_incident_resolutions AS resolutions
            LEFT JOIN evm_chain_incidents AS incidents
              ON incidents.incident_id = resolutions.incident_id
            LEFT JOIN evm_settlement_revisions AS revisions
              ON revisions.settlement_id = resolutions.settlement_id
             AND revisions.revision_id = resolutions.revision_id
            ORDER BY resolutions.resolution_id"""
        ).fetchall()
        duplicate_resolution_ids = connection.execute(
            """SELECT COUNT(*) AS row_count FROM (
                SELECT resolution_id FROM evm_incident_resolutions
                GROUP BY resolution_id HAVING COUNT(*) <> 1
            )"""
        ).fetchone()["row_count"]
        duplicate_resolution_incidents = connection.execute(
            """SELECT COUNT(*) AS row_count FROM (
                SELECT incident_id FROM evm_incident_resolutions
                GROUP BY incident_id HAVING COUNT(*) <> 1
            )"""
        ).fetchone()["row_count"]
        duplicate_resolution_keys = connection.execute(
            """SELECT COUNT(*) AS row_count FROM (
                SELECT idempotency_key FROM evm_incident_resolutions
                GROUP BY idempotency_key HAVING COUNT(*) <> 1
            )"""
        ).fetchone()["row_count"]
        if (
            duplicate_resolution_ids
            or duplicate_resolution_incidents
            or duplicate_resolution_keys
        ):
            raise RuntimeError("EVM incident-resolution uniqueness invariants are violated.")

        for resolution in resolution_rows:
            try:
                resolved_at = datetime.fromisoformat(resolution["resolved_at"])
                timestamp_valid = (
                    resolved_at.tzinfo is not None and resolved_at.utcoffset() is not None
                )
                revision_evidence = json.loads(
                    resolution["linked_revision_evidence_json"]
                )
                evidence_digest_valid = (
                    isinstance(revision_evidence, dict)
                    and hashlib.sha256(
                        resolution["linked_revision_evidence_json"].encode("utf-8")
                    ).hexdigest() == resolution["evidence_digest"]
                )
            except (TypeError, ValueError, AttributeError):
                timestamp_valid = False
                evidence_digest_valid = False
            if (
                resolution["linked_incident_rowid"] is None
                or resolution["linked_incident_rowid"] > incident_watermark
                or resolution["chain_id"] != "11155111"
                or resolution["linked_incident_chain_id"] != "11155111"
                or resolution["linked_incident_settlement_id"] != resolution["settlement_id"]
                or resolution["linked_incident_type"] not in (
                    "ACCEPTED_CHECKPOINT_CHANGED",
                    "SETTLEMENT_INCLUSION_CHANGED",
                    "FINALITY_RECHECK_FAILED",
                    "PERSISTED_EVIDENCE_INVALID",
                )
                or resolution["linked_revision_chain_id"] != "11155111"
                or resolution["linked_revision_incident_id"] != resolution["incident_id"]
                or resolution["linked_revision_resolution_id"] != resolution["resolution_id"]
                or resolution["linked_revision_type"] != resolution["resolution_type"]
                or resolution["resolution_type"] not in (
                    "ORIGINAL_STILL_CANONICAL", "SAME_TX_REINCLUDED"
                )
                or not isinstance(resolution["evidence_digest"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", resolution["evidence_digest"])
                or not evidence_digest_valid
                or not isinstance(resolution["operator_principal"], str)
                or not resolution["operator_principal"]
                or not isinstance(resolution["idempotency_key"], str)
                or not resolution["idempotency_key"]
                or not isinstance(resolution["resolved_at"], str)
                or not resolution["resolved_at"]
                or len(resolution["operator_principal"]) > 128
                or len(resolution["idempotency_key"]) > 256
                or not timestamp_valid
            ):
                raise RuntimeError(
                    "EVM incident-resolution record is orphaned, malformed, or inconsistently linked."
                )

        material["incident_resolutions"] = [dict(row) for row in resolution_rows]

        orphan_revisions = connection.execute(
            """SELECT COUNT(*) AS row_count
            FROM evm_settlement_revisions AS revisions
            LEFT JOIN evm_settlements AS settlements
              ON settlements.settlement_id = revisions.settlement_id
            WHERE settlements.settlement_id IS NULL
               OR settlements.chain_id <> '11155111'"""
        ).fetchone()["row_count"]
        orphan_accounting = connection.execute(
            """SELECT COUNT(*) AS row_count
            FROM evm_accounting_entries AS entries
            LEFT JOIN evm_settlements AS settlements
              ON settlements.settlement_id = entries.settlement_id
            WHERE settlements.settlement_id IS NULL
               OR settlements.chain_id <> '11155111'"""
        ).fetchone()["row_count"]
        if orphan_revisions or orphan_accounting:
            raise RuntimeError(
                "EVM revision or accounting records are orphaned from accepted Sepolia settlements."
            )

        linked_row_count = (
            len(settlements) + len(incidents) + len(pause) + len(resolution_rows)
        )
        incident_ids = {row["incident_id"] for row in incidents}
        for settlement in settlements:
            operation_id = settlement["operation_id"]
            authorization_rows = connection.execute(
                "SELECT * FROM evm_authorizations WHERE operation_id = ?",
                (operation_id,),
            ).fetchall()
            operation_rows = connection.execute(
                "SELECT * FROM gateway_operations WHERE operation_id = ?",
                (operation_id,),
            ).fetchall()
            if len(authorization_rows) != 1 or len(operation_rows) != 1:
                raise RuntimeError(
                    "Accepted Sepolia settlement has missing or ambiguous authorization/operation records."
                )
            authorization = authorization_rows[0]
            operation = operation_rows[0]
            if authorization["policy_id"] != operation["policy_id"]:
                raise RuntimeError("EVM authorization and operation policy identities differ.")

            policy_rows = connection.execute(
                "SELECT * FROM policies WHERE policy_id = ?",
                (authorization["policy_id"],),
            ).fetchall()
            if len(policy_rows) != 1:
                raise RuntimeError("Accepted EVM settlement has a missing or ambiguous policy.")
            policy = policy_rows[0]

            reservation_rows = connection.execute(
                """SELECT * FROM daily_reservations
                WHERE policy_id = ? AND request_id = ?""",
                (authorization["policy_id"], f"gateway:{operation_id}"),
            ).fetchall()
            if len(reservation_rows) != 1:
                raise RuntimeError(
                    "Accepted EVM settlement has a missing or ambiguous budget reservation."
                )
            reservation = reservation_rows[0]

            operation_occupancy_rows = connection.execute(
                "SELECT * FROM evm_nonce_occupancies WHERE operation_id = ?",
                (operation_id,),
            ).fetchall()
            if len(operation_occupancy_rows) != 1:
                raise RuntimeError(
                    "Accepted EVM settlement has a missing or ambiguous nonce occupancy."
                )
            occupancy = operation_occupancy_rows[0]
            nonce_occupancies = connection.execute(
                """SELECT * FROM evm_nonce_occupancies
                WHERE chain_id = ? AND sender = ? AND nonce = ?
                ORDER BY operation_id""",
                (settlement["chain_id"], settlement["sender"], settlement["nonce"]),
            ).fetchall()
            if (
                not any(row["operation_id"] == operation_id for row in nonce_occupancies)
                or any(
                    row["operation_id"] != operation_id and row["status"] != "RELEASED"
                    for row in nonce_occupancies
                )
            ):
                raise RuntimeError(
                    "Sepolia sender/nonce has an ambiguous or unresolved competing occupancy."
                )

            try:
                canonical_authorization = json.loads(authorization["canonical_json"])
                authorized_nonce = canonical_authorization["transaction"]["nonce"]
            except (TypeError, ValueError, KeyError) as error:
                raise RuntimeError(
                    "Accepted EVM settlement has malformed persisted authorization evidence."
                ) from error
            gas_used = int(settlement["gas_used"])
            effective_gas_price = int(settlement["effective_gas_price_wei"])
            gas_fee = int(settlement["gas_fee_wei"])
            settled_value = int(settlement["value_wei"])
            actual_debit = int(settlement["actual_debit_wei"])
            maximum_debit = int(settlement["maximum_debit_wei"])
            if (
                gas_used * effective_gas_price != gas_fee
                or settled_value + gas_fee != actual_debit
                or actual_debit > maximum_debit
            ):
                raise RuntimeError("Persisted EVM settlement debit arithmetic is inconsistent.")

            if (
                authorization["chain_id"] != settlement["chain_id"]
                or authorization["sender"] != settlement["sender"]
                or type(authorized_nonce) is not int
                or str(authorized_nonce) != settlement["nonce"]
                or authorization["tx_digest"] != settlement["tx_digest"]
                or authorization["maximum_debit_wei"] != settlement["maximum_debit_wei"]
                or (
                    settlement["receipt_status"] == 1
                    and authorization["value_wei"] != settlement["value_wei"]
                )
                or (
                    settlement["receipt_status"] == 0
                    and settlement["value_wei"] != "0"
                )
                or authorization["claimed_at"] is None
                or authorization["claim_id"] is None
                or authorization["claimed_by"] is None
                or authorization["revoked_at"] is not None
                or authorization["expired_at"] is not None
                or operation["allowed"] != 1
                or operation["status"] != "APPROVED"
                or policy["chain_id"] != "eip155:11155111"
                or occupancy["chain_id"] != settlement["chain_id"]
                or occupancy["sender"] != settlement["sender"]
                or occupancy["nonce"] != settlement["nonce"]
                or policy["policy_version"] != authorization["policy_version"]
                or policy["policy_hash"] != authorization["policy_hash"]
                or policy_fingerprint(SQLitePolicyStore._policy(policy)) != policy["policy_hash"]
                or reservation["utc_day"] != settlement["reservation_utc_day"]
                or reservation["amount"] != settlement["maximum_debit_wei"]
                or reservation["recipient"] != authorization["recipient"]
                or reservation["allowed"] != 1
                or reservation["reservation_status"] != "SETTLED"
                or occupancy["status"] != "CONSUMED"
            ):
                raise RuntimeError(
                    "Linked EVM settlement, policy, reservation, or nonce occupancy is inconsistent."
                )

            revisions = connection.execute(
                """SELECT * FROM evm_settlement_revisions
                WHERE settlement_id = ?
                ORDER BY revision_number, revision_id""",
                (settlement["settlement_id"],),
            ).fetchall()
            if not revisions or revisions[0]["revision_number"] != 0:
                raise RuntimeError(
                    "Accepted EVM settlement is missing its immutable baseline revision."
                )
            baseline = revisions[0]
            baseline_fields = (
                "chain_id", "sender", "nonce", "tx_hash", "tx_digest",
                "reservation_utc_day", "inclusion_utc_day", "maximum_debit_wei",
                "value_wei", "gas_fee_wei", "actual_debit_wei", "receipt_status",
                "gas_used", "effective_gas_price_wei", "receipt_block_number",
                "receipt_block_hash", "accepted_checkpoint_number",
                "accepted_checkpoint_hash", "primary_provider_id",
                "secondary_provider_id", "verifier_version", "spec_version",
                "evidence_json", "accepted_at", "created_at",
            )
            if (
                baseline["revision_id"] != f"rev0:{settlement['settlement_id']}"
                or baseline["previous_revision_id"] is not None
                or baseline["resolution_type"] != "INITIAL_SETTLEMENT"
                or baseline["incident_id"] is not None
                or baseline["resolution_id"] is not None
                or baseline["operator_principal"] is not None
                or baseline["idempotency_key"] != (
                    f"settlement:{settlement['settlement_id']}:revision:0"
                )
                or any(baseline[field] != settlement[field] for field in baseline_fields)
            ):
                raise RuntimeError(
                    "EVM settlement revision zero does not match its immutable settlement."
                )
            previous_revision_id = None
            for expected_number, revision in enumerate(revisions):
                if (
                    revision["revision_number"] != expected_number
                    or revision["previous_revision_id"] != previous_revision_id
                    or revision["settlement_id"] != settlement["settlement_id"]
                    or revision["chain_id"] != settlement["chain_id"]
                    or revision["sender"] != settlement["sender"]
                    or revision["nonce"] != settlement["nonce"]
                    or revision["tx_hash"] != settlement["tx_hash"]
                    or revision["tx_digest"] != settlement["tx_digest"]
                ):
                    raise RuntimeError(
                        "EVM settlement revision chain is incomplete or inconsistent."
                    )
                previous_revision_id = revision["revision_id"]

            accounting_entries = connection.execute(
                """SELECT * FROM evm_accounting_entries
                WHERE settlement_id = ?
                ORDER BY created_at, entry_id""",
                (settlement["settlement_id"],),
            ).fetchall()
            revision_by_id = {row["revision_id"]: row for row in revisions}
            reinclusion_revision_ids: set[str] = set()
            reversed_revision_ids: set[str] = set()
            for entry in accounting_entries:
                current_revision = revision_by_id.get(entry["revision_id"])
                if (
                    current_revision is None
                    or entry["incident_id"] not in incident_ids
                    or entry["policy_id"] != authorization["policy_id"]
                    or entry["sender"] != settlement["sender"]
                ):
                    raise RuntimeError(
                        "EVM accounting entry is not bound to its settlement, revision, policy, and incident."
                    )
                if entry["entry_kind"] == "REINCLUSION_DEBIT":
                    if entry["revision_id"] in reinclusion_revision_ids:
                        raise RuntimeError("Duplicate EVM re-inclusion debit exists for one evidence revision.")
                    reinclusion_revision_ids.add(entry["revision_id"])
                    if not (
                        entry["direction"] == "DEBIT"
                        and entry["reverses_revision_id"] is None
                        and current_revision["resolution_type"] == "SAME_TX_REINCLUDED"
                        and entry["resolution_id"] == current_revision["resolution_id"]
                        and entry["incident_id"] == current_revision["incident_id"]
                        and entry["amount_wei"] == current_revision["actual_debit_wei"]
                        and entry["budget_utc_day"] == current_revision["inclusion_utc_day"]
                        and entry["tx_hash"] == current_revision["tx_hash"]
                        and entry["block_number"] == current_revision["receipt_block_number"]
                        and entry["block_hash"] == current_revision["receipt_block_hash"]
                    ):
                        raise RuntimeError("EVM re-inclusion accounting entry does not match its evidence revision.")
                elif entry["entry_kind"] == "SETTLEMENT_REVERSAL":
                    if entry["reverses_revision_id"] in reversed_revision_ids:
                        raise RuntimeError("Duplicate EVM settlement reversal exists for one evidence revision.")
                    reversed_revision_ids.add(entry["reverses_revision_id"])
                    previous_revision = revision_by_id.get(entry["reverses_revision_id"])
                    if not (
                        entry["direction"] == "CREDIT"
                        and previous_revision is not None
                        and previous_revision["revision_number"] == current_revision["revision_number"] - 1
                        and entry["resolution_id"] == current_revision["resolution_id"]
                        and entry["incident_id"] == current_revision["incident_id"]
                        and entry["amount_wei"] == previous_revision["actual_debit_wei"]
                        and entry["budget_utc_day"] == previous_revision["inclusion_utc_day"]
                        and entry["tx_hash"] == previous_revision["tx_hash"]
                        and entry["block_number"] == previous_revision["receipt_block_number"]
                        and entry["block_hash"] == previous_revision["receipt_block_hash"]
                    ):
                        raise RuntimeError("EVM settlement reversal does not match its preceding evidence revision.")
                else:
                    raise RuntimeError("Unsupported EVM accounting entry kind in reconciliation snapshot.")

            linked_row_count += (
                len(authorization_rows) + len(operation_rows) + len(policy_rows)
                + len(reservation_rows) + len(nonce_occupancies)
                + len(revisions) + len(accounting_entries)
            )
            if linked_row_count > 1000:
                raise RuntimeError(
                    "Sepolia reconciliation snapshot exceeds the supported 1000 linked-row bound."
                )

            operation_snapshot = dict(operation)
            # Successful reconciliation checks append audit events and advance
            # this chain head. Those expected audit-only fields are not part of
            # the policy/nonce/accounting state bound by the snapshot.
            operation_snapshot.pop("audit_event_count", None)
            operation_snapshot.pop("audit_head_hash", None)
            material["settlements"].append({
                "settlement": dict(settlement),
                "authorization": dict(authorization),
                "operation": operation_snapshot,
                "policy": dict(policy),
                "reservation": dict(reservation),
                "nonce_occupancies": [dict(row) for row in nonce_occupancies],
                "revisions": [dict(row) for row in revisions],
                "accounting_entries": [dict(row) for row in accounting_entries],
            })

        if linked_row_count > 1000:
            raise RuntimeError(
                "Sepolia reconciliation snapshot exceeds the supported 1000 linked-row bound."
            )
        encoded = json.dumps(
            material,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        return len(settlements), hashlib.sha256(encoded).hexdigest()

    def get_evm_finality_reconciliation_snapshot(
        self, limit: int = 100
    ) -> dict[str, object]:
        """Read a consistent, bounded snapshot for an explicit operator reconciliation."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be an integer between 1 and 100.")
        connection = self._connect()
        try:
            connection.execute("BEGIN")
            incident_watermark = self._evm_finality_incident_watermark(connection)
            settlement_count, snapshot_digest = self._evm_finality_snapshot_digest(
                connection, incident_watermark
            )
            if settlement_count > limit:
                return {
                    "settlement_count": settlement_count,
                    "snapshot_digest": snapshot_digest,
                    "incident_watermark": incident_watermark,
                    "settlements": [],
                    "complete": False,
                }
            rows = connection.execute(
                """SELECT authorizations.*,
                          settlements.settlement_id,
                          settlements.chain_id AS settlement_chain_id,
                          settlements.tx_hash,
                          settlements.receipt_block_number,
                          settlements.receipt_block_hash,
                          settlements.accepted_checkpoint_number,
                          settlements.accepted_checkpoint_hash,
                          settlements.evidence_json
                FROM evm_settlements AS settlements
                LEFT JOIN evm_authorizations AS authorizations
                  ON authorizations.operation_id = settlements.operation_id
                WHERE settlements.chain_id = '11155111'
                ORDER BY settlements.rowid"""
            ).fetchall()
            settlements: list[dict[str, object]] = []
            for row in rows:
                try:
                    transaction = self._transaction_from_evm_authorization_snapshot(row)
                    snapshot_error = None
                except RuntimeError:
                    transaction = None
                    snapshot_error = "invalid_persisted_authorization"
                settlements.append({
                    "settlement_id": row["settlement_id"],
                    "operation_id": row["operation_id"],
                    "chain_id": int(row["settlement_chain_id"]),
                    "tx_hash": row["tx_hash"],
                    "receipt_block_number": int(row["receipt_block_number"]),
                    "receipt_block_hash": row["receipt_block_hash"],
                    "accepted_checkpoint_number": int(row["accepted_checkpoint_number"]),
                    "accepted_checkpoint_hash": row["accepted_checkpoint_hash"],
                    "transaction": transaction,
                    "snapshot_error": snapshot_error,
                })
            if len(settlements) != settlement_count:
                raise RuntimeError("Settlement and authorization snapshot is inconsistent.")
            return {
                "settlement_count": settlement_count,
                "snapshot_digest": snapshot_digest,
                "incident_watermark": incident_watermark,
                "settlements": settlements,
                "complete": True,
            }
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def record_evm_finality_reconciliation_check(
        self,
        *,
        reconciliation_id: str,
        settlement_id: str,
        expected_pause_incident_id: str,
        expected_snapshot_digest: str,
        expected_incident_watermark: int,
        evidence: dict[str, str],
        actor_id: str = "owner-api",
        now: datetime | None = None,
    ) -> dict[str, object]:
        """Append one successful dual-provider recheck, bound to the active pause and snapshot."""
        for name, value in (
            ("reconciliation_id", reconciliation_id),
            ("settlement_id", settlement_id),
            ("expected_pause_incident_id", expected_pause_incident_id),
        ):
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string.")
        if not re.fullmatch(r"[0-9a-f]{64}", expected_snapshot_digest):
            raise ValueError("expected_snapshot_digest must be a lowercase SHA-256 digest.")
        if actor_id != "owner-api":
            raise ValueError("actor_id must be the authenticated owner principal.")
        if not isinstance(evidence, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in evidence.items()
        ):
            raise ValueError("reconciliation evidence must be a string-to-string mapping.")
        if len(evidence) > 10 or any(
            len(key) > 64 or len(value) > 512 for key, value in evidence.items()
        ):
            raise ValueError("reconciliation evidence exceeds its bounded schema.")
        if now is not None and (
            not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")
        timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
        incident_id = str(uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"agentguard:manual-finality:{reconciliation_id}:{settlement_id}",
        ))
        stored_evidence = {
            **evidence,
            "actor_id": actor_id,
            "pause_incident_id": expected_pause_incident_id,
            "reconciliation_id": reconciliation_id,
            "snapshot_digest": expected_snapshot_digest,
        }
        evidence_json = json.dumps(
            stored_evidence, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        )
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            pause = connection.execute(
                "SELECT incident_id FROM evm_chain_pauses WHERE chain_id = '11155111'"
            ).fetchone()
            if pause is None or pause["incident_id"] != expected_pause_incident_id:
                raise RuntimeError("The active Sepolia pause changed during reconciliation.")
            if (
                type(expected_incident_watermark) is not int
                or expected_incident_watermark < 0
            ):
                raise ValueError("expected_incident_watermark must be a non-negative integer.")
            _, current_digest = self._evm_finality_snapshot_digest(
                connection, expected_incident_watermark
            )
            if current_digest != expected_snapshot_digest:
                raise RuntimeError("The persisted settlement snapshot changed during reconciliation.")
            new_incidents = connection.execute(
                """SELECT incident_type, evidence_json FROM evm_chain_incidents
                WHERE chain_id = '11155111' AND rowid > ?""",
                (expected_incident_watermark,),
            ).fetchall()
            for new_incident in new_incidents:
                try:
                    new_evidence = json.loads(new_incident["evidence_json"])
                except (TypeError, ValueError):
                    raise RuntimeError("A new malformed incident prevents reconciliation.")
                if (
                    new_incident["incident_type"] != "MANUAL_RECONCILIATION_SETTLEMENT_VERIFIED"
                    or new_evidence.get("reconciliation_id") != reconciliation_id
                    or new_evidence.get("pause_incident_id") != expected_pause_incident_id
                    or new_evidence.get("snapshot_digest") != expected_snapshot_digest
                ):
                    raise RuntimeError("A new chain incident occurred during reconciliation.")
            settlement = connection.execute(
                """SELECT operation_id FROM evm_settlements
                WHERE settlement_id = ? AND chain_id = '11155111'""",
                (settlement_id,),
            ).fetchone()
            if settlement is None:
                raise ValueError("Accepted EVM settlement was not found.")
            inserted = connection.execute(
                """INSERT OR IGNORE INTO evm_chain_incidents (
                    incident_id, chain_id, settlement_id, incident_type,
                    evidence_json, detected_at, created_at
                ) VALUES (?, '11155111', ?, 'MANUAL_RECONCILIATION_SETTLEMENT_VERIFIED', ?, ?, ?)""",
                (incident_id, settlement_id, evidence_json, timestamp, timestamp),
            ).rowcount == 1
            if inserted:
                operation = connection.execute(
                    "SELECT status FROM gateway_operations WHERE operation_id = ?",
                    (settlement["operation_id"],),
                ).fetchone()
                if operation is not None:
                    self._insert_gateway_event(
                        connection,
                        settlement["operation_id"],
                        operation["status"],
                        operation["status"],
                        "EVM_FINALITY_MANUAL_RECHECK_PASSED",
                        "owner",
                        actor_id,
                        "Owner completed a dual-provider finality recheck.",
                        timestamp,
                    )
            connection.commit()
            return {"incident_id": incident_id, "created": inserted}
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def complete_evm_finality_reconciliation(
        self,
        *,
        expected_pause_incident_id: str,
        expected_snapshot_digest: str,
        expected_incident_watermark: int,
        reconciliation_id: str,
        verified_settlement_count: int,
        actor_id: str,
        reason: str,
        now: datetime | None = None,
    ) -> dict[str, object]:
        """Retired generic pause-release operation; never bypass outcome-specific resolution."""
        raise RuntimeError(
            "Generic EVM finality pause release is disabled; use the outcome-specific fail-closed recovery path."
        )
    def record_evm_finality_incident(
        self,
        settlement_id: str,
        incident_type: str,
        evidence: dict[str, str],
        now: datetime | None = None,
    ) -> dict[str, object]:
        """Append an idempotent finality incident and pause Sepolia atomically."""
        allowed_types = {
            "ACCEPTED_CHECKPOINT_CHANGED",
            "SETTLEMENT_INCLUSION_CHANGED",
            "FINALITY_RECHECK_FAILED",
            "PERSISTED_EVIDENCE_INVALID",
        }
        if not isinstance(settlement_id, str) or not settlement_id:
            raise ValueError("settlement_id must be a non-empty string.")
        if incident_type not in allowed_types:
            raise ValueError("Unsupported EVM finality incident type.")
        if not isinstance(evidence, dict) or not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in evidence.items()
        ):
            raise ValueError("incident evidence must be a string-to-string mapping.")
        if len(evidence) > 12 or any(len(key) > 64 or len(value) > 512 for key, value in evidence.items()):
            raise ValueError("incident evidence exceeds its bounded schema.")
        if now is not None and (
            not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")
        timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
        canonical_evidence = json.dumps(
            evidence, ensure_ascii=True, separators=(",", ":"), sort_keys=True
        )
        incident_material = json.dumps(
            [settlement_id, evidence.get("revision_id", ""),
             evidence.get("revision_number", ""), incident_type,
             evidence.get("error_code", ""),
             evidence.get("observed_checkpoint_hash", ""),
             evidence.get("observed_inclusion_hash", ""),
             evidence.get("provider_observations", "")],
            ensure_ascii=True, separators=(",", ":"),
        )
        incident_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "agentguard:sepolia:" + incident_material))
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            settlement = connection.execute(
                """SELECT operation_id FROM evm_settlements
                WHERE settlement_id = ? AND chain_id = '11155111'""",
                (settlement_id,),
            ).fetchone()
            if settlement is None:
                raise ValueError("Accepted EVM settlement was not found.")
            expected_revision_id = evidence.get("revision_id")
            expected_revision_number = evidence.get("revision_number")
            if (expected_revision_id is None) != (expected_revision_number is None):
                raise ValueError("Incident revision identity is incomplete.")
            if expected_revision_id is not None:
                latest_revision = connection.execute(
                    """SELECT revision_id, revision_number
                    FROM evm_settlement_revisions
                    WHERE settlement_id = ? ORDER BY revision_number DESC LIMIT 1""",
                    (settlement_id,),
                ).fetchone()
                if (
                    latest_revision is None
                    or latest_revision["revision_id"] != expected_revision_id
                    or str(latest_revision["revision_number"]) != expected_revision_number
                ):
                    raise RuntimeError(
                        "Settlement revision changed during finality observation; refusing stale incident."
                    )
            inserted = connection.execute(
                """INSERT OR IGNORE INTO evm_chain_incidents (
                    incident_id, chain_id, settlement_id, incident_type,
                    evidence_json, detected_at, created_at
                ) VALUES (?, '11155111', ?, ?, ?, ?, ?)""",
                (incident_id, settlement_id, incident_type,
                 canonical_evidence, timestamp, timestamp),
            ).rowcount == 1
            pause = connection.execute(
                "SELECT incident_id FROM evm_chain_pauses WHERE chain_id = '11155111'"
            ).fetchone()
            if pause is None:
                connection.execute(
                    """INSERT INTO evm_chain_pauses
                    (chain_id, incident_id, pause_reason, paused_at)
                    VALUES ('11155111', ?, ?, ?)""",
                    (incident_id, incident_type, timestamp),
                )
            if inserted:
                operation_id = settlement["operation_id"]
                operation = connection.execute(
                    "SELECT status FROM gateway_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if operation is not None:
                    self._insert_gateway_event(
                        connection, operation_id, operation["status"], operation["status"],
                        "EVM_FINALITY_INCIDENT", "system", "evm-finality-watcher",
                        f"Sepolia finality incident {incident_id} recorded; chain remains paused.",
                        timestamp,
                    )
            connection.commit()
            return {
                "incident_id": incident_id,
                "created": inserted,
                "paused": True,
                "active_pause_incident_id": incident_id if pause is None else pause["incident_id"],
            }
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def get_evm_finality_control_state(
        self, limit: int = 50, offset: int = 0
    ) -> dict[str, object]:
        """Return bounded, read-only Sepolia pause and incident state."""
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be an integer between 1 and 100.")
        if type(offset) is not int or offset < 0 or offset > 1_000_000:
            raise ValueError("offset must be a non-negative bounded integer.")
        connection = self._connect()
        try:
            pause_row = connection.execute(
                """SELECT chain_id, incident_id, pause_reason, paused_at
                FROM evm_chain_pauses WHERE chain_id = '11155111'"""
            ).fetchone()
            total_incidents = connection.execute(
                "SELECT COUNT(*) AS count FROM evm_chain_incidents WHERE chain_id = '11155111'"
            ).fetchone()["count"]
            total_settlements = connection.execute(
                "SELECT COUNT(*) AS count FROM evm_settlements WHERE chain_id = '11155111'"
            ).fetchone()["count"]
            rows = connection.execute(
                """SELECT incidents.incident_id, incidents.chain_id,
                          incidents.settlement_id, incidents.incident_type,
                          incidents.evidence_json, incidents.detected_at,
                          incidents.created_at,
                          resolutions.resolution_id,
                          resolutions.chain_id AS resolution_chain_id,
                          resolutions.settlement_id AS resolution_settlement_id,
                          resolutions.revision_id,
                          resolutions.resolution_type,
                          resolutions.evidence_digest,
                          resolutions.operator_principal,
                          resolutions.idempotency_key,
                          resolutions.resolved_at,
                          revisions.chain_id AS revision_chain_id,
                          revisions.incident_id AS revision_incident_id,
                          revisions.resolution_id AS revision_resolution_id,
                          revisions.resolution_type AS revision_resolution_type,
                          revisions.evidence_json AS revision_evidence_json
                FROM evm_chain_incidents AS incidents
                LEFT JOIN evm_incident_resolutions AS resolutions
                  ON resolutions.incident_id = incidents.incident_id
                LEFT JOIN evm_settlement_revisions AS revisions
                  ON revisions.settlement_id = resolutions.settlement_id
                 AND revisions.revision_id = resolutions.revision_id
                WHERE incidents.chain_id = '11155111'
                ORDER BY incidents.created_at DESC, incidents.incident_id DESC
                LIMIT ? OFFSET ?""",
                (limit, offset),
            ).fetchall()
            incidents: list[dict[str, object]] = []
            for row in rows:
                try:
                    evidence = json.loads(row["evidence_json"])
                    if not isinstance(evidence, dict):
                        raise ValueError("evidence must be an object")
                    evidence_error = None
                except (TypeError, ValueError):
                    evidence = None
                    evidence_error = "invalid_persisted_incident_evidence"
                resolution = None
                if row["resolution_id"] is not None:
                    try:
                        resolved_at = datetime.fromisoformat(row["resolved_at"])
                        revision_evidence = json.loads(row["revision_evidence_json"])
                        resolution_valid = (
                            row["resolution_chain_id"] == row["chain_id"] == "11155111"
                            and row["resolution_settlement_id"] == row["settlement_id"]
                            and row["revision_chain_id"] == "11155111"
                            and row["revision_incident_id"] == row["incident_id"]
                            and row["revision_resolution_id"] == row["resolution_id"]
                            and row["revision_resolution_type"] == row["resolution_type"]
                            and row["incident_type"] in (
                                "ACCEPTED_CHECKPOINT_CHANGED",
                                "SETTLEMENT_INCLUSION_CHANGED",
                                "FINALITY_RECHECK_FAILED",
                                "PERSISTED_EVIDENCE_INVALID",
                            )
                            and row["resolution_type"] in (
                                "ORIGINAL_STILL_CANONICAL", "SAME_TX_REINCLUDED"
                            )
                            and isinstance(revision_evidence, dict)
                            and hashlib.sha256(
                                row["revision_evidence_json"].encode("utf-8")
                            ).hexdigest() == row["evidence_digest"]
                            and isinstance(row["operator_principal"], str)
                            and 0 < len(row["operator_principal"]) <= 128
                            and isinstance(row["idempotency_key"], str)
                            and 0 < len(row["idempotency_key"]) <= 256
                            and resolved_at.tzinfo is not None
                            and resolved_at.utcoffset() is not None
                        )
                    except (TypeError, ValueError, AttributeError):
                        resolution_valid = False
                    if not resolution_valid:
                        raise RuntimeError(
                            "Persisted EVM incident resolution is malformed or inconsistently linked."
                        )
                    resolution = {
                        "resolution_id": row["resolution_id"],
                        "resolution_type": row["resolution_type"],
                        "revision_id": row["revision_id"],
                        "evidence_digest": row["evidence_digest"],
                        "operator_principal": row["operator_principal"],
                        "idempotency_key": row["idempotency_key"],
                        "resolved_at": row["resolved_at"],
                    }
                incidents.append({
                    "incident_id": row["incident_id"],
                    "chain_id": row["chain_id"],
                    "settlement_id": row["settlement_id"],
                    "incident_type": row["incident_type"],
                    "evidence": evidence,
                    "evidence_error": evidence_error,
                    "resolved": resolution is not None,
                    "resolution": resolution,
                    "detected_at": row["detected_at"],
                    "created_at": row["created_at"],
                })
            return {
                "active_pause": None if pause_row is None else dict(pause_row),
                "incident_count": int(total_incidents),
                "settlement_count": int(total_settlements),
                "incidents": incidents,
                "limit": limit,
                "offset": offset,
                "has_more": offset + len(rows) < total_incidents,
            }
        finally:
            connection.close()

    def get_evm_authorization(self, operation_id: str) -> dict[str, object] | None:
        """Return the persisted EVM authorization snapshot for one operation."""
        if not isinstance(operation_id, str) or not operation_id:
            raise ValueError("operation_id must be a non-empty string.")
        connection = self._connect()
        try:
            row = connection.execute(
                """SELECT operation_id, policy_id, version, chain_id, sender,
                          recipient, tx_digest, value_wei, maximum_gas_cost_wei,
                          maximum_debit_wei, canonical_json, created_at, expires_at,
                          revoked_at, expired_at, claimed_at, claim_id, claimed_by,
                          policy_version, policy_hash
                FROM evm_authorizations WHERE operation_id = ?""",
                (operation_id,),
            ).fetchone()
        finally:
            connection.close()
        return None if row is None else dict(row)


    def _assert_evm_nonce_occupancy_consistent(
        self,
        connection: sqlite3.Connection,
        operation_id: str,
    ) -> str:
        """Validate one authorization's durable nonce identity and lifecycle state."""
        row = connection.execute(
            """SELECT authorizations.chain_id AS authorization_chain_id,
                      authorizations.sender AS authorization_sender,
                      authorizations.canonical_json,
                      authorizations.claimed_at, authorizations.revoked_at,
                      authorizations.expired_at,
                      occupancies.chain_id AS occupancy_chain_id,
                      occupancies.sender AS occupancy_sender,
                      occupancies.nonce AS occupancy_nonce,
                      occupancies.status AS occupancy_status
            FROM evm_authorizations AS authorizations
            LEFT JOIN evm_nonce_occupancies AS occupancies
              ON occupancies.operation_id = authorizations.operation_id
            WHERE authorizations.operation_id = ?""",
            (operation_id,),
        ).fetchone()
        if row is None or row["occupancy_status"] is None:
            raise RuntimeError("EVM authorization is missing its nonce occupancy.")

        try:
            canonical = json.loads(row["canonical_json"])
            transaction = canonical["transaction"]
            nonce = transaction["nonce"]
            if (
                not isinstance(canonical, dict)
                or not isinstance(transaction, dict)
                or type(nonce) is not int
                or nonce < 0
                or nonce > (1 << 256) - 1
                or str(transaction["chain_id"]) != row["authorization_chain_id"]
                or transaction["from_address"] != row["authorization_sender"]
            ):
                raise ValueError("authorization nonce identity is invalid")
            expected_nonce = str(nonce)
        except (TypeError, ValueError, KeyError, json.JSONDecodeError) as error:
            raise RuntimeError(
                "EVM authorization has an invalid canonical nonce identity."
            ) from error

        if (
            row["occupancy_chain_id"] != row["authorization_chain_id"]
            or row["occupancy_sender"] != row["authorization_sender"]
            or row["occupancy_nonce"] != expected_nonce
        ):
            raise RuntimeError(
                "EVM nonce occupancy identity does not match its authorization."
            )

        status = row["occupancy_status"]
        if row["claimed_at"] is not None:
            if row["revoked_at"] is not None or row["expired_at"] is not None:
                raise RuntimeError(
                    "Claimed EVM authorization has inconsistent release timestamps."
                )
            if status in ("RESERVED", "RELEASED"):
                raise RuntimeError(
                    "Claimed EVM authorization has inconsistent nonce occupancy."
                )
        elif row["revoked_at"] is not None or row["expired_at"] is not None:
            if status != "RELEASED":
                raise RuntimeError(
                    "Released EVM authorization has active nonce occupancy."
                )
        elif status != "RESERVED":
            raise RuntimeError(
                "Unclaimed EVM authorization has inconsistent nonce occupancy."
            )
        return status

    def _assert_wallet_nonce_occupancies_consistent(
        self,
        connection: sqlite3.Connection,
        chain_id: int,
        sender: str,
    ) -> None:
        """Fail closed if any authorization for this wallet has a missing or corrupt occupancy."""
        rows = connection.execute(
            """SELECT operation_id FROM evm_authorizations
            WHERE chain_id = ? AND sender = ?""",
            (str(chain_id), sender),
        ).fetchall()
        for row in rows:
            self._assert_evm_nonce_occupancy_consistent(
                connection, row["operation_id"]
            )

    def claim_evm_authorization(
        self,
        operation_id: str,
        claim_id: str,
        signer_id: str,
        now: datetime | None = None,
    ) -> dict[str, object] | None:
        """Atomically claim an EVM authorization for an authenticated Signer identity.

        This is a trusted internal storage primitive, not an authentication
        boundary. Callers must derive signer_id from the authenticated local IPC
        peer; never pass an identity supplied by an agent or request body. No
        public HTTP endpoint exposes this method.
        """
        if not isinstance(operation_id, str):
            raise ValueError("operation_id must be a UUID string.")
        try:
            parsed_operation_id = str(uuid.UUID(operation_id))
        except (ValueError, TypeError, AttributeError) as error:
            raise ValueError("operation_id must be a valid UUID.") from error
        if operation_id.lower() != parsed_operation_id:
            raise ValueError("operation_id must use the canonical UUID format.")

        if not isinstance(claim_id, str):
            raise ValueError("claim_id must be a UUID v4 string.")
        try:
            parsed_claim_id = uuid.UUID(claim_id)
        except (ValueError, TypeError, AttributeError) as error:
            raise ValueError("claim_id must be a valid UUID v4.") from error
        canonical_claim_id = str(parsed_claim_id)
        if claim_id != canonical_claim_id or parsed_claim_id.version != 4:
            raise ValueError("claim_id must use canonical lowercase UUID v4 format.")

        if (
            not isinstance(signer_id, str)
            or not signer_id
            or signer_id.strip() != signer_id
            or len(signer_id) > 200
            or any(not character.isprintable() for character in signer_id)
        ):
            raise ValueError("signer_id must contain 1-200 printable characters without surrounding whitespace.")
        if now is not None and (
            not isinstance(now, datetime)
            or now.tzinfo is None
            or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()

            # Expiry and reservation release share this transaction with Claim.
            self._expire_evm_authorizations_in_transaction(connection, timestamp)

            row = connection.execute(
                """SELECT authorizations.policy_id, authorizations.expires_at,
                          authorizations.revoked_at, authorizations.expired_at,
                          authorizations.claimed_at, authorizations.claim_id,
                          authorizations.claimed_by, authorizations.policy_version,
                          authorizations.policy_hash,
                          operations.status AS operation_status,
                          reservations.reservation_status,
                          occupancies.status AS nonce_occupancy_status,
                          policies.max_transaction, policies.daily_limit,
                          policies.allowed_recipients, policies.chain_id,
                          policies.max_gas_cost, policies.max_gas_limit, policies.max_fee_per_gas,
                          policies.policy_version AS current_policy_version,
                          policies.policy_hash AS current_policy_hash
                FROM evm_authorizations AS authorizations
                JOIN gateway_operations AS operations
                  ON operations.operation_id = authorizations.operation_id
                JOIN policies ON policies.policy_id = authorizations.policy_id
                LEFT JOIN daily_reservations AS reservations
                  ON reservations.policy_id = authorizations.policy_id
                 AND reservations.request_id = 'gateway:' || authorizations.operation_id
                LEFT JOIN evm_nonce_occupancies AS occupancies
                  ON occupancies.operation_id = authorizations.operation_id
                WHERE authorizations.operation_id = ?""",
                (parsed_operation_id,),
            ).fetchone()
            if row is None:
                connection.commit()
                return None
            if connection.execute(
                "SELECT 1 FROM evm_chain_pauses WHERE chain_id = ?",
                (row["chain_id"],),
            ).fetchone() is not None:
                connection.commit()
                return {"operation_id": parsed_operation_id, "status": "CHAIN_PAUSED"}

            self._assert_evm_nonce_occupancy_consistent(
                connection, parsed_operation_id
            )
            if row["revoked_at"] is not None:
                if row["nonce_occupancy_status"] != "RELEASED":
                    raise RuntimeError("Revoked EVM authorization has active nonce occupancy.")
                connection.commit()
                return {"operation_id": parsed_operation_id, "status": "REVOKED"}
            if row["expired_at"] is not None or row["expires_at"] <= timestamp:
                if row["nonce_occupancy_status"] != "RELEASED":
                    raise RuntimeError("Expired EVM authorization has active nonce occupancy.")
                connection.commit()
                return {"operation_id": parsed_operation_id, "status": "EXPIRED"}
            if row["claimed_at"] is None and row["nonce_occupancy_status"] != "RESERVED":
                raise RuntimeError("Unclaimed EVM authorization has inconsistent nonce occupancy.")
            if row["claimed_at"] is not None and row["nonce_occupancy_status"] in ("RESERVED", "RELEASED"):
                raise RuntimeError("Claimed EVM authorization has inconsistent nonce occupancy.")

            try:
                current_policy = Policy(
                    row["max_transaction"],
                    row["daily_limit"],
                    json.loads(row["allowed_recipients"]),
                    chain_id=row["chain_id"],
                    max_gas_cost=(int(row["max_gas_cost"]) if row["max_gas_cost"] is not None else None),
                    max_gas_limit=(int(row["max_gas_limit"]) if row["max_gas_limit"] is not None else None),
                    max_fee_per_gas=(int(row["max_fee_per_gas"]) if row["max_fee_per_gas"] is not None else None),
                )
            except (TypeError, ValueError, json.JSONDecodeError) as error:
                raise RuntimeError("Current policy cannot be validated for EVM Claim.") from error

            if any(
                cap is None
                for cap in (
                    current_policy.max_gas_cost,
                    current_policy.max_gas_limit,
                    current_policy.max_fee_per_gas,
                )
            ):
                connection.commit()
                return {"operation_id": parsed_operation_id, "status": "POLICY_STALE"}

            current_policy_hash = policy_fingerprint(current_policy)
            if (
                type(row["policy_version"]) is not int
                or type(row["current_policy_version"]) is not int
                or row["policy_version"] != row["current_policy_version"]
                or not isinstance(row["policy_hash"], str)
                or not isinstance(row["current_policy_hash"], str)
                or len(row["policy_hash"]) != 64
                or len(row["current_policy_hash"]) != 64
                or not hmac.compare_digest(row["policy_hash"], row["current_policy_hash"])
                or not hmac.compare_digest(row["current_policy_hash"], current_policy_hash)
            ):
                connection.commit()
                return {"operation_id": parsed_operation_id, "status": "POLICY_STALE"}

            if row["claimed_at"] is not None:
                if row["nonce_occupancy_status"] == "RESERVED" or row["nonce_occupancy_status"] == "RELEASED":
                    raise RuntimeError("Claimed EVM authorization has inconsistent nonce occupancy.")
                if row["claim_id"] == canonical_claim_id and row["claimed_by"] == signer_id:
                    connection.commit()
                    return {
                        "operation_id": parsed_operation_id,
                        "status": "CLAIMED",
                        "claim_id": canonical_claim_id,
                        "claimed_by": signer_id,
                        "claimed_at": row["claimed_at"],
                        "already_claimed": True,
                    }
                raise RuntimeError("EVM authorization has already been claimed by another claim identity.")

            reused_claim = connection.execute(
                "SELECT operation_id FROM evm_authorizations WHERE claim_id = ?",
                (canonical_claim_id,),
            ).fetchone()
            if reused_claim is not None:
                raise RuntimeError("claim_id has already been used by another authorization.")

            if row["operation_status"] != "APPROVED" or row["reservation_status"] != "RESERVED":
                connection.commit()
                return {"operation_id": parsed_operation_id, "status": "NOT_ACTIVE"}
            if row["nonce_occupancy_status"] != "RESERVED":
                raise RuntimeError("Active EVM authorization has inconsistent nonce occupancy.")

            updated = connection.execute(
                """UPDATE evm_authorizations
                SET claimed_at = ?, claim_id = ?, claimed_by = ?
                WHERE operation_id = ?
                  AND claimed_at IS NULL AND claim_id IS NULL AND claimed_by IS NULL
                  AND revoked_at IS NULL AND expired_at IS NULL
                  AND expires_at > ?""",
                (timestamp, canonical_claim_id, signer_id, parsed_operation_id, timestamp),
            )
            if updated.rowcount != 1:
                raise RuntimeError("EVM authorization changed while attempting Claim.")
            occupancy_updated = connection.execute(
                """UPDATE evm_nonce_occupancies SET status = 'CLAIMED', updated_at = ?
                WHERE operation_id = ? AND status = 'RESERVED'""",
                (timestamp, parsed_operation_id),
            )
            if occupancy_updated.rowcount != 1:
                raise RuntimeError("EVM nonce occupancy changed while attempting Claim.")

            operation_updated = connection.execute(
                """UPDATE gateway_operations SET updated_at = ?
                WHERE operation_id = ? AND status = 'APPROVED'""",
                (timestamp, parsed_operation_id),
            )
            if operation_updated.rowcount != 1:
                raise RuntimeError("EVM operation changed while attempting Claim.")

            self._insert_gateway_event(
                connection,
                parsed_operation_id,
                "APPROVED",
                "APPROVED",
                "EVM_AUTHORIZATION_CLAIMED",
                "signer",
                signer_id,
                "Authenticated Signer claimed the active EVM authorization.",
                timestamp,
            )
            connection.commit()
            return {
                "operation_id": parsed_operation_id,
                "status": "CLAIMED",
                "claim_id": canonical_claim_id,
                "claimed_by": signer_id,
                "claimed_at": timestamp,
                "already_claimed": False,
            }
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def revoke_evm_authorization(
        self,
        operation_id: str,
        reason: str,
        now: datetime | None = None,
    ) -> dict[str, object] | None:
        """Revoke one active EVM authorization and release its reservation atomically.

        The policy decision remains historical APPROVED; revocation changes the
        authorization's usability and appends an audit event. This method does
        not sign, execute, or cryptographically protect the local database.
        """
        if not isinstance(operation_id, str):
            raise ValueError("operation_id must be a UUID string.")
        try:
            parsed_operation_id = str(uuid.UUID(operation_id))
        except (ValueError, TypeError, AttributeError) as error:
            raise ValueError("operation_id must be a valid UUID.") from error
        if operation_id.lower() != parsed_operation_id:
            raise ValueError("operation_id must use the canonical UUID format.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
            raise ValueError("Revocation reason must contain 1-500 non-whitespace characters.")
        if now is not None and (
            not isinstance(now, datetime)
            or now.tzinfo is None
            or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            reference_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
            timestamp = reference_time.isoformat()
            row = connection.execute(
                """SELECT authorizations.policy_id,
                          authorizations.revoked_at,
                          authorizations.expired_at,
                          authorizations.claimed_at,
                          operations.status AS operation_status,
                          reservations.reservation_status,
                          occupancies.status AS nonce_occupancy_status
                FROM evm_authorizations AS authorizations
                JOIN gateway_operations AS operations
                  ON operations.operation_id = authorizations.operation_id
                LEFT JOIN daily_reservations AS reservations
                  ON reservations.policy_id = authorizations.policy_id
                 AND reservations.request_id = 'gateway:' || authorizations.operation_id
                LEFT JOIN evm_nonce_occupancies AS occupancies
                  ON occupancies.operation_id = authorizations.operation_id
                WHERE authorizations.operation_id = ?""",
                (parsed_operation_id,),
            ).fetchone()
            if row is None:
                connection.commit()
                return None

            self._assert_evm_nonce_occupancy_consistent(
                connection, parsed_operation_id
            )
            if row["claimed_at"] is not None:
                if row["nonce_occupancy_status"] == "RESERVED" or row["nonce_occupancy_status"] == "RELEASED":
                    raise RuntimeError("Claimed EVM authorization has inconsistent nonce occupancy.")
                raise RuntimeError("Claimed EVM authorization cannot be revoked.")
            if row["expired_at"] is not None:
                if row["nonce_occupancy_status"] != "RELEASED":
                    raise RuntimeError("Expired EVM authorization has active nonce occupancy.")
                raise RuntimeError("Expired EVM authorization cannot be revoked.")
            if row["revoked_at"] is not None:
                if row["nonce_occupancy_status"] != "RELEASED":
                    raise RuntimeError("Revoked EVM authorization has active nonce occupancy.")
                result = {
                    "operation_id": parsed_operation_id,
                    "revoked_at": row["revoked_at"],
                    "already_revoked": True,
                }
                connection.commit()
                return result

            if (
                row["operation_status"] != "APPROVED"
                or row["reservation_status"] != "RESERVED"
                or row["nonce_occupancy_status"] != "RESERVED"
            ):
                raise RuntimeError(
                    "EVM authorization is not in an active revocable state."
                )

            authorization_cursor = connection.execute(
                """UPDATE evm_authorizations
                SET revoked_at = ?
                WHERE operation_id = ? AND revoked_at IS NULL""",
                (timestamp, parsed_operation_id),
            )
            if authorization_cursor.rowcount != 1:
                raise RuntimeError("EVM authorization changed during revocation.")

            reservation_cursor = connection.execute(
                """UPDATE daily_reservations
                SET reservation_status = 'RELEASED'
                WHERE policy_id = ? AND request_id = ? AND allowed = 1
                  AND reservation_status = 'RESERVED'""",
                (row["policy_id"], f"gateway:{parsed_operation_id}"),
            )
            if reservation_cursor.rowcount != 1:
                raise RuntimeError(
                    "EVM authorization has no active reservation to release."
                )
            occupancy_cursor = connection.execute(
                """UPDATE evm_nonce_occupancies SET status = 'RELEASED', updated_at = ?
                WHERE operation_id = ? AND status = 'RESERVED'""",
                (timestamp, parsed_operation_id),
            )
            if occupancy_cursor.rowcount != 1:
                raise RuntimeError("EVM authorization has no releasable nonce occupancy.")

            operation_cursor = connection.execute(
                """UPDATE gateway_operations
                SET updated_at = ?
                WHERE operation_id = ? AND status = 'APPROVED'""",
                (timestamp, parsed_operation_id),
            )
            if operation_cursor.rowcount != 1:
                raise RuntimeError("EVM operation changed during authorization revocation.")

            self._insert_gateway_event(
                connection,
                parsed_operation_id,
                "APPROVED",
                "APPROVED",
                "EVM_AUTHORIZATION_REVOKED",
                "owner",
                "owner-api",
                reason.strip(),
                timestamp,
            )
            connection.commit()
            return {
                "operation_id": parsed_operation_id,
                "revoked_at": timestamp,
                "already_revoked": False,
            }
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def begin_gateway_operation(
        self,
        intent: object,
        agent_token: str,
        idempotency_key: str,
        now: datetime | None = None,
    ) -> dict[str, object] | None:
        """Authenticate, bind an idempotency key, evaluate, and reserve atomically.

        intent is duck-typed here to avoid a storage -> gateway import cycle.
        The gateway passes a validated ActionIntent instance.
        """
        policy_id = getattr(intent, "policy_id", None)
        amount = getattr(intent, "amount", None)
        recipient = getattr(intent, "recipient", None)
        chain_id = getattr(intent, "chain_id", None)
        canonical_intent = getattr(intent, "canonical_json", None)
        if (
            not isinstance(policy_id, str)
            or not isinstance(amount, Decimal)
            or not isinstance(recipient, str)
            or not isinstance(canonical_intent, str)
        ):
            raise ValueError("intent must be a validated ActionIntent.")
        if not isinstance(agent_token, str) or not agent_token or agent_token.strip() != agent_token:
            return None
        if (
            not isinstance(idempotency_key, str)
            or not idempotency_key
            or idempotency_key.strip() != idempotency_key
            or len(idempotency_key) > 200
        ):
            raise ValueError("idempotency_key must be 1-200 non-whitespace characters.")

        if now is not None and (
            not isinstance(now, datetime)
            or now.tzinfo is None
            or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            # The reservation day is the day the serialized reservation is
            # created, not the time before waiting for SQLite's write lock.
            reference_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
            utc_day = reference_time.date().isoformat()
            timestamp = reference_time.isoformat()
            policy_row = connection.execute(
                """SELECT max_transaction, daily_limit, allowed_recipients, chain_id, max_gas_cost, max_gas_limit, max_fee_per_gas,
                          agent_token_hash, policy_version, policy_hash
                FROM policies WHERE policy_id = ?""",
                (policy_id,),
            ).fetchone()
            if policy_row is None:
                connection.commit()
                return None
            stored_hash = policy_row["agent_token_hash"]
            supplied_hash = hashlib.sha256(agent_token.encode("utf-8")).hexdigest()
            if not stored_hash or not hmac.compare_digest(stored_hash, supplied_hash):
                connection.commit()
                return None
            policy = self._policy(policy_row)

            previous = connection.execute(
                """SELECT operations.*, reservations.reservation_status AS reservation_status,
                       jobs.status AS execution_status
                FROM gateway_operations AS operations
                LEFT JOIN daily_reservations AS reservations
                  ON reservations.policy_id = operations.policy_id
                 AND reservations.request_id = 'gateway:' || operations.operation_id
                LEFT JOIN gateway_execution_jobs AS jobs
                  ON jobs.operation_id = operations.operation_id
                WHERE operations.idempotency_key = ?""",
                (idempotency_key,),
            ).fetchone()
            if previous is not None:
                if (
                    previous["policy_id"] != policy_id
                    or previous["canonical_intent"] != canonical_intent
                ):
                    raise IdempotencyConflict(
                        "idempotency_key has already been used with a different policy or action intent."
                    )
                operation = self._gateway_operation(previous)
                connection.commit()
                return operation

            if policy.chain_id is not None and policy.chain_id.startswith("eip155:"):
                raise ValueError("EVM policies must use begin_evm_gateway_operation.")
            if policy.chain_id != chain_id:
                raise ValueError("ActionIntent chain_id does not match the stored policy.")
            normalized_recipient = normalize_recipient(recipient, policy.chain_id)
            if normalized_recipient != recipient:
                raise ValueError("ActionIntent recipient is not normalized for the stored policy.")

            # Use a random operation-scoped reservation ID rather than the
            # caller's key so legacy API request_id values cannot collide.
            operation_id = str(uuid.uuid4())
            reservation_id = f"gateway:{operation_id}"

            usage = connection.execute(
                """SELECT amount FROM daily_reservations
                WHERE policy_id = ? AND utc_day = ? AND allowed = 1
                  AND reservation_status IN ('RESERVED', 'SETTLED')""",
                (policy_id, utc_day),
            ).fetchall()
            with localcontext() as context:
                context.prec = EXACT_ARITHMETIC_PRECISION
                daily_reserved = sum(
                    (Decimal(row["amount"]) for row in usage), Decimal("0")
                )
            request = TransactionRequest(amount, normalized_recipient, daily_reserved)
            decision = check_transaction(request, policy)
            connection.execute(
                """INSERT INTO daily_reservations
                (policy_id, request_id, utc_day, amount, recipient, allowed, reason_code, reason, reservation_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    policy_id,
                    reservation_id,
                    utc_day,
                    str(amount),
                    normalized_recipient,
                    int(decision.allowed),
                    decision.reason_code.value,
                    decision.reason,
                    "RESERVED" if decision.allowed else "NOT_RESERVED",
                ),
            )
            status = "APPROVED" if decision.allowed else "DENIED"
            connection.execute(
                """INSERT INTO gateway_operations (
                    operation_id, policy_id, idempotency_key, canonical_intent,
                    status, allowed, reason_code, reason, result, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)""",
                (
                    operation_id,
                    policy_id,
                    idempotency_key,
                    canonical_intent,
                    status,
                    int(decision.allowed),
                    decision.reason_code.value,
                    decision.reason,
                    timestamp,
                    timestamp,
                ),
            )
            if decision.allowed:
                connection.execute(
                    """INSERT INTO gateway_execution_jobs (
                        operation_id, status, fencing_token, worker_id,
                        lease_expires_at, created_at, updated_at
                    ) VALUES (?, 'QUEUED', 0, NULL, NULL, ?, ?)""",
                    (operation_id, timestamp, timestamp),
                )
            row = connection.execute(
                """SELECT operations.*, reservations.reservation_status AS reservation_status,
                       jobs.status AS execution_status,
                       authorizations.operation_id AS evm_authorization_id,
                       authorizations.revoked_at AS evm_authorization_revoked_at,
                          authorizations.expired_at AS evm_authorization_expired_at,
                          authorizations.claimed_at AS evm_authorization_claimed_at
                FROM gateway_operations AS operations
                LEFT JOIN daily_reservations AS reservations
                  ON reservations.policy_id = operations.policy_id
                 AND reservations.request_id = 'gateway:' || operations.operation_id
                LEFT JOIN gateway_execution_jobs AS jobs
                  ON jobs.operation_id = operations.operation_id
                LEFT JOIN evm_authorizations AS authorizations
                  ON authorizations.operation_id = operations.operation_id
                WHERE operations.operation_id = ?""",
                (operation_id,),
            ).fetchone()
            self._insert_gateway_event(
                connection, operation_id, None, status, "OPERATION_CREATED",
                "system", "gateway",
                "Policy approved the action." if decision.allowed else "Policy denied the action.",
                timestamp,
            )
            connection.commit()
            return self._gateway_operation(row)
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()



    @staticmethod
    def _transaction_from_evm_authorization_snapshot(
        authorization: sqlite3.Row,
    ) -> EVMTransaction:
        """Rebuild the only transaction eligible for settlement from persisted bytes."""
        try:
            raw = authorization["canonical_json"]
            if not isinstance(raw, str):
                raise ValueError("canonical snapshot must be text")
            canonical = json.loads(raw)
            if (
                not isinstance(canonical, dict)
                or set(canonical) != {
                    "decision", "operation_id", "policy_id", "transaction",
                    "tx_digest", "version",
                }
                or canonical["version"] != 1
                or canonical["operation_id"] != authorization["operation_id"]
                or canonical["policy_id"] != authorization["policy_id"]
                or type(canonical["version"]) is not int
                or not isinstance(canonical["decision"], dict)
                or set(canonical["decision"]) != {"allowed", "reason_code", "reason"}
                or canonical["decision"].get("allowed") is not True
                or canonical["decision"].get("reason_code") != "allowed"
                or not isinstance(canonical["decision"].get("reason"), str)
                or not isinstance(canonical["transaction"], dict)
            ):
                raise ValueError("canonical authorization envelope is invalid")
            if json.dumps(
                canonical, ensure_ascii=True, separators=(",", ":"), sort_keys=True
            ) != raw:
                raise ValueError("canonical authorization JSON is not canonical")
            snapshot = canonical["transaction"]
            if set(snapshot) != {
                "access_list", "chain_id", "data", "from_address", "gas_limit",
                "max_fee_per_gas", "max_priority_fee_per_gas", "nonce", "to", "value",
            } or snapshot["access_list"] != []:
                raise ValueError("canonical transaction shape is unsupported")
            transaction = EVMTransaction(
                from_address=snapshot["from_address"],
                to=snapshot["to"],
                nonce=snapshot["nonce"],
                max_priority_fee_per_gas=snapshot["max_priority_fee_per_gas"],
                max_fee_per_gas=snapshot["max_fee_per_gas"],
                gas_limit=snapshot["gas_limit"],
                value=snapshot["value"],
                chain_id=snapshot["chain_id"],
                data=snapshot["data"],
                access_list=(),
            )
            if (
                authorization["version"] != 1
                or authorization["chain_id"] != str(transaction.chain_id)
                or authorization["sender"] != transaction.from_address
                or authorization["recipient"] != transaction.to
                or authorization["tx_digest"] != transaction.tx_digest
                or canonical["tx_digest"] != transaction.tx_digest
                or authorization["value_wei"] != str(transaction.value)
                or authorization["maximum_gas_cost_wei"] != str(transaction.maximum_gas_cost)
                or authorization["maximum_debit_wei"] != str(transaction.maximum_debit)
            ):
                raise ValueError("authorization columns do not match canonical transaction")
            return transaction
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
            raise RuntimeError(
                "Persisted EVM authorization snapshot is invalid; settlement refused."
            ) from error

    def _pause_evm_chain_for_verification_failure(
        self,
        operation_id: str,
        tx_hash: str,
        error: RPCProviderError,
        timestamp: str,
    ) -> None:
        """Durably pause Sepolia on a canonical block/finality disagreement."""
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            paused = connection.execute(
                "SELECT incident_id FROM evm_chain_pauses WHERE chain_id = '11155111'"
            ).fetchone()
            if paused is None:
                incident_id = str(uuid.uuid4())
                evidence = json.dumps(
                    {
                        "error_code": error.code.value,
                        "operation_id": operation_id,
                        "provider_id": error.provider_id,
                        "transaction_hash": tx_hash.lower(),
                    },
                    ensure_ascii=True,
                    separators=(",", ":"),
                    sort_keys=True,
                )
                connection.execute(
                    """INSERT INTO evm_chain_incidents (
                        incident_id, chain_id, settlement_id, incident_type,
                        evidence_json, detected_at, created_at
                    ) VALUES (?, '11155111', NULL, 'CANONICAL_BLOCK_MISMATCH', ?, ?, ?)""",
                    (incident_id, evidence, timestamp, timestamp),
                )
                connection.execute(
                    """INSERT INTO evm_chain_pauses
                    (chain_id, incident_id, pause_reason, paused_at)
                    VALUES ('11155111', ?, ?, ?)""",
                    (incident_id, error.code.value, timestamp),
                )
                operation = connection.execute(
                    "SELECT status FROM gateway_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if operation is not None:
                    self._insert_gateway_event(
                        connection, operation_id, operation["status"], operation["status"],
                        "EVM_CHAIN_PAUSED", "system", "evm-settlement-verifier",
                        "Sepolia settlement paused after a canonical block disagreement.",
                        timestamp,
                    )
            connection.commit()
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def settle_evm_authorization(
        self,
        operation_id: str,
        tx_hash: str,
        verifier: ChainStateVerifier,
        now: datetime | None = None,
    ) -> dict[str, object] | None:
        """Atomically replace one claimed EVM max-debit hold with finalized actual spend.

        Network reads happen outside the SQLite write transaction. The immutable
        authorization snapshot is loaded before verification and compared again
        under BEGIN IMMEDIATE before any local state transition.
        """
        if not isinstance(operation_id, str):
            raise ValueError("operation_id must be a UUID string.")
        try:
            parsed_operation_id = str(uuid.UUID(operation_id))
        except (ValueError, TypeError, AttributeError) as error:
            raise ValueError("operation_id must be a valid UUID.") from error
        if operation_id != parsed_operation_id:
            raise ValueError("operation_id must use canonical lowercase UUID format.")
        if not isinstance(verifier, ChainStateVerifier):
            raise ValueError("verifier must be a configured ChainStateVerifier.")
        if now is not None and (
            not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")

        # Snapshot read only; never hold a SQLite write lock during RPC calls.
        connection = self._connect()
        try:
            authorization = connection.execute(
                """SELECT authorizations.*,
                          operations.status AS operation_status,
                          reservations.reservation_status,
                          occupancies.status AS nonce_occupancy_status,
                          settlements.settlement_id AS existing_settlement_id
                FROM evm_authorizations AS authorizations
                JOIN gateway_operations AS operations
                  ON operations.operation_id = authorizations.operation_id
                LEFT JOIN daily_reservations AS reservations
                  ON reservations.policy_id = authorizations.policy_id
                 AND reservations.request_id = 'gateway:' || authorizations.operation_id
                LEFT JOIN evm_nonce_occupancies AS occupancies
                  ON occupancies.operation_id = authorizations.operation_id
                LEFT JOIN evm_settlements AS settlements
                  ON settlements.operation_id = authorizations.operation_id
                WHERE authorizations.operation_id = ?""",
                (parsed_operation_id,),
            ).fetchone()
            if authorization is None:
                return None
            already_settled = authorization["existing_settlement_id"] is not None
            expected_reservation_state = "SETTLED" if already_settled else "RESERVED"
            expected_occupancy_states = {"CONSUMED"} if already_settled else {
                "CLAIMED", "SIGNED", "BROADCAST", "UNKNOWN"
            }
            if (
                authorization["claimed_at"] is None
                or authorization["revoked_at"] is not None
                or authorization["expired_at"] is not None
                or authorization["operation_status"] != "APPROVED"
                or authorization["reservation_status"] != expected_reservation_state
                or authorization["nonce_occupancy_status"] not in expected_occupancy_states
            ):
                raise RuntimeError("EVM authorization is not in a claimed, settleable state.")
            canonical_snapshot = authorization["canonical_json"]
            transaction = self._transaction_from_evm_authorization_snapshot(authorization)
        finally:
            connection.close()

        try:
            evidence = verifier.verify_settlement_evidence(tx_hash, transaction)
        except RPCProviderError as error:
            if error.code is RPCErrorCode.BLOCK_HASH_MISMATCH:
                timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
                self._pause_evm_chain_for_verification_failure(
                    parsed_operation_id, tx_hash, error, timestamp
                )
            raise

        receipt = evidence.receipt
        gas_used = receipt.gas_used
        effective_gas_price = receipt.effective_gas_price
        if gas_used <= 0 or gas_used > transaction.gas_limit:
            raise ValueError("Verified gas_used is outside the authorized gas limit.")
        if effective_gas_price > transaction.max_fee_per_gas:
            raise ValueError("Verified effective gas price exceeds the authorized fee cap.")
        actual_fee_wei = gas_used * effective_gas_price
        if actual_fee_wei > transaction.maximum_gas_cost:
            raise ValueError("Verified gas fee exceeds the authorized maximum gas cost.")
        # A reverted EVM transaction transfers no value, but still pays gas.
        actual_value_wei = transaction.value if receipt.status == 1 else 0
        actual_debit_wei = actual_value_wei + actual_fee_wei
        if actual_debit_wei > transaction.maximum_debit:
            raise ValueError("Verified actual debit exceeds the reserved maximum debit.")

        accepted_at = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
        evidence_json = json.dumps(
            {
                "chain_id": evidence.chain_state.chain_id,
                "checkpoint_hash": evidence.chain_state.checkpoint_hash,
                "checkpoint_number": evidence.chain_state.checkpoint_number,
                "finalized_heights": list(evidence.chain_state.finalized_heights),
                "inclusion_block": {
                    "hash": evidence.inclusion_block.block_hash,
                    "number": evidence.inclusion_block.number,
                    "timestamp": evidence.inclusion_block.timestamp,
                },
                "provider_ids": list(evidence.chain_state.provider_ids),
                "receipt": {
                    "block_hash": receipt.block_hash,
                    "block_number": receipt.block_number,
                    "effective_gas_price": effective_gas_price,
                    "gas_used": gas_used,
                    "status": receipt.status,
                    "transaction_hash": receipt.transaction_hash,
                },
                "transaction": {
                    "access_list": [],
                    "chain_id": transaction.chain_id,
                    "data": transaction.data,
                    "from_address": transaction.from_address,
                    "gas_limit": transaction.gas_limit,
                    "max_fee_per_gas": transaction.max_fee_per_gas,
                    "max_priority_fee_per_gas": transaction.max_priority_fee_per_gas,
                    "nonce": transaction.nonce,
                    "to": transaction.to,
                    "value": transaction.value,
                },
                "verifier_version": evidence.chain_state.verifier_version,
            },
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT authorizations.*, operations.status AS operation_status,
                          reservations.utc_day AS reservation_utc_day,
                          reservations.amount AS reservation_amount,
                          reservations.recipient AS reservation_recipient,
                          reservations.reservation_status,
                          occupancies.chain_id AS occupancy_chain_id,
                          occupancies.sender AS occupancy_sender,
                          occupancies.nonce AS occupancy_nonce,
                          occupancies.status AS nonce_occupancy_status,
                          policies.max_transaction, policies.daily_limit,
                          policies.allowed_recipients, policies.chain_id AS policy_chain_id,
                          policies.max_gas_cost, policies.max_gas_limit,
                          policies.max_fee_per_gas,
                          policies.policy_version AS current_policy_version,
                          policies.policy_hash AS current_policy_hash
                FROM evm_authorizations AS authorizations
                JOIN gateway_operations AS operations
                  ON operations.operation_id = authorizations.operation_id
                JOIN policies ON policies.policy_id = authorizations.policy_id
                LEFT JOIN daily_reservations AS reservations
                  ON reservations.policy_id = authorizations.policy_id
                 AND reservations.request_id = 'gateway:' || authorizations.operation_id
                LEFT JOIN evm_nonce_occupancies AS occupancies
                  ON occupancies.operation_id = authorizations.operation_id
                WHERE authorizations.operation_id = ?""",
                (parsed_operation_id,),
            ).fetchone()
            if row is None:
                connection.commit()
                return None
            if row["canonical_json"] != canonical_snapshot:
                raise RuntimeError("EVM authorization snapshot changed during evidence verification.")

            existing = connection.execute(
                "SELECT * FROM evm_settlements WHERE operation_id = ?",
                (parsed_operation_id,),
            ).fetchone()
            if existing is not None:
                same = (
                    existing["tx_hash"] == evidence.transaction.transaction_hash
                    and existing["tx_digest"] == transaction.tx_digest
                    and existing["receipt_block_number"] == str(receipt.block_number)
                    and existing["receipt_block_hash"] == receipt.block_hash
                    and existing["receipt_status"] == receipt.status
                    and existing["gas_used"] == str(gas_used)
                    and existing["effective_gas_price_wei"] == str(effective_gas_price)
                    and existing["inclusion_utc_day"] == evidence.inclusion_utc_day
                    and existing["value_wei"] == str(actual_value_wei)
                    and existing["gas_fee_wei"] == str(actual_fee_wei)
                    and existing["actual_debit_wei"] == str(actual_debit_wei)
                )
                if not same:
                    raise RuntimeError("Conflicting evidence exists for an already settled EVM authorization.")
                if (
                    row["reservation_status"] != "SETTLED"
                    or row["nonce_occupancy_status"] != "CONSUMED"
                    or row["operation_status"] != "APPROVED"
                ):
                    raise RuntimeError("Accepted settlement lifecycle state is inconsistent.")
                connection.commit()
                return {
                    "operation_id": parsed_operation_id,
                    "settlement_id": existing["settlement_id"],
                    "tx_hash": existing["tx_hash"],
                    "actual_debit_wei": existing["actual_debit_wei"],
                    "already_settled": True,
                }

            if connection.execute(
                "SELECT 1 FROM evm_chain_pauses WHERE chain_id = '11155111'"
            ).fetchone() is not None:
                raise RuntimeError("Sepolia settlement is paused; manual reconciliation is required.")

            self._assert_evm_nonce_occupancy_consistent(connection, parsed_operation_id)
            if (
                row["claimed_at"] is None
                or row["revoked_at"] is not None
                or row["expired_at"] is not None
                or row["operation_status"] != "APPROVED"
                or row["reservation_status"] != "RESERVED"
                or row["reservation_amount"] != str(transaction.maximum_debit)
                or row["reservation_recipient"] != transaction.to
                or row["nonce_occupancy_status"] not in {
                    "CLAIMED", "SIGNED", "BROADCAST", "UNKNOWN"
                }
                or row["occupancy_chain_id"] != str(transaction.chain_id)
                or row["occupancy_sender"] != transaction.from_address
                or row["occupancy_nonce"] != str(transaction.nonce)
            ):
                raise RuntimeError("EVM authorization, reservation, or nonce occupancy is not settleable.")

            try:
                current_policy = Policy(
                    row["max_transaction"],
                    row["daily_limit"],
                    json.loads(row["allowed_recipients"]),
                    chain_id=row["policy_chain_id"],
                    max_gas_cost=(int(row["max_gas_cost"]) if row["max_gas_cost"] is not None else None),
                    max_gas_limit=(int(row["max_gas_limit"]) if row["max_gas_limit"] is not None else None),
                    max_fee_per_gas=(int(row["max_fee_per_gas"]) if row["max_fee_per_gas"] is not None else None),
                )
            except (TypeError, ValueError, json.JSONDecodeError) as error:
                raise RuntimeError("Current policy cannot be validated for EVM settlement.") from error
            current_fingerprint = policy_fingerprint(current_policy)
            if (
                current_policy.chain_id != transaction.chain_ref
                or row["policy_version"] != row["current_policy_version"]
                or not isinstance(row["policy_hash"], str)
                or not isinstance(row["current_policy_hash"], str)
                or not hmac.compare_digest(row["policy_hash"], row["current_policy_hash"])
                or not hmac.compare_digest(row["current_policy_hash"], current_fingerprint)
            ):
                raise RuntimeError("EVM policy changed after authorization; settlement refused.")

            if (
                row["chain_id"] != str(transaction.chain_id)
                or row["sender"] != transaction.from_address
                or row["recipient"] != transaction.to
                or row["tx_digest"] != transaction.tx_digest
                or row["value_wei"] != str(transaction.value)
                or row["maximum_gas_cost_wei"] != str(transaction.maximum_gas_cost)
                or row["maximum_debit_wei"] != str(transaction.maximum_debit)
                or evidence.transaction.transaction_hash != receipt.transaction_hash
                or evidence.transaction.sender != transaction.from_address
                or evidence.transaction.recipient != transaction.to
                or evidence.transaction.nonce != transaction.nonce
                or evidence.transaction.value != transaction.value
                or evidence.transaction.transaction_type != 2
                or evidence.transaction.gas_limit != transaction.gas_limit
                or evidence.transaction.max_fee_per_gas != transaction.max_fee_per_gas
                or evidence.transaction.max_priority_fee_per_gas != transaction.max_priority_fee_per_gas
                or evidence.transaction.data != "0x"
                or evidence.transaction.access_list != ()
                or evidence.chain_state.chain_id != 11155111
                or receipt.block_number != evidence.inclusion_block.number
                or receipt.block_hash != evidence.inclusion_block.block_hash
                or receipt.block_number > evidence.chain_state.checkpoint_number
            ):
                raise RuntimeError("Verified settlement evidence does not match the persisted EVM authorization.")

            settlement_id = str(uuid.uuid4())
            connection.execute(
                """INSERT INTO evm_settlements (
                    settlement_id, operation_id, chain_id, sender, nonce, tx_hash,
                    tx_digest, reservation_utc_day, inclusion_utc_day,
                    maximum_debit_wei, value_wei, gas_fee_wei, actual_debit_wei,
                    receipt_status, gas_used, effective_gas_price_wei,
                    receipt_block_number, receipt_block_hash,
                    accepted_checkpoint_number, accepted_checkpoint_hash,
                    primary_provider_id, secondary_provider_id, verifier_version,
                    spec_version, evidence_json, accepted_at, created_at
                ) VALUES (?, ?, '11155111', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)""",
                (
                    settlement_id, parsed_operation_id, transaction.from_address,
                    str(transaction.nonce), evidence.transaction.transaction_hash,
                    transaction.tx_digest, row["reservation_utc_day"],
                    evidence.inclusion_utc_day, str(transaction.maximum_debit),
                    str(actual_value_wei), str(actual_fee_wei), str(actual_debit_wei),
                    receipt.status, str(gas_used), str(effective_gas_price),
                    str(receipt.block_number), receipt.block_hash,
                    str(evidence.chain_state.checkpoint_number),
                    evidence.chain_state.checkpoint_hash,
                    evidence.chain_state.provider_ids[0],
                    evidence.chain_state.provider_ids[1],
                    evidence.chain_state.verifier_version, evidence_json,
                    accepted_at, accepted_at,
                ),
            )
            # Every newly accepted settlement must immediately receive the
            # immutable revision-zero baseline used by reconciliation.
            ensure_initial_settlement_revision(connection, settlement_id)
            reservation_update = connection.execute(
                """UPDATE daily_reservations SET reservation_status = 'SETTLED'
                WHERE policy_id = ? AND request_id = ? AND reservation_status = 'RESERVED'""",
                (row["policy_id"], f"gateway:{parsed_operation_id}"),
            )
            if reservation_update.rowcount != 1:
                raise RuntimeError("EVM maximum-debit reservation changed during settlement.")
            nonce_update = connection.execute(
                """UPDATE evm_nonce_occupancies SET status = 'CONSUMED', updated_at = ?
                WHERE operation_id = ? AND status IN ('CLAIMED', 'SIGNED', 'BROADCAST', 'UNKNOWN')""",
                (accepted_at, parsed_operation_id),
            )
            if nonce_update.rowcount != 1:
                raise RuntimeError("EVM nonce occupancy changed during settlement.")
            operation_update = connection.execute(
                """UPDATE gateway_operations SET updated_at = ?
                WHERE operation_id = ? AND status = 'APPROVED'""",
                (accepted_at, parsed_operation_id),
            )
            if operation_update.rowcount != 1:
                raise RuntimeError("EVM operation changed during settlement.")
            self._insert_gateway_event(
                connection, parsed_operation_id, "APPROVED", "APPROVED",
                "EVM_SETTLEMENT_ACCEPTED", "system", "evm-settlement-verifier",
                f"Accepted finalized Sepolia settlement {settlement_id}.",
                accepted_at,
            )
            connection.commit()
            return {
                "operation_id": parsed_operation_id,
                "settlement_id": settlement_id,
                "tx_hash": evidence.transaction.transaction_hash,
                "actual_debit_wei": str(actual_debit_wei),
                "already_settled": False,
            }
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def resolve_evm_same_tx_reinclusion(
        self,
        settlement_id: str,
        incident_id: str,
        verifier: ChainStateVerifier,
        operator_principal: str,
        idempotency_key: str,
        now: datetime | None = None,
    ) -> dict[str, object]:
        """Atomically append a verified same-transaction re-inclusion revision.

        The verifier reconstructs and rechecks the accepted transaction from
        persisted evidence before the write transaction. A snapshot digest then
        prevents local state changes between RPC verification and accounting.
        This operation preserves the settled reservation and consumed nonce;
        it never unpauses the chain.
        """
        from agentguard.chains.reorg import ReorgEvidenceResult, ReorgOutcome
        from agentguard.chains.rpc import (
            RPCBlock,
            RPCReceipt,
            RPCTransaction,
            VerifiedChainState,
            VerifiedSettlementEvidence,
        )

        def canonical_uuid(value: object, field: str) -> str:
            if not isinstance(value, str):
                raise ValueError(f"{field} must be a canonical UUID.")
            try:
                parsed = str(uuid.UUID(value))
            except (ValueError, TypeError, AttributeError) as error:
                raise ValueError(f"{field} must be a canonical UUID.") from error
            if parsed != value:
                raise ValueError(f"{field} must be a canonical lowercase UUID.")
            return parsed

        parsed_settlement_id = canonical_uuid(settlement_id, "settlement_id")
        parsed_incident_id = canonical_uuid(incident_id, "incident_id")
        if not isinstance(verifier, ChainStateVerifier):
            raise ValueError("verifier must be a configured ChainStateVerifier.")
        if (
            not isinstance(operator_principal, str)
            or not operator_principal
            or operator_principal.strip() != operator_principal
            or len(operator_principal) > 200
            or any(not character.isprintable() for character in operator_principal)
        ):
            raise ValueError("operator_principal must contain 1-200 printable characters.")
        if (
            not isinstance(idempotency_key, str)
            or not idempotency_key
            or idempotency_key.strip() != idempotency_key
            or len(idempotency_key) > 160
            or any(not character.isprintable() for character in idempotency_key)
        ):
            raise ValueError("idempotency_key must contain 1-160 printable characters.")
        if now is not None and (
            not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")

        revision_idempotency_key = f"reorg:{parsed_settlement_id}:{idempotency_key}"
        reversal_idempotency_key = revision_idempotency_key + ":reversal"
        debit_idempotency_key = revision_idempotency_key + ":debit"

        def evidence_payload(evidence) -> dict[str, object]:
            transaction = evidence.transaction
            receipt = evidence.receipt
            state = evidence.chain_state
            block = evidence.inclusion_block
            return {
                "chain_state": {
                    "chain_id": state.chain_id,
                    "checkpoint_number": state.checkpoint_number,
                    "checkpoint_hash": state.checkpoint_hash,
                    "provider_ids": list(state.provider_ids),
                    "finalized_heights": list(state.finalized_heights),
                    "verifier_version": state.verifier_version,
                },
                "transaction": {
                    "transaction_hash": transaction.transaction_hash,
                    "block_number": transaction.block_number,
                    "block_hash": transaction.block_hash,
                    "sender": transaction.sender,
                    "recipient": transaction.recipient,
                    "nonce": transaction.nonce,
                    "value": transaction.value,
                    "transaction_type": transaction.transaction_type,
                    "gas_limit": transaction.gas_limit,
                    "max_fee_per_gas": transaction.max_fee_per_gas,
                    "max_priority_fee_per_gas": transaction.max_priority_fee_per_gas,
                    "data": transaction.data,
                    "access_list": list(transaction.access_list),
                    "chain_id": transaction.chain_id,
                },
                "receipt": {
                    "transaction_hash": receipt.transaction_hash,
                    "block_number": receipt.block_number,
                    "block_hash": receipt.block_hash,
                    "status": receipt.status,
                    "gas_used": receipt.gas_used,
                    "effective_gas_price": receipt.effective_gas_price,
                },
                "inclusion_block": {
                    "number": block.number,
                    "block_hash": block.block_hash,
                    "timestamp": block.timestamp,
                },
            }

        def reconstruct_accepted_evidence(
            revision: dict[str, object],
            authorization_row: sqlite3.Row,
            settlement_row: dict[str, object],
        ):
            transaction = self._transaction_from_evm_authorization_snapshot(
                authorization_row
            )
            try:
                persisted_evidence = json.loads(revision["evidence_json"])
                if not isinstance(persisted_evidence, dict):
                    raise ValueError("persisted evidence must be an object")
                block_data = persisted_evidence["inclusion_block"]
                receipt_data = persisted_evidence["receipt"]
                transaction_data = persisted_evidence["transaction"]
                expected_transaction_data = {
                    "access_list": [],
                    "chain_id": transaction.chain_id,
                    "data": transaction.data,
                    "from_address": transaction.from_address,
                    "gas_limit": transaction.gas_limit,
                    "max_fee_per_gas": transaction.max_fee_per_gas,
                    "max_priority_fee_per_gas": transaction.max_priority_fee_per_gas,
                    "nonce": transaction.nonce,
                    "to": transaction.to,
                    "value": transaction.value,
                }
                state_provider_ids = tuple(persisted_evidence["provider_ids"])
                finalized_heights = tuple(persisted_evidence["finalized_heights"])
                observed_at = datetime.fromisoformat(revision["accepted_at"])
                if (
                    revision["settlement_id"] != settlement_row["settlement_id"]
                    or revision["chain_id"] != settlement_row["chain_id"]
                    or revision["sender"] != settlement_row["sender"]
                    or revision["nonce"] != settlement_row["nonce"]
                    or revision["tx_hash"] != settlement_row["tx_hash"]
                    or revision["tx_digest"] != settlement_row["tx_digest"]
                    or revision["reservation_utc_day"] != settlement_row["reservation_utc_day"]
                    or revision["maximum_debit_wei"] != settlement_row["maximum_debit_wei"]
                    or persisted_evidence["chain_id"] != 11155111
                    or persisted_evidence["checkpoint_number"] != int(revision["accepted_checkpoint_number"])
                    or persisted_evidence["checkpoint_hash"] != revision["accepted_checkpoint_hash"]
                    or persisted_evidence["verifier_version"] != revision["verifier_version"]
                    or transaction_data != expected_transaction_data
                    or state_provider_ids != (
                        revision["primary_provider_id"], revision["secondary_provider_id"]
                    )
                    or block_data["number"] != int(revision["receipt_block_number"])
                    or block_data["hash"] != revision["receipt_block_hash"]
                    or receipt_data["transaction_hash"] != revision["tx_hash"]
                    or receipt_data["block_number"] != int(revision["receipt_block_number"])
                    or receipt_data["block_hash"] != revision["receipt_block_hash"]
                    or receipt_data["status"] != revision["receipt_status"]
                    or str(receipt_data["gas_used"]) != revision["gas_used"]
                    or str(receipt_data["effective_gas_price"]) != revision["effective_gas_price_wei"]
                    or revision["value_wei"] != str(
                        transaction.value if receipt_data["status"] == 1 else 0
                    )
                    or revision["gas_fee_wei"] != str(
                        receipt_data["gas_used"] * receipt_data["effective_gas_price"]
                    )
                    or revision["actual_debit_wei"] != str(
                        (transaction.value if receipt_data["status"] == 1 else 0)
                        + receipt_data["gas_used"] * receipt_data["effective_gas_price"]
                    )
                    or not isinstance(observed_at, datetime)
                    or observed_at.tzinfo is None
                    or observed_at.utcoffset() is None
                ):
                    raise ValueError("Persisted evidence fields do not match the settlement revision.")
                receipt = RPCReceipt(
                    transaction_hash=receipt_data["transaction_hash"],
                    block_number=receipt_data["block_number"],
                    block_hash=receipt_data["block_hash"],
                    status=receipt_data["status"],
                    gas_used=receipt_data["gas_used"],
                    effective_gas_price=receipt_data["effective_gas_price"],
                )
                block = RPCBlock(
                    number=block_data["number"],
                    block_hash=block_data["hash"],
                    timestamp=block_data["timestamp"],
                )
                if datetime.fromtimestamp(
                    block.timestamp, timezone.utc
                ).date().isoformat() != revision["inclusion_utc_day"]:
                    raise ValueError("Persisted inclusion timestamp does not match its UTC accounting day.")
                state = VerifiedChainState(
                    chain_id=persisted_evidence["chain_id"],
                    checkpoint_number=persisted_evidence["checkpoint_number"],
                    checkpoint_hash=persisted_evidence["checkpoint_hash"],
                    provider_ids=state_provider_ids,
                    finalized_heights=finalized_heights,
                    observed_at=observed_at,
                    verifier_version=persisted_evidence["verifier_version"],
                )
                accepted_transaction = RPCTransaction(
                    transaction_hash=revision["tx_hash"],
                    block_number=block.number,
                    block_hash=block.block_hash,
                    sender=transaction.from_address,
                    recipient=transaction.to,
                    nonce=transaction.nonce,
                    value=transaction.value,
                    transaction_type=2,
                    gas_limit=transaction.gas_limit,
                    max_fee_per_gas=transaction.max_fee_per_gas,
                    max_priority_fee_per_gas=transaction.max_priority_fee_per_gas,
                    data=transaction.data,
                    access_list=(),
                    chain_id=transaction.chain_id,
                )
                accepted = VerifiedSettlementEvidence(
                    chain_state=state,
                    transaction=accepted_transaction,
                    receipt=receipt,
                    inclusion_block=block,
                )
                return transaction, accepted
            except (KeyError, TypeError, ValueError, OverflowError) as error:
                raise RuntimeError(
                    "Persisted EVM revision evidence cannot be reconstructed safely."
                ) from error

        # Read a consistent persisted snapshot, then perform network reads
        # without holding SQLite locks.
        prior_resolution = None
        connection = self._connect()
        try:
            connection.execute("BEGIN")
            _, initial_snapshot_digest = self._evm_finality_snapshot_digest(connection)
            prior_row = connection.execute(
                """SELECT * FROM evm_settlement_revisions
                WHERE idempotency_key = ?""",
                (revision_idempotency_key,),
            ).fetchone()
            settlement_rows = connection.execute(
                """SELECT * FROM evm_settlements
                WHERE settlement_id = ? AND chain_id = '11155111'""",
                (parsed_settlement_id,),
            ).fetchall()
            if len(settlement_rows) != 1:
                raise RuntimeError("Accepted Sepolia settlement is missing or ambiguous.")
            settlement = dict(settlement_rows[0])
            operation_id = settlement["operation_id"]
            authorization_rows = connection.execute(
                "SELECT * FROM evm_authorizations WHERE operation_id = ?",
                (operation_id,),
            ).fetchall()
            revision_rows = connection.execute(
                """SELECT * FROM evm_settlement_revisions
                WHERE settlement_id = ? ORDER BY revision_number""",
                (parsed_settlement_id,),
            ).fetchall()
            if len(authorization_rows) != 1 or not revision_rows:
                raise RuntimeError("Settlement authorization or revision history is missing or ambiguous.")
            authorization = dict(authorization_rows[0])
            latest = dict(revision_rows[-1])
            if latest["revision_number"] != len(revision_rows) - 1:
                raise RuntimeError("Settlement revision sequence is not contiguous.")

            if prior_row is not None:
                prior_resolution = dict(prior_row)
                if (
                    prior_resolution["settlement_id"] != parsed_settlement_id
                    or prior_resolution["resolution_type"] != "SAME_TX_REINCLUDED"
                    or prior_resolution["incident_id"] != parsed_incident_id
                    or prior_resolution["operator_principal"] != operator_principal
                ):
                    raise IdempotencyConflict(
                        "Reorganization idempotency key was already used for different context."
                    )
                accepted_revision = next(
                    (
                        dict(row) for row in revision_rows
                        if row["revision_id"] == prior_resolution["previous_revision_id"]
                    ),
                    None,
                )
                if accepted_revision is None:
                    raise RuntimeError("Prior reorganization resolution has no accepted predecessor revision.")
            else:
                accepted_revision = latest

            transaction, accepted = reconstruct_accepted_evidence(
                accepted_revision, authorization_rows[0], settlement
            )
            connection.commit()
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

        # The verifier obtains fresh dual-provider evidence for the same
        # transaction hash. No caller-supplied evidence object is trusted.
        observed = verifier.verify_reorg_candidate_evidence(accepted)
        result = ReorgEvidenceResult.classify(accepted, observed)
        if result.outcome is not ReorgOutcome.SAME_TX_REINCLUDED:
            raise RuntimeError(
                "Fresh dual-provider evidence does not prove same-transaction re-inclusion."
            )

        evidence_material = {
            "outcome": result.outcome.value,
            "accepted": evidence_payload(accepted),
            "observed": evidence_payload(observed),
        }
        evidence_digest = hashlib.sha256(
            json.dumps(
                evidence_material, ensure_ascii=True,
                separators=(",", ":"), sort_keys=True,
            ).encode("utf-8")
        ).hexdigest()
        observed_day = observed.inclusion_utc_day
        observed_receipt = observed.receipt
        observed_tx = observed.transaction
        gas_fee_wei = observed_receipt.gas_used * observed_receipt.effective_gas_price
        value_wei = transaction.value if observed_receipt.status == 1 else 0
        actual_debit_wei = value_wei + gas_fee_wei
        if (
            observed_receipt.gas_used <= 0
            or observed_receipt.gas_used > transaction.gas_limit
            or observed_receipt.effective_gas_price > transaction.max_fee_per_gas
            or gas_fee_wei > transaction.maximum_gas_cost
            or actual_debit_wei > transaction.maximum_debit
            or actual_debit_wei > (1 << 256) - 1
            or observed_tx.chain_id not in (None, 11155111)
            or observed_tx.sender != transaction.from_address
            or observed_tx.recipient != transaction.to
            or observed_tx.nonce != transaction.nonce
            or observed_tx.value != transaction.value
            or observed_tx.transaction_type != 2
            or observed_tx.gas_limit != transaction.gas_limit
            or observed_tx.max_fee_per_gas != transaction.max_fee_per_gas
            or observed_tx.max_priority_fee_per_gas != transaction.max_priority_fee_per_gas
            or observed_tx.data != transaction.data
            or observed_tx.access_list != ()
        ):
            raise RuntimeError("Observed re-inclusion debit or transaction identity is invalid.")

        observed_evidence_json = json.dumps(
            {
                "chain_id": observed.chain_state.chain_id,
                "checkpoint_hash": observed.chain_state.checkpoint_hash,
                "checkpoint_number": observed.chain_state.checkpoint_number,
                "finalized_heights": list(observed.chain_state.finalized_heights),
                "inclusion_block": {
                    "hash": observed.inclusion_block.block_hash,
                    "number": observed.inclusion_block.number,
                    "timestamp": observed.inclusion_block.timestamp,
                },
                "provider_ids": list(observed.chain_state.provider_ids),
                "receipt": {
                    "block_hash": observed_receipt.block_hash,
                    "block_number": observed_receipt.block_number,
                    "effective_gas_price": observed_receipt.effective_gas_price,
                    "gas_used": observed_receipt.gas_used,
                    "status": observed_receipt.status,
                    "transaction_hash": observed_receipt.transaction_hash,
                },
                "transaction": {
                    "access_list": [],
                    "chain_id": transaction.chain_id,
                    "data": transaction.data,
                    "from_address": transaction.from_address,
                    "gas_limit": transaction.gas_limit,
                    "max_fee_per_gas": transaction.max_fee_per_gas,
                    "max_priority_fee_per_gas": transaction.max_priority_fee_per_gas,
                    "nonce": transaction.nonce,
                    "to": transaction.to,
                    "value": transaction.value,
                },
                "verifier_version": observed.chain_state.verifier_version,
            },
            ensure_ascii=True, separators=(",", ":"), sort_keys=True,
        )
        timestamp = (
            now or datetime.now(timezone.utc)
        ).astimezone(timezone.utc).isoformat()

        # A retry re-verifies against the predecessor revision and returns the
        # prior result only when the exact persisted evidence digest matches.
        if prior_resolution is not None:
            connection = self._connect()
            try:
                connection.execute("BEGIN IMMEDIATE")
                _, current_snapshot_digest = self._evm_finality_snapshot_digest(connection)
                prior = connection.execute(
                    """SELECT * FROM evm_settlement_revisions
                    WHERE idempotency_key = ?""",
                    (revision_idempotency_key,),
                ).fetchone()
                prior_entries = (
                    connection.execute(
                        """SELECT * FROM evm_accounting_entries
                        WHERE resolution_id = ? ORDER BY entry_kind""",
                        (prior["resolution_id"],),
                    ).fetchall()
                    if prior is not None else []
                )
                pause = connection.execute(
                    "SELECT incident_id FROM evm_chain_pauses WHERE chain_id = '11155111'"
                ).fetchone()
                if (
                    current_snapshot_digest != initial_snapshot_digest
                    or prior is None
                    or prior["settlement_id"] != parsed_settlement_id
                    or prior["resolution_type"] != "SAME_TX_REINCLUDED"
                    or prior["incident_id"] != parsed_incident_id
                    or prior["operator_principal"] != operator_principal
                    or prior["evidence_json"] != observed_evidence_json
                    or len(prior_entries) != 2
                    or any(entry["evidence_digest"] != evidence_digest for entry in prior_entries)
                    or {entry["entry_kind"] for entry in prior_entries}
                    != {"SETTLEMENT_REVERSAL", "REINCLUSION_DEBIT"}
                    or pause is None
                    or pause["incident_id"] != parsed_incident_id
                ):
                    raise IdempotencyConflict(
                        "Reorganization retry does not match the exact stored request and evidence digest."
                    )
                connection.commit()
                return {
                    "settlement_id": parsed_settlement_id,
                    "revision_id": prior["revision_id"],
                    "resolution_id": prior["resolution_id"],
                    "evidence_digest": evidence_digest,
                    "actual_debit_wei": prior["actual_debit_wei"],
                    "inclusion_utc_day": prior["inclusion_utc_day"],
                    "already_resolved": True,
                    "chain_paused": True,
                }
            except Exception:
                if connection.in_transaction:
                    connection.rollback()
                raise
            finally:
                connection.close()

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            _, current_snapshot_digest = self._evm_finality_snapshot_digest(connection)

            # Concurrent retries with the same key are successful only when
            # the exact verified evidence and both accounting entries match.
            prior_resolution = connection.execute(
                """SELECT * FROM evm_settlement_revisions
                WHERE idempotency_key = ?""",
                (revision_idempotency_key,),
            ).fetchone()
            if prior_resolution is not None:
                prior_entries = connection.execute(
                    """SELECT * FROM evm_accounting_entries
                    WHERE resolution_id = ? ORDER BY entry_kind""",
                    (prior_resolution["resolution_id"],),
                ).fetchall()
                active_pause = connection.execute(
                    "SELECT incident_id FROM evm_chain_pauses WHERE chain_id = '11155111'"
                ).fetchone()
                if (
                    prior_resolution["settlement_id"] != parsed_settlement_id
                    or prior_resolution["resolution_type"] != "SAME_TX_REINCLUDED"
                    or prior_resolution["incident_id"] != parsed_incident_id
                    or prior_resolution["operator_principal"] != operator_principal
                    or prior_resolution["evidence_json"] != observed_evidence_json
                    or len(prior_entries) != 2
                    or any(entry["evidence_digest"] != evidence_digest for entry in prior_entries)
                    or {entry["entry_kind"] for entry in prior_entries}
                    != {"SETTLEMENT_REVERSAL", "REINCLUSION_DEBIT"}
                    or active_pause is None
                    or active_pause["incident_id"] != parsed_incident_id
                ):
                    raise IdempotencyConflict(
                        "Reorganization idempotency key was already used for different evidence or context."
                    )
                connection.commit()
                return {
                    "settlement_id": parsed_settlement_id,
                    "revision_id": prior_resolution["revision_id"],
                    "resolution_id": prior_resolution["resolution_id"],
                    "evidence_digest": evidence_digest,
                    "already_resolved": True,
                    "chain_paused": True,
                }
            if current_snapshot_digest != initial_snapshot_digest:
                raise RuntimeError(
                    "EVM settlement state changed during external re-inclusion verification; retry required."
                )

            settlement_rows = connection.execute(
                """SELECT * FROM evm_settlements
                WHERE settlement_id = ? AND chain_id = '11155111'""",
                (parsed_settlement_id,),
            ).fetchall()
            incident_rows = connection.execute(
                """SELECT * FROM evm_chain_incidents
                WHERE incident_id = ? AND chain_id = '11155111'
                  AND settlement_id = ?""",
                (parsed_incident_id, parsed_settlement_id),
            ).fetchall()
            pause_rows = connection.execute(
                "SELECT * FROM evm_chain_pauses WHERE chain_id = '11155111'"
            ).fetchall()
            if (
                len(settlement_rows) != 1
                or len(incident_rows) != 1
                or incident_rows[0]["incident_type"] not in {
                    "ACCEPTED_CHECKPOINT_CHANGED", "SETTLEMENT_INCLUSION_CHANGED"
                }
                or len(pause_rows) != 1
                or pause_rows[0]["incident_id"] != parsed_incident_id
            ):
                raise RuntimeError(
                    "The supplied settlement incident must be the exact active Sepolia pause."
                )
            settlement = settlement_rows[0]
            operation_id = settlement["operation_id"]
            authorization_rows = connection.execute(
                "SELECT * FROM evm_authorizations WHERE operation_id = ?",
                (operation_id,),
            ).fetchall()
            operation_rows = connection.execute(
                "SELECT * FROM gateway_operations WHERE operation_id = ?",
                (operation_id,),
            ).fetchall()
            if len(authorization_rows) != 1 or len(operation_rows) != 1:
                raise RuntimeError("Settlement authorization or gateway operation is ambiguous.")
            authorization = authorization_rows[0]
            operation = operation_rows[0]
            reservation_rows = connection.execute(
                """SELECT * FROM daily_reservations
                WHERE policy_id = ? AND request_id = ?""",
                (authorization["policy_id"], f"gateway:{operation_id}"),
            ).fetchall()
            occupancy_rows = connection.execute(
                "SELECT * FROM evm_nonce_occupancies WHERE operation_id = ?",
                (operation_id,),
            ).fetchall()
            if len(reservation_rows) != 1 or len(occupancy_rows) != 1:
                raise RuntimeError("Settlement reservation or nonce occupancy is missing or ambiguous.")
            reservation = reservation_rows[0]
            occupancy = occupancy_rows[0]
            self._assert_evm_nonce_occupancy_consistent(connection, operation_id)
            if (
                operation["status"] != "APPROVED"
                or reservation["reservation_status"] != "SETTLED"
                or reservation["amount"] != settlement["maximum_debit_wei"]
                or reservation["utc_day"] != settlement["reservation_utc_day"]
                or occupancy["status"] != "CONSUMED"
                or occupancy["chain_id"] != settlement["chain_id"]
                or occupancy["sender"] != settlement["sender"]
                or occupancy["nonce"] != settlement["nonce"]
                or authorization["claimed_at"] is None
                or authorization["revoked_at"] is not None
                or authorization["expired_at"] is not None
            ):
                raise RuntimeError("Settlement authorization, reservation, or consumed nonce is inconsistent.")

            revisions = connection.execute(
                """SELECT * FROM evm_settlement_revisions
                WHERE settlement_id = ? ORDER BY revision_number""",
                (parsed_settlement_id,),
            ).fetchall()
            if not revisions:
                raise RuntimeError("Settlement has no immutable revision history.")
            latest = revisions[-1]
            if (
                latest["revision_number"] != len(revisions) - 1
                or latest["tx_hash"] != settlement["tx_hash"]
                or latest["tx_digest"] != settlement["tx_digest"]
                or latest["sender"] != settlement["sender"]
                or latest["nonce"] != settlement["nonce"]
                or latest["receipt_block_number"] != str(accepted.inclusion_block.number)
                or latest["receipt_block_hash"] != accepted.inclusion_block.block_hash
                or latest["accepted_checkpoint_number"] != str(accepted.chain_state.checkpoint_number)
                or latest["accepted_checkpoint_hash"] != accepted.chain_state.checkpoint_hash
                or (latest["primary_provider_id"], latest["secondary_provider_id"])
                    != accepted.chain_state.provider_ids
            ):
                raise RuntimeError("Latest settlement revision changed after evidence verification.")

            resolution_id = str(uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"agentguard:evm-reorg:{parsed_settlement_id}:{idempotency_key}:{evidence_digest}",
            ))
            revision_id = str(uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"agentguard:evm-reorg-revision:{parsed_settlement_id}:{idempotency_key}:{evidence_digest}",
            ))
            revision_number = int(latest["revision_number"]) + 1
            previous_actual_debit = int(latest["actual_debit_wei"])
            if previous_actual_debit < 0 or previous_actual_debit > (1 << 256) - 1:
                raise RuntimeError("Previous settlement debit is outside uint256.")

            revision_values = {
                "revision_id": revision_id,
                "settlement_id": parsed_settlement_id,
                "revision_number": revision_number,
                "previous_revision_id": latest["revision_id"],
                "chain_id": "11155111",
                "sender": settlement["sender"],
                "nonce": settlement["nonce"],
                "tx_hash": settlement["tx_hash"],
                "tx_digest": settlement["tx_digest"],
                "reservation_utc_day": latest["reservation_utc_day"],
                "inclusion_utc_day": observed_day,
                "maximum_debit_wei": settlement["maximum_debit_wei"],
                "value_wei": str(value_wei),
                "gas_fee_wei": str(gas_fee_wei),
                "actual_debit_wei": str(actual_debit_wei),
                "receipt_status": observed_receipt.status,
                "gas_used": str(observed_receipt.gas_used),
                "effective_gas_price_wei": str(observed_receipt.effective_gas_price),
                "receipt_block_number": str(observed_receipt.block_number),
                "receipt_block_hash": observed_receipt.block_hash,
                "accepted_checkpoint_number": str(observed.chain_state.checkpoint_number),
                "accepted_checkpoint_hash": observed.chain_state.checkpoint_hash,
                "primary_provider_id": observed.chain_state.provider_ids[0],
                "secondary_provider_id": observed.chain_state.provider_ids[1],
                "verifier_version": observed.chain_state.verifier_version,
                "spec_version": latest["spec_version"],
                "evidence_json": observed_evidence_json,
                "resolution_type": "SAME_TX_REINCLUDED",
                "incident_id": parsed_incident_id,
                "resolution_id": resolution_id,
                "operator_principal": operator_principal,
                "accepted_at": timestamp,
                "created_at": timestamp,
                "idempotency_key": revision_idempotency_key,
            }
            columns = list(revision_values)
            connection.execute(
                f"""INSERT INTO evm_settlement_revisions
                ({", ".join(columns)})
                VALUES ({", ".join("?" for _ in columns)})""",
                [revision_values[column] for column in columns],
            )

            common_entry = {
                "policy_id": authorization["policy_id"],
                "settlement_id": parsed_settlement_id,
                "revision_id": revision_id,
                "incident_id": parsed_incident_id,
                "resolution_id": resolution_id,
                "sender": settlement["sender"],
                "tx_hash": settlement["tx_hash"],
                "evidence_digest": evidence_digest,
                "created_at": timestamp,
            }
            reversal = {
                **common_entry,
                "entry_id": str(uuid.uuid5(uuid.NAMESPACE_URL, reversal_idempotency_key)),
                "entry_kind": "SETTLEMENT_REVERSAL",
                "direction": "CREDIT",
                "amount_wei": str(previous_actual_debit),
                "budget_utc_day": latest["inclusion_utc_day"],
                "block_number": latest["receipt_block_number"],
                "block_hash": latest["receipt_block_hash"],
                "reverses_revision_id": latest["revision_id"],
                "idempotency_key": reversal_idempotency_key,
            }
            debit = {
                **common_entry,
                "entry_id": str(uuid.uuid5(uuid.NAMESPACE_URL, debit_idempotency_key)),
                "entry_kind": "REINCLUSION_DEBIT",
                "direction": "DEBIT",
                "amount_wei": str(actual_debit_wei),
                "budget_utc_day": observed_day,
                "block_number": str(observed_receipt.block_number),
                "block_hash": observed_receipt.block_hash,
                "reverses_revision_id": None,
                "idempotency_key": debit_idempotency_key,
            }
            for entry in (reversal, debit):
                entry_columns = list(entry)
                connection.execute(
                    f"""INSERT INTO evm_accounting_entries
                    ({", ".join(entry_columns)})
                    VALUES ({", ".join("?" for _ in entry_columns)})""",
                    [entry[column] for column in entry_columns],
                )

            self._insert_gateway_event(
                connection,
                operation_id,
                operation["status"],
                operation["status"],
                "EVM_SAME_TX_REINCLUSION_RESOLVED",
                "system",
                operator_principal,
                "Verified same-transaction re-inclusion appended; accounting corrected and Sepolia remains paused.",
                timestamp,
            )
            # Validate the resulting append-only chain and accounting before
            # commit. No reservation, nonce, or pause transition is performed.
            self._evm_finality_snapshot_digest(connection)
            connection.commit()
            return {
                "settlement_id": parsed_settlement_id,
                "revision_id": revision_id,
                "resolution_id": resolution_id,
                "evidence_digest": evidence_digest,
                "actual_debit_wei": str(actual_debit_wei),
                "inclusion_utc_day": observed_day,
                "already_resolved": False,
                "chain_paused": True,
            }
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def resolve_evm_original_still_canonical(
        self,
        settlement_id: str,
        incident_id: str,
        verifier: ChainStateVerifier,
        operator_principal: str,
        idempotency_key: str,
        now: datetime | None = None,
    ) -> dict[str, object]:
        """Resolve one exact finality incident only after fresh canonical evidence."""
        from agentguard.chains.reorg import ReorgEvidenceResult, ReorgOutcome
        from agentguard.chains.rpc import (
            RPCBlock, RPCReceipt, RPCTransaction,
            VerifiedChainState, VerifiedSettlementEvidence,
        )

        def canonical_uuid(value: object, field: str) -> str:
            if not isinstance(value, str):
                raise ValueError(f"{field} must be a canonical UUID.")
            try:
                parsed = str(uuid.UUID(value))
            except (ValueError, TypeError, AttributeError) as error:
                raise ValueError(f"{field} must be a canonical UUID.") from error
            if parsed != value:
                raise ValueError(f"{field} must be a canonical lowercase UUID.")
            return parsed

        settlement_id = canonical_uuid(settlement_id, "settlement_id")
        incident_id = canonical_uuid(incident_id, "incident_id")
        if not isinstance(verifier, ChainStateVerifier):
            raise ValueError("verifier must be a configured ChainStateVerifier.")
        if (
            not isinstance(operator_principal, str) or not operator_principal
            or operator_principal.strip() != operator_principal
            or len(operator_principal) > 128
            or any(not character.isprintable() for character in operator_principal)
        ):
            raise ValueError("operator_principal must contain 1-128 printable characters.")
        if (
            not isinstance(idempotency_key, str) or not idempotency_key
            or idempotency_key.strip() != idempotency_key
            or len(idempotency_key) > 160
            or any(not character.isprintable() for character in idempotency_key)
        ):
            raise ValueError("idempotency_key must contain 1-160 printable characters.")
        if now is not None and (
            not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")

        revision_key = f"canonical:{settlement_id}:{idempotency_key}"
        resolution_key = f"canonical-resolution:{settlement_id}:{idempotency_key}"

        connection = self._connect()
        try:
            connection.execute("BEGIN")
            incident_watermark, initial_digest = self._evm_finality_snapshot_digest(connection)
            settlement_rows = connection.execute(
                "SELECT * FROM evm_settlements WHERE settlement_id = ? AND chain_id = '11155111'",
                (settlement_id,),
            ).fetchall()
            incident_rows = connection.execute(
                """SELECT * FROM evm_chain_incidents
                WHERE incident_id = ? AND settlement_id = ? AND chain_id = '11155111'""",
                (incident_id, settlement_id),
            ).fetchall()
            resolution_rows = connection.execute(
                "SELECT * FROM evm_incident_resolutions WHERE idempotency_key = ?",
                (resolution_key,),
            ).fetchall()
            if len(settlement_rows) != 1 or len(incident_rows) != 1 or len(resolution_rows) > 1:
                raise RuntimeError("Settlement, incident, or idempotency record is missing or ambiguous.")
            settlement = dict(settlement_rows[0])
            incident = dict(incident_rows[0])
            prior = dict(resolution_rows[0]) if resolution_rows else None
            if prior is not None and (
                prior["settlement_id"] != settlement_id
                or prior["incident_id"] != incident_id
                or prior["resolution_type"] != "ORIGINAL_STILL_CANONICAL"
                or prior["operator_principal"] != operator_principal
            ):
                raise IdempotencyConflict("Canonical-resolution key was used for different context.")

            operation_id = settlement["operation_id"]
            authorization_rows = connection.execute(
                "SELECT * FROM evm_authorizations WHERE operation_id = ?", (operation_id,)
            ).fetchall()
            revision_rows = connection.execute(
                "SELECT * FROM evm_settlement_revisions WHERE settlement_id = ? ORDER BY revision_number",
                (settlement_id,),
            ).fetchall()
            if len(authorization_rows) != 1 or not revision_rows:
                raise RuntimeError("Settlement authorization or revision history is missing or ambiguous.")
            authorization = authorization_rows[0]
            revisions = [dict(row) for row in revision_rows]
            latest = revisions[-1]
            if latest["revision_number"] != len(revisions) - 1:
                raise RuntimeError("Settlement revision sequence is not contiguous.")
            if prior is not None:
                stored_resolution_revision = next(
                    (row for row in revisions if row["revision_id"] == prior["revision_id"]),
                    None,
                )
                accepted_revision = next(
                    (
                        row for row in revisions
                        if stored_resolution_revision is not None
                        and row["revision_id"] == stored_resolution_revision["previous_revision_id"]
                    ),
                    None,
                )
                if (
                    stored_resolution_revision is None
                    or stored_resolution_revision["resolution_type"] != "ORIGINAL_STILL_CANONICAL"
                    or stored_resolution_revision["incident_id"] != incident_id
                    or stored_resolution_revision["resolution_id"] != prior["resolution_id"]
                ):
                    raise IdempotencyConflict("Stored canonical resolution does not match the requested incident.")
            else:
                accepted_revision = latest
            if accepted_revision is None:
                raise RuntimeError("Accepted predecessor revision is missing.")

            transaction = self._transaction_from_evm_authorization_snapshot(authorization)
            try:
                persisted = json.loads(accepted_revision["evidence_json"])
                block_data, receipt_data = persisted["inclusion_block"], persisted["receipt"]
                tx_data = persisted["transaction"]
                providers = tuple(persisted["provider_ids"])
                heights = tuple(persisted["finalized_heights"])
                accepted_at = datetime.fromisoformat(accepted_revision["accepted_at"])
                if (
                    accepted_revision["settlement_id"] != settlement_id
                    or accepted_revision["tx_hash"] != settlement["tx_hash"]
                    or accepted_revision["tx_digest"] != settlement["tx_digest"]
                    or tx_data != {
                        "access_list": [], "chain_id": transaction.chain_id,
                        "data": transaction.data, "from_address": transaction.from_address,
                        "gas_limit": transaction.gas_limit,
                        "max_fee_per_gas": transaction.max_fee_per_gas,
                        "max_priority_fee_per_gas": transaction.max_priority_fee_per_gas,
                        "nonce": transaction.nonce, "to": transaction.to,
                        "value": transaction.value,
                    }
                    or providers != (
                        accepted_revision["primary_provider_id"],
                        accepted_revision["secondary_provider_id"],
                    )
                    or block_data["number"] != int(accepted_revision["receipt_block_number"])
                    or block_data["hash"] != accepted_revision["receipt_block_hash"]
                    or receipt_data["transaction_hash"] != accepted_revision["tx_hash"]
                    or receipt_data["block_number"] != int(accepted_revision["receipt_block_number"])
                    or receipt_data["block_hash"] != accepted_revision["receipt_block_hash"]
                    or receipt_data["status"] != accepted_revision["receipt_status"]
                    or str(receipt_data["gas_used"]) != accepted_revision["gas_used"]
                    or str(receipt_data["effective_gas_price"]) != accepted_revision["effective_gas_price_wei"]
                    or accepted_at.tzinfo is None or accepted_at.utcoffset() is None
                ):
                    raise ValueError("Persisted accepted evidence does not match its revision.")
                accepted = VerifiedSettlementEvidence(
                    chain_state=VerifiedChainState(
                        chain_id=persisted["chain_id"],
                        checkpoint_number=persisted["checkpoint_number"],
                        checkpoint_hash=persisted["checkpoint_hash"],
                        provider_ids=providers,
                        finalized_heights=heights,
                        observed_at=accepted_at,
                        verifier_version=persisted["verifier_version"],
                    ),
                    transaction=RPCTransaction(
                        transaction_hash=accepted_revision["tx_hash"],
                        block_number=block_data["number"], block_hash=block_data["hash"],
                        sender=transaction.from_address, recipient=transaction.to,
                        nonce=transaction.nonce, value=transaction.value,
                        transaction_type=2, gas_limit=transaction.gas_limit,
                        max_fee_per_gas=transaction.max_fee_per_gas,
                        max_priority_fee_per_gas=transaction.max_priority_fee_per_gas,
                        data=transaction.data, access_list=(), chain_id=transaction.chain_id,
                    ),
                    receipt=RPCReceipt(
                        transaction_hash=receipt_data["transaction_hash"],
                        block_number=receipt_data["block_number"], block_hash=receipt_data["block_hash"],
                        status=receipt_data["status"], gas_used=receipt_data["gas_used"],
                        effective_gas_price=receipt_data["effective_gas_price"],
                    ),
                    inclusion_block=RPCBlock(
                        number=block_data["number"], block_hash=block_data["hash"],
                        timestamp=block_data["timestamp"],
                    ),
                )
            except (KeyError, TypeError, ValueError, OverflowError) as error:
                raise RuntimeError("Persisted accepted evidence cannot be reconstructed safely.") from error
            if prior is None:
                pause_rows = connection.execute(
                    "SELECT * FROM evm_chain_pauses WHERE chain_id = '11155111'"
                ).fetchall()
                if (
                    len(pause_rows) != 1 or pause_rows[0]["incident_id"] != incident_id
                    or incident["incident_type"] not in {
                        "ACCEPTED_CHECKPOINT_CHANGED", "SETTLEMENT_INCLUSION_CHANGED",
                        "FINALITY_RECHECK_FAILED", "PERSISTED_EVIDENCE_INVALID",
                    }
                ):
                    raise RuntimeError("The incident must be the exact active Sepolia pause.")
            connection.commit()
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

        observed = verifier.verify_reorg_candidate_evidence(accepted)
        result = ReorgEvidenceResult.classify(accepted, observed)
        if result.outcome is not ReorgOutcome.ORIGINAL_STILL_CANONICAL:
            raise RuntimeError("Fresh dual-provider evidence does not prove ORIGINAL_STILL_CANONICAL.")
        if (
            observed.inclusion_block.number != accepted.inclusion_block.number
            or observed.inclusion_block.block_hash != accepted.inclusion_block.block_hash
            or observed.inclusion_block.timestamp != accepted.inclusion_block.timestamp
            or observed.receipt != accepted.receipt
            or observed.transaction.transaction_hash != accepted.transaction.transaction_hash
            or observed.transaction.block_number != accepted.inclusion_block.number
            or observed.transaction.block_hash != accepted.inclusion_block.block_hash
            or observed.transaction.chain_id not in (None, 11155111)
            or observed.transaction.transaction_type != 2
            or observed.transaction.sender != transaction.from_address
            or observed.transaction.recipient != transaction.to
            or observed.transaction.nonce != transaction.nonce
            or observed.transaction.value != transaction.value
            or observed.transaction.gas_limit != transaction.gas_limit
            or observed.transaction.max_fee_per_gas != transaction.max_fee_per_gas
            or observed.transaction.max_priority_fee_per_gas != transaction.max_priority_fee_per_gas
            or observed.transaction.data != transaction.data
            or observed.transaction.access_list != ()
        ):
            raise RuntimeError("Observed canonical transaction identity or receipt is inconsistent.")

        evidence_json = json.dumps({
            "chain_id": observed.chain_state.chain_id,
            "checkpoint_hash": observed.chain_state.checkpoint_hash,
            "checkpoint_number": observed.chain_state.checkpoint_number,
            "finalized_heights": list(observed.chain_state.finalized_heights),
            "inclusion_block": {
                "hash": observed.inclusion_block.block_hash,
                "number": observed.inclusion_block.number,
                "timestamp": observed.inclusion_block.timestamp,
            },
            "provider_ids": list(observed.chain_state.provider_ids),
            "receipt": {
                "block_hash": observed.receipt.block_hash,
                "block_number": observed.receipt.block_number,
                "effective_gas_price": observed.receipt.effective_gas_price,
                "gas_used": observed.receipt.gas_used,
                "status": observed.receipt.status,
                "transaction_hash": observed.receipt.transaction_hash,
            },
            "transaction": {
                "access_list": [], "chain_id": transaction.chain_id,
                "data": transaction.data, "from_address": transaction.from_address,
                "gas_limit": transaction.gas_limit,
                "max_fee_per_gas": transaction.max_fee_per_gas,
                "max_priority_fee_per_gas": transaction.max_priority_fee_per_gas,
                "nonce": transaction.nonce, "to": transaction.to, "value": transaction.value,
            },
            "verifier_version": observed.chain_state.verifier_version,
        }, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
        evidence_digest = hashlib.sha256(evidence_json.encode("utf-8")).hexdigest()
        timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
        resolution_id = str(uuid.uuid5(
            uuid.NAMESPACE_URL, f"agentguard:evm-canonical:{settlement_id}:{idempotency_key}:{evidence_digest}"
        ))
        revision_id = str(uuid.uuid5(
            uuid.NAMESPACE_URL, f"agentguard:evm-canonical-revision:{settlement_id}:{idempotency_key}:{evidence_digest}"
        ))

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            current_watermark, current_digest = self._evm_finality_snapshot_digest(connection)
            if current_digest != initial_digest or current_watermark != incident_watermark:
                raise RuntimeError("EVM finality state changed during canonical verification; retry required.")
            if prior is not None:
                stored_revision = connection.execute(
                    "SELECT * FROM evm_settlement_revisions WHERE revision_id = ?",
                    (prior["revision_id"],),
                ).fetchone()
                stored_resolution = connection.execute(
                    "SELECT * FROM evm_incident_resolutions WHERE idempotency_key = ?",
                    (resolution_key,),
                ).fetchone()
                if (
                    stored_revision is None or stored_resolution is None
                    or stored_revision["evidence_json"] != evidence_json
                    or stored_resolution["evidence_digest"] != evidence_digest
                    or stored_resolution["operator_principal"] != operator_principal
                    or stored_resolution["incident_id"] != incident_id
                ):
                    raise IdempotencyConflict("Canonical retry evidence differs from the stored resolution.")
                connection.commit()
                return {
                    "settlement_id": settlement_id, "revision_id": revision_id,
                    "resolution_id": resolution_id, "evidence_digest": evidence_digest,
                    "already_resolved": True,
                    "chain_paused": connection.execute(
                        "SELECT 1 FROM evm_chain_pauses WHERE chain_id = '11155111'"
                    ).fetchone() is not None,
                }

            settlement_rows = connection.execute(
                "SELECT * FROM evm_settlements WHERE settlement_id = ? AND chain_id = '11155111'",
                (settlement_id,),
            ).fetchall()
            incident_rows = connection.execute(
                """SELECT * FROM evm_chain_incidents
                WHERE incident_id = ? AND settlement_id = ? AND chain_id = '11155111'""",
                (incident_id, settlement_id),
            ).fetchall()
            pause_rows = connection.execute(
                "SELECT * FROM evm_chain_pauses WHERE chain_id = '11155111'"
            ).fetchall()
            if len(settlement_rows) != 1 or len(incident_rows) != 1 or len(pause_rows) != 1:
                raise RuntimeError("Settlement, incident, or active pause changed during verification.")
            if pause_rows[0]["incident_id"] != incident_id:
                raise RuntimeError("The active pause no longer belongs to the requested incident.")
            settlement = settlement_rows[0]
            operation_id = settlement["operation_id"]
            authorization_rows = connection.execute(
                "SELECT * FROM evm_authorizations WHERE operation_id = ?", (operation_id,)
            ).fetchall()
            operation_rows = connection.execute(
                "SELECT * FROM gateway_operations WHERE operation_id = ?", (operation_id,)
            ).fetchall()
            if len(authorization_rows) != 1 or len(operation_rows) != 1:
                raise RuntimeError("Settlement authorization or gateway operation is ambiguous.")
            authorization, operation = authorization_rows[0], operation_rows[0]
            reservation_rows = connection.execute(
                "SELECT * FROM daily_reservations WHERE policy_id = ? AND request_id = ?",
                (authorization["policy_id"], f"gateway:{operation_id}"),
            ).fetchall()
            occupancy_rows = connection.execute(
                "SELECT * FROM evm_nonce_occupancies WHERE operation_id = ?", (operation_id,)
            ).fetchall()
            if len(reservation_rows) != 1 or len(occupancy_rows) != 1:
                raise RuntimeError("Settlement reservation or nonce occupancy is missing or ambiguous.")
            reservation, occupancy = reservation_rows[0], occupancy_rows[0]
            self._assert_evm_nonce_occupancy_consistent(connection, operation_id)
            if (
                operation["status"] != "APPROVED"
                or reservation["reservation_status"] != "SETTLED"
                or reservation["amount"] != settlement["maximum_debit_wei"]
                or reservation["utc_day"] != settlement["reservation_utc_day"]
                or occupancy["status"] != "CONSUMED"
                or occupancy["chain_id"] != settlement["chain_id"]
                or occupancy["sender"] != settlement["sender"]
                or occupancy["nonce"] != settlement["nonce"]
            ):
                raise RuntimeError("Settled reservation or consumed nonce invariant is violated.")

            latest_rows = connection.execute(
                "SELECT * FROM evm_settlement_revisions WHERE settlement_id = ? ORDER BY revision_number",
                (settlement_id,),
            ).fetchall()
            if not latest_rows or latest_rows[-1]["revision_id"] != accepted_revision["revision_id"]:
                raise RuntimeError("Latest settlement revision changed during canonical verification.")
            latest = dict(latest_rows[-1])
            revision_values = dict(latest)
            revision_values.update({
                "revision_id": revision_id,
                "revision_number": latest["revision_number"] + 1,
                "previous_revision_id": latest["revision_id"],
                "accepted_checkpoint_number": str(observed.chain_state.checkpoint_number),
                "accepted_checkpoint_hash": observed.chain_state.checkpoint_hash,
                "primary_provider_id": observed.chain_state.provider_ids[0],
                "secondary_provider_id": observed.chain_state.provider_ids[1],
                "verifier_version": observed.chain_state.verifier_version,
                "evidence_json": evidence_json,
                "resolution_type": "ORIGINAL_STILL_CANONICAL",
                "incident_id": incident_id,
                "resolution_id": resolution_id,
                "operator_principal": operator_principal,
                "accepted_at": timestamp,
                "created_at": timestamp,
                "idempotency_key": revision_key,
            })
            columns = list(revision_values)
            connection.execute(
                f"INSERT INTO evm_settlement_revisions ({', '.join(columns)}) VALUES ({', '.join('?' for _ in columns)})",
                [revision_values[column] for column in columns],
            )
            connection.execute(
                """INSERT INTO evm_incident_resolutions (
                    resolution_id, incident_id, chain_id, settlement_id, revision_id,
                    resolution_type, evidence_digest, operator_principal, idempotency_key, resolved_at
                ) VALUES (?, ?, '11155111', ?, ?, 'ORIGINAL_STILL_CANONICAL', ?, ?, ?, ?)""",
                (resolution_id, incident_id, settlement_id, revision_id,
                 evidence_digest, operator_principal, resolution_key, timestamp),
            )
            unresolved = connection.execute(
                """SELECT COUNT(*) AS count FROM evm_chain_incidents AS incidents
                LEFT JOIN evm_incident_resolutions AS resolutions
                  ON resolutions.incident_id = incidents.incident_id
                WHERE incidents.chain_id = '11155111' AND resolutions.incident_id IS NULL"""
            ).fetchone()["count"]
            if unresolved == 0:
                connection.execute(
                    "DELETE FROM evm_chain_pauses WHERE chain_id = '11155111' AND incident_id = ?",
                    (incident_id,),
                )
                if connection.execute("SELECT changes() AS count").fetchone()["count"] != 1:
                    raise RuntimeError("Exact active pause could not be released.")
            else:
                next_unresolved = connection.execute(
                    """SELECT incidents.incident_id, incidents.incident_type
                    FROM evm_chain_incidents AS incidents
                    LEFT JOIN evm_incident_resolutions AS resolutions
                      ON resolutions.incident_id = incidents.incident_id
                    WHERE incidents.chain_id = '11155111'
                      AND resolutions.incident_id IS NULL
                    ORDER BY incidents.created_at, incidents.incident_id
                    LIMIT 1"""
                ).fetchone()
                if next_unresolved is None:
                    raise RuntimeError("Unresolved incident count changed unexpectedly.")
                connection.execute(
                    """UPDATE evm_chain_pauses
                    SET incident_id = ?, pause_reason = ?
                    WHERE chain_id = '11155111' AND incident_id = ?""",
                    (
                        next_unresolved["incident_id"],
                        f"Unresolved finality incident: {next_unresolved['incident_type']}",
                        incident_id,
                    ),
                )
                if connection.execute("SELECT changes() AS count").fetchone()["count"] != 1:
                    raise RuntimeError("Active pause could not be rebound to the remaining incident.")
            self._insert_gateway_event(
                connection, operation_id, operation["status"], operation["status"],
                "EVM_ORIGINAL_STILL_CANONICAL_RESOLVED", "system", operator_principal,
                "Fresh dual-provider evidence confirms the original inclusion remains canonical.",
                timestamp,
            )
            self._evm_finality_snapshot_digest(connection)
            chain_paused = connection.execute(
                "SELECT 1 FROM evm_chain_pauses WHERE chain_id = '11155111'"
            ).fetchone() is not None
            connection.commit()
            return {
                "settlement_id": settlement_id, "revision_id": revision_id,
                "resolution_id": resolution_id, "evidence_digest": evidence_digest,
                "already_resolved": False, "chain_paused": chain_paused,
            }
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def begin_evm_gateway_operation(
        self,
        policy_id: str,
        transaction: EVMTransaction,
        agent_token: str,
        idempotency_key: str,
        now: datetime | None = None,
    ) -> dict[str, object] | None:
        """Evaluate and persist one EVM authorization and maximum-debit reservation atomically.

        EVM operations deliberately do not create generic execution jobs: the
        current worker accepts ActionIntent only and is not an EVM executor.
        """
        if not isinstance(transaction, EVMTransaction):
            raise ValueError("transaction must be a validated EVMTransaction.")
        if not isinstance(policy_id, str):
            raise ValueError("policy_id must be a UUID string.")
        try:
            parsed_policy_id = str(uuid.UUID(policy_id))
        except (ValueError, TypeError, AttributeError) as error:
            raise ValueError("policy_id must be a valid UUID.") from error
        if policy_id.lower() != parsed_policy_id:
            raise ValueError("policy_id must use the canonical UUID format.")
        if not isinstance(agent_token, str) or not agent_token or agent_token.strip() != agent_token:
            return None
        if (
            not isinstance(idempotency_key, str)
            or not idempotency_key
            or idempotency_key.strip() != idempotency_key
            or len(idempotency_key) > 200
        ):
            raise ValueError("idempotency_key must be 1-200 non-whitespace characters.")
        if now is not None and (
            not isinstance(now, datetime)
            or now.tzinfo is None
            or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")

        transaction_snapshot = {
            "access_list": [],
            "chain_id": transaction.chain_id,
            "data": transaction.data,
            "from_address": transaction.from_address,
            "gas_limit": transaction.gas_limit,
            "max_fee_per_gas": transaction.max_fee_per_gas,
            "max_priority_fee_per_gas": transaction.max_priority_fee_per_gas,
            "nonce": transaction.nonce,
            "to": transaction.to,
            "value": transaction.value,
        }
        maximum_debit = transaction.maximum_debit
        canonical_intent = json.dumps(
            {
                "amount": str(maximum_debit),
                "chain_id": transaction.chain_ref,
                "evm_transaction": transaction_snapshot,
                "policy_id": parsed_policy_id,
                "recipient": transaction.to,
                "version": 1,
            },
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            reference_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
            utc_day = reference_time.date().isoformat()
            timestamp = reference_time.isoformat()
            self._expire_evm_authorizations_in_transaction(connection, timestamp)
            policy_row = connection.execute(
                """SELECT max_transaction, daily_limit, allowed_recipients, chain_id, max_gas_cost, max_gas_limit, max_fee_per_gas,
                          agent_token_hash, policy_version, policy_hash
                FROM policies WHERE policy_id = ?""",
                (parsed_policy_id,),
            ).fetchone()
            if policy_row is None:
                connection.commit()
                return None
            stored_hash = policy_row["agent_token_hash"]
            supplied_hash = hashlib.sha256(agent_token.encode("utf-8")).hexdigest()
            if not stored_hash or not hmac.compare_digest(stored_hash, supplied_hash):
                connection.commit()
                return None
            policy = self._policy(policy_row)

            previous = connection.execute(
                """SELECT operations.*, reservations.reservation_status AS reservation_status,
                          jobs.status AS execution_status,
                          authorizations.operation_id AS evm_authorization_id,
                          authorizations.revoked_at AS evm_authorization_revoked_at,
                          authorizations.expired_at AS evm_authorization_expired_at,
                          authorizations.claimed_at AS evm_authorization_claimed_at
                FROM gateway_operations AS operations
                LEFT JOIN daily_reservations AS reservations
                  ON reservations.policy_id = operations.policy_id
                 AND reservations.request_id = 'gateway:' || operations.operation_id
                LEFT JOIN gateway_execution_jobs AS jobs
                  ON jobs.operation_id = operations.operation_id
                LEFT JOIN evm_authorizations AS authorizations
                  ON authorizations.operation_id = operations.operation_id
                WHERE operations.idempotency_key = ?""",
                (idempotency_key,),
            ).fetchone()
            if previous is not None:
                if (
                    previous["policy_id"] != parsed_policy_id
                    or previous["canonical_intent"] != canonical_intent
                ):
                    raise IdempotencyConflict(
                        "idempotency_key has already been used with a different policy or EVM transaction."
                    )
                if (
                    previous["status"] == "APPROVED"
                    and previous["evm_authorization_id"] != previous["operation_id"]
                ) or (
                    previous["status"] == "DENIED"
                    and previous["evm_authorization_id"] is not None
                ):
                    raise RuntimeError("Stored EVM operation and authorization records are inconsistent.")
                if previous["status"] == "APPROVED":
                    self._assert_evm_nonce_occupancy_consistent(
                        connection, previous["operation_id"]
                    )
                operation = self._gateway_operation(previous)
                connection.commit()
                return operation

            if policy.chain_id != transaction.chain_ref:
                raise ValueError("EVM transaction chain does not match the stored policy chain.")
            if any(
                cap is None
                for cap in (policy.max_gas_cost, policy.max_gas_limit, policy.max_fee_per_gas)
            ):
                raise ValueError(
                    "EVM policy is missing required gas caps; create a new policy with all three gas limits."
                )

            chain_paused = connection.execute(
                "SELECT 1 FROM evm_chain_pauses WHERE chain_id = ?",
                (str(transaction.chain_id),),
            ).fetchone() is not None
            if chain_paused:
                decision = Decision(
                    False,
                    DecisionReason.CHAIN_PAUSED,
                    "EVM chain settlement is paused pending manual reconciliation.",
                )
            else:
                usage = connection.execute(
                    """SELECT reservations.amount, reservations.request_id,
                              reservations.reservation_status
                    FROM daily_reservations AS reservations
                    WHERE reservations.policy_id = ?
                      AND reservations.allowed = 1
                      AND (
                        reservations.reservation_status = 'RESERVED'
                        OR (
                            reservations.reservation_status = 'SETTLED'
                            AND reservations.utc_day = ?
                        )
                      )""",
                    (parsed_policy_id, utc_day),
                ).fetchall()
                daily_reserved = Decimal("0")
                with localcontext() as context:
                    context.prec = EXACT_ARITHMETIC_PRECISION
                    for reservation in usage:
                        request_id = reservation["request_id"]
                        if not request_id.startswith("gateway:"):
                            raise ValueError(
                                "Legacy non-EVM reservations exist for this EVM policy and UTC day; refusing ambiguous wei accounting."
                            )
                        operation_id = request_id[len("gateway:"):]
                        prior_operation = connection.execute(
                            """SELECT operations.canonical_intent,
                                      authorizations.operation_id AS authorization_id
                            FROM gateway_operations AS operations
                            LEFT JOIN evm_authorizations AS authorizations
                              ON authorizations.operation_id = operations.operation_id
                            WHERE operations.operation_id = ?""",
                            (operation_id,),
                        ).fetchone()
                        if prior_operation is None or prior_operation["authorization_id"] is None:
                            raise ValueError("EVM daily reservation is missing its authorization binding.")
                        try:
                            prior_intent = json.loads(prior_operation["canonical_intent"])
                        except (TypeError, json.JSONDecodeError) as error:
                            raise ValueError("EVM daily reservation has an invalid canonical intent.") from error
                        if not isinstance(prior_intent, dict) or "evm_transaction" not in prior_intent:
                            raise ValueError(
                                "Legacy non-EVM reservations exist for this EVM policy and UTC day; refusing ambiguous wei accounting."
                            )
                        settlement = connection.execute(
                            "SELECT actual_debit_wei FROM evm_settlements WHERE operation_id = ?",
                            (operation_id,),
                        ).fetchone()
                        if settlement is not None:
                            if reservation["reservation_status"] != "SETTLED":
                                raise RuntimeError(
                                    "Accepted EVM settlement has a non-settled maximum reservation."
                                )
                            # The maximum hold has been replaced by the actual debit below.
                            continue
                        # Preserve pre-settlement EVM rows conservatively: without
                        # immutable settlement evidence, a SETTLED row still counts
                        # its original amount on its reservation day.
                        daily_reserved += Decimal(reservation["amount"])

                settled_usage = connection.execute(
                    """SELECT revisions.actual_debit_wei
                    FROM evm_settlement_revisions AS revisions
                    JOIN (
                        SELECT settlement_id, MAX(revision_number) AS latest_revision
                        FROM evm_settlement_revisions
                        GROUP BY settlement_id
                    ) AS latest
                      ON latest.settlement_id = revisions.settlement_id
                     AND latest.latest_revision = revisions.revision_number
                    JOIN evm_settlements AS settlements
                      ON settlements.settlement_id = revisions.settlement_id
                    JOIN evm_authorizations AS authorizations
                      ON authorizations.operation_id = settlements.operation_id
                    WHERE authorizations.policy_id = ?
                      AND revisions.inclusion_utc_day = ?""",
                    (parsed_policy_id, utc_day),
                ).fetchall()
                with localcontext() as context:
                    context.prec = EXACT_ARITHMETIC_PRECISION
                    for settled in settled_usage:
                        daily_reserved += Decimal(settled["actual_debit_wei"])

                self._assert_wallet_nonce_occupancies_consistent(
                    connection, transaction.chain_id, transaction.from_address
                )
                nonce_occupancy = connection.execute(
                    """SELECT operation_id FROM evm_nonce_occupancies
                    WHERE chain_id = ? AND sender = ? AND nonce = ?
                      AND status <> 'RELEASED' LIMIT 1""",
                    (str(transaction.chain_id), transaction.from_address, str(transaction.nonce)),
                ).fetchone()
                if nonce_occupancy is not None:
                    decision = Decision(
                        False,
                        DecisionReason.NONCE_ALREADY_RESERVED,
                        "The EVM nonce is already reserved by another unresolved authorization.",
                    )
                else:
                    decision = check_evm_transaction(transaction, policy, daily_reserved)

            operation_id = str(uuid.uuid4())
            reservation_id = f"gateway:{operation_id}"
            status_value = "APPROVED" if decision.allowed else "DENIED"
            connection.execute(
                """INSERT INTO daily_reservations
                (policy_id, request_id, utc_day, amount, recipient, allowed, reason_code, reason, reservation_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    parsed_policy_id,
                    reservation_id,
                    utc_day,
                    str(maximum_debit),
                    transaction.to,
                    int(decision.allowed),
                    decision.reason_code.value,
                    decision.reason,
                    "RESERVED" if decision.allowed else "NOT_RESERVED",
                ),
            )
            connection.execute(
                """INSERT INTO gateway_operations (
                    operation_id, policy_id, idempotency_key, canonical_intent,
                    status, allowed, reason_code, reason, result, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)""",
                (
                    operation_id,
                    parsed_policy_id,
                    idempotency_key,
                    canonical_intent,
                    status_value,
                    int(decision.allowed),
                    decision.reason_code.value,
                    decision.reason,
                    timestamp,
                    timestamp,
                ),
            )

            if decision.allowed:
                binding = EVMAuthorizationBinding(
                    operation_id, parsed_policy_id, transaction, decision
                )
                self._insert_evm_authorization(connection, binding, timestamp)

            row = connection.execute(
                """SELECT operations.*, reservations.reservation_status AS reservation_status,
                          jobs.status AS execution_status
                FROM gateway_operations AS operations
                LEFT JOIN daily_reservations AS reservations
                  ON reservations.policy_id = operations.policy_id
                 AND reservations.request_id = 'gateway:' || operations.operation_id
                LEFT JOIN gateway_execution_jobs AS jobs
                  ON jobs.operation_id = operations.operation_id
                LEFT JOIN evm_authorizations AS authorizations
                  ON authorizations.operation_id = operations.operation_id
                WHERE operations.operation_id = ?""",
                (operation_id,),
            ).fetchone()
            self._insert_gateway_event(
                connection,
                operation_id,
                None,
                status_value,
                "OPERATION_CREATED",
                "system",
                "evm-gateway",
                "EVM policy approved the transaction." if decision.allowed
                else "EVM policy denied the transaction.",
                timestamp,
            )
            connection.commit()
            return self._gateway_operation(row)
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()


    def fail_pre_dispatch_validation(
        self,
        operation_id: str,
        worker_id: str,
        fencing_token: int,
    ) -> bool:
        """Fail a malformed job only while this worker still owns its pre-dispatch lease.

        This transition is safe because the executor has not been invoked. The
        operation, job, reservation, and audit event are updated atomically.
        """
        if not isinstance(operation_id, str) or not operation_id.strip():
            raise ValueError("operation_id must be a non-empty string.")
        if (
            not isinstance(worker_id, str)
            or not worker_id
            or worker_id.strip() != worker_id
            or len(worker_id) > 100
        ):
            raise ValueError("worker_id must contain 1-100 non-whitespace characters without surrounding whitespace.")
        if type(fencing_token) is not int or fencing_token < 1:
            raise ValueError("fencing_token must be a positive integer.")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            # Sample time only after acquiring the write lock. Otherwise a long
            # lock wait can make an expired lease appear valid.
            timestamp = datetime.now(timezone.utc).isoformat()
            row = connection.execute(
                """SELECT operations.policy_id, operations.status,
                          jobs.status AS job_status, jobs.worker_id,
                          jobs.fencing_token, jobs.lease_expires_at
                FROM gateway_operations AS operations
                JOIN gateway_execution_jobs AS jobs
                  ON jobs.operation_id = operations.operation_id
                WHERE operations.operation_id = ?""",
                (operation_id,),
            ).fetchone()
            if (
                row is None
                or row["status"] != "APPROVED"
                or row["job_status"] != "LEASED"
                or row["worker_id"] != worker_id
                or row["fencing_token"] != fencing_token
                or not row["lease_expires_at"]
                or row["lease_expires_at"] <= timestamp
            ):
                connection.commit()
                return False

            job_cursor = connection.execute(
                """UPDATE gateway_execution_jobs
                SET status = 'COMPLETED', worker_id = NULL,
                    lease_expires_at = NULL, updated_at = ?
                WHERE operation_id = ? AND status = 'LEASED'
                  AND worker_id = ? AND fencing_token = ?
                  AND lease_expires_at > ?""",
                (timestamp, operation_id, worker_id, fencing_token, timestamp),
            )
            if job_cursor.rowcount != 1:
                connection.commit()
                return False

            operation_cursor = connection.execute(
                """UPDATE gateway_operations
                SET status = 'FAILED',
                    result = 'Pre-dispatch intent validation failed; executor was not started.',
                    updated_at = ?
                WHERE operation_id = ? AND status = 'APPROVED'""",
                (timestamp, operation_id),
            )
            if operation_cursor.rowcount != 1:
                raise RuntimeError("Gateway operation changed while rejecting malformed intent.")

            reservation = connection.execute(
                """UPDATE daily_reservations
                SET reservation_status = 'RELEASED'
                WHERE policy_id = ? AND request_id = ?
                  AND allowed = 1 AND reservation_status = 'RESERVED'""",
                (row["policy_id"], f"gateway:{operation_id}"),
            )
            if reservation.rowcount != 1:
                raise RuntimeError("Malformed gateway operation has no active budget reservation to release.")

            self._insert_gateway_event(
                connection,
                operation_id,
                "APPROVED",
                "FAILED",
                "PRE_DISPATCH_VALIDATION_FAILED",
                "worker",
                worker_id,
                "Canonical action intent failed validation; executor was not started.",
                timestamp,
            )
            self._insert_gateway_event(
                connection,
                operation_id,
                "FAILED",
                "FAILED",
                "RESERVATION_RELEASED",
                "worker",
                worker_id,
                "Budget reservation was released because the intent failed validation before dispatch.",
                timestamp,
            )
            connection.commit()
            return True
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def claim_execution_job(
        self,
        worker_id: str,
        *,
        lease_seconds: int = 30,
        now: datetime | None = None,
    ) -> dict[str, object] | None:
        """Lease one queued job; expired pre-dispatch leases may be reclaimed."""
        if (
            not isinstance(worker_id, str)
            or not worker_id
            or worker_id.strip() != worker_id
            or len(worker_id) > 100
        ):
            raise ValueError("worker_id must contain 1-100 non-whitespace characters without surrounding whitespace.")
        if type(lease_seconds) is not int or not 5 <= lease_seconds <= 300:
            raise ValueError("lease_seconds must be an integer between 5 and 300.")
        reference_time = now
        if reference_time is not None and (
            not isinstance(reference_time, datetime)
            or reference_time.tzinfo is None
            or reference_time.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            # For real-time claims, start the lease only after acquiring the
            # write lock. Lock contention must not consume the worker's lease.
            timestamp_dt = (
                reference_time or datetime.now(timezone.utc)
            ).astimezone(timezone.utc)
            timestamp = timestamp_dt.isoformat()
            lease_expires_at = (
                timestamp_dt + timedelta(seconds=lease_seconds)
            ).isoformat()
            row = connection.execute(
                """SELECT jobs.operation_id, jobs.fencing_token,
                          operations.canonical_intent, operations.policy_id,
                          operations.status AS operation_status
                FROM gateway_execution_jobs AS jobs
                JOIN gateway_operations AS operations
                  ON operations.operation_id = jobs.operation_id
                JOIN policies ON policies.policy_id = operations.policy_id
                WHERE operations.status = 'APPROVED'
                  AND (policies.chain_id IS NULL OR policies.chain_id NOT LIKE 'eip155:%')
                  AND (
                    jobs.status = 'QUEUED'
                    OR (jobs.status = 'LEASED'
                        AND jobs.lease_expires_at IS NOT NULL
                        AND jobs.lease_expires_at <= ?)
                  )
                ORDER BY jobs.created_at, jobs.operation_id
                LIMIT 1""",
                (timestamp,),
            ).fetchone()
            if row is None:
                connection.commit()
                return None

            next_token = int(row["fencing_token"]) + 1
            cursor = connection.execute(
                """UPDATE gateway_execution_jobs
                SET status = 'LEASED', fencing_token = ?, worker_id = ?,
                    lease_expires_at = ?, updated_at = ?
                WHERE operation_id = ? AND fencing_token = ?
                  AND (status = 'QUEUED' OR
                       (status = 'LEASED' AND lease_expires_at <= ?))""",
                (next_token, worker_id, lease_expires_at, timestamp,
                 row["operation_id"], row["fencing_token"], timestamp),
            )
            if cursor.rowcount != 1:
                connection.rollback()
                return None
            self._insert_gateway_event(
                connection, row["operation_id"], "APPROVED", "APPROVED",
                "WORKER_LEASED", "worker", worker_id,
                "Worker acquired a bounded pre-dispatch lease.", timestamp,
            )
            connection.commit()
            return {
                "operation_id": row["operation_id"],
                "policy_id": row["policy_id"],
                "canonical_intent": row["canonical_intent"],
                "worker_id": worker_id,
                "fencing_token": next_token,
                "lease_expires_at": lease_expires_at,
            }
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def start_execution_job(
        self,
        operation_id: str,
        worker_id: str,
        fencing_token: int,
        *,
        now: datetime | None = None,
    ) -> bool:
        """Cross the irreversible dispatch boundary while the lease is valid."""
        if not isinstance(worker_id, str) or not worker_id.strip() or len(worker_id) > 100:
            raise ValueError("worker_id must contain 1-100 non-whitespace characters.")
        if type(fencing_token) is not int or fencing_token < 1:
            raise ValueError("fencing_token must be a positive integer.")
        reference_time = now
        if reference_time is not None and (
            not isinstance(reference_time, datetime)
            or reference_time.tzinfo is None
            or reference_time.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            # For real-time calls, sample time after acquiring the write lock
            # so lock contention cannot extend a worker's lease.
            timestamp = (
                reference_time or datetime.now(timezone.utc)
            ).astimezone(timezone.utc).isoformat()
            job = connection.execute(
                """SELECT status, worker_id, fencing_token, lease_expires_at
                FROM gateway_execution_jobs WHERE operation_id = ?""",
                (operation_id,),
            ).fetchone()
            if (
                job is None
                or job["status"] != "LEASED"
                or job["worker_id"] != worker_id
                or job["fencing_token"] != fencing_token
                or not job["lease_expires_at"]
                or job["lease_expires_at"] <= timestamp
            ):
                connection.commit()
                return False
            operation = connection.execute(
                """SELECT operations.status, policies.chain_id
                FROM gateway_operations AS operations
                JOIN policies ON policies.policy_id = operations.policy_id
                WHERE operations.operation_id = ?""",
                (operation_id,),
            ).fetchone()
            if (
                operation is None
                or operation["status"] != "APPROVED"
                or (
                    operation["chain_id"] is not None
                    and operation["chain_id"].startswith("eip155:")
                )
            ):
                connection.commit()
                return False
            job_cursor = connection.execute(
                """UPDATE gateway_execution_jobs
                SET status = 'DISPATCH_STARTED', lease_expires_at = NULL,
                    updated_at = ?
                WHERE operation_id = ? AND status = 'LEASED'
                  AND worker_id = ? AND fencing_token = ?
                  AND lease_expires_at > ?""",
                (timestamp, operation_id, worker_id, fencing_token, timestamp),
            )
            if job_cursor.rowcount != 1:
                connection.commit()
                return False
            operation_cursor = connection.execute(
                """UPDATE gateway_operations SET status = 'EXECUTING', updated_at = ?
                WHERE operation_id = ? AND status = 'APPROVED'""",
                (timestamp, operation_id),
            )
            if operation_cursor.rowcount != 1:
                raise RuntimeError("Operation state changed while starting execution.")
            self._insert_gateway_event(
                connection, operation_id, "APPROVED", "EXECUTING",
                "DISPATCH_STARTED", "worker", worker_id,
                "Worker durably marked dispatch as started; this job must not be replayed.",
                timestamp,
            )
            connection.commit()
            return True
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def complete_execution_job(
        self,
        operation_id: str,
        worker_id: str,
        fencing_token: int,
        status: str,
        result: str | None = None,
        *,
        no_side_effect_confirmed: bool = False,
    ) -> bool:
        """Persist a worker result only while its dispatch fence is current."""
        if status not in {"SUCCEEDED", "FAILED", "UNKNOWN"}:
            raise ValueError("Invalid terminal gateway operation status.")
        if result is not None and (not isinstance(result, str) or len(result) > 1000):
            raise ValueError("Gateway operation result must be a string of at most 1000 characters.")
        if not isinstance(worker_id, str) or not worker_id.strip() or len(worker_id) > 100:
            raise ValueError("worker_id must contain 1-100 non-whitespace characters.")
        if type(fencing_token) is not int or fencing_token < 1:
            raise ValueError("fencing_token must be a positive integer.")
        if type(no_side_effect_confirmed) is not bool:
            raise ValueError("no_side_effect_confirmed must be a boolean.")
        if status == "FAILED" and not no_side_effect_confirmed:
            raise ValueError("FAILED requires confirmation that no side effect occurred.")
        if status != "FAILED" and no_side_effect_confirmed:
            raise ValueError("No-side-effect confirmation is valid only for FAILED.")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT operations.policy_id, operations.status,
                          jobs.status AS job_status, jobs.worker_id,
                          jobs.fencing_token
                FROM gateway_operations AS operations
                JOIN gateway_execution_jobs AS jobs
                  ON jobs.operation_id = operations.operation_id
                WHERE operations.operation_id = ?""",
                (operation_id,),
            ).fetchone()
            if (
                row is None
                or row["status"] != "EXECUTING"
                or row["job_status"] != "DISPATCH_STARTED"
                or row["worker_id"] != worker_id
                or row["fencing_token"] != fencing_token
            ):
                connection.commit()
                return False

            timestamp = datetime.now(timezone.utc).isoformat()
            operation_cursor = connection.execute(
                """UPDATE gateway_operations
                SET status = ?, result = ?, updated_at = ?
                WHERE operation_id = ? AND status = 'EXECUTING'""",
                (status, result, timestamp, operation_id),
            )
            if operation_cursor.rowcount != 1:
                connection.commit()
                return False
            job_cursor = connection.execute(
                """UPDATE gateway_execution_jobs
                SET status = ?, worker_id = NULL, lease_expires_at = NULL,
                    updated_at = ?
                WHERE operation_id = ? AND status = 'DISPATCH_STARTED'
                  AND worker_id = ? AND fencing_token = ?""",
                ("COMPLETED" if status in {"SUCCEEDED", "FAILED"} else "UNKNOWN",
                 timestamp, operation_id, worker_id, fencing_token),
            )
            if job_cursor.rowcount != 1:
                raise RuntimeError("Execution job fencing changed during completion.")

            safe_reason = (
                "Worker executor completed successfully." if status == "SUCCEEDED"
                else "Trusted worker executor confirmed no side effect occurred." if status == "FAILED"
                else "Worker execution outcome is uncertain."
            )
            self._insert_gateway_event(
                connection, operation_id, "EXECUTING", status,
                "EXECUTION_COMPLETED", "worker", worker_id, safe_reason, timestamp,
            )

            if status in {"SUCCEEDED", "FAILED"}:
                next_reservation_status = "SETTLED" if status == "SUCCEEDED" else "RELEASED"
                reservation = connection.execute(
                    """UPDATE daily_reservations SET reservation_status = ?
                    WHERE policy_id = ? AND request_id = ?
                      AND allowed = 1 AND reservation_status = 'RESERVED'""",
                    (next_reservation_status, row["policy_id"], f"gateway:{operation_id}"),
                )
                if reservation.rowcount != 1:
                    raise RuntimeError("Gateway operation has no active budget reservation to settle or release.")
                event_type = "RESERVATION_SETTLED" if status == "SUCCEEDED" else "RESERVATION_RELEASED"
                event_reason = (
                    "Approved budget reservation was committed after successful worker execution."
                    if status == "SUCCEEDED"
                    else "Budget reservation was released after the trusted worker confirmed no side effect."
                )
                self._insert_gateway_event(
                    connection, operation_id, status, status, event_type,
                    "worker", worker_id, event_reason, timestamp,
                )
            connection.commit()
            return True
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def get_gateway_execution_status(self, operation_id: str) -> str | None:
        connection = self._connect()
        try:
            row = connection.execute(
                "SELECT status FROM gateway_execution_jobs WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
        finally:
            connection.close()
        return None if row is None else str(row["status"])

    def claim_gateway_operation(
        self,
        operation_id: str,
        agent_token: str,
    ) -> bool | None:
        """Authenticate the current token and claim APPROVED atomically.

        Return None when credentials are invalid, False when the operation is
        not claimable, and True only after the EXECUTING transition commits.
        """
        if not isinstance(agent_token, str) or not agent_token or agent_token.strip() != agent_token:
            return None
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT gateway_operations.status, policies.agent_token_hash,
                          policies.chain_id, jobs.status AS job_status
                FROM gateway_operations
                JOIN policies ON policies.policy_id = gateway_operations.policy_id
                LEFT JOIN gateway_execution_jobs AS jobs
                  ON jobs.operation_id = gateway_operations.operation_id
                WHERE gateway_operations.operation_id = ?""",
                (operation_id,),
            ).fetchone()
            if row is None:
                connection.commit()
                return False
            supplied_hash = hashlib.sha256(agent_token.encode("utf-8")).hexdigest()
            stored_hash = row["agent_token_hash"]
            if not stored_hash or not hmac.compare_digest(stored_hash, supplied_hash):
                connection.commit()
                return None
            if (
                row["status"] != "APPROVED"
                or (
                    row["chain_id"] is not None
                    and row["chain_id"].startswith("eip155:")
                )
                or (row["job_status"] is not None and row["job_status"] != "QUEUED")
            ):
                connection.commit()
                return False
            timestamp = datetime.now(timezone.utc).isoformat()
            cursor = connection.execute(
                """UPDATE gateway_operations
                SET status = 'EXECUTING', updated_at = ?
                WHERE operation_id = ? AND status = 'APPROVED'""",
                (timestamp, operation_id),
            )
            if cursor.rowcount == 1:
                connection.execute(
                    """UPDATE gateway_execution_jobs
                    SET status = 'DISPATCH_STARTED',
                        fencing_token = fencing_token + 1,
                        worker_id = 'inline-gateway',
                        lease_expires_at = NULL,
                        updated_at = ?
                    WHERE operation_id = ? AND status = 'QUEUED'""",
                    (timestamp, operation_id),
                )
            if cursor.rowcount == 1:
                self._insert_gateway_event(
                    connection, operation_id, "APPROVED", "EXECUTING",
                    "EXECUTION_CLAIMED", "system", "gateway",
                    "Gateway atomically claimed the operation for execution.", timestamp,
                )
            connection.commit()
            return cursor.rowcount == 1
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def complete_gateway_operation(
        self,
        operation_id: str,
        status: str,
        result: str | None = None,
        *,
        no_side_effect_confirmed: bool = False,
    ) -> bool:
        """Persist an execution outcome and its budget effect atomically.

        FAILED is accepted only from a trusted executor path that explicitly
        confirms no side effect occurred. UNKNOWN deliberately keeps the
        reservation active.
        """
        if status not in {"SUCCEEDED", "FAILED", "UNKNOWN"}:
            raise ValueError("Invalid terminal gateway operation status.")
        if result is not None and (not isinstance(result, str) or len(result) > 1000):
            raise ValueError("Gateway operation result must be a string of at most 1000 characters.")
        if type(no_side_effect_confirmed) is not bool:
            raise ValueError("no_side_effect_confirmed must be a boolean.")
        if status == "FAILED" and no_side_effect_confirmed is not True:
            raise ValueError("FAILED requires confirmation that no side effect occurred.")
        if status != "FAILED" and no_side_effect_confirmed:
            raise ValueError("No-side-effect confirmation is valid only for FAILED.")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            operation = connection.execute(
                """SELECT policy_id, status, allowed
                FROM gateway_operations WHERE operation_id = ?""",
                (operation_id,),
            ).fetchone()
            if operation is None or operation["status"] != "EXECUTING":
                connection.commit()
                return False

            timestamp = datetime.now(timezone.utc).isoformat()
            cursor = connection.execute(
                """UPDATE gateway_operations
                SET status = ?, result = ?, updated_at = ?
                WHERE operation_id = ? AND status = 'EXECUTING'""",
                (status, result, timestamp, operation_id),
            )
            if cursor.rowcount != 1:
                connection.commit()
                return False

            connection.execute(
                """UPDATE gateway_execution_jobs
                SET status = ?, worker_id = NULL, lease_expires_at = NULL, updated_at = ?
                WHERE operation_id = ? AND status = 'DISPATCH_STARTED'""",
                ("COMPLETED" if status in {"SUCCEEDED", "FAILED"} else "UNKNOWN",
                 timestamp, operation_id),
            )

            safe_reason = (
                "Executor completed successfully." if status == "SUCCEEDED"
                else "Trusted executor confirmed that no side effect occurred." if status == "FAILED"
                else "Execution outcome is uncertain."
            )
            self._insert_gateway_event(
                connection, operation_id, "EXECUTING", status,
                "EXECUTION_COMPLETED", "system", "gateway", safe_reason, timestamp,
            )

            if status in {"SUCCEEDED", "FAILED"}:
                next_reservation_status = "SETTLED" if status == "SUCCEEDED" else "RELEASED"
                reservation = connection.execute(
                    """UPDATE daily_reservations
                    SET reservation_status = ?
                    WHERE policy_id = ? AND request_id = ?
                      AND allowed = 1 AND reservation_status = 'RESERVED'""",
                    (next_reservation_status, operation["policy_id"], f"gateway:{operation_id}"),
                )
                if reservation.rowcount != 1:
                    raise RuntimeError("Gateway operation has no active budget reservation to settle or release.")
                event_type = "RESERVATION_SETTLED" if status == "SUCCEEDED" else "RESERVATION_RELEASED"
                event_reason = (
                    "Approved budget reservation was committed after successful execution."
                    if status == "SUCCEEDED"
                    else "Budget reservation was released after the trusted executor confirmed no side effect."
                )
                self._insert_gateway_event(
                    connection, operation_id, status, status, event_type,
                    "system", "gateway", event_reason, timestamp,
                )

            connection.commit()
            return True
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def get_gateway_operation(
        self,
        policy_id: str,
        idempotency_key: str,
    ) -> dict[str, object] | None:
        connection = self._connect()
        try:
            row = connection.execute(
                """SELECT operations.*, reservations.reservation_status AS reservation_status,
                       jobs.status AS execution_status
                FROM gateway_operations AS operations
                LEFT JOIN daily_reservations AS reservations
                  ON reservations.policy_id = operations.policy_id
                 AND reservations.request_id = 'gateway:' || operations.operation_id
                LEFT JOIN gateway_execution_jobs AS jobs
                  ON jobs.operation_id = operations.operation_id
                WHERE operations.policy_id = ? AND operations.idempotency_key = ?""",
                (policy_id, idempotency_key),
            ).fetchone()
        finally:
            connection.close()
        return None if row is None else self._gateway_operation(row)

    def get_gateway_operation_by_id(self, operation_id: str) -> dict[str, object] | None:
        connection = self._connect()
        try:
            row = connection.execute(
                """SELECT operations.*, reservations.reservation_status AS reservation_status,
                       jobs.status AS execution_status,
                       authorizations.operation_id AS evm_authorization_id,
                       authorizations.revoked_at AS evm_authorization_revoked_at,
                          authorizations.expired_at AS evm_authorization_expired_at,
                          authorizations.claimed_at AS evm_authorization_claimed_at
                FROM gateway_operations AS operations
                LEFT JOIN daily_reservations AS reservations
                  ON reservations.policy_id = operations.policy_id
                 AND reservations.request_id = 'gateway:' || operations.operation_id
                LEFT JOIN gateway_execution_jobs AS jobs
                  ON jobs.operation_id = operations.operation_id
                LEFT JOIN evm_authorizations AS authorizations
                  ON authorizations.operation_id = operations.operation_id
                WHERE operations.operation_id = ?""",
                (operation_id,),
            ).fetchone()
        finally:
            connection.close()
        return None if row is None else self._gateway_operation(row)

    def list_gateway_operation_events(self, operation_id: str) -> list[dict[str, object]] | None:
        connection = self._connect()
        try:
            exists = connection.execute(
                "SELECT 1 FROM gateway_operations WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
            if exists is None:
                return None
            rows = connection.execute(
                """SELECT event_id, operation_id, previous_status, new_status,
                          event_type, actor_type, actor_id, reason, created_at,
                          previous_hash, event_hash
                FROM gateway_operation_events
                WHERE operation_id = ? ORDER BY event_id""",
                (operation_id,),
            ).fetchall()
        finally:
            connection.close()
        return [dict(row) for row in rows]

    def verify_gateway_operation_events(self, operation_id: str) -> dict[str, object] | None:
        """Verify an operation's event hash chain and its trusted in-database head."""
        connection = self._connect()
        try:
            operation = connection.execute(
                """SELECT audit_event_count, audit_head_hash
                FROM gateway_operations WHERE operation_id = ?""",
                (operation_id,),
            ).fetchone()
            if operation is None:
                return None
            rows = connection.execute(
                """SELECT event_id, operation_id, previous_status, new_status,
                          event_type, actor_type, actor_id, reason, created_at,
                          previous_hash, event_hash
                FROM gateway_operation_events
                WHERE operation_id = ? ORDER BY event_id""",
                (operation_id,),
            ).fetchall()
        finally:
            connection.close()

        previous_hash = _GATEWAY_EVENT_GENESIS
        for row in rows:
            if row["previous_hash"] != previous_hash:
                return {
                    "valid": False,
                    "event_count": len(rows),
                    "expected_event_count": operation["audit_event_count"],
                    "first_invalid_event_id": row["event_id"],
                    "reason_code": "PREVIOUS_HASH_MISMATCH",
                    "head_hash": operation["audit_head_hash"],
                }
            try:
                expected_hash = self._gateway_event_hash(
                    row["event_id"], row["operation_id"], row["previous_status"],
                    row["new_status"], row["event_type"], row["actor_type"],
                    row["actor_id"], row["reason"], row["created_at"], previous_hash,
                )
            except (TypeError, ValueError, UnicodeError):
                return {
                    "valid": False,
                    "event_count": len(rows),
                    "expected_event_count": operation["audit_event_count"],
                    "first_invalid_event_id": row["event_id"],
                    "reason_code": "EVENT_DATA_INVALID",
                    "head_hash": operation["audit_head_hash"],
                }
            if not isinstance(row["event_hash"], str) or row["event_hash"] != expected_hash:
                return {
                    "valid": False,
                    "event_count": len(rows),
                    "expected_event_count": operation["audit_event_count"],
                    "first_invalid_event_id": row["event_id"],
                    "reason_code": "EVENT_HASH_MISMATCH",
                    "head_hash": operation["audit_head_hash"],
                }
            previous_hash = expected_hash

        if len(rows) != operation["audit_event_count"]:
            reason_code = "EVENT_COUNT_MISMATCH"
        elif previous_hash != operation["audit_head_hash"]:
            reason_code = "HEAD_HASH_MISMATCH"
        else:
            return {
                "valid": True,
                "event_count": len(rows),
                "expected_event_count": operation["audit_event_count"],
                "first_invalid_event_id": None,
                "reason_code": None,
                "head_hash": operation["audit_head_hash"],
            }

        return {
            "valid": False,
            "event_count": len(rows),
            "expected_event_count": operation["audit_event_count"],
            "first_invalid_event_id": None,
            "reason_code": reason_code,
            "head_hash": operation["audit_head_hash"],
        }

    def reconcile_gateway_operation_unknown(
        self, operation_id: str, actor_id: str, reason: str
    ) -> bool:
        if not isinstance(actor_id, str) or not actor_id.strip() or len(actor_id) > 100:
            raise ValueError("Audit actor_id must contain 1-100 non-whitespace characters.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
            raise ValueError("Reconciliation reason must contain 1-500 non-whitespace characters.")
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            timestamp = datetime.now(timezone.utc).isoformat()
            cursor = connection.execute(
                """UPDATE gateway_operations
                SET status = 'UNKNOWN', result = ?, updated_at = ?
                WHERE operation_id = ? AND status = 'EXECUTING'""",
                ("Manually reconciled; outcome remains unknown.", timestamp, operation_id),
            )
            if cursor.rowcount == 1:
                connection.execute(
                    """UPDATE gateway_execution_jobs
                    SET status = 'UNKNOWN', worker_id = NULL,
                        lease_expires_at = NULL, updated_at = ?
                    WHERE operation_id = ? AND status IN ('LEASED', 'DISPATCH_STARTED')""",
                    (timestamp, operation_id),
                )
            if cursor.rowcount == 1:
                self._insert_gateway_event(
                    connection, operation_id, "EXECUTING", "UNKNOWN",
                    "MANUAL_RECONCILIATION", "owner", actor_id,
                    reason.strip(), timestamp,
                )
            connection.commit()
            return cursor.rowcount == 1
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def recover_stale_gateway_operations(
        self,
        stale_after_seconds: int,
        *,
        limit: int = 100,
        now: datetime | None = None,
        actor_id: str = "owner-recovery",
        reason: str = "Operation exceeded the stale execution threshold; outcome remains unknown.",
    ) -> list[str]:
        """Atomically move stale EXECUTING operations to UNKNOWN.

        This is detection/reconciliation only: it never invokes an executor or
        releases a reservation. A normal completion racing this method wins
        only if its transaction commits first.
        """
        if type(stale_after_seconds) is not int or not 60 <= stale_after_seconds <= 604800:
            raise ValueError("stale_after_seconds must be an integer between 60 and 604800.")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be an integer between 1 and 100.")
        if not isinstance(actor_id, str) or not actor_id.strip() or len(actor_id) > 100:
            raise ValueError("Audit actor_id must contain 1-100 non-whitespace characters.")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
            raise ValueError("Recovery reason must contain 1-500 non-whitespace characters.")
        reference_time = now or datetime.now(timezone.utc)
        if reference_time.tzinfo is None or reference_time.utcoffset() is None:
            raise ValueError("now must be timezone-aware.")
        cutoff = (reference_time.astimezone(timezone.utc) - timedelta(seconds=stale_after_seconds)).isoformat()

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """SELECT operation_id FROM gateway_operations
                WHERE status = 'EXECUTING' AND updated_at <= ?
                ORDER BY updated_at, operation_id LIMIT ?""",
                (cutoff, limit),
            ).fetchall()
            recovered: list[str] = []
            timestamp = datetime.now(timezone.utc).isoformat()
            for row in rows:
                operation_id = row["operation_id"]
                cursor = connection.execute(
                    """UPDATE gateway_operations
                    SET status = 'UNKNOWN', result = ?, updated_at = ?
                    WHERE operation_id = ? AND status = 'EXECUTING' AND updated_at <= ?""",
                    ("Stale execution recovered; outcome remains unknown.", timestamp, operation_id, cutoff),
                )
                if cursor.rowcount != 1:
                    continue
                connection.execute(
                    """UPDATE gateway_execution_jobs
                    SET status = 'UNKNOWN', worker_id = NULL,
                        lease_expires_at = NULL, updated_at = ?
                    WHERE operation_id = ? AND status = 'DISPATCH_STARTED'""",
                    (timestamp, operation_id),
                )
                self._insert_gateway_event(
                    connection, operation_id, "EXECUTING", "UNKNOWN",
                    "STALE_OPERATION_RECOVERY", "owner", actor_id, reason.strip(), timestamp,
                )
                recovered.append(operation_id)
            connection.commit()
            return recovered
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()

    def mark_gateway_operation_unknown(self, operation_id: str) -> bool:
        """Backward-compatible trusted-internal helper."""
        return self.reconcile_gateway_operation_unknown(
            operation_id, "legacy-internal", "Legacy internal reconciliation."
        )

    def _evaluate_and_reserve(
        self,
        policy_id: str,
        amount: Decimal | str,
        recipient: str,
        request_id: str,
        now: datetime | None = None,
        agent_token: str | None = None,
    ) -> Decision | None:
        """Atomically authenticate (when supplied), evaluate, and reserve budget."""
        if isinstance(amount, (bool, float)):
            raise ValueError(
                "amount must be a Decimal or decimal string, not a float."
            )
        transaction_amount = Decimal(amount)
        if now is not None and (
            not isinstance(now, datetime)
            or now.tzinfo is None
            or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")

        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            # Sample real time only after acquiring the write lock so a
            # request blocked across UTC midnight is charged to its commit day.
            reference_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
            utc_day = reference_time.date().isoformat()
            policy_row = connection.execute(
                """SELECT max_transaction, daily_limit, allowed_recipients, chain_id, max_gas_cost, max_gas_limit, max_fee_per_gas,
                          agent_token_hash, policy_version, policy_hash
                FROM policies WHERE policy_id = ?""",
                (policy_id,),
            ).fetchone()
            if policy_row is None:
                connection.commit()
                return None
            if agent_token is not None:
                stored_hash = policy_row["agent_token_hash"]
                supplied_hash = hashlib.sha256(agent_token.encode("utf-8")).hexdigest()
                if not stored_hash or not hmac.compare_digest(stored_hash, supplied_hash):
                    connection.commit()
                    return None
            policy = self._policy(policy_row)
            if policy.chain_id is not None and policy.chain_id.startswith("eip155:"):
                raise ValueError("EVM policies must use EVM transaction evaluation.")
            normalised_recipient = normalize_recipient(recipient, policy.chain_id)

            previous = connection.execute(
                """SELECT amount, recipient, allowed, reason_code, reason
                FROM daily_reservations WHERE policy_id = ? AND request_id = ?""",
                (policy_id, request_id),
            ).fetchone()
            if previous is not None:
                if (
                    Decimal(previous["amount"]) != transaction_amount
                    or previous["recipient"] != normalised_recipient
                ):
                    raise IdempotencyConflict(
                        "request_id has already been used with a different transaction."
                    )
                decision = self._decision(previous)
                connection.commit()
                return decision

            usage = connection.execute(
                """SELECT amount FROM daily_reservations
                WHERE policy_id = ? AND utc_day = ? AND allowed = 1
                  AND reservation_status IN ('RESERVED', 'SETTLED')""",
                (policy_id, utc_day),
            ).fetchall()
            # Aggregate reservations with the same exact precision used by
            # the policy engine; the default Decimal context can round totals.
            with localcontext() as context:
                context.prec = EXACT_ARITHMETIC_PRECISION
                daily_reserved = sum(
                    (Decimal(row["amount"]) for row in usage), Decimal("0")
                )
            request = TransactionRequest(
                transaction_amount, normalised_recipient, daily_reserved
            )
            decision = check_transaction(request, policy)
            connection.execute(
                """INSERT INTO daily_reservations
                (policy_id, request_id, utc_day, amount, recipient, allowed, reason_code, reason, reservation_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    policy_id,
                    request_id,
                    utc_day,
                    str(transaction_amount),
                    normalised_recipient,
                    int(decision.allowed),
                    decision.reason_code.value,
                    decision.reason,
                    "SETTLED" if decision.allowed else "NOT_RESERVED",
                ),
            )
            connection.commit()
            return decision
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.close()