"""Bounded re-verification of accepted Sepolia settlement evidence."""
from __future__ import annotations

from dataclasses import dataclass
import json
from datetime import datetime, timezone
from typing import Protocol

from agentguard.chains.rpc import ChainStateVerifier, RPCProviderError
from agentguard.storage import SQLitePolicyStore


class _SettlementVerifier(Protocol):
    @property
    def overall_timeout_seconds(self) -> float: ...

    def verify_persisted_settlement(
        self,
        tx_hash: str,
        authorized_transaction: object,
        accepted_checkpoint_number: int,
        accepted_checkpoint_hash: str,
        accepted_inclusion_number: int,
        accepted_inclusion_hash: str,
    ) -> object: ...


@dataclass(frozen=True)
class WatcherRun:
    checked_count: int
    incident_ids: tuple[str, ...]
    next_offset: int
    has_more: bool


class EVMFinalityWatcher:
    """Run one bounded scan; scheduling and process supervision stay external."""

    def __init__(
        self,
        store: SQLitePolicyStore,
        verifier: ChainStateVerifier,
        *,
        batch_size: int = 50,
    ) -> None:
        if not isinstance(store, SQLitePolicyStore):
            raise ValueError("store must be a SQLitePolicyStore.")
        if not isinstance(verifier, ChainStateVerifier):
            raise ValueError("verifier must be a configured ChainStateVerifier.")
        if type(batch_size) is not int or not 1 <= batch_size <= 100:
            raise ValueError("batch_size must be between 1 and 100.")
        self._store = store
        self._verifier: _SettlementVerifier = verifier
        self._batch_size = batch_size

    def run_durable_once(
        self,
        worker_id: str,
        *,
        lease_seconds: int = 300,
        now: datetime | None = None,
    ) -> WatcherRun | None:
        """Process one batch using a persistent cursor and fenced SQLite lease.

        A failed observation is advanced only after its incident evidence commits.
        Unexpected failures leave the cursor unchanged so the batch is retried.
        """
        minimum_lease = self._verifier.overall_timeout_seconds + 5
        if lease_seconds < minimum_lease:
            raise ValueError(
                "lease_seconds must exceed the verifier's complete per-settlement timeout budget."
            )
        claim = self._store.claim_evm_finality_watch(
            worker_id, lease_seconds=lease_seconds, now=now
        )
        if claim is None:
            return None
        cursor = int(claim["cursor_rowid"])
        watermark = int(claim["scan_watermark_rowid"])
        fencing_token = int(claim["fencing_token"])
        rows = self._store.get_evm_settlements_for_watch(
            self._batch_size,
            after_rowid=cursor,
            through_rowid=watermark,
        )
        incident_ids: list[str] = []
        timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
        for row in rows:
            if row["snapshot_error"] is not None:
                result = self._store.record_evm_finality_incident(
                    row["settlement_id"],
                    "PERSISTED_EVIDENCE_INVALID",
                    {
                        "error_code": "PERSISTED_EVIDENCE_INVALID",
                        "settlement_id": row["settlement_id"],
                        "transaction_hash": row["tx_hash"],
                        "accepted_checkpoint_number": str(row["accepted_checkpoint_number"]),
                        "accepted_checkpoint_hash": row["accepted_checkpoint_hash"],
                        **({"revision_id": row["revision_id"]} if row["revision_id"] is not None else {}),
                        **({"revision_number": str(row["revision_number"])} if row["revision_number"] is not None else {}),
                        "provider_observations": "[]",
                        "observed_at": timestamp,
                    },
                    now=now,
                )
                incident_ids.append(str(result["incident_id"]))
                if not self._store.advance_evm_finality_watch(
                    worker_id,
                    fencing_token,
                    last_rowid=None,
                    scan_complete=False,
                    lease_seconds=lease_seconds,
                    now=now,
                ):
                    raise RuntimeError("EVM finality watcher lease was lost during a batch.")
                continue
            try:
                self._verifier.verify_persisted_settlement(
                    row["tx_hash"],
                    row["transaction"],
                    row["accepted_checkpoint_number"],
                    row["accepted_checkpoint_hash"],
                    row["receipt_block_number"],
                    row["receipt_block_hash"],
                )
            except RPCProviderError as error:
                result = self._store.record_evm_finality_incident(
                    row["settlement_id"],
                    "FINALITY_RECHECK_FAILED",
                    {
                        "error_code": error.code.value,
                        "provider_id": error.provider_id,
                        "settlement_id": row["settlement_id"],
                        "transaction_hash": row["tx_hash"],
                        "accepted_checkpoint_number": str(row["accepted_checkpoint_number"]),
                        "accepted_checkpoint_hash": row["accepted_checkpoint_hash"],
                        **({"revision_id": row["revision_id"]} if row["revision_id"] is not None else {}),
                        **({"revision_number": str(row["revision_number"])} if row["revision_number"] is not None else {}),
                        "provider_observations": json.dumps(
                            [
                                {
                                    "provider_id": provider_id,
                                    "block_number": block_number,
                                    "block_hash": block_hash,
                                }
                                for provider_id, block_number, block_hash in error.observations
                            ],
                            ensure_ascii=True,
                            separators=(",", ":"),
                            sort_keys=True,
                        ),
                        "observed_at": timestamp,
                    },
                    now=now,
                )
                incident_ids.append(str(result["incident_id"]))

            if not self._store.advance_evm_finality_watch(
                worker_id,
                fencing_token,
                last_rowid=None,
                scan_complete=False,
                lease_seconds=lease_seconds,
                now=now,
            ):
                raise RuntimeError("EVM finality watcher lease was lost during a batch.")

        last_rowid = int(rows[-1]["settlement_rowid"]) if rows else None
        scan_complete = len(rows) < self._batch_size
        advanced = self._store.advance_evm_finality_watch(
            worker_id,
            fencing_token,
            last_rowid=last_rowid,
            scan_complete=scan_complete,
            lease_seconds=lease_seconds,
            now=now,
        )
        if not advanced:
            raise RuntimeError("EVM finality watcher lease was lost before cursor advancement.")
        return WatcherRun(
            checked_count=len(rows),
            incident_ids=tuple(incident_ids),
            next_offset=0 if scan_complete else last_rowid or cursor,
            has_more=not scan_complete,
        )

    def run_once(
        self,
        *,
        offset: int = 0,
        now: datetime | None = None,
    ) -> WatcherRun:
        """Recheck at most one batch; callers advance offset between bounded runs."""
        if type(offset) is not int or offset < 0 or offset > 10_000_000:
            raise ValueError("offset must be a non-negative bounded integer.")
        if now is not None and (
            not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")
        rows = self._store.get_evm_settlements_for_watch(self._batch_size, offset)
        incident_ids: list[str] = []
        checked = 0
        timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat()
        for row in rows:
            if row["snapshot_error"] is not None:
                result = self._store.record_evm_finality_incident(
                    row["settlement_id"],
                    "PERSISTED_EVIDENCE_INVALID",
                    {
                        "error_code": "PERSISTED_EVIDENCE_INVALID",
                        "settlement_id": row["settlement_id"],
                        "transaction_hash": row["tx_hash"],
                        "accepted_checkpoint_number": str(row["accepted_checkpoint_number"]),
                        "accepted_checkpoint_hash": row["accepted_checkpoint_hash"],
                        **({"revision_id": row["revision_id"]} if row["revision_id"] is not None else {}),
                        **({"revision_number": str(row["revision_number"])} if row["revision_number"] is not None else {}),
                        "provider_observations": "[]",
                        "observed_at": timestamp,
                    },
                    now=now,
                )
                incident_ids.append(str(result["incident_id"]))
                checked += 1
                continue
            try:
                self._verifier.verify_persisted_settlement(
                    row["tx_hash"],
                    row["transaction"],
                    row["accepted_checkpoint_number"],
                    row["accepted_checkpoint_hash"],
                    row["receipt_block_number"],
                    row["receipt_block_hash"],
                )
            except RPCProviderError as error:
                result = self._store.record_evm_finality_incident(
                    row["settlement_id"],
                    "FINALITY_RECHECK_FAILED",
                    {
                        "error_code": error.code.value,
                        "provider_id": error.provider_id,
                        "settlement_id": row["settlement_id"],
                        "transaction_hash": row["tx_hash"],
                        "accepted_checkpoint_number": str(row["accepted_checkpoint_number"]),
                        "accepted_checkpoint_hash": row["accepted_checkpoint_hash"],
                        **({"revision_id": row["revision_id"]} if row["revision_id"] is not None else {}),
                        **({"revision_number": str(row["revision_number"])} if row["revision_number"] is not None else {}),
                        "provider_observations": json.dumps(
                            [
                                {
                                    "provider_id": provider_id,
                                    "block_number": block_number,
                                    "block_hash": block_hash,
                                }
                                for provider_id, block_number, block_hash in error.observations
                            ],
                            ensure_ascii=True,
                            separators=(",", ":"),
                            sort_keys=True,
                        ),
                        "observed_at": timestamp,
                    },
                    now=now,
                )
                incident_ids.append(str(result["incident_id"]))
            checked += 1
        return WatcherRun(
            checked_count=checked,
            incident_ids=tuple(incident_ids),
            next_offset=offset + len(rows),
            has_more=len(rows) == self._batch_size,
        )
