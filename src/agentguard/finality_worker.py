"""Supervised process entry point for periodic EVM finality rechecks."""

from __future__ import annotations

import argparse
import os
import time
import uuid

from agentguard.api import _build_evm_finality_verifier_from_env
from agentguard.chains.watcher import EVMFinalityWatcher
from agentguard.storage import SQLitePolicyStore


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run the AgentGuard Sepolia finality watcher."
    )
    parser.add_argument(
        "--db-path",
        default=os.getenv("AGENTGUARD_DB_PATH", "agentguard.db"),
        help="SQLite database path (defaults to AGENTGUARD_DB_PATH or agentguard.db).",
    )
    parser.add_argument(
        "--worker-id",
        default=f"finality-watcher-{uuid.uuid4()}",
        help="Unique identifier for this watcher process.",
    )
    parser.add_argument("--batch-size", type=int, default=10)
    parser.add_argument("--lease-seconds", type=int, default=300)
    parser.add_argument("--poll-interval", type=float, default=15.0)
    parser.add_argument(
        "--once",
        action="store_true",
        help="Process at most one durable batch and exit.",
    )
    args = parser.parse_args()

    if not 1 <= args.batch_size <= 100:
        parser.error("--batch-size must be between 1 and 100.")
    if not 10 <= args.lease_seconds <= 900:
        parser.error("--lease-seconds must be between 10 and 900.")
    if not 0.1 <= args.poll_interval <= 3600:
        parser.error("--poll-interval must be between 0.1 and 3600 seconds.")

    verifier = _build_evm_finality_verifier_from_env()
    if verifier is None:
        parser.error(
            "Both AGENTGUARD_SEPOLIA_RPC_PRIMARY_URL and "
            "AGENTGUARD_SEPOLIA_RPC_SECONDARY_URL must be configured."
        )

    minimum_lease = verifier.overall_timeout_seconds + 5
    if args.lease_seconds < minimum_lease:
        parser.error(
            "--lease-seconds must exceed the verifier timeout budget "
            f"({minimum_lease:g} seconds for the current RPC configuration)."
        )

    watcher = EVMFinalityWatcher(
        SQLitePolicyStore(args.db_path),
        verifier,
        batch_size=args.batch_size,
    )

    while True:
        result = watcher.run_durable_once(
            args.worker_id,
            lease_seconds=args.lease_seconds,
        )
        if result is None:
            if args.once:
                return
            time.sleep(args.poll_interval)
            continue

        print(
            "Finality watcher batch: "
            f"checked={result.checked_count}, "
            f"incidents={len(result.incident_ids)}, "
            f"more={result.has_more}"
        )
        if args.once:
            return
        if not result.has_more:
            time.sleep(args.poll_interval)


if __name__ == "__main__":
    main()
