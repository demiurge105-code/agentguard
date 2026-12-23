# EVM Settlement and Reorganization Evidence Schema

This document describes the persistence boundary for the current Sepolia EVM
settlement implementation and the append-only schema foundation for future
post-finality reorganization recovery. The new revision/accounting tables do
**not** implement a recovery workflow.

## Separation from legacy accounting

The EVM ledger uses dedicated SQLite tables. It does not reinterpret or rewrite
`daily_reservations`, which remains shared with the legacy Decimal simulation.

All wei, nonce, gas, and block-number quantities are represented as canonical
base-10 strings in SQLite `TEXT` columns. The reorganization schema additionally
enforces the uint256 upper bound. This avoids SQLite's signed 64-bit integer
limit and prevents accidental floating-point arithmetic at the storage boundary.

## Existing settlement schema

The `evm_settlement` component version 1 contains:

- `evm_settlements`: one immutable accepted settlement per authorization, with
  reservation/inclusion UTC days, maximum and actual debit evidence, receipt,
  finalized checkpoint, provider identities, verifier/spec versions, and the
  normalized evidence snapshot.
- `evm_chain_incidents`: append-only evidence for chain-level incidents.
- `evm_chain_pauses`: durable chain pause state linked to an incident.
- `evm_finality_watch_state`: durable watcher cursor, lease, and fencing state.

Settlement and incident evidence reject UPDATE and DELETE operations at the
database level. A pause is a separate mutable control record.

## Reorganization schema component version 2

The separately versioned `evm_reorg_reconciliation` component adds:

- `evm_settlement_revisions`: immutable canonical-evidence revisions. Migration
  backfills revision 0 from each existing `evm_settlements` row without modifying
  the original settlement. Version 2 repairs the version-1 gap by backfilling
  missing revision-zero baselines for settlements accepted before runtime
  baseline creation was added. Every newly accepted settlement now creates
  revision 0 in the same database transaction. Later revisions must extend the
  immediately preceding revision for the same settlement and preserve its
  transaction hash, digest, sender, and nonce.
- `evm_accounting_entries`: append-only exact-wei correction entries. The
  initial schema supports `SETTLEMENT_REVERSAL` credits that reference the
  preceding evidence revision and `REINCLUSION_DEBIT` debits that exactly match
  a newly accepted same-transaction re-inclusion revision.

The database enforces canonical unsigned uint256 strings, revision sequencing,
unique idempotency keys, revision/settlement relationships, exact reversal
references, and UPDATE/DELETE rejection. Revision 0 is a baseline of the
immutable original settlement, not an accounting correction entry.

## Complete finality reconciliation snapshot

The current operator reconciliation snapshot is bound to the complete linked
Sepolia persistence state, not only the settlement and authorization rows. Its
canonical SHA-256 material includes each settlement, authorization, gateway
operation, policy row, budget reservation, nonce occupancy, all settlement
revisions, all accounting entries, the active pause, and the incident records
through the snapshot's initial incident watermark.

The snapshot requires exactly one linked authorization, operation, policy,
reservation, and nonce occupancy for each accepted settlement, and at least
one immutable settlement revision (revision 0). It checks the linked chain,
sender, nonce, transaction digest, policy version/hash, reservation amount/day
and settled status, and consumed nonce status. Missing, ambiguous, or
inconsistent linked records fail closed.

A snapshot is bounded to 100 accepted settlements and 1,000 linked rows.
Exceeding the linked-row bound refuses reconciliation rather than accepting a
partial digest. The initial incident watermark is retained throughout a
reconciliation session. New incidents after that watermark are accepted only
when they are successful settlement checks belonging to that exact session;
all other new incidents invalidate the attempt. This permits multiple
settlement checks without weakening detection of concurrent incidents.

## Explicitly not implemented

This migration installs the schema and maintains revision-zero baselines. It does not:

- verify a re-included transaction or classify reorganization outcomes;
- insert later evidence revisions or accounting entries at runtime;
- calculate daily budget usage from correction entries;
- reconcile wallet-to-policy attribution for externally consumed nonces;
- mutate reservations or nonce occupancy;
- change watcher behavior, create a reconciliation session, or unpause a chain.

Until those later stages are implemented and reviewed, the existing finality
watcher and reconciliation behavior remains unchanged and fail-closed. A genuine
post-finality reorganization must not trigger an automatic debit reversal,
reservation release/recreation, nonce release, or chain unpause.

Two RPC providers remain corroborating sources, not cryptographic proof of
Ethereum consensus. This schema does not change that trust boundary.
