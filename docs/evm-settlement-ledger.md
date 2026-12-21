# EVM Settlement Ledger — schema boundary

This document describes the first persistence layer for the Sepolia EVM settlement work.
It does **not** mean that settlement is enabled.

## Separation from legacy accounting

The EVM ledger uses dedicated SQLite tables. It does not reinterpret or rewrite
`daily_reservations`, which remains shared with the legacy Decimal simulation.

All wei, nonce, gas, and block-number quantities are represented as canonical
base-10 strings in SQLite `TEXT` columns. This avoids SQLite's signed 64-bit
integer limit and prevents accidental floating-point arithmetic at the storage
boundary.

## Version 1 tables

- `evm_settlement_schema_versions`: explicit component schema version.
- `evm_settlements`: one immutable accepted settlement per authorization, with
  reservation/inclusion UTC days, maximum and actual debit evidence, receipt,
  finalized checkpoint, provider identities, verifier/spec versions, and the
  normalized evidence snapshot.
- `evm_chain_incidents`: append-only evidence for chain-level incidents.
- `evm_chain_pauses`: durable chain pause state linked to an incident.

Settlement and incident evidence reject UPDATE and DELETE operations at the
database level. A pause is a separate mutable control record; this change only
creates the persistence boundary and does not implement automatic resume.

## Not implemented by this schema change

No API accepts settlement requests yet. No RPC call is made by storage. No
reservation is released, no nonce is consumed, no spend is charged, and no
settlement row is inserted. The atomic transition must be implemented separately
after the storage preconditions and evidence-verification boundary are reviewed.

Two RPC providers remain corroborating sources, not cryptographic proof or
Ethereum consensus. Post-finality reorganization monitoring and authenticated
operator reconciliation remain in follow-up Issue #111.
