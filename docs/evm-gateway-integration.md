# EVM Gateway Integration v1

**Network scope:** Ethereum Sepolia native ETH transfers only

## Endpoint

`POST /gateway/evm/operations` accepts a policy ID and the unsigned transaction fields (`from_address`, `to`, `nonce`, `max_priority_fee_per_gas`, `max_fee_per_gas`, `gas_limit`, and `value`). It requires the policy's agent Bearer token and an `Idempotency-Key` header.

All numeric transaction fields must be JSON integers. Floats, booleans, strings, negative values, and values outside uint256 are rejected by the transaction model. The encoder currently supports empty calldata and an empty access list only.

## Atomic decision and persistence

Within one SQLite `BEGIN IMMEDIATE` transaction, the Gateway:

1. Loads the policy and verifies the agent token using a constant-time hash comparison.
2. Binds the idempotency key to a canonical intent containing every EVM transaction field.
3. Loads all outstanding EVM reservations, including reservations created on earlier UTC days, plus settled EVM spend attributed to the current UTC day; it refuses to mix these with legacy non-EVM reservations whose units are ambiguous.
4. Evaluates the transaction using the wei-aware EVM Policy Engine.
5. Stores the operation, maximum-debit reservation, audit event, and (only when allowed) the EVM authorization binding.
6. Commits all records together or rolls them all back.

The per-transaction policy limit applies to `value` in wei. The daily limit reserves `value + gas_limit * max_fee_per_gas` in wei. A denied operation is recorded without an active reservation or authorization binding.

## Execution boundary

EVM operations are deliberately **not** inserted into the generic execution queue. The existing worker accepts `ActionIntent` and is not an EVM executor. Generic worker lease and dispatch methods also reject EVM policies, preventing legacy queued or leased EVM operations from crossing the dispatch boundary after this version is deployed. Already-dispatched work cannot be retroactively reversed and requires separate operational inspection. This endpoint does not sign, broadcast, or execute transactions, and `APPROVED` means only that the policy approved the immutable transaction snapshot.

The sender address is supplied by the caller and retained in the binding. It is not authenticated against a wallet in this version. Any future signer must independently bind it to the wallet that will sign.

Generic `/gateway/operations` and `/check-transaction` reservation paths reject EVM policies so they cannot bypass EVM-specific gas accounting.

## Idempotency and migration safety

Changing any transaction field while reusing an idempotency key returns a conflict. Exact retries return the original operation.

Legacy reservations created before EVM-specific accounting cannot safely be interpreted as wei. If such an active reservation exists for the current UTC day, EVM submission fails closed and requires reconciliation rather than guessing its unit.

## Not included

- Private-key custody or signing
- RPC access, broadcasting, receipts, or finality checks
- Mainnet, ERC-20, contract calls, calldata, or access lists
- A configurable standalone gas cap
- Cryptographic protection against an attacker with write access to the local SQLite database

## EVM authorization revocation

An owner can revoke an active EVM authorization with
`POST /gateway/evm/operations/{operation_id}/revoke-authorization`
and a non-empty audit reason. Revocation runs in one SQLite write transaction:
it marks the authorization as revoked, releases its active maximum-debit
reservation, updates the operation timestamp, and appends a hash-chained audit
event. If any step fails, all changes roll back.

The operation's `APPROVED` status remains the historical Policy Engine
decision; the separate authorization status is `REVOKED`. Repeating the same
revocation is idempotent and does not append another event. Only the owner/admin
credential may invoke this endpoint.

This is an application-level state change, not cryptographic revocation. It
does not protect against an attacker who can rewrite the local SQLite database.
Authorization expiry and one-time consumption are intentionally deferred until
a signer integration defines the required lifetime and atomic consumption
boundary. No signer or EVM execution is included.
