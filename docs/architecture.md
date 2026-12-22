# AgentGuard — MVP Architecture

## Goal

AgentGuard is an experimental, simulation-only policy evaluation service for proposed crypto transactions from AI agents. It does not connect to wallets, sign transactions, or submit blockchain transactions.

## API evaluation flow

The backward-compatible HTTP policy-check flow remains:

1. The policy owner creates a policy through `POST /policies` using the owner token.
2. The API generates a cryptographically random agent token, stores only its SHA-256 hash with the policy, and returns the raw token once.
3. The agent submits the policy ID, request ID, amount, recipient, and its token in the `Authorization: Bearer` header to `POST /check-transaction`.
4. The API hashes the supplied token and compares it with the hash stored for that policy. Missing, invalid, and cross-policy tokens receive the same HTTP 401 response.
5. The SQLite store serializes evaluation and reservation in a write transaction.
6. The API returns an `ALLOW` or `DENY` decision with a stable reason code.

## Gateway API and demo flow

The canonical `examples/demo_agent.py` exercises the authenticated HTTP Gateway endpoint. The agent process does not open SQLite or receive an executor reference.

1. The demo creates a policy through the local API.
2. Each proposal is converted into the core immutable `ActionIntent`.
3. The demo submits the policy ID, exact decimal amount, recipient, agent token, and a unique `Idempotency-Key` to `POST /gateway/operations`.
4. The API loads the policy's stored chain context. It does not accept caller-supplied chain IDs, policy limits, daily-spent values, or executor parameters.
5. The API authenticates the token to obtain policy context, then the store reauthenticates atomically while binding the idempotency key, evaluating policy, reserving budget, creating the operation, and enqueueing its job.
6. The API returns the persisted operation state. An allowed operation remains `APPROVED` while its separate execution-job state is `QUEUED`; the HTTP request never invokes an executor.
7. A separate worker atomically leases a `QUEUED` job (or an expired pre-dispatch `LEASED` job), incrementing its fencing token. Two workers cannot own the same current lease.
8. Immediately before invoking the executor, the worker atomically verifies its worker ID, fencing token, and unexpired lease, then moves the job to `DISPATCH_STARTED` and the operation to `EXECUTING`. This is the no-replay boundary.
9. The worker persists `SUCCEEDED`, `FAILED`, or `UNKNOWN` only if its fencing token is still current and the operation remains `EXECUTING`. Executor exceptions and arbitrary return data are not stored.

Operation states are `APPROVED`, `DENIED`, `EXECUTING`, `SUCCEEDED`, `FAILED`, `UNKNOWN`, and `CANCELLED`. Job states are `QUEUED`, `LEASED`, `DISPATCH_STARTED`, `COMPLETED`, `UNKNOWN`, and `CANCELLED`. A trusted executor may return a typed `ExecutionOutcome`; `FAILED` is accepted only when its contract confirms no side effect occurred.

An expired `LEASED` job can be reclaimed because the worker has not crossed the dispatch boundary; its fencing token increments, so the previous worker cannot start. Once `DISPATCH_STARTED` is durable, the job is never automatically re-leased. A crash between persisting this state and actually calling the executor can therefore produce zero execution attempts. A crash after an external side effect but before result persistence leaves an ambiguous operation; stale recovery moves it to `UNKNOWN`, retains the reservation, and fences late worker completion.

Idempotency keys are globally unique within the SQLite database. Reuse with a different policy or canonical intent conflicts. Gateway reservations use a random operation-scoped reservation ID rather than the caller-provided key, avoiding collisions with legacy `/check-transaction` request IDs.

The gateway is an in-process application boundary on the API server, not a Python sandbox. Malicious code with the same process privileges can still import internal modules or use independent execution capabilities. The legacy `/check-transaction` endpoint remains a separate evaluation/reservation path and does not execute actions.

## Components

### Policy Engine

The deterministic policy engine checks, in order:

1. Maximum transaction amount.
2. Daily spending limit.
3. Recipient allowlist.

It uses Python `Decimal` for monetary arithmetic and remains independent of HTTP and database code. Its pure-Python `TransactionRequest` still accepts a `daily_spent` value; the HTTP API no longer accepts that field.

### Chain identifiers and address handling

The initial chain-aware implementation is EVM-first. A policy may optionally carry a CAIP-2 chain identifier in the `eip155` namespace, such as `eip155:1` or `eip155:8453`. The chain identifier is bound to the policy; transaction requests cannot override it.

When a policy has an EVM chain identifier, allowed and proposed recipients must have the 20-byte hexadecimal address shape (`0x` plus 40 hexadecimal characters). They are canonicalized to lowercase for allowlist and idempotency comparisons. EIP-55 checksum verification and live chain verification are not implemented. Unsupported namespaces, including Solana, are rejected rather than silently treated as EVM.

A policy without `chain_id` remains in legacy mode and keeps the original case-insensitive arbitrary-identifier behavior. This is a compatibility path, not the recommended mode for new chain-aware integrations.

### SQLite Policy Store

Implemented in `agentguard.storage.SQLitePolicyStore`.

Public methods:

- `create_policy(policy, agent_token_hash=None) -> policy_id`
- `authenticate_agent(policy_id, token) -> bool`
- `rotate_agent_token(policy_id, token_hash) -> bool`
- `get_policy(policy_id) -> Policy | None`
- `evaluate_and_reserve(policy_id, amount, recipient, request_id) -> Decision | None`
- `begin_gateway_operation(intent, agent_token, idempotency_key) -> operation | None`
- `claim_execution_job(worker_id, lease_seconds=30) -> job | None`
- `start_execution_job(operation_id, worker_id, fencing_token) -> bool`
- `complete_execution_job(operation_id, worker_id, fencing_token, status, result=None) -> bool`
- `get_gateway_execution_status(operation_id) -> str | None`
- `claim_gateway_operation(...) -> bool | None` and `complete_gateway_operation(...)` — retained for the legacy in-process helper, not used by the HTTP API.
- `get_gateway_operation(policy_id, idempotency_key) -> operation | None`
- `get_gateway_operation_by_id(operation_id) -> operation | None`
- `list_gateway_operation_events(operation_id) -> events | None`
- `verify_gateway_operation_events(operation_id) -> result | None`
- `reconcile_gateway_operation_unknown(operation_id, actor_id, reason) -> bool`

Policy limits and transaction amounts are stored as decimal strings. Recipient allowlists are stored as JSON. The nullable `policies.chain_id` column binds a policy to its chain; older databases are migrated with `chain_id = NULL` and therefore remain in legacy mode. The `policies.agent_token_hash` column stores only a SHA-256 hexadecimal digest; raw agent tokens are never written to SQLite. The `daily_reservations` table records each request's UTC date, amount, recipient, decision, and reservation lifecycle state (`RESERVED`, `SETTLED`, `RELEASED`, or `NOT_RESERVED`).

### Durable execution jobs and worker

The API's `POST /gateway/operations` path is enqueue-only. The operation row, daily-budget reservation, audit event, and `gateway_execution_jobs` outbox row are created in the same SQLite `BEGIN IMMEDIATE` transaction. An allowed API response is `status: APPROVED` and `execution_status: QUEUED`; denial creates no job.

Implemented in `agentguard.worker.ExecutionWorker` and `agentguard.storage.SQLitePolicyStore`.

The worker uses the following job lifecycle:

- `QUEUED`: durably waiting for a worker.
- `LEASED`: one worker owns a bounded pre-dispatch lease.
- `DISPATCH_STARTED`: the worker has crossed the no-automatic-replay boundary.
- `COMPLETED`: a terminal `SUCCEEDED` or trusted `FAILED` result was persisted.
- `UNKNOWN`: execution may have started, but its outcome cannot be safely established.
- `CANCELLED`: an approved job was cancelled before `DISPATCH_STARTED`, for example during agent-token rotation. Its pre-dispatch lease is invalidated and its active reservation is released.

Claiming a job runs under `BEGIN IMMEDIATE`. A lease is reclaimable only while the job is still `LEASED` and its expiry has passed. Each claim increments a monotonically increasing fencing token. Before calling the executor, the worker must atomically prove that its worker ID and fencing token still match and that its lease has not expired. That transition changes the operation from `APPROVED` to `EXECUTING` and the job to `DISPATCH_STARTED`.

After dispatch starts, a job is never automatically reclaimed. If the process crashes before it calls the executor, the operation may never execute; this is an intentional safety trade-off. If a side effect occurs but its result is not persisted, recovery changes the operation and job to `UNKNOWN`, keeps the reservation, and prevents a late worker from persisting a result. A stale worker cannot complete after its job has been fenced by recovery.

Run the worker with `agentguard-worker`; use `agentguard-worker --once` to process at most one queued job. The API and worker must point to the same SQLite file via `AGENTGUARD_DB_PATH`.

The print-only executor only prints a simulation. A future executor can return `ExecutionOutcome`; it must return `FAILED` only when its own verification contract establishes that no side effect occurred. Arbitrary executor return values and exception messages are not stored; ambiguous outcomes are recorded as `UNKNOWN`.

The older in-process `TrustedExecutionGateway` helper remains available for direct internal use and its existing tests, but the HTTP API no longer invokes it. Do not wire an external executor into that in-process path.

Every operation creation and subsequent status transition is accompanied by an append-only `gateway_operation_events` row in the same SQLite transaction. Events include transition, actor type/identifier, bounded reason, and timestamp, but never credentials or arbitrary executor data. Each event is linked to the preceding event for the same operation with a versioned SHA-256 hash chain. The operation row stores the expected event count and current chain head, allowing `verify_gateway_operation_events()` to detect altered events, broken links, reordered or deleted middle events, and truncated tails. Existing event histories are backfilled once during schema migration and become a new baseline; this cannot prove that pre-migration history was authentic. The hash chain and its head are stored in the same SQLite database, so an administrator able to rewrite the database can recompute both. External checkpoints are required to detect a coordinated rewrite of the complete history and its head. Existing operations are migrated with a `LEGACY_IMPORT` event that explicitly states earlier transitions are unavailable. During the worker-outbox schema migration, legacy operations that are still `APPROVED` and allowed are backfilled as `QUEUED` execution jobs with an `EXECUTION_JOB_BACKFILL` audit event. Operations in `EXECUTING`, `UNKNOWN`, or terminal states are never re-enqueued.

The owner-authenticated API can inspect an operation, its reservation state, and its events through `GET /gateway/operations/{operation_id}/events`; `GET /gateway/operations/{operation_id}/events/verify` returns the hash-chain integrity result. An owner can reconcile only `EXECUTING -> UNKNOWN`, with a required reason. The owner can also explicitly recover a bounded batch of stale `EXECUTING` operations through `POST /gateway/operations/recover-stale`, using a caller-supplied age threshold and audit reason. The operation selection, `EXECUTING -> UNKNOWN` transitions, and per-operation audit events commit in one `BEGIN IMMEDIATE` transaction. Recovery never invokes an executor, never releases a reservation, and is not triggered automatically at application startup. Completion racing recovery is serialized; whichever transaction commits first determines the final state. There is deliberately no manual API transition to `SUCCEEDED` or `FAILED`. A trusted executor may return a typed `ExecutionOutcome`; `FAILED` is accepted only when that executor's contract confirms no side effect occurred. Exceptions, unsupported outputs, and ambiguous outcomes remain `UNKNOWN`, so their reservations are not released. Reconciliation never authorizes another execution attempt. The hash chain provides tamper evidence against accidental changes and partial edits, not protection against a database or host administrator.

The gateway is not a sandbox and does not protect against malicious same-process Python code. The demo is wired through the gateway, but the legacy HTTP `/check-transaction` endpoint is not. The authenticated gateway HTTP endpoint, wallet, signer, RPC, broadcasting, and real-fund execution remain distinct concerns.

### Agent token lifecycle

- Tokens are generated with Python's cryptographically secure `secrets.token_urlsafe(32)`.
- A new policy creation response returns its raw agent token once.
- The owner can rotate a token through `POST /policies/{policy_id}/rotate-agent-token`, authenticated by `AGENTGUARD_ADMIN_TOKEN`.
- Rotation replaces the hash immediately. The previous token stops authenticating as soon as the update commits.
- In the same `BEGIN IMMEDIATE` transaction, rotation cancels the policy's approved jobs in `QUEUED` or `LEASED`, marks their operations `CANCELLED`, increments the job fencing token, clears the worker lease, releases the active daily reservation, and records audit events.
- Jobs at `DISPATCH_STARTED` or later are not cancelled automatically. Their external outcome may already be uncertain, so their reservation remains active; they require the existing inspection/reconciliation process rather than automatic replay or release.
- The raw token is not returned by any read endpoint and must be saved by the caller when created or rotated.
- Token hashes are compared with `hmac.compare_digest`.
- Existing policies from databases created before this column was introduced receive a nullable `agent_token_hash` column through a schema migration. Those policies remain stored, but agent requests are denied until the owner rotates a token for them.

This is a simple per-policy shared-secret mechanism. It is not a user identity system and does not prove that the caller controls the wallet or funds associated with a recipient.

### Atomic daily-budget accounting

The store uses SQLite `BEGIN IMMEDIATE` to serialize each check-and-reserve operation. It reads the current day's allowed reservations, sums their decimal strings with Python `Decimal`, evaluates the new request, and inserts the decision before committing.

Reservations are grouped by policy and UTC calendar day. Usage resets at 00:00 UTC. Only allowed decisions consume daily budget. Denied decisions are also persisted so their idempotency keys replay consistently.

The primary key `(policy_id, request_id)` provides idempotency:

- Same key and same amount/recipient: replay the original decision without reserving again.
- Same key with a different amount or recipient: HTTP 409 conflict.
- The same key remains bound to its original decision even across a UTC day boundary.

An allowed legacy `/check-transaction` decision remains a committed daily-budget reservation for backward compatibility. Gateway operations create a `RESERVED` row. On `SUCCEEDED`, the operation and reservation atomically transition to `SETTLED`; on a typed trusted-executor `FAILED` outcome, they atomically transition to `RELEASED` only when the executor confirms no side effect occurred. `UNKNOWN` and manual reconciliation to `UNKNOWN` keep the reservation active. Reservation state changes are recorded in the operation audit log in the same SQLite transaction. The reservation day remains the UTC day on which it was created, even if execution completes after midnight. These states describe budget accounting, not blockchain settlement or proof that funds moved.

### API

The FastAPI application is created by `create_app(store=None, admin_token=None, evm_finality_verifier=None)`. Tests can inject an isolated store, token, and verifier. The module exports `app` for Uvicorn. When both `AGENTGUARD_SEPOLIA_RPC_PRIMARY_URL` and `AGENTGUARD_SEPOLIA_RPC_SECONDARY_URL` are configured, the app constructs the read-only dual-provider verifier; configuring only one URL fails startup.

#### POST /policies

Requires `Authorization: Bearer <AGENTGUARD_ADMIN_TOKEN>`. If the token is unset or empty, policy creation fails closed with HTTP 401.

Creates a policy and returns `policy_id`, policy values, the optional `chain_id`, and a one-time `agent_token`. Only the token hash is stored. When `chain_id` is an EVM CAIP-2 identifier, the API validates all allowlist addresses before creating the policy.

#### POST /policies/{policy_id}/rotate-agent-token

Requires the owner token. Replaces the policy's agent-token hash and returns the new raw token once. Unknown policy IDs return HTTP 404 to the authenticated owner.

#### POST /check-transaction

Requires `Authorization: Bearer <agent-token>` associated with the policy ID in the request. Accepts only:

- `policy_id`
- `request_id`
- `amount`
- `recipient`

For EVM-bound policies, the recipient must be a valid 20-byte hexadecimal EVM address. Caller-supplied `daily_spent` and policy overrides are rejected. Missing, invalid, and cross-policy credentials all return HTTP 401 without revealing whether a policy ID exists. Reusing an idempotency key with a different payload returns HTTP 409.

### POST /gateway/operations

The Gateway endpoint accepts an agent bearer token, a required `Idempotency-Key` header, and a body containing only `policy_id`, `amount` (decimal string), and `recipient`.

The API first performs an authenticated policy-context lookup to obtain the stored `chain_id`. This lookup is not the execution authorization: the store reauthenticates atomically while creating the operation, reserving budget, and inserting the execution job. A token revoked before this transaction cannot enqueue an operation.

The caller cannot provide chain context, policy limits, daily-spent values, executor configuration, or other extra fields. The route constructs ActionIntent with the chain ID loaded from policy storage and calls the store's atomic enqueue method. It does not invoke `TrustedExecutionGateway` or an executor.
ActionIntent currently requires canonical UUID policy IDs. Newly created policies satisfy this; older migrated policies with non-UUID identifiers can continue using `/check-transaction` but are not accepted by the gateway endpoint.

Responses include the operation ID, operation status, execution-job status, allow/deny decision, reason code, and timestamps. An approved action initially returns `APPROVED` with `execution_status: QUEUED`; a denial returns `DENIED` with `NOT_QUEUED`. Invalid credentials return HTTP 401 without disclosing policy existence; conflicting idempotency reuse returns HTTP 409; invalid input returns HTTP 422; storage errors return HTTP 503.

The route is simulation-only. The separate `agentguard-worker` process invokes the print-only executor. `SUCCEEDED` means that simulation executor returned; it is not evidence of a blockchain transaction or real-world side effect. The legacy `/check-transaction` endpoint remains a separate evaluation/reservation path.

## EVM RPC evidence and settlement

The read-only Sepolia JSON-RPC adapter and `ChainStateVerifier` are implemented in [agentguard.chains.rpc](../src/agentguard/chains/rpc.py). The verifier corroborates chain identity, finalized checkpoints, the complete supported Type 2 transaction, receipt, and canonical inclusion block across two configured providers. Provider agreement is corroboration, not cryptographic proof or Ethereum consensus.

The API reads provider configuration from `AGENTGUARD_SEPOLIA_RPC_PRIMARY_URL` and `AGENTGUARD_SEPOLIA_RPC_SECONDARY_URL`; both must be set together and must not be identical. Optional bounds are `AGENTGUARD_SEPOLIA_RPC_REQUEST_TIMEOUT_SECONDS` (default 5), `AGENTGUARD_SEPOLIA_RPC_RETRIES` (default 1), `AGENTGUARD_SEPOLIA_RPC_MAX_PROVIDER_LAG_BLOCKS` (default 2), `AGENTGUARD_SEPOLIA_RPC_MAX_FINALIZED_AGE_SECONDS` (default 1800), and `AGENTGUARD_SEPOLIA_RPC_OVERALL_TIMEOUT_SECONDS` (default 10). Provider URLs are validated as HTTPS endpoints (loopback HTTP is permitted for local testing); credentials are not accepted as URL userinfo.

`SQLitePolicyStore.settle_evm_authorization(operation_id, tx_hash, verifier)` is an internal storage primitive; no public HTTP settlement endpoint is exposed. It reconstructs the transaction from the persisted authorization snapshot, performs RPC reads without holding a SQLite write lock, then re-reads the snapshot and validates policy, claim, reservation, nonce occupancy, and chain-pause state under `BEGIN IMMEDIATE`.

On accepted finality it inserts append-only `evm_settlements` evidence, changes the original maximum-debit reservation to `SETTLED` without rewriting its amount or reservation day, changes nonce occupancy to `CONSUMED`, and appends the audit event in the same transaction. Actual fee is calculated with Python integers as `gas_used * effective_gas_price`; a reverted transaction records zero transferred value but still accounts for gas. Actual spend is attributed to the canonical inclusion UTC day. EVM settled holds are replaced by actual debit in EVM budget aggregation; generic Decimal reservation semantics remain unchanged.

Canonical block disagreement creates append-only incident evidence and durably pauses Sepolia. New EVM authorizations and claims fail closed while paused. The bounded finality watcher and owner-authenticated manual reconciliation control plane are implemented below; automatic unpause, settlement reversal, and nonce/reservation release remain prohibited. Transient RPC errors and all unresolved evidence failures retain the full reservation and nonce occupancy.

## Security scope and limitations

AgentGuard is not a wallet security system. It does not hold keys, sign transactions, or broadcast transactions, and it cannot stop malicious code from bypassing the gateway or API. Agent tokens authenticate access to the policy-evaluation endpoint and in-process gateway; they are not proof of wallet ownership. The generic Worker / ActionIntent simulation lifecycle remains separate from EVM authorization and settlement. The EVM settlement primitive is not exposed through a public endpoint and must not be treated as a production custody or wallet security control. Do not use this system as the sole control protecting real funds.

## Technology

- Python
- FastAPI
- SQLite
- pytest

## What we are NOT building yet

- Policy update or deletion endpoints
- Wallet connections, private keys, signing, broadcasting, or mainnet transactions
- User accounts, OAuth, JWT, or a full permissions system
- Rate limiting and public production deployment hardening
- Token, DAO, or own blockchain


## External Gateway checkpoints

The checkpoint format and its integrity, snapshot, and verification rules are specified in [docs/external-checkpoints.md](external-checkpoints.md). New exports use v2 and persist a local checkpoint registry anchor; v1 documents remain readable but cannot claim completeness verification. Owner-authenticated API endpoints export canonical checkpoint JSON and verify supplied documents against the local database. Export and verification use one SQLite transaction so installation identity, snapshot watermark, operation rows, event counts, and event hashes come from a consistent snapshot.

- `POST /gateway/checkpoints/export` returns the checkpoint as an `application/json` document. The optional `previous_checkpoint_json` body field links a new checkpoint to the immediately preceding document; omit it only for the genesis checkpoint.
- `POST /gateway/checkpoints/verify` accepts `checkpoint_json` and, for sequence numbers greater than one, `previous_checkpoint_json`. Checkpoint JSON is passed as a string so duplicate object keys can be rejected during parsing.

Checkpoint verification validates the document schema and hash, installation identity, predecessor link, every checkpointed operation's complete current local event chain, and the event hash at the checkpointed prefix position. For v2, a locally stored registry anchor and snapshot event watermark also let the verifier compare the exact operation set present at export time; later-created operations and appended events do not invalidate an older checkpoint. V1 documents remain readable but report `completeness_verified: false`.

The endpoints require the owner/admin bearer token. No checkpoint is published or stored externally by AgentGuard, and no GitHub credentials are held. The owner must retain the returned JSON independently. A checkpoint hash is not a signature or proof of publisher identity; anyone able to rewrite the database and every external copy can still replace the history.


## EVM finality watcher

`agentguard.chains.watcher.EVMFinalityWatcher` provides a bounded, one-batch re-verification primitive for accepted Sepolia settlements. Each scan reconstructs the authorized transaction from the immutable persisted authorization snapshot, then asks the configured dual-provider verifier to re-check the settlement receipt, inclusion block, and the checkpoint hash accepted when the settlement was recorded.

The watcher compares both the original inclusion block and the original accepted finalized checkpoint against current provider observations. It does not trust a newer finalized head alone: a previously accepted checkpoint changing is a finality incident even if both providers now agree on a later head.

Run the continuous process with `agentguard-finality-watcher`; use `agentguard-finality-watcher --once` to process at most one durable batch. Configure both `AGENTGUARD_SEPOLIA_RPC_PRIMARY_URL` and `AGENTGUARD_SEPOLIA_RPC_SECONDARY_URL`, and point `AGENTGUARD_DB_PATH` to the same SQLite file used by the API. The endpoint URLs must be distinct and should be operated by genuinely independent RPC providers; different URLs alone do not establish provider independence. The process must be supervised by the deployment environment (for restart after crashes and machine reboot). Its default lease is 300 seconds, so a different worker process can resume an abandoned scan after lease expiry. Polling interval, batch size, lease, and worker ID are configurable CLI arguments.

The one-shot `run_once()` primitive processes one bounded batch. The supervised `agentguard-finality-watcher` process uses `run_durable_once()` with a persistent SQLite scan cursor, a fixed rowid watermark per cycle, and a leased, monotonically fenced worker claim. It commits cursor progress only after every row in that batch has either passed verification or had its failure incident durably recorded. An unexpected exception leaves the cursor unchanged; after the lease expires, another process resumes from the last committed cursor. Concurrent claims are serialized and stale workers cannot advance the cursor. Newly appended settlements are picked up in the next scan cycle, not mixed into the current watermark. Repeated identical observations map to a deterministic incident ID. Incident insertion, durable Sepolia pause, and the operation audit event commit atomically. Audit failure rolls back the incident and pause together.

RPC verification failures create an incident and retain the pause. A successful scan does not clear an existing pause. The watcher never changes settlement evidence, reverses actual debit, releases reservations, frees nonce occupancy, or resumes the chain.

The owner-authenticated `GET /gateway/evm/finality` endpoint exposes the active Sepolia pause, bounded incident history, persisted provider observations, and incident/settlement counts. It accepts bounded `limit` and `offset` query parameters; the endpoint is read-only and does not clear pauses. `POST /gateway/evm/finality/reconcile` requires the active pause incident ID and a non-empty operator reason. It rechecks every accepted settlement against both configured providers, appends per-settlement immutable evidence and audit events, then atomically appends a resolution record and removes the pause only if the settlement snapshot and incident-ledger watermark remain unchanged. The request is bounded to 100 settlements and a calculated 60-second verification budget; exceeding either limit fails closed and leaves the chain paused. Any provider failure, invalid evidence, concurrent new incident, audit failure, or database race also leaves the pause active. A new attempt gets a new reconciliation ID and must recheck all settlements again. The existing shared admin bearer token identifies only the single owner/admin principal (`owner-api`); it does not distinguish multiple human operators. Two RPC providers still provide corroboration rather than independent consensus proof.
