# AgentGuard

**An open-source policy engine for evaluating crypto transaction requests from AI agents.**

AgentGuard is an early-stage project that evaluates simulated transaction requests against explicit, testable policies. It provides a Python policy engine, SQLite-backed owner-controlled policy storage, and a local FastAPI interface.

> **Status: experimental, simulation-only.** AgentGuard does not connect to wallets, sign transactions, submit blockchain transactions, or prevent operations that bypass its evaluation flow.

## The problem

AI agents can interact with external tools, but transaction-related actions need clear and testable limits. Developers need a way to evaluate proposed operations against rules such as maximum transaction amounts, daily spending limits, and approved recipients.

## Current capabilities

The current implementation includes:

- A deterministic policy engine.
- A maximum transaction amount check.
- A daily spending limit check.
- A Sepolia EVM policy check that applies the per-transaction limit to transfer value and the daily limit to maximum debit, using wei-denominated values.
- A recipient allowlist with legacy case-insensitive identifiers and chain-aware EVM address validation when a policy specifies an EVM chain.
- Structured `ALLOW` / `DENY` decisions.
- Stable reason codes and human-readable explanations.
- Decimal input validation, including rejection of `NaN`, `sNaN`, and positive or negative infinity.
- SQLite storage for owner-created policies; monetary values are stored as decimal strings.
- Owner-token-protected policy creation and agent-token rotation.
- Per-policy agent tokens; only SHA-256 token hashes are stored.
- A FastAPI endpoint that authenticates an agent before evaluating a request.
- Atomic server-side daily reservations and idempotent request handling.
- An in-process TrustedExecutionGateway with durable operation records and a single atomic execution claim.
- An append-only SQLite event history for gateway operation creation, state transitions, and reservation changes.
- Explicit `RESERVED`, `SETTLED`, `RELEASED`, and `NOT_RESERVED` budget reservation states.
- Atomic settlement after successful execution and release only after a trusted executor confirms no side effect occurred.
- Owner-authenticated operation inspection and manual `EXECUTING -> UNKNOWN` reconciliation.
- Idempotent gateway retries that do not invoke the executor twice, including after an unresolved execution attempt.
- Automated tests and pull-request CI.

The engine checks rules in this order: maximum transaction amount, daily spending limit, then recipient allowlist. The first failed rule determines the denial reason.

## Requirements

- Python 3.10+
- Git

The package currently declares FastAPI and Uvicorn as runtime dependencies. Pytest and HTTPX are included in the optional development dependencies.

## Quick start

Clone the repository and install the package with its development dependencies:

```bash
git clone https://github.com/demiurge105-code/agentguard.git
cd agentguard

python -m venv .venv

# Windows PowerShell
.venv\\Scripts\\Activate.ps1

# macOS / Linux
# source .venv/bin/activate

python -m pip install -e ".[dev]"
```

Run the test suite:

```bash
python -m pytest
```

Run the basic example:

```bash
python examples/basic_check.py
```

The example should print an allowed `Decision`.

## Python usage

```python
from agentguard import Policy, TransactionRequest, check_transaction

policy = Policy(
    max_transaction="50",
    daily_limit="200",
    allowed_recipients=["0xABC"],
)

request = TransactionRequest(
    amount="35",
    recipient="0xABC",
    daily_spent="100",
)

decision = check_transaction(request, policy)
print(decision.to_dict())
```

Amounts and limits should be provided as `Decimal` values or decimal strings, not floats.

## Local API

Start the local FastAPI application:

```bash
uvicorn agentguard.api:app --reload
```

Open the interactive API documentation at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

### Configuration

Set an owner token before creating or rotating policies. Keep it secret and do not commit it:

```bash
# macOS / Linux
export AGENTGUARD_ADMIN_TOKEN="replace-with-a-long-random-secret"

# Windows PowerShell
$env:AGENTGUARD_ADMIN_TOKEN = "replace-with-a-long-random-secret"
```

The SQLite database path can be changed with `AGENTGUARD_DB_PATH`. If unset, the application uses `agentguard.db` in the current working directory. The maximum HTTP request body defaults to 12 MiB and can be changed with `AGENTGUARD_MAX_REQUEST_BODY_BYTES` (a positive integer byte count). The ASGI middleware reads and caps each HTTP request body before invoking FastAPI, including requests to routes that do not consume a body. It buffers up to the configured cap per in-flight request and briefly creates an additional bytes copy, so peak memory per request can approach twice the cap. Deployments should also configure server or reverse-proxy connection limits and request timeouts to control aggregate memory use. Checkpoint input strings are each limited to 5,000,000 characters; the total request-byte limit still applies, and two maximum-length fields are not guaranteed to fit because UTF-8 encoding and JSON overhead affect the byte size.

If `AGENTGUARD_ADMIN_TOKEN` is unset or empty, policy creation and token rotation fail closed with HTTP 401.

### Run the demo agent

Use `examples/demo_agent.py` as the canonical Gateway v1 demo. It creates a policy through the local FastAPI endpoint, builds two immutable `ActionIntent` objects, then submits them over HTTP to `/gateway/operations`.

The demo does **not** call `/check-transaction` and then decide for itself whether to execute. The API authenticates the agent token, evaluates policy, reserves budget, and atomically persists an execution job. It returns without invoking an executor. A separate worker process claims the job and invokes the print-only executor. The agent process never opens the SQLite database or receives an executor reference.

- The first proposal is within the per-transaction limit and should be returned as `APPROVED` with `execution_status: QUEUED`.
- The second proposal exceeds the per-transaction limit and should be returned as `DENIED`; no execution job is created.
- Operation IDs and statuses are printed. The agent token is kept in memory and never printed.

The demo is deterministic; no LLM API key or wallet is required.

Start the API from the repository root in one terminal. Set an owner token before starting it:

```bash
# macOS / Linux
export AGENTGUARD_ADMIN_TOKEN="replace-with-a-long-random-secret"
uvicorn agentguard.api:app --reload
```

Windows PowerShell:

```powershell
$env:AGENTGUARD_ADMIN_TOKEN = "replace-with-a-long-random-secret"
uvicorn agentguard.api:app --reload
```

In a second terminal, from the repository root, set the same owner token and run the demo:

```bash
# macOS / Linux
export AGENTGUARD_ADMIN_TOKEN="replace-with-a-long-random-secret"
python examples/demo_agent.py
```

Windows PowerShell:

```powershell
$env:AGENTGUARD_ADMIN_TOKEN = "replace-with-a-long-random-secret"
python examples/demo_agent.py
```

The API server and worker must use the same `AGENTGUARD_DB_PATH`. The API stores an approved execution job in SQLite and returns `APPROVED` with `execution_status: QUEUED`; it does not call the executor. Start a separate worker process from the repository root:

```bash
agentguard-worker
```

Or run one polling cycle:

```bash
agentguard-worker --once
```

The worker uses the same database path, claims jobs with a bounded lease, and prints simulated execution results. The demo itself only submits proposals; run the worker in a second terminal to process approved jobs. The demo accepts only a loopback API URL; if needed, set `AGENTGUARD_API_URL` to a URL such as `http://localhost:8000`.

All proposals and executor actions are simulations. The print-only executor does not connect to a wallet, sign or broadcast transactions, or move funds. The worker is a separate process, but this is not a hardened sandbox or a distributed execution service. The existing `/check-transaction` API remains available for backward compatibility and is separate from the gateway execution endpoint.

### Create a policy

`POST /policies` requires the owner token:

```http
POST /policies
Authorization: Bearer <your-admin-token>
Content-Type: application/json

{
  "max_transaction": "50",
  "daily_limit": "200",
  "allowed_recipients": ["0xABC", "0xDEF"]
}
```

The response includes a generated `policy_id` and an `agent_token`. **Save the agent token immediately:** the raw token is returned only when the policy is created or its token is rotated. AgentGuard stores only its SHA-256 hash in SQLite and does not provide a way to retrieve the raw token later.

### Chain-aware policies (EVM-first)

New EVM policies can bind their allowlist to a CAIP-2 chain identifier. For example, use `chain_id: "eip155:1"` for Ethereum mainnet or `chain_id: "eip155:8453"` for Base. The chain is stored on the policy, so callers cannot override it on individual transaction checks.

When `chain_id` is present, every allowed recipient and proposed recipient must be a 20-byte hexadecimal EVM address (`0x` followed by 40 hexadecimal characters). Addresses are normalized to lowercase before allowlist and idempotency comparisons. The current implementation validates address shape; it does not verify EIP-55 checksums, query a chain, or prove that the selected chain exists or is reachable.

When `chain_id` is omitted, the policy remains in legacy mode and retains the previous case-insensitive arbitrary-identifier behavior. This preserves existing policies and integrations while new chain-aware integrations opt into EVM validation.

Example policy payload:

```json
{
  "max_transaction": "50",
  "daily_limit": "200",
  "chain_id": "eip155:8453",
  "allowed_recipients": ["0xAbCdEf0123456789AbCdEf0123456789AbCdEf01"]
}
```

### Check a transaction

`POST /check-transaction` requires the agent token associated with the requested policy:

```http
POST /check-transaction
Authorization: Bearer <agent-token>
Content-Type: application/json

{
  "policy_id": "<policy-id-returned-when-created>",
  "amount": "35",
  "recipient": "0xABC",
  "request_id": "agent-run-0001"
}
```

The response contains `allowed`, `reason_code`, and `reason`. Missing, invalid, and cross-policy tokens return HTTP 401 without revealing whether the policy ID exists. The endpoint loads policy limits and recipients from SQLite; callers cannot override them in the request.

### Submit an action through the Gateway

`POST /gateway/operations` evaluates and durably enqueues an approved action. Unlike `/check-transaction`, it creates a gateway operation and a separate execution job, but it never calls an executor inside the API process.

```http
POST /gateway/operations
Authorization: Bearer <agent-token>
Idempotency-Key: <unique-key>
Content-Type: application/json

{
  "policy_id": "<policy-id-returned-when-created>",
  "amount": "25",
  "recipient": "0xABC"
}
```

The caller must provide a globally unique `Idempotency-Key`. Repeating the same key with the same policy and canonical action returns the stored operation and job state without creating a second job. Reusing it with another policy or action returns HTTP 409.

The response includes `operation_id`, operation `status`, `execution_status`, `allowed`, `reason_code`, `reason`, and timestamps. An allowed action is initially returned as `APPROVED` / `QUEUED`; a policy denial is returned as HTTP 200 with status `DENIED` / `NOT_QUEUED`. Invalid or missing credentials return HTTP 401 without revealing whether the policy exists. Invalid payloads return HTTP 422.

The endpoint loads the chain identifier from the stored policy. The request cannot override `chain_id`, limits, daily spending, or executor parameters. Monetary amounts must be decimal strings. Run `agentguard-worker` separately to process queued jobs. The print-only executor's `SUCCEEDED` means the simulation completed, not that a blockchain transaction was sent.

The gateway currently requires canonical UUID policy IDs generated by the current `/policies` endpoint. Older migrated policies with non-UUID IDs remain available through `/check-transaction`, but cannot use the gateway endpoint without a separate migration.

### Inspect and reconcile gateway operations

The owner token can read an operation and its append-only event history using `GET /gateway/operations/{operation_id}` and `GET /gateway/operations/{operation_id}/events`.

An owner can explicitly reconcile a stuck `EXECUTING` operation to `UNKNOWN` after investigation:

```http
POST /gateway/operations/{operation_id}/reconcile
Authorization: Bearer <your-admin-token>
Content-Type: application/json

{
  "reason": "Process restarted; external execution outcome could not be established."
}
```

The reason and owner actor are recorded atomically with the state change. Reconciliation does not prove whether an external side effect occurred and never permits automatic retry. The API intentionally does not allow manual claims of `SUCCEEDED` or `FAILED`. An owner can also recover a bounded batch of stale `EXECUTING` operations using `POST /gateway/operations/recover-stale`; the caller supplies a minimum age threshold (60 seconds to 7 days), a batch limit (1-100), and an audit reason. This endpoint only moves stale operations to `UNKNOWN`; it never retries execution or releases reservations. Recovery is explicit and is not run automatically at application startup. A trusted executor may return a typed `ExecutionOutcome`; it may report `FAILED` only when its own contract establishes that no side effect occurred. Exceptions and unsupported results remain `UNKNOWN`. Existing operation rows receive an explicit `LEGACY_IMPORT` event; their earlier history cannot be reconstructed.

```http
POST /gateway/operations/recover-stale
Authorization: Bearer <your-admin-token>
Content-Type: application/json

{
  "stale_after_seconds": 300,
  "limit": 100,
  "reason": "Process restarted; inspect unresolved execution outcomes."
}
```

Operations are selected by their last update time and recovered in a single SQLite write transaction. A completion racing recovery is serialized: whichever transition commits first wins. A late executor result cannot overwrite an operation already marked `UNKNOWN`.

The existing `/check-transaction` endpoint remains available for policy evaluation and budget reservation without execution.

### Rotate an agent token

`POST /policies/{policy_id}/rotate-agent-token` requires the owner token:

```http
POST /policies/<policy-id>/rotate-agent-token
Authorization: Bearer <your-admin-token>
```

The response contains the new `agent_token` once. Rotation replaces the stored hash immediately, so the previous token stops working. In the same atomic database transaction, AgentGuard also cancels this policy's approved jobs that are still `QUEUED` or `LEASED`, marks their operations `CANCELLED`, invalidates any active worker lease, and releases the associated reserved daily budget. Jobs that have reached `DISPATCH_STARTED` or a later state are not cancelled automatically: an external effect may already have occurred, so their reservation remains active for reconciliation. Save the new token securely.

### Existing databases

On startup, AgentGuard adds the nullable `agent_token_hash` column to an older SQLite `policies` table when needed. Existing policies are preserved, but they have no agent token and therefore cannot be used through `/check-transaction` until the owner rotates a token for each policy.

### Important security limitation

This is still a simulation interface, not a secure transaction-enforcement boundary.

Daily usage is derived from SQLite reservations. Evaluation and reservation run in one serialized write transaction, so concurrent requests cannot collectively reserve more than the daily limit. Gateway operations begin as `RESERVED`; `SUCCEEDED` atomically changes the reservation to `SETTLED`, while a typed trusted-executor `FAILED` outcome can change it to `RELEASED` only when no side effect is confirmed. `UNKNOWN` keeps the reservation active. Legacy `/check-transaction` allowed decisions continue to consume the daily budget. Only allowed requests reserve budget; denied requests do not. Usage is grouped by the UTC day on which the reservation was created. A reservation is budget allocated to an allowed simulated request, not proof that funds were spent or a transaction was broadcast.

Per-policy agent tokens authenticate access to the evaluation API and gateway service. They do not prove that a caller is the legitimate wallet owner. The gateway is currently an in-process service; malicious code with the same process privileges can still bypass it, and the existing /check-transaction endpoint is not routed through the gateway. Do not use this system as the sole control protecting real funds.

## Architecture

The current implementation consists of:

- **Policy and request models** — validate policy limits, transaction amounts, and recipient identifiers.
- **Chain adapters** — validate EVM CAIP-2 chain identifiers and normalize EVM addresses; other chain namespaces are not implemented yet.
- **Policy engine** — evaluates a request and returns a deterministic decision.
- **SQLite policy store** — persists policies, agent-token hashes, daily reservations, gateway operations, and a durable execution-job outbox.
- **Execution worker** — claims queued jobs with expiring pre-dispatch leases and monotonically increasing fencing tokens; only a current worker can cross the dispatch boundary or persist its result.
- **FastAPI interface** — exposes owner-authenticated policy management, the backward-compatible `/check-transaction` endpoint, and an enqueue-only `/gateway/operations` endpoint.
- **Tests and examples** — demonstrate and verify the simulation behaviour.

See [docs/architecture.md](docs/architecture.md) for more detail.

## Roadmap

Planned areas of work include:

1. Stronger audit integrity beyond the application-level append-only event history.
2. External developer feedback and independent security review.
3. Hardening the worker boundary and operational recovery before considering any external executor integration.

The roadmap may change as the project is tested with developers and potential users.

## Contributing

Contributions are welcome from developers interested in Python, backend development, AI agents, Web3, testing, and security.

- Browse [good first issues](https://github.com/demiurge105-code/agentguard/labels/good%20first%20issue).
- Read [CONTRIBUTING.md](CONTRIBUTING.md) before starting.
- Check whether an issue already has an active pull request or a contributor working on it.
- Run `python -m pytest` before submitting a change.

Pull requests automatically run the test suite on the Python versions configured in CI.

This is an unfunded collaborative project. Participation is voluntary; there is no salary or guaranteed future compensation.

## Security

AgentGuard is experimental software and is not currently a wallet security system.

It does not hold keys, sign transactions, submit transactions, or stop an agent from bypassing the API. Do not use an `ALLOW` decision as proof that a transaction is safe.

Never commit private keys, seed phrases, API keys, owner tokens, or agent tokens.

## License

This project is licensed under the [MIT License](LICENSE).
