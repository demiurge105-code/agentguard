# RFC: EVM Gateway ↔ External Signer Contract

- **Status:** Proposed — local MVP decisions recorded; awaiting review
- **Version:** 0.2
- **Scope:** Sepolia native ETH transfers only
- **Related implementation:** `docs/evm-gateway-integration.md`, `src/agentguard/authorization/evm.py`
- **Decision required:** Review this contract before implementing signer lifecycle or signing code

## 1. Summary

This RFC defines a future boundary between the AgentGuard EVM Gateway and a separate, user-controlled EVM Signer.

**AgentGuard must never receive, store, or manage a user's wallet private key.** The user controls the Signer and its wallet keys. AgentGuard evaluates policy and issues a narrowly scoped authorization for one immutable transaction. The Signer independently verifies that authorization and signs only the exact approved transaction. A separate Broadcaster submits signed bytes.

This document is a design proposal. It does not claim that a Signer, permit format, expiry, claim endpoint, cryptographic permit signature, or broadcast flow currently exists.

## 2. Current implementation vs. proposed contract

### Implemented today

- `POST /gateway/evm/operations` accepts a Sepolia native ETH transaction proposal.
- The Gateway authenticates the agent token, applies the EVM Policy Engine, and atomically stores the operation, maximum-debit reservation, audit event, and allowed authorization binding.
- The authorization binding stores the full canonical transaction snapshot, including `from_address`; the EIP-1559 signing digest itself does **not** include the sender.
- The owner can revoke an active authorization. Revocation, reservation release, operation timestamp update, and audit event are committed in one SQLite write transaction.
- Operation inspection exposes the authorization state as `ACTIVE`, `REVOKED`, or `NOT_ISSUED`.
- EVM operations are not placed in the generic execution queue.

### Not implemented today

- External Signer authentication or API.
- A cryptographically signed permit.
- Authorization expiry.
- One-time claim/consumption.
- Policy versioning or policy-change invalidation.
- Signer-side durable idempotency.
- Wallet ownership verification, live nonce checks, or signing.
- Broadcasting, receipt tracking, or finality checks.

The current `EVMAuthorizationBinding` is an application data model, not a signed permit and not a signer-ready capability.

## 3. Goals and non-goals

### Goals

1. Keep wallet private keys outside AgentGuard.
2. Bind approval to one exact transaction, one policy revision, one chain, one sender, and one validity window.
3. Ensure the Signer cannot substitute transaction fields supplied by an agent.
4. Make claim and revocation mutually exclusive at one authoritative atomic boundary.
5. Prevent automatic duplicate signing after an ambiguous failure.
6. Keep signing and broadcasting separate.
7. Preserve an auditable history of authorization and lifecycle transitions.

### Initial non-goals

- Mainnet.
- ERC-20 transfers, contract calls, arbitrary calldata, or non-empty access lists.
- AgentGuard wallet custody, wallet creation, key import, or key recovery.
- AgentGuard signing or broadcasting transactions.
- A guarantee against an attacker who controls the AgentGuard host, process, permit-signing key, or authoritative database.
- Cross-chain support or a general-purpose transaction execution framework.

The initial implementation remains restricted to Ethereum Sepolia native ETH transfers.

## 4. Roles and trust boundaries

### AI Agent

- Proposes a transaction to the Gateway.
- Holds only its scoped AgentGuard agent token.
- Never receives wallet private keys or Signer credentials.
- Cannot provide a replacement transaction to the Signer after approval.

### AgentGuard Gateway

- Authenticates the agent and evaluates the configured policy.
- Creates the immutable authorization snapshot and reserves the maximum debit.
- Issues a signed authorization permit after an allowed decision.
- Exposes authenticated authorization inspection and an atomic claim operation to the Signer.
- Serializes claim, expiry, and revocation transitions through the authoritative store.
- Does not sign the Ethereum transaction.

### Permit issuer key

A dedicated AgentGuard key may sign authorization permits. It is **not** a wallet key and must never be reused for Ethereum transaction signing.

The private permit-issuer key must not be stored in the SQLite database beside the records it protects. For the local first release, generate a separate Ed25519 installation key and store it in the operating system's protected credential/secret store (for example, Windows Credential Manager/DPAPI-backed storage, macOS Keychain, or a Linux secret service where available). Do not write the private key to SQLite, a plaintext config file, repository, or logs. If a supported OS secret store is unavailable or locked, fail closed rather than silently falling back to plaintext storage. The Signer pins the corresponding public key and accepted `key_id` for that installation.

Key backup, recovery, and rotation must be explicit. Losing the issuer key may make existing permits unverifiable; key rotation must retain old public keys for verification of still-valid permits while preventing new issuance under retired keys. A future hosted deployment may use a KMS/HSM, but that is not part of the local MVP.

### External Signer

- Is installed, operated, and controlled by the user.
- Holds or accesses the user's wallet private key in a local secure keystore, hardware wallet, or other user-controlled signing facility.
- Authenticates to the Gateway using a dedicated service identity, not the agent token or owner/admin token.
- Retrieves the canonical permit and transaction from the Gateway by authorization ID.
- Verifies the permit, wallet binding, chain, nonce, and exact transaction before signing.
- Persists its own claim/signing journal and never silently signs again after an uncertain result.
- Does not accept arbitrary transaction bytes or replacement fields from the AI Agent.

### Broadcaster

- Receives only a signed raw transaction from the Signer through a separately authenticated interface.
- Submits those exact signed bytes to the configured Sepolia RPC provider.
- Does not possess wallet private keys and cannot alter the signed transaction.
- Tracks broadcast outcomes independently from authorization and signing.

### Trust model

The Gateway is the authority for policy decisions and authorization lifecycle. The Signer is the authority for wallet-key use and signature creation. The Broadcaster is responsible only for transport of already-signed bytes.

A signed permit proves that the permit issuer approved a specific snapshot. It does not, by itself, prove that the authorization is still active or unconsumed. The Signer must perform an online atomic claim with the Gateway before signing.

## 5. Proposed authorization permit

The permit is a signed, short-lived, single-transaction capability. For the first local Signer release, the Gateway must persist the signed permit and make the authorization `ACTIVE` in the **same SQLite transaction** that commits the operation, reservation, audit event, and authorization binding. The Gateway must never commit an `ACTIVE` authorization without its exact signed permit durably stored.

For this local MVP, permit signing uses a local Ed25519 installation key and is expected to be a short, bounded operation. The Gateway may prepare and sign the permit while constructing the write transaction, then insert the exact signed bytes before commit. If signing or persistence fails, the transaction rolls back and no active authorization is created. If the process crashes before commit, no active authorization exists; if it crashes after commit but before replying, an idempotent retry returns the same stored permit. Do not perform remote KMS/HSM calls inside the SQLite write transaction. If remote signing is introduced later, replace this with an explicit durable issuance workflow (for example `PENDING_ISSUANCE` plus an outbox); do not create an `ACTIVE` authorization first and sign it asynchronously.

The permit should contain at least:

| Field | Meaning |
|---|---|
| `permit_version` | Permit schema version |
| `issuer` | Stable AgentGuard installation/issuer identifier |
| `audience` | Intended Signer identity or installation |
| `key_id` | Permit-issuer public key identifier |
| `authorization_id` | Unique authorization identifier |
| `operation_id` | Gateway operation UUID |
| `policy_id` | Policy UUID |
| `policy_version` | Monotonic policy revision |
| `policy_hash` | Hash of the canonical policy snapshot used for evaluation |
| `issued_at` | Server-generated UTC issue time |
| `expires_at` | Server-generated UTC expiry time |
| `jti` | Unique permit identifier for replay detection |
| `chain_id` | Sepolia chain ID |
| `sender` | Expected wallet address |
| `transaction` | Complete canonical transaction fields |
| `tx_digest` | EIP-1559 unsigned signing digest |
| `maximum_gas_cost_wei` | Maximum gas debit |
| `maximum_debit_wei` | Value plus maximum gas debit |
| `decision` | Allowed decision and stable reason code |

All EVM integer quantities in the signed representation should be encoded as canonical base-10 integer strings, not floating-point values. Addresses and hashes must have one canonical representation. UUIDs must use canonical lowercase formatting.

**Decision for the first implementation:** use RFC 8785 JSON Canonicalization Scheme (JCS) and Ed25519 with a detached signature. Sign the exact canonical UTF-8 bytes with a fixed domain-separation prefix, for example `AGENTGUARD-EVM-PERMIT-V1\\0`, followed by the canonical permit bytes. The verifier uses only the configured algorithm; the permit cannot select or negotiate its own algorithm. Include `key_id` for controlled key rotation.

All values that could exceed JavaScript's exact integer range, including wei quantities, nonce, chain ID, gas limit, and fee values, must be encoded as canonical decimal strings before JCS serialization. No JSON floating-point numbers are permitted. Reject duplicate keys, non-canonical encodings, unknown critical fields, malformed strings, and alternate representations. Publish cross-language test vectors covering canonical bytes, signature verification, invalid signatures, and altered fields before implementing the Signer.

The signature covers the entire permit, including sender, audience, policy revision, expiry, and every transaction field.

The current `tx_digest` is the hash of the unsigned EIP-1559 signing payload. It is **not** a signed transaction hash, and it omits `from_address`. Therefore, the Signer must:
1. Verify the permit signature over the full permit.
2. Reconstruct the transaction from the permit's complete fields.
3. Recompute and compare `tx_digest`.
4. Independently compare `sender` with the configured wallet address.
5. Recover the sender from the produced signed transaction and compare it again before releasing the raw transaction to the Broadcaster.

The agent must never be allowed to supply or override the transaction during the claim/signing flow.

## 6. Gateway ↔ Signer API contract

Exact routes and wire schemas are implementation decisions for a later PR. The logical contract is:

### 6.1 Authenticate Signer

**First-release deployment:** the Signer is a separate local process running on the user's computer alongside the AgentGuard Gateway. It communicates over a local protected IPC channel (prefer a Unix domain socket on supported Unix systems; use an equivalent local named pipe on Windows). The socket/pipe must be restricted to the intended OS user and protected with OS access controls. Do not expose the local Signer endpoint on a network interface by default.

The Signer uses a dedicated installation identity. The Gateway must authenticate the local peer using the strongest practical OS-supported peer-credential mechanism and verify that the identity is authorized for this AgentGuard installation. Agent tokens and owner/admin tokens are not acceptable Signer credentials. Do not fall back to unauthenticated localhost HTTP: loopback is not an identity boundary.

This IPC boundary primarily protects against other OS users and accidental network exposure. It does **not** isolate mutually untrusted processes running as the same OS user: malware or another process with equivalent user privileges may be able to access the IPC endpoint or invoke the OS secret store. The local MVP must state this limitation clearly; stronger process isolation requires a separate OS account, sandbox, or hardware-backed user-confirmed signing boundary.

Remote Signer deployments are out of scope for the first release. If introduced later, use mTLS or an equivalent short-lived workload identity with explicit audience, rotation, and revocation; do not simply expose the local IPC endpoint remotely.

The following credentials are not interchangeable:
- agent token: authorizes agent proposal submission only;
- owner/admin token: authorizes owner management operations;
- signer service identity: authorizes Signer-only lifecycle operations.

### 6.2 Fetch and claim authorization

The Signer requests a claim using `authorization_id`, a cryptographically random `claim_id` generated once and durably recorded by the Signer before the first claim request, and its authenticated installation identity. The same `claim_id` must be reused for every retry of that logical claim.

The Gateway must, in one SQLite `BEGIN IMMEDIATE` transaction:

1. Authenticate and authorize the Signer identity for this installation.
2. Load the authorization and its operation/policy context.
3. Verify that the authorization is `ACTIVE`, not revoked, and not expired.
4. Verify that the permit audience matches this Signer.
5. Verify that the policy revision/hash is still current.
6. Atomically transition `ACTIVE -> CLAIMED`, recording the Signer identity, `claim_id`, and claim timestamp.
7. Append the corresponding audit event.
8. Commit before returning the exact stored signed permit and canonical transaction snapshot.

Claim idempotency rules are strict:
- Same authorization + same authenticated Signer + same `claim_id`: return the same persisted claim result and byte-identical permit. This recovers a lost claim response and does not create a new claim.
- Same authorization + same Signer + different `claim_id`: return a conflict; do not create another claim.
- Same authorization + different Signer: return a conflict; no automatic takeover.
- A retry must never change the permit, transaction snapshot, audience, or claim identity.

If any initial check fails, no claim is created and no permit is returned. The Signer must durably store `claim_id` and its local claim state before sending the request. If the response is lost, it may retry with the same `claim_id`. If the Signer later cannot determine whether it invoked the wallet key facility, its local state becomes `UNKNOWN` and it must not sign again even though the Gateway can return the same claim response.

The claim operation is the single serialization point for claim-vs-revoke. A separate read followed by a later claim is unsafe because it creates a time-of-check/time-of-use race.

### 6.3 Status updates

The Signer reports durable lifecycle outcomes using its authenticated service identity and the authorization ID. Updates must be authenticated, idempotent, and constrained to valid state transitions. The Signer must not be able to rewrite the policy decision, transaction snapshot, sender, chain, or permit.

A callback or status update is evidence of the Signer's report, not proof that an external chain accepted or finalized a transaction.

## 7. Authorization lifecycle

Proposed states:

- `ACTIVE`: allowed, issued, unexpired, and not yet claimed.
- `CLAIMED`: atomically reserved for one Signer; signing may have started.
- `SIGNED`: the Signer durably stored the exact signed raw transaction and reported it.
- `BROADCAST`: the Broadcaster reports successful submission of those exact bytes.
- `CONFIRMED`: a later chain-tracking component verifies the required confirmation condition.
- `REVOKED`: owner revoked before claim.
- `EXPIRED`: validity window ended before claim.
- `FAILED`: a pre-signing failure only; a trusted Signer can prove that no signing operation was invoked and no signed bytes exist.
- `UNKNOWN`: a signing or broadcast side effect may have occurred, but the system cannot establish the outcome safely. This state must never be automatically reset to `ACTIVE` or trigger another signature.

Allowed transitions:

| From | To | Rule |
|---|---|---|
| `ACTIVE` | `CLAIMED` | Successful atomic Signer claim |
| `ACTIVE` | `REVOKED` | Owner revokes before claim |
| `ACTIVE` | `EXPIRED` | Expiry observed before claim |
| `CLAIMED` | `SIGNED` | Signer persisted signed bytes and reports success |
| `CLAIMED` | `FAILED` | Signer proves no signing call was made and no signature exists |
| `CLAIMED` | `UNKNOWN` | Signing may have occurred; outcome cannot be proven |
| `SIGNED` | `BROADCAST` | Broadcaster reports submission |
| `SIGNED` | `UNKNOWN` | Broadcast outcome is ambiguous |

There is deliberately no transition from `SIGNED` to `FAILED`: once signed raw bytes exist, they may still be broadcast. A Broadcaster transport error is not proof that the transaction cannot later be submitted.
| `BROADCAST` | `CONFIRMED` | Chain tracker verifies required confirmation |
| `BROADCAST` | `UNKNOWN` | Chain outcome cannot be established |

Terminal states must not be reopened automatically. In particular, `UNKNOWN` must not return to `ACTIVE` or trigger another signing attempt.

### 7.1 Claim vs. revoke race

Both operations must use the same authoritative SQLite database and transaction boundary:

- If revocation commits first, the authorization becomes `REVOKED`; the Signer claim fails.
- If claim commits first, the authorization becomes `CLAIMED`; revocation returns a conflict and cannot promise to stop signing.
- No implementation may perform a non-atomic read/check and then update in a separate transaction.

Once claim succeeds, the Signer may already be about to use the wallet key. A later revoke cannot reliably undo or prevent a signature. The API and UI must communicate this boundary honestly.

### 7.2 Expiry

Expiry is checked using server-generated UTC timestamps, not an agent-provided clock. For the first release, use a **5-minute default TTL** and a **15-minute maximum TTL**. These are conservative starting defaults, not cryptographic guarantees; keep them configurable only within the enforced bound. Expiry prevents a new claim after `expires_at`. It does not cancel an authorization already in `CLAIMED`, and it cannot invalidate a signature that already exists.

Expiry prevents a new claim after `expires_at`. It does not cancel an authorization already in `CLAIMED`, and it cannot invalidate a signature that already exists.

## 8. Signer verification requirements

Before signing, the Signer must:

1. Verify the permit signature against a trusted, pinned AgentGuard permit-issuer public key and accepted `key_id`.
2. Verify issuer, audience, permit version, issue time, expiry, and unique `jti`.
3. Complete the online atomic claim; a locally cached permit is insufficient.
4. Verify the configured wallet address equals the permit sender.
5. Verify the selected wallet/provider is connected to Sepolia (`chain_id = 11155111`).
6. Reconstruct the exact native ETH EIP-1559 transaction from the permit only.
7. Recompute the unsigned signing digest and compare it with `tx_digest`.
8. Verify nonce availability against the Signer's configured chain source and serialize signing per wallet.
9. Enforce fee and gas fields exactly as approved; do not silently raise fees, change nonce, change recipient, or replace the transaction.
10. Sign through the user-controlled key facility.
11. Recover and verify the sender from the signed transaction.
12. Persist the signed result durably before reporting `SIGNED` or releasing bytes to the Broadcaster.

The current Gateway accepts a caller-provided nonce. This is only an intent field, not proof that the nonce is available. The local Signer must serialize all signing attempts per wallet (including attempts across its own processes) and persist a wallet-scoped nonce/signing journal. Immediately before signing, it must query the configured Sepolia provider for the pending nonce and compare it with its durable journal and the approved nonce. If the approved nonce is stale, already consumed, conflicting with another local pending operation, or cannot be verified because providers disagree or are unavailable, fail closed; do not silently substitute a different nonce.

The first release should support one configured authoritative RPC endpoint per wallet, with explicit chain-ID verification. Provider failover must not silently change nonce conclusions. External wallets or applications that can use the same key outside the Signer can still race the nonce; the Signer cannot fully prevent that. Detect conflicts and require reconciliation rather than assuming exclusive control.

## 9. Signer persistence and idempotency

The Signer needs its own durable journal, separate from AgentGuard's SQLite database. For every authorization, it must persist the generated `claim_id` before the first claim request and record enough state to recover safely after a process or machine crash. At minimum it records:

- authorization ID and permit `jti`;
- permit digest and transaction digest;
- configured wallet identity;
- claim result and timestamp;
- signing attempt state;
- signed raw transaction (if safely persisted) and its transaction hash;
- last reported Gateway lifecycle state.

The idempotency key for the Signer workflow is the authorization ID bound to the permit/transaction digest. Reusing an authorization ID with a different permit or transaction digest is a hard conflict.

The Signer must persist an intent/attempt record before invoking the key facility. It must persist signed bytes before reporting success. If it crashes after invoking the key facility but before it can prove whether a signature was produced or durably stored, the result is `UNKNOWN`.

**Never automatically retry signing an authorization whose signing outcome is ambiguous.** Do not release its reservation or reactivate the authorization merely because a timeout elapsed. Recovery requires reconciliation using the Signer's journal and, where relevant, the wallet/chain state. A human may need to decide how to proceed.

This is deliberately conservative: it may require manual recovery after a crash, but it avoids turning uncertainty into an accidental second signing attempt.

## 10. Broadcaster separation

The Signer passes only the exact signed raw transaction to the Broadcaster. The Broadcaster:

- has no wallet private key;
- cannot change the transaction;
- uses a separate service identity;
- records the raw transaction hash and RPC submission outcome;
- may safely retry submission of the **same signed bytes** according to an explicit broadcaster policy, but must never ask for a new signature as a retry mechanism.

A broadcast timeout is not proof that the transaction was not accepted. The Broadcaster must reconcile by transaction hash and chain state before classifying the result. Confirmation/finality rules are outside the initial Signer contract.

## 11. SQLite integrity and threat model

The current hash-chained audit events and SQLite transaction boundaries improve consistency and make accidental or partial changes detectable in ordinary operation. They are not tamper-proof against an attacker with write access to the database: an attacker may rewrite records and recompute local hashes.

The proposed permit signature protects the integrity of the approved transaction snapshot against later database-only modification, provided the permit-issuer private key is held outside the database and was not compromised. It does not independently protect mutable lifecycle state such as revocation, claim, or expiry.

The online claim operation remains dependent on the integrity of the authoritative Gateway service and its state store. A database-write attacker may attempt to alter revocation/claim state. Stronger protection requires additional controls such as restrictive host/file permissions, external signed audit checkpoints, or an independently protected lifecycle/consumption journal. These controls are not implemented today and must not be implied by the permit signature.

Threats and expected handling:

| Threat | Required control / limitation |
|---|---|
| Agent changes transaction after approval | Signer fetches the immutable permit by ID; no transaction payload accepted from agent |
| Agent replays a permit | Online atomic claim, unique `jti`, Signer durable journal |
| Permit snapshot altered in SQLite | Verify permit signature with key stored outside SQLite |
| Revocation races with claim | Same authoritative atomic transaction; first committed transition wins |
| Policy changes after approval | Policy version/hash check at claim; invalidate outstanding active permits |
| Sender spoofing | Compare permit sender to configured wallet and recover sender from signed bytes |
| Wrong chain | Verify Sepolia chain ID at Signer and configured provider |
| Nonce collision | Per-wallet serialization and independent chain-state check |
| Signer crash during signing | Mark `UNKNOWN`; no automatic re-sign or reservation release |
| Broadcaster timeout | Reconcile exact signed transaction hash; do not sign again |
| SQLite write access | Permit signature protects snapshot only; lifecycle tampering remains a separate risk |
| AgentGuard process or permit key compromise | Outside the protection provided by this design; requires host/key security and incident response |

## 12. Policy versioning and invalidation

The current policy model has no explicit revision field and no policy-update endpoint in the inspected implementation. This must be addressed before Signer integration.

The future policy model should have a monotonic `policy_version` and a canonical `policy_hash` covering every rule relevant to the decision, including limits, chain, and recipient allowlist.

When a policy changes:
- increment its version;
- compute the new canonical policy hash;
- invalidate every unclaimed active authorization issued under the previous version;
- release reservations only for authorizations that are safely invalidated before claim;
- append audit events for policy change and authorization invalidation.

A claimed authorization must not be silently reset or treated as unclaimed after a policy update. It follows the same conservative failure and reconciliation rules as other claimed work.

If policy updates remain unsupported, policy records must remain immutable for the lifetime of active authorizations. This is a temporary constraint, not a substitute for versioning in a multi-user production system.

## 13. Audit requirements

Each lifecycle transition must record:
- authorization and operation IDs;
- prior and new state;
- actor identity and actor type (owner, Gateway, Signer, Broadcaster, reconciliation operator);
- server timestamp;
- reason or stable event code;
- permit/transaction digest where applicable;
- Signer identity and claim ID where applicable.

Do not log private keys, raw service credentials, or unnecessary secret material. Treat signed raw transactions and wallet metadata as access-controlled operational data.

## 14. Failure behavior

The system must fail closed when:
- the permit signature or canonical encoding is invalid;
- the Signer identity is unauthenticated or not the permit audience;
- authorization is revoked, expired, already claimed, or policy-stale;
- wallet, sender, chain, transaction digest, or nonce validation fails;
- the Gateway cannot perform the atomic claim;
- the Signer cannot durably record its attempt;
- the Signer cannot determine whether signing occurred.

No automatic fallback may bypass the Gateway or policy checks. No generic worker may dispatch EVM operations. No component may substitute a new transaction because the original transaction failed.

## 15. Implementation sequence

The recommended sequence is:

1. **Review and accept this RFC.** The first-release architecture decisions are recorded in Section 16; do not implement until the remaining gates are reviewed.
2. **Policy revision and invalidation.** Add explicit versioning before any signer consumes permits.
3. **Authorization lifecycle.** Add expiry, atomic claim, terminal states, and claim/revoke race tests without real keys.
4. **Signed permit envelope.** Define canonical encoding, key storage/rotation, and cross-language test vectors.
5. **Mock Signer.** Verify permits and lifecycle behavior without wallet keys or real signing.
6. **User-controlled Sepolia Signer.** Add wallet binding, nonce coordination, signing journal, and sender recovery.
7. **Separate Broadcaster.** Submit only signed bytes and reconcile ambiguous outcomes.
8. **Chain tracking.** Add receipt/confirmation handling only after the previous stages are reliable.

Each stage should be a small, independently reviewed change. Do not implement a real Signer before the RFC, lifecycle, and permit verification contract are accepted.

## 16. Open decisions before implementation

### Resolved for the first local MVP

1. **Deployment:** one local Signer process on the user's computer, alongside AgentGuard. Remote Signer is deferred.
2. **Authentication:** local protected IPC with OS peer identity/access controls. No network listener by default. mTLS/workload identity is deferred until a remote deployment is justified.
3. **Permit issuer key:** separate per-installation Ed25519 key in the OS-protected credential/secret store; never SQLite or plaintext configuration. Key rotation/recovery must be implemented before production use.
4. **TTL:** 5-minute default, 15-minute maximum, enforced by the Gateway.
5. **Encoding/signature:** RFC 8785 JCS canonical JSON + detached Ed25519 signature with fixed domain separation and no algorithm negotiation.
6. **Nonce coordination:** serialize per wallet, persist a local nonce/signing journal, query pending nonce immediately before signing, and fail closed on stale/conflicting/unverifiable state. The first release uses one configured authoritative RPC endpoint per wallet; external use of the same wallet remains a race risk.
7. **Lifecycle integrity:** retain SQLite as the first local authoritative store, enforce OS file permissions, and maintain an independent Signer journal. Explicitly do not claim protection against an attacker who can write the Gateway database or control the host. External signed checkpoints are deferred.

### Remaining implementation gates

- Define and test the exact IPC protocol and OS peer-credential checks for supported platforms.
- Define permit key generation, OS secret-store adapters, rotation, and recovery behavior.
- Define JCS/Ed25519 test vectors and strict parser behavior.
- Define exact nonce reconciliation and safe reservation-release rules after `SIGNED`/`UNKNOWN`.
- Add policy versioning before any Signer integration.

These are implementation gates, not permission to make silent assumptions. The RFC remains **Proposed** until reviewed and accepted.
