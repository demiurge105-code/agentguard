# RFC: EVM Gateway ↔ External Signer Contract

- **Status:** Proposed
- **Version:** 0.1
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

The private permit-issuer key must not be stored in the SQLite database beside the records it protects. Its storage, rotation, backup, and recovery mechanism must be selected before implementation. The Signer pins or otherwise securely obtains the corresponding public key and accepted key identifiers.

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

The permit is a signed, short-lived, single-transaction capability. It is created only after the Policy Engine returns an allowed decision and the operation, reservation, audit event, and authorization are committed successfully.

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

The signed representation must use a specified canonical serialization. The existing Python `json.dumps(sort_keys=True)` representation is deterministic within the current implementation but must not be assumed to be a cross-language signing standard. Select and test a standard canonical encoding (for example, JSON Canonicalization Scheme or deterministic CBOR) before implementing signatures.

The signature must cover the entire permit, including the sender, audience, policy revision, expiry, and every transaction field. Use a fixed algorithm and explicit domain separation; do not allow algorithm negotiation from untrusted permit content. Include `key_id` to support controlled key rotation.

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

The Signer authenticates with a dedicated service identity. Preferred direction: mutually authenticated TLS or an equivalent short-lived workload identity with explicit audience and rotation. A static shared secret may be used only as a documented initial deployment compromise with strict storage and rotation controls.

The following credentials are not interchangeable:
- agent token: authorizes agent proposal submission only;
- owner/admin token: authorizes owner management operations;
- signer service identity: authorizes Signer-only lifecycle operations.

### 6.2 Fetch and claim authorization

The Signer requests a claim using only the `authorization_id` and its authenticated identity.

The Gateway must, in one SQLite `BEGIN IMMEDIATE` transaction:

1. Authenticate and authorize the Signer identity for this installation.
2. Load the authorization and its operation/policy context.
3. Verify that the authorization is `ACTIVE`, not revoked, and not expired.
4. Verify that the permit audience matches this Signer.
5. Verify that the policy revision/hash is still current.
6. Atomically transition `ACTIVE -> CLAIMED`, recording the Signer identity and claim timestamp.
7. Append the corresponding audit event.
8. Commit before returning the exact stored signed permit and canonical transaction snapshot.

If any check fails, no claim is created and no permit is returned. A duplicate claim by the same Signer must return a stable already-claimed result or the previously persisted claim response; it must not create a second signing opportunity. A different Signer must not be able to take over a claimed authorization automatically.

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
- `FAILED`: a trusted component can prove that no signature/broadcast side effect occurred for the failed stage.
- `UNKNOWN`: an external side effect may have occurred, but the system cannot establish the outcome safely.

Allowed transitions:

| From | To | Rule |
|---|---|---|
| `ACTIVE` | `CLAIMED` | Successful atomic Signer claim |
| `ACTIVE` | `REVOKED` | Owner revokes before claim |
| `ACTIVE` | `EXPIRED` | Expiry observed before claim |
| `CLAIMED` | `SIGNED` | Signer persisted signed bytes and reports success |
| `CLAIMED` | `FAILED` | Signer proves signing did not occur |
| `CLAIMED` | `UNKNOWN` | Signing may have occurred; outcome cannot be proven |
| `SIGNED` | `BROADCAST` | Broadcaster reports submission |
| `SIGNED` | `UNKNOWN` | Broadcast outcome is ambiguous |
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

Expiry is checked using server-generated UTC timestamps, not an agent-provided clock. The TTL must be short and configurable within a bounded range. The default duration and maximum duration remain open decisions and must be chosen before implementation.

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

The current Gateway accepts a caller-provided nonce. This is only an intent field, not proof that the nonce is available. The Signer must independently check chain state and coordinate concurrent operations for the same wallet. The exact pending-nonce policy, replacement behavior, and provider-failure handling remain open design decisions. The Signer must fail closed on stale, conflicting, or unverifiable nonce state.

## 9. Signer persistence and idempotency

The Signer needs its own durable journal, separate from AgentGuard's SQLite database. At minimum it records:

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

1. **Review and accept this RFC.** Resolve the open decisions below.
2. **Policy revision and invalidation.** Add explicit versioning before any signer consumes permits.
3. **Authorization lifecycle.** Add expiry, atomic claim, terminal states, and claim/revoke race tests without real keys.
4. **Signed permit envelope.** Define canonical encoding, key storage/rotation, and cross-language test vectors.
5. **Mock Signer.** Verify permits and lifecycle behavior without wallet keys or real signing.
6. **User-controlled Sepolia Signer.** Add wallet binding, nonce coordination, signing journal, and sender recovery.
7. **Separate Broadcaster.** Submit only signed bytes and reconcile ambiguous outcomes.
8. **Chain tracking.** Add receipt/confirmation handling only after the previous stages are reliable.

Each stage should be a small, independently reviewed change. Do not implement a real Signer before the RFC, lifecycle, and permit verification contract are accepted.

## 16. Open decisions before implementation

1. What deployment model should the first Signer support: same-machine local process, user-operated remote service, or both?
2. Should Signer authentication use mTLS as the required baseline, or is a short-lived signed workload identity more practical for the first release?
3. Where will the AgentGuard permit-issuer private key live, and how will key rotation/recovery work?
4. What default and maximum authorization TTL are appropriate?
5. What exact canonical encoding and signature standard will be adopted?
6. How should the Signer coordinate pending nonces across multiple RPC providers and concurrent wallet operations?
7. What external checkpoint or independently protected journal is feasible to strengthen lifecycle integrity against SQLite write access?

These decisions should be resolved explicitly. They must not be silently guessed during implementation.
