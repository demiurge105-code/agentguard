# RFC: EVM Gateway ↔ External Signer Contract

- **Status:** Proposed — local MVP decisions recorded; Claim v1 contract documented; awaiting review
- **Version:** 0.8
- **Scope:** Sepolia native ETH transfers only
- **Related implementation:** `docs/evm-gateway-integration.md`, `src/agentguard/authorization/evm.py`
- **Decision required:** Review this contract before implementing signer lifecycle or signing code

## 1. Summary

This RFC defines a future boundary between the AgentGuard EVM Gateway and a separate, user-controlled EVM Signer.

**AgentGuard must never receive, store, or manage a user's wallet private key.** The user controls the Signer and its wallet keys. AgentGuard evaluates policy and issues a narrowly scoped authorization for one immutable transaction. The Signer independently verifies that authorization and signs only the exact approved transaction. A separate Broadcaster submits signed bytes.

This document remains a design proposal. The repository now implements EVM proposal authorization, policy-revision snapshots, authorization expiry/revocation, atomic nonce occupancy, verified Sepolia settlement, immutable settlement/incident evidence, a durable finality watcher, and owner-operated chain-pause reconciliation. These are Gateway/storage capabilities; they do not constitute an authenticated Signer protocol. The authenticated Signer boundary, permit format/signature, permit retrieval, protected IPC, policy-change invalidation, wallet binding, signing, and broadcasting remain unimplemented.

## 2. Current implementation vs. proposed contract

### Implemented today

- `POST /gateway/evm/operations` accepts a Sepolia native ETH transaction proposal.
- The Gateway authenticates the agent token, applies the EVM Policy Engine, and atomically stores the operation, maximum-debit reservation, audit event, and allowed authorization binding.
- The authorization binding stores the full canonical transaction snapshot, including `from_address`; the EIP-1559 signing digest itself does **not** include the sender.
- The owner can revoke an active authorization. Revocation, reservation release, operation timestamp update, and audit event are committed in one SQLite write transaction.
- The internal `SQLitePolicyStore.claim_evm_authorization()` storage primitive atomically records `claimed_at`, `claim_id`, and `claimed_by`, appends `EVM_AUTHORIZATION_CLAIMED`, and retains the reservation. This is not an authenticated Signer claim endpoint and does not return a signed permit.
- EVM authorizations persist the policy version/hash snapshot used at issuance; the storage-level Claim rejects a mismatched current policy revision.
- A partial unique database index protects outstanding `(chain_id, sender, nonce)` occupancy claims; atomic nonce reservation/claim/expiry/revocation transitions are implemented.
- `SQLitePolicyStore.settle_evm_authorization()` verifies the persisted transaction authorization against dual-provider Sepolia transaction/receipt/block/finality evidence and atomically records actual debit, reservation/nonce transitions, settlement evidence, and audit state. This is an internal storage/API primitive; there is no public settlement endpoint and no transaction broadcast.
- The `evm_settlements`, `evm_chain_incidents`, and `evm_chain_pauses` records support immutable settlement/incident evidence and a durable chain pause.
- `agentguard-finality-watcher` re-verifies accepted settlements using a durable cursor, lease, and fencing token. Owner-authenticated endpoints expose bounded incident state and perform explicit dual-provider reconciliation before removing a chain pause.
- Operation inspection exposes `ACTIVE`, `CLAIMED`, `REVOKED`, `EXPIRED`, or `NOT_ISSUED` authorization status.
- EVM operations are not placed in the generic execution queue.

### Not implemented today

- Authentication of a Signer identity or verification of a permit audience.
- A protected local IPC channel or Signer API.
- A cryptographically signed permit or permit retrieval.
- The complete authenticated Claim protocol that returns the exact stored permit.
- Policy-change invalidation of outstanding authorizations.
- A public/authenticated settlement adapter that connects a future Broadcaster/Chain Tracker lifecycle to the internal settlement primitive.
- Full reconciliation of externally consumed/replaced nonces and signer-level `UNKNOWN` outcomes.
- Signer-side durable idempotency and recovery journal.
- Wallet ownership verification, Signer identity/audience binding, live pending-nonce checks, or signing.
- Broadcasting or a complete post-broadcast transaction lifecycle.

The current `EVMAuthorizationBinding` is an application data model, not a signed permit and not a signer-ready capability. The authorization row persists `expires_at`, `expired_at`, `claimed_at`, `claim_id`, and `claimed_by`. The storage-level Claim primitive is implemented; authenticated Signer identity, audience validation, permit issuance/retrieval, and IPC/API adapter are not. The finality reconciliation endpoint verifies accepted settlement evidence and clears a chain pause; it is not a general-purpose reconciliation mechanism for signer or broadcaster `UNKNOWN` states.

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

**Decision for the first implementation:** use RFC 8785 JSON Canonicalization Scheme (JCS) and Ed25519 with a detached signature. Sign the byte sequence `ASCII("AGENTGUARD-EVM-PERMIT-V1") || 0x00 || JCS(permit)` with Ed25519. The separator is exactly one NUL byte (`0x00`), not the two printable characters backslash and zero. The JCS result is UTF-8 encoded canonical JSON. Implementations must use the same byte sequence and must not add a second separator or newline. The verifier uses only the configured algorithm; the permit cannot select or negotiate its own algorithm. Include `key_id` for controlled key rotation.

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

### 6.1.1 Windows Named Pipe v1 contract

For Windows local deployments, the first Signer transport is a Windows Named Pipe. This section defines the security and framing requirements; it does not mean the adapter is implemented.

**Endpoint and creation**

- Use a per-installation pipe name derived from a validated installation identifier, for example `\\.\pipe\AgentGuard-<installation_id>`. The name is a locator, not a secret or credential.
- Create the pipe with an explicit security descriptor/DACL. Grant access only to the configured installation-owner SID and any explicitly configured Gateway service SID. Do not rely on an inherited/default DACL, and do not grant access to broad groups such as Everyone, Users, or Authenticated Users.
- Set `PIPE_REJECT_REMOTE_CLIENTS`. Create the first instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`; if the name is already occupied, Gateway startup must fail rather than attach to an unexpected endpoint.
- Use byte-mode framing with a 4-byte unsigned length prefix in network byte order (big-endian). The prefix value is the number of payload bytes and excludes the prefix itself.
- The maximum payload length is exactly 65,536 bytes (64 KiB), excluding the 4-byte prefix. A zero-length payload is invalid.
- Read the prefix and payload exactly, handling partial reads; do not assume one read returns all requested bytes. Reject a truncated prefix, truncated payload, zero length, or a declared payload length greater than 65,536 bytes. Do not allocate or read based on an unvalidated length.
- Write the complete prefix and payload, handling partial writes. Keep each frame bounded to the same payload limit. The framing layer processes exactly one frame per call; it must not read ahead into a subsequent frame.
- The length prefix defines the complete payload boundary. The protocol parser must reject trailing non-whitespace data or multiple JSON values within that payload.
- Read/write operations must be subject to bounded timeouts enforced by the connection layer. The underlying I/O mechanism must support deadlines or cancellation (for example, overlapped I/O); an indefinitely blocking synchronous read/write is not acceptable. This RFC does not yet assign numeric timeout values; those must be fixed before the connection loop is implemented.
- Keep concurrent connections bounded. Do not fall back to TCP or unauthenticated localhost HTTP.

**Gateway authentication of the Signer client**

1. Accept a connection and read only one bounded handshake/request frame before accessing authorization storage.
2. Impersonate the named-pipe client and obtain its thread token. Read the token user SID and compare it with the installation's configured allowed SID set.
3. Derive the Signer principal from the verified OS identity and installation identity. A client-supplied signer ID, SID, UID, or PID is never authoritative; reject identity fields in request schemas.
4. Always call `RevertToSelf` in a `finally` path. If impersonation, token opening/querying, SID validation, or reversion fails, reject the connection and fail closed.
5. Treat PID as diagnostic metadata only. It is reusable and does not authenticate a process. Token AuthenticationId may be recorded for session diagnostics but is not the stable Signer identity.

If Gateway runs under a distinct service account, configure the permitted client SID(s) explicitly. Store the owner SID in installation configuration protected by OS permissions; do not let a writable SQLite database alone redefine the trusted owner identity. Changing the owner SID requires an explicit, audited re-binding procedure.

**Signer authentication of the Gateway server**

- The Signer must verify the connected server's OS-reported process identity and token against the configured Gateway principal, and verify the expected installation identifier in the handshake. Do not trust the pipe name alone.
- The Signer must reject an unexpected server identity or installation identifier before sending a Claim request.
- These checks authenticate the configured OS principal, not the integrity of a particular executable. They do not protect against malicious code running with equivalent privileges.

**Protocol v1**

- Support only a versioned handshake and a narrowly defined Claim request containing `authorization_id` and a canonical lowercase UUID `claim_id`. Responses use stable result codes; a future permit implementation may add the exact persisted permit bytes.
- Do not expose generic RPC, arbitrary storage access, policy mutation, revocation, signing, or broadcasting over this pipe.
- Reject invalid UTF-8, malformed JSON, duplicate object keys, unknown fields, unsupported protocol versions, non-canonical UUIDs, truncated frames, and frames exceeding the size limit.
- The Signer generates `claim_id` once and durably journals it before the first request. Every retry of that logical Claim reuses the same ID.

**Failure behavior and security boundary**

- Authentication and protocol failures must be rejected before authorization lookup or Claim storage mutation. They must not create a Claim audit event.
- Log stable rejection reason codes and, where available, the verified SID and diagnostic PID. Never log access tokens, secret material, private keys, or permit bytes.
- Limit connection count and processing time. Close malformed or unauthenticated sessions; do not attempt permissive parsing or fallback authentication.
- A DACL and SID check distinguish OS principals, but do not isolate mutually untrusted processes running as the same Windows user. Such a process may be able to connect or access user-scoped secrets. This limitation must be explicit; stronger isolation requires a separate OS account, sandbox, or hardware/user-confirmed signing boundary.
- Real Named Pipe ACL, impersonation, token, and remote-client behavior must be tested on Windows CI. Mock-only tests are not evidence that Windows access controls work.

**Required Windows security tests**

- Allowed SID can complete the handshake; a disallowed SID is denied by the DACL and/or token check.
- Missing client token, token-query errors, impersonation failure, and `RevertToSelf` failure all fail closed; reversion is attempted on every path.
- Client-supplied identity fields are rejected.
- Oversized, truncated, malformed UTF-8, duplicate-key, unknown-field, and unsupported-version frames are rejected before storage access.
- Pipe-name collision prevents Gateway startup; remote clients are rejected.
- A rejected connection cannot read an authorization or create a Claim.

### 6.2 Fetch and claim authorization

**Implementation status after PR #91:** the storage-level Claim primitive is implemented, but the complete Signer Claim protocol is not. `SQLitePolicyStore.claim_evm_authorization()` atomically persists claim identity and timestamp, checks the stored policy revision/hash against the current policy fingerprint, records the audit event, and preserves the reservation. It accepts `signer_id` as a trusted internal argument; it does not authenticate that identity, verify a permit audience, expose an HTTP/IPC endpoint, or return a signed permit. Only a future authenticated IPC adapter may call it with an identity derived from OS peer credentials.

The Signer requests a claim using `authorization_id`, a cryptographically random `claim_id` generated once and durably recorded by the Signer before the first claim request, and its authenticated installation identity. The same `claim_id` must be reused for every retry of that logical claim.

The complete Gateway ↔ Signer operation must use one SQLite `BEGIN IMMEDIATE` transaction:

1. Authenticate and authorize the Signer identity for this installation. **Not implemented:** this must be supplied by the future IPC adapter.
2. Load the authorization and its operation/policy context.
3. Verify that the authorization is `ACTIVE`, not revoked, and not expired. **Implemented by the storage primitive.**
4. Verify that the permit audience matches this Signer. **Not implemented:** no permit audience exists yet.
5. Verify that the policy revision/hash is still current. **The storage primitive compares the persisted issuance snapshot with the current policy fingerprint.**
6. Atomically transition `ACTIVE -> CLAIMED`, recording the Signer identity, `claim_id`, and claim timestamp. **Implemented by the storage primitive.**
7. Append the corresponding audit event. **Implemented by the storage primitive.**
8. Commit before returning the exact stored signed permit and canonical transaction snapshot. **Not implemented:** no signed permit is currently issued or returned.

Claim idempotency rules are strict:
- Same authorization + same authenticated Signer + same `claim_id`: return the same persisted claim result and byte-identical permit. This recovers a lost claim response and does not create a new claim.
- Same authorization + same Signer + different `claim_id`: return a conflict; do not create another claim.
- Same authorization + different Signer: return a conflict; no automatic takeover.
- A retry must never change the permit, transaction snapshot, audience, or claim identity.

If any initial check fails, no claim is created and no permit is returned. The Signer must durably store `claim_id` and its local claim state before sending the request. If the response is lost, it may retry with the same `claim_id`. If the Signer later cannot determine whether it invoked the wallet key facility, its local state becomes `UNKNOWN` and it must not sign again even though the Gateway can return the same claim response.

The claim operation is the single serialization point for claim-vs-revoke. A separate read followed by a later claim is unsafe because it creates a time-of-check/time-of-use race.

#### Claim v1 persistence and transaction requirements

**Implemented by PR #91:**

- Nullable `claim_id` and `claimed_by` columns were added; `claimed_at` is retained.
- A database invariant enforces all three claim fields as either NULL or populated. Once claimed, the claim identity fields cannot be changed.
- A partial unique index makes non-NULL `claim_id` values globally unique.
- Authorization rows persist the policy version/hash captured at issuance. Existing rows are backfilled during the atomic migration.
- The storage primitive uses `BEGIN IMMEDIATE`, validates lifecycle and policy revision, performs a conditional one-row update, and appends the audit event in the same transaction.
- If an authorization is due for expiry, expiry and reservation release are committed atomically before Claim returns `EXPIRED`.
- Audit failure rolls back the Claim and leaves the reservation held.
- Same authorization + same Signer ID + same `claim_id` is idempotent; different claim IDs or Signer IDs conflict.
- A claimed authorization retains its full reservation and cannot be expired or revoked.

**Still required before Signer integration:**

- The future IPC adapter must authenticate the peer and supply the verified Signer identity. The storage method does not authenticate `signer_id`.
- The future permit must bind an audience to the intended Signer; audience verification is not yet possible.
- No public HTTP Claim endpoint or local IPC endpoint is exposed.
- The storage primitive returns the persisted claim metadata only; it does not return a signed permit or transaction payload.

Claim idempotency is scoped to the authorization: the same authenticated Signer and same `claim_id` return the existing persisted claim result without another audit event; the same Signer with a different `claim_id`, or any different Signer, receives a conflict. No takeover or reset to ACTIVE is permitted. The successful Claim retains the full reservation. Expiry and owner revocation must not release it after Claim.

Append `EVM_AUTHORIZATION_CLAIMED` to the operation audit history in the same transaction, with actor type `signer`, authenticated Signer ID, authorization/operation IDs, claim ID, and server timestamp. Do not include credentials or secrets.

A crash after the Claim commit leaves the authorization CLAIMED. The Gateway must not automatically clear the claim or release its reservation: the Signer may have invoked the wallet-key facility. Recovery is an explicit, audited reconciliation workflow, not a TTL reset.

### 6.3 Status updates

The Signer reports durable lifecycle outcomes using its authenticated service identity and the authorization ID. Updates must be authenticated, idempotent, and constrained to valid state transitions. The Signer must not be able to rewrite the policy decision, transaction snapshot, sender, chain, or permit.

A callback or status update is evidence of the Signer's report, not proof that an external chain accepted or finalized a transaction.

## 7. Authorization lifecycle

Proposed states:

- `ACTIVE`: allowed, issued, unexpired, and not yet claimed.
- `CLAIMED`: atomically reserved for one Signer; signing may have started.
- `SIGNED`: the Signer durably stored the exact signed raw transaction and reported it.
- `BROADCAST`: the Broadcaster reports successful submission of those exact bytes. This is **not** proof of inclusion.
- `CONFIRMED`: the Chain Tracker verified a canonical receipt and the configured confirmation threshold.
- `REVOKED`: owner revoked before claim.
- `EXPIRED`: validity window ended before claim.
- `FAILED`: a pre-signing failure only; a trusted Signer proves that no signing operation was invoked and no signed bytes exist.
- `UNKNOWN`: a signing, broadcast, or chain side effect may have occurred, but the system cannot establish the outcome safely. This state must never be automatically reset to `ACTIVE` or trigger another signature.
- `REORGED`: a previously confirmed transaction's receipt is no longer in the canonical chain; settlement is paused chain-wide, any still-outstanding reservation remains held, and nonce occupancy is retained pending manual incident reconciliation.

Allowed transitions:

| From | To | Rule |
|---|---|---|
| `ACTIVE` | `CLAIMED` | Successful atomic Signer claim |
| `ACTIVE` | `REVOKED` | Owner revokes before claim |
| `ACTIVE` | `EXPIRED` | Gateway observes expiry before claim |
| `CLAIMED` | `SIGNED` | Signer durably stored signed bytes and reports success |
| `CLAIMED` | `FAILED` | Signer proves no signing call was invoked and no signature exists |
| `CLAIMED` | `UNKNOWN` | Signing may have been invoked; outcome cannot be proven |
| `SIGNED` | `BROADCAST` | Broadcaster reports submission of the exact signed bytes |
| `SIGNED` | `UNKNOWN` | Broadcast outcome is ambiguous |
| `BROADCAST` | `CONFIRMED` | Chain Tracker verifies a canonical receipt and configured confirmation threshold |
| `BROADCAST` | `UNKNOWN` | Chain outcome cannot be established safely |
| `CONFIRMED` | `REORGED` | Chain Tracker detects that the previously settled receipt is no longer canonical |
| `REORGED` | `CONFIRMED` | Only after explicit audited incident reconciliation authorizes resumption and the same signed transaction is independently re-verified against the canonical chain and finality threshold |
| `REORGED` | `UNKNOWN` | Competing nonce consumption or chain outcome remains ambiguous |

There is deliberately no transition from `SIGNED` to `FAILED`: once signed raw bytes exist, they may still be broadcast. A Broadcaster transport error is not proof that the transaction cannot later be submitted. A dropped transaction, replacement transaction, provider disagreement, or chain reorganization must not be treated as proof of non-execution; unresolved cases remain reserved and require reconciliation.

Do not reopen `REVOKED`, `EXPIRED`, or `FAILED`. `UNKNOWN` must not return to `ACTIVE` or trigger another signing attempt. `CONFIRMED` is normally settled, but it is not immutable: the Chain Tracker may move it to `REORGED` when canonical-chain evidence proves the receipt was removed. `REORGED` is a reconciliation state, not permission to reuse the authorization or nonce. It has no automatic exit. Re-inclusion of the same transaction or evidence that a competing transaction consumed the nonce must be handled through the explicit, authenticated, audited chain-incident reconciliation workflow. That workflow must not silently manufacture a new authorization or signature.

### 7.1 Lifecycle transition authority

Every transition must be checked against the authenticated actor's role. An endpoint that accepts arbitrary target states from a caller is prohibited.

| Transition | Authorized actor | Required evidence |
|---|---|---|
| `ACTIVE -> CLAIMED` | Gateway, on behalf of an authenticated Signer | Valid Signer identity, audience match, active/unexpired authorization, current policy revision, atomic claim |
| `ACTIVE -> REVOKED` | Owner through Gateway | Authenticated owner action; atomic update and audit event |
| `ACTIVE -> EXPIRED` | Gateway expiry process | Server time at/after expiry; atomic update and audit event |
| `CLAIMED -> SIGNED` | The Signer identity bound to the claim | Durable Signer journal entry and exact signed transaction bytes/digest |
| `CLAIMED -> FAILED` | The Signer identity bound to the claim | Durable evidence that the wallet-key facility was never invoked and no signed bytes exist |
| `CLAIMED -> UNKNOWN` | The Signer identity bound to the claim, or Gateway recovery logic based on missing/ambiguous state | Recorded signing attempt with unresolved outcome; never infer that no signature exists from a timeout alone |
| `SIGNED -> BROADCAST` | Authenticated Broadcaster identity | Submission result for the exact transaction hash/raw bytes |
| `SIGNED -> UNKNOWN` | Authenticated Broadcaster identity or Gateway recovery logic | Ambiguous submission outcome |
| `BROADCAST -> CONFIRMED` | Chain Tracker service identity only | Verified receipt, canonical block check, transaction hash match, and configured confirmation threshold |
| `BROADCAST -> UNKNOWN` | Chain Tracker service identity or Gateway recovery logic | Provider disagreement, dropped/replaced transaction ambiguity, or unavailable chain evidence |
| `CONFIRMED -> REORGED` | Chain Tracker service identity only | Previously settled receipt/block is no longer canonical; atomically record the chain incident, pause settlement and new authorizations on that chain, preserve still-outstanding reservations, and retain nonce occupancy; do not automatically reverse a settled ledger entry |
| `REORGED -> CONFIRMED` | Explicitly authorized incident-reconciliation workflow, followed by Chain Tracker verification | Manual audited reconciliation authorizes resumption; the same signed transaction is independently re-verified against the canonical chain and finality threshold |
| `REORGED -> UNKNOWN` | Chain Tracker service identity or Gateway recovery logic | Competing nonce consumption or unresolved chain evidence |
| Exceptional `UNKNOWN` reconciliation | Explicitly authorized operator workflow | Independent evidence, reason, actor, before/after state, and audit record; never automatic re-signing |

The Signer must not report `BROADCAST` or `CONFIRMED`. The Broadcaster must not report `SIGNED` or `CONFIRMED`. The Chain Tracker is the only component allowed to establish `CONFIRMED`; it must not rely solely on a Signer/Broadcaster callback. The owner may revoke only an `ACTIVE` authorization; after claim, revocation cannot promise to stop signing.

### 7.2 Claim vs. revoke race

Both operations must use the same authoritative SQLite database and transaction boundary:

- If revocation commits first, the authorization becomes `REVOKED`; the Signer claim fails.
- If claim commits first, the authorization becomes `CLAIMED`; revocation returns a conflict and cannot promise to stop signing.
- No implementation may perform a non-atomic read/check and then update in a separate transaction.

Once claim succeeds, the Signer may already be about to use the wallet key. A later revoke cannot reliably undo or prevent a signature. The API and UI must communicate this boundary honestly.

### 7.3 Expiry

**Implemented today:** the Gateway assigns a fixed 5-minute TTL using server-side UTC time. The expiry migration backfills legacy authorizations from their original `created_at` without renewing the deadline on restart. `expire_evm_authorizations()` expires due, unclaimed, unrevoked authorizations atomically, releases their `RESERVED` daily reservation, updates the operation timestamp, and appends an audit event. New EVM operation creation also performs lazy expiry inside its write transaction. There is no background scheduler, configurable TTL, or implemented 15-minute maximum.

The storage-level Claim primitive now sets `claimed_at` atomically with `claim_id`, `claimed_by`, and the audit event. Expiry prevents a new Claim at or after `expires_at`; it does not cancel an authorization already claimed or invalidate a signature that may already exist. The authenticated Signer Claim protocol and permit return path are not implemented.

### 7.4 Reservation accounting

The Gateway reserves `maximum_debit_wei` when it creates an allowed authorization. A reservation is a policy-budget hold, not proof that the wallet has sufficient on-chain balance. Reservation accounting is separate from authorization lifecycle: changing an authorization state must not implicitly release funds unless this section explicitly permits it. Reservation-ledger changes, lifecycle changes, and their audit events must be committed atomically.

**Current implementation boundary:** EVM accounting is separate from the legacy Decimal `daily_reservations` semantics. The EVM-specific `evm_settlements` table stores immutable accepted settlement evidence, including the original reservation day/maximum debit and the actual transfer value, actual gas fee, and actual debit. Settlement revalidates the persisted authorization and, in one SQLite write transaction, inserts settlement evidence, transitions the maximum-debit reservation out of outstanding-reserved accounting, marks nonce occupancy consumed, and appends the operation audit event. A reverted transaction records gas cost but no transferred value. Actual spend is attributed to the UTC day of canonical inclusion. EVM budget aggregation accounts for outstanding EVM reservations across UTC rollover and settled spend on the inclusion day; it does not reinterpret legacy Decimal rows. The chain incident and pause tables preserve post-finality incident state. These are implemented for the current Sepolia native-ETH Type 2 scope; they are not a general multi-chain ledger or a signer-level recovery journal. No automatic settlement reversal, reservation recreation, or nonce release occurs after a post-finality incident.

**Budget-day rule:** settled actual spend is attributed to the UTC calendar day of the transaction's inclusion in a canonical block (`inclusion_utc_day`), not the day the authorization was created or the day finality was later established. Preserve `reservation_utc_day` as immutable provenance, but do not use it to assign the settled debit. While an authorization remains unresolved, its full `maximum_debit_wei` remains a live hold against the daily budget across UTC midnight. The current implementation carries outstanding EVM reservations into the current-day budget calculation; it does not create separate rollover journal entries. A future event-sourced accounting ledger may represent rollover as paired debit/credit entries, but that is a proposed storage design, not current behavior. Never release a hold merely because the UTC date changed. Once canonical finality is established, remove the outstanding hold and book the verified actual debit to `inclusion_utc_day`. If finality arrives days after inclusion, the debit still belongs to the inclusion day, while the hold remains active through the intervening days until settlement. A reorganization before the configured finality condition is met leaves the full reservation in place and does not trigger a replacement transaction. A reorganization detected after accepted finality is a critical chain-level incident: pause settlement for the affected chain, preserve all still-outstanding affected reservations, freeze new authorizations on that chain, and require manual investigation. Do not automatically reverse a settled debit, recreate a reservation, release a hold, or resume settlement. Any ledger correction or reservation change must follow an explicit, authenticated, audited reconciliation decision after the incident is understood. The daily limit is a policy spending limit, not a wallet-balance or available-funds calculation.

| Authorization state | Reservation rule |
|---|---|
| `ACTIVE` | Hold the full `maximum_debit_wei` |
| `CLAIMED` | Hold the full `maximum_debit_wei` |
| `SIGNED` | Hold the full `maximum_debit_wei` |
| `BROADCAST` | Hold the full `maximum_debit_wei`; submission is not confirmation |
| `UNKNOWN` | Hold the full `maximum_debit_wei` until explicit reconciliation |
| `REORGED` | Preserve any still-outstanding reservation; freeze new authorizations and settlement for the affected chain pending manual investigation |
| `REVOKED` | Release only because revocation won before claim |
| `EXPIRED` | Release only because expiry occurred before claim |
| `FAILED` | Release only with authenticated Signer evidence that the wallet-key facility was never invoked and no signed bytes exist |
| `CONFIRMED` | Settle the verified actual debit against the canonical inclusion UTC day, then release the outstanding maximum-debit hold |

For a confirmed Sepolia native ETH transaction, calculate actual debit from the verified transaction and receipt:

- If execution succeeded: `value_wei + (gas_used * effective_gas_price_wei)`.
- If execution reverted: `gas_used * effective_gas_price_wei`; the transferred `value_wei` is not debited on a reverted execution, but gas is still charged.
- Use the receipt's actual `gas_used` and `effective_gas_price`; do not estimate from the original gas limit or maximum fee.
- Fetch the transaction by hash and verify its chain, sender, nonce, and every approved transaction field against the permit. Separately verify that the receipt references that transaction hash and expected block hash, that the transaction is included in the referenced block, and that the block is canonical. A receipt does not itself carry the transaction sender or nonce. Wait for the configured confirmation threshold.
- Validate `gas_used <= gas_limit`, `effective_gas_price <= max_fee_per_gas`, and that the resulting actual debit does not exceed `maximum_debit_wei`. Any violation is an accounting/security incident: do not clamp values or release funds; freeze further spending for the affected wallet/policy pending investigation.

**Future Signer/Broadcaster accounting target (not the current storage model):** a general accounting ledger should preserve the original maximum, actual debit, released remainder, immutable `reservation_utc_day`, `inclusion_utc_day` when known, transaction hash, receipt/block reference, settlement timestamp, and a unique settlement identifier. Settlement must be idempotent: processing the same authorization and canonical receipt more than once must not double-charge or double-release. Corrections should be append-only reversal/adjustment entries linked to the original settlement; do not erase settlement history. If rollover is represented as journal entries, the initial reservation contributes `+maximum_debit_wei` to the current UTC day's reserved usage; at each UTC rollover, transfer the unresolved hold by appending `-maximum_debit_wei` for the previous budget day and `+maximum_debit_wei` for the new budget day. On confirmation, remove the currently outstanding hold and append `+actual_debit_wei` to `inclusion_utc_day`; do not book actual spend to the reservation or finality day. A reorg detected after accepted finality does not trigger an automatic ledger reversal or automatic recreation of a budget hold. Pause settlement for the affected chain, preserve still-outstanding affected reservations, freeze new authorizations on that chain, and leave settled ledger entries unchanged pending manual investigation. Any eventual correction must be an explicit, authenticated, audited append-only reconciliation entry; do not automatically settle again on re-inclusion. Each entry has a unique idempotency key and references its authorization, `reservation_utc_day`, the budget day affected, and the prior entry where applicable. Net daily usage must never count both an active hold and its settled debit.

A `BROADCAST` state alone never releases a reservation. A timeout, missing transaction from one RPC provider, or operator assumption is not evidence that a signed transaction can no longer execute. A reservation in `UNKNOWN` or `REORGED` may be released only through the explicit reconciliation procedure in Section 7.7, after nonce occupancy and any actual external debit have also been reconciled.

### 7.5 Nonce uniqueness and conflicts

The Gateway must enforce atomic uniqueness for outstanding nonce claims keyed by `(chain_id, sender, nonce)`. This is a durable database invariant, not merely an application-level check or in-process mutex. The implementation uses a dedicated nonce-occupancy table with one historical row per authorization and a database partial unique index on `(chain_id, sender, nonce)` for every status except `RELEASED`. This preserves released history while allowing a nonce to be authorized again only after a safe pre-Claim release. The table references the authorization, and occupancy rows are created, transitioned, and released in the same SQLite write transaction as the corresponding authorization and reservation changes. Store nonce values as canonical decimal strings rather than relying on SQLite's signed 64-bit integer range.

The occupancy record must distinguish at least: reserved-before-claim, claimed/signing-possible, signed/broadcast, confirmed-consumed, and unresolved/reorged. A row remains unique while the nonce may still be used by the approved signed transaction or while the outcome is uncertain.

| Authorization state | Nonce rule |
|---|---|
| `ACTIVE` | Occupied; prevents another authorization for the same wallet nonce |
| `CLAIMED` | Occupied |
| `SIGNED` | Occupied; signed bytes may still be broadcast |
| `BROADCAST` | Occupied |
| `UNKNOWN` | Occupied until reconciliation |
| `REORGED` | Occupied until the transaction is re-included or a competing canonical transaction consumes the nonce and is reconciled |
| `CONFIRMED` | Mark consumed; retain the historical occupancy record so the nonce cannot be issued again |
| `REVOKED` / `EXPIRED` | Release only if the transition wins while still `ACTIVE`, before claim |
| `FAILED` | Release only with authenticated proof that the key facility was never invoked and no signed bytes exist |

The unique constraint must serialize concurrent attempts from multiple agents or Signer processes. On conflict, the new authorization must fail closed and must not create a second reservation or authorization. Do not rely on querying the table and inserting later without a single `BEGIN IMMEDIATE` transaction and database constraint.

Immediately before invoking the wallet-key facility, the Signer must compare the approved nonce with the configured authoritative Sepolia pending nonce and its durable wallet journal. If the approved nonce is stale, consumed, or conflicts with another known local operation, and no key invocation has occurred, it may report `FAILED`. It must never silently substitute a nonce. If the key facility has been invoked and the result is uncertain, report `UNKNOWN` and retain both reservation and nonce occupancy.

A confirmed transaction consumes its nonce even if execution reverted. A reorg of that transaction does not make the nonce immediately reusable: the original signed transaction may become executable again, and a competing transaction may also have consumed the nonce. Keep the nonce occupied in `REORGED` until canonical chain evidence and the Signer's/Broadcaster's durable records establish which transaction, if any, consumed it. If an external application using the same wallet key consumes the nonce, reconcile that transaction and its debit; do not silently treat the AgentGuard authorization as a successful spend or release its reservation without accounting for the external transaction.

Per-wallet serialization inside one Signer remains necessary, but it is not sufficient by itself because multiple agents, Signer processes, or external wallet applications can race. The Gateway's database constraint is the cross-process serialization boundary. Use one configured authoritative RPC endpoint per wallet in the first release; fail closed on unavailable or contradictory nonce evidence. Provider failover must not silently change nonce conclusions.

### 7.6 Reorganization handling

A receipt that has reached the configured confirmation threshold may later be removed from the canonical chain. The lifecycle must represent this explicitly rather than silently rewriting a prior settlement.

- For the future Signer/Broadcaster lifecycle, add `REORGED` as a distinct lifecycle state. The current implementation does not transition an authorization or operation into `REORGED`; it represents a post-finality reorganization as immutable incident evidence plus a durable chain pause.
- Once a Chain Tracker exists, only it may transition `CONFIRMED -> REORGED`, based on a previously recorded receipt/block reference no longer being canonical and independently verified canonical-chain evidence.
- On this transition, treat the event as a critical chain-level incident: atomically pause settlement for the affected chain and freeze new authorizations on that chain. Preserve all still-outstanding affected reservations and retain nonce occupancy. Do not automatically append a settlement reversal, recreate a budget hold for an already-settled authorization, release any affected hold, or modify the original settlement record.
- The reorganization incident record must include the old receipt/block hash, detection time, chain evidence/source, affected authorization and original settlement IDs, actor, and reason. If a later manual reconciliation creates a reversal or adjustment, record its entry ID as a separate linked event.
- If the same signed transaction is later re-included, that evidence is part of the manual incident investigation; it does not automatically resume settlement or transition `REORGED -> CONFIRMED`. Resumption and any append-only accounting correction require an explicit, authenticated, audited reconciliation decision, followed by independent verification of the new canonical receipt and finality threshold. Preserve the original receipt and settlement records.
- If a different canonical transaction consumes the nonce, or chain evidence remains ambiguous, transition `REORGED -> UNKNOWN` and follow Section 7.7. Reconcile the competing transaction's actual debit before releasing any hold.
- Do not transition `REORGED` back to `ACTIVE`, `CLAIMED`, or `SIGNED`, and do not create a replacement signature automatically.

The implemented Sepolia behavior is chain-wide: the finality watcher records an immutable incident and atomically creates a durable Sepolia pause; new EVM authorizations/claims and settlement paths fail closed while that pause is active. Existing accepted settlement evidence is preserved, and consumed nonce occupancy is not released. The owner reconciliation endpoint re-verifies every accepted settlement against both configured providers, records per-settlement evidence, and removes the pause atomically only if the settlement snapshot, active pause, and incident-ledger watermark remain unchanged. Because verification is pinned to the original accepted inclusion and checkpoint hashes, this endpoint can clear a transient/provider incident only when the original accepted evidence is still canonical; it cannot resolve a genuine post-finality reorganization that changed those hashes. Such an incident remains paused. The current reconciliation snapshot digest covers settlement rows and their persisted authorization snapshots; it does **not** independently digest or reconcile nonce-occupancy and reservation rows, identify external transactions that consumed a wallet nonce, or create separate wallet-wide/policy freeze records. Those broader checks remain a gate before a real Signer/Broadcaster lifecycle is enabled. The shared admin bearer token maps to one `owner-api` principal and does not distinguish multiple human operators. Confirmation thresholds reduce reorg risk; they do not make reorganization impossible.

### 7.7 UNKNOWN and exceptional reconciliation

`UNKNOWN` means the system cannot safely prove whether an external side effect occurred. It is not a timeout state and must never be cleared merely because time passed, one RPC provider does not show a transaction, or a process restarted.

Reconciliation must be an explicit, authenticated, audited operator workflow. It must record the authorization and operation IDs, wallet/chain/nonce, permit and transaction digests, prior and resulting lifecycle state, reservation and nonce-ledger changes, evidence references, actor, timestamp, and reason. The operator workflow must not accept a caller-supplied assertion such as "not signed" as sufficient evidence.

Evidence and outcomes:

1. **Proven pre-signing failure:** a trusted Signer journal establishes that the key facility was never invoked, the durable attempt record is still in the pre-invocation state, and no signed bytes were produced or released. The Signer identity bound to the claim may report `FAILED`; release the reservation and nonce atomically. If the journal is missing, corrupt, or ambiguous, this condition is not met.
2. **Signed transaction found:** verify its signature, sender, chain, nonce, and transaction digest against the permit. Restore/retain the full reservation and nonce occupancy, then resume only the broadcast/chain-reconciliation path for those exact bytes. Never request another signature.
3. **Canonical transaction consumed the nonce:** independently identify the canonical transaction that consumed the wallet nonce, verify its receipt and actual debit, and account for that debit as an external/conflicting spend where applicable. Do not claim it was the AgentGuard-authorized transaction unless its hash and signed bytes match. Release or adjust the original hold only after the original signed transaction is provably no longer executable and the competing debit has been accounted for.
4. **No transaction currently visible, but signing may have occurred:** this is insufficient to prove non-execution. Keep `UNKNOWN`, retain the full reservation and nonce occupancy, and keep the wallet/policy frozen as appropriate.
5. **Evidence remains inconclusive:** retain `UNKNOWN`; no automatic state reset, reservation release, nonce release, or re-signing is permitted.

If the Signer cannot prove that the key facility was never invoked, it cannot report `FAILED`. A hardware wallet or remote key facility may have produced a signature even if the calling process crashed before receiving it. Absence of signed bytes in the local journal is not proof that no signature exists.

A reconciliation operator cannot manufacture a new authorization or alter the original permit. Any exceptional release must be based on independently verifiable evidence that the original transaction cannot execute, and must account for any competing transaction that consumed the nonce. Where such evidence cannot be obtained, the safe result is to keep the hold and require explicit wallet/policy recovery rather than guess.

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

The current policy store already persists a monotonic `policy_version` and a canonical `policy_hash` fingerprint for policy rules. This is implemented policy metadata, not proof that the full Signer invalidation contract exists.

Still required before Signer integration: define and implement how policy changes invalidate outstanding unclaimed authorizations. The storage-level Claim already compares the authorization's persisted policy version/hash with the current policy version/hash and recomputed policy fingerprint atomically. The remaining gap is lifecycle handling when a policy is changed: invalidate every still-unclaimed authorization from the prior revision, release only its pre-claim reservation, and append audit events. Do not imply that policy-change invalidation is already implemented.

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

1. **Review and accept this RFC.** Reconcile the current implementation inventory and resolve the remaining gates in Section 16 before any signing or IPC implementation.
2. **Authorization storage and lifecycle — partially implemented.** PR #91 introduced expiry and the storage-level Claim primitive; PR #104 added atomic EVM nonce occupancy. The authenticated Signer Claim protocol, permit audience validation, and policy-change invalidation remain absent.
3. **EVM settlement and finality — implemented for the current Sepolia scope.** PR #114 added atomic settlement from dual-provider verified receipts, immutable settlement evidence, exact integer debit accounting, and nonce consumption. PR #115 added the durable finality watcher, incident/pause handling, and owner-operated manual reconciliation. This does not provide a public settlement endpoint, signer-level `UNKNOWN` recovery, or external nonce reconciliation.
4. **Close pre-Signer lifecycle gaps.** Define policy-change invalidation, external nonce-consumption/replacement reconciliation, and the additional nonce/reservation integrity checks required before a chain pause can be safely lifted in a Signer-enabled deployment.
5. **Signed permit envelope.** Finalize JCS canonicalization, fixed-domain Ed25519 signing, OS-protected issuer-key storage/rotation/recovery, audience binding, and cross-language test vectors.
6. **Mock Signer.** Verify permit parsing, audience/wallet binding, claim/revoke/expiry races, journal recovery, and failure behavior without wallet keys or real signing.
7. **Authenticated local Signer boundary.** Implement platform-specific protected IPC and peer-identity checks, then an authenticated Claim adapter that returns only the exact persisted permit.
8. **User-controlled Sepolia Signer.** Add wallet binding, pending-nonce checks, per-wallet serialization, independent durable signing journal, and conservative `UNKNOWN` handling.
9. **Separate Broadcaster and chain lifecycle adapter.** Submit only exact signed bytes, reconcile ambiguous submission outcomes by transaction hash, and invoke the existing verified settlement primitive only after the required evidence is established.

Each stage should be a small, independently reviewed change. Do not implement a real Signer before the RFC, lifecycle, permit verification, and remaining reconciliation gates are accepted.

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
- Gateway-side atomic wallet/nonce occupancy is implemented in PR #104: a partial unique index protects every non-released `(chain_id, sender, nonce)` claim, with atomic Claim/expiry/revocation transitions. Reconciliation for externally consumed or replaced nonces remains unimplemented and must use verified chain-state evidence.
- Atomic settlement from verified Sepolia receipts, reverted-transaction gas accounting, immutable settlement evidence, durable finality incidents, and owner-operated chain-pause reconciliation are implemented in PRs #114 and #115. The current reconciliation digest does not include nonce-occupancy or reservation rows; define and implement the additional integrity checks required before enabling a Signer/Broadcaster lifecycle.
- Implement policy-change invalidation for outstanding unclaimed authorizations; Claim-time policy version/hash comparison is implemented, but policy update endpoints and invalidation are not.
- Define and verify permit audience binding to the authenticated Signer identity.
- Implement platform-specific IPC authentication (Unix peer credentials and Windows named-pipe security) before exposing Claim to a Signer.
- Add an authenticated Claim adapter that returns the exact persisted signed permit after the storage transaction commits.

These are implementation gates, not permission to make silent assumptions. The RFC remains **Proposed** until reviewed and accepted. The existing Sepolia finality reconciliation endpoint must not be described as solving the broader Signer/Broadcaster `UNKNOWN`, competing-nonce, or wallet-recovery problem.
