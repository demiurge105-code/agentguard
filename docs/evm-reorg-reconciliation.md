# EVM post-finality reorganization recovery design

**Status:** Read-only evidence models, candidate verifiers, same-transaction re-inclusion accounting, and append-only incident-resolution linkage are implemented; safe pause release remains unavailable.  
**Scope:** Sepolia, chain ID `11155111`, current native-ETH Type 2 transaction model.  
**Related:** Issue #118; settlement/finality control plane in PRs #114 and #115.

This document defines the recovery contract required before AgentGuard adds a Signer or Broadcaster. It does not authorize signing, broadcasting, mainnet use, or automatic transaction replacement.

## 1. Problem and current boundary

The current `evm_settlements` row is immutable and stores the first accepted finalized evidence: transaction hash, receipt outcome, actual debit, inclusion block, and accepted finalized checkpoint. The watcher rechecks those exact inclusion and checkpoint hashes. A mismatch correctly creates an incident and a durable chain pause.

The legacy owner reconciliation path previously re-verified every settlement against those original hashes and could clear a transient provider incident. It has now been retired because it used immutable base anchors and a generic pause-release operation; it cannot safely handle later evidence revisions. It also hashes settlement rows and authorization snapshots, but does not independently bind the related `daily_reservations`, `evm_nonce_occupancies`, or future accounting-correction state into the reconciliation snapshot.

**Do not weaken the existing verifier to make reorgs pass.** A changed hash must not be treated as a successful recheck. Recovery needs a separate, evidence-classifying workflow and append-only records.

## 2. Security invariants

1. The chain remains paused from incident detection until one supported resolution is committed atomically.
2. Provider outage, stale data, malformed responses, disagreement, missing receipts, or an unidentifiable nonce consumer are **unknown**, never proof that a transaction did not execute.
3. No operator assertion, free-form reason, or manually entered transaction hash is sufficient chain evidence.
4. Original settlement, incident, and audit evidence is never updated or deleted.
5. Accounting corrections use exact integer wei. No float arithmetic; no implicit rounding.
6. A nonce occupancy is never released merely because its transaction disappeared from one provider or one block.
7. A resolution cannot be committed against a stale snapshot, a changed active pause, or a newer incident.
8. Every state transition, accounting entry, and audit event commits in one SQLite write transaction. Any failure rolls the whole transition back.
9. The watcher must monitor the latest accepted canonical evidence after a successful re-inclusion resolution, not permanently compare only with the original settlement row.
10. Two RPC providers are corroborating observers, not a cryptographic proof of consensus. Provider independence is an operational trust assumption.

## 3. Evidence classification

The workflow must separate **operational verification failure** from **positive evidence of canonicality change**.

### 3.1 Transient or inconclusive observation

Examples:
- timeout, rate limit, unavailable endpoint;
- stale finalized checkpoint;
- malformed or incomplete RPC response;
- providers disagree on chain ID, checkpoint, transaction, receipt, or block hash;
- transaction/receipt cannot be found;
- provider data cannot identify the transaction that consumed a nonce.

Outcome: `UNRESOLVED`. Keep the pause, preserve all accounting and occupancy state, append the observation, and retry only through a new bounded reconciliation attempt. Never reverse a settlement based on absence or disagreement.

### 3.2 Positive canonicality-change evidence

A candidate reorg may be classified only when both configured providers:
- report Sepolia and a fresh finalized checkpoint;
- agree on the canonical block hash at every block used as resolution evidence;
- return matching transaction and receipt data;
- show the accepted inclusion or checkpoint hash is no longer canonical, where applicable;
- show the candidate inclusion is at or below the agreed finalized checkpoint.

A mismatch between providers is not a reorg classification; it remains unresolved.

The verifier must preserve sanitized per-provider observations, provider IDs, checkpoint heights/hashes, transaction/receipt identity, and the observation time. The system must not claim that two providers prove consensus.

## 4. Supported resolution outcomes

The operator selects an outcome only after the verifier has produced the corresponding evidence. The operator's reason is audit metadata, not evidence.

| Outcome | Required evidence | Accounting effect | Nonce/reservation effect |
|---|---|---|---|
| `ORIGINAL_STILL_CANONICAL` | Original inclusion remains canonical and the transaction/receipt still match. If only the old checkpoint changed, the inclusion must be re-finalized under a fresh agreed checkpoint. | No debit correction. Append a fresh canonical-evidence revision. | Keep occupancy `CONSUMED`; reservation remains historically `SETTLED`. |
| `SAME_TX_REINCLUDED` | Same transaction hash is found in a different canonical inclusion; transaction body still matches the persisted authorization; new receipt and inclusion are finalized by both providers. | Reverse the old debit on the old inclusion day and book the newly verified debit on the new inclusion day. | Keep occupancy `CONSUMED`; do not create a second reservation or release the nonce. |
| `NONCE_CONSUMED_EXTERNALLY` | A different transaction is proven canonical and finalized with the same chain, sender, and nonce; the original transaction is not canonical in the current finalized view. The competing transaction's native-ETH debit must be measurable under the supported scope. | Reverse the original settlement debit; book the competing transaction's native-ETH debit as an **unapproved external debit** against the same wallet policy. | Mark the original authorization's occupancy as terminally `EXTERNALLY_CONSUMED` (new explicit state); never reuse or release that nonce. Keep the original reservation row as history. |
| `UNRESOLVED` | Any evidence is missing, contradictory, stale, unsupported, or cannot be independently corroborated. | No correction. | No release, no reactivation, no unpause. |

### 4.1 Original evidence still canonical

This is the current transient-incident recovery case. A fresh finalized checkpoint may differ from the originally accepted checkpoint while the original inclusion remains canonical. In that case, record a new evidence revision that binds the unchanged inclusion to the new finalized checkpoint. Do not rewrite the original settlement.

### 4.2 Same transaction re-included

Ethereum transaction hash is derived from the signed transaction, so a genuine re-inclusion of the same transaction must retain the same hash and transaction fields. Receipt outcome and gas used can nevertheless differ because execution occurs against a different state. Therefore, recompute the actual debit from the new finalized receipt:

- successful receipt: `value_wei + gas_used * effective_gas_price_wei`;
- reverted receipt: `gas_used * effective_gas_price_wei`.

Revalidate gas limit, fee cap, maximum gas cost, and maximum debit against the original authorization. If any bound fails or the transaction fields differ, remain paused. Do not treat the old receipt as authoritative for the new inclusion.

### 4.3 Different transaction consumes the nonce

A competing transaction is not an AgentGuard-authorized transaction. It must not be represented as a successful settlement of the original authorization.

The evidence must identify the exact competing transaction, not merely show that the account nonce increased. Standard `eth_getTransactionCount` can show that a nonce is below the account's current nonce, but it does **not** identify which transaction consumed it. The verifier therefore needs a bounded canonical lookup capability that returns the exact transaction and block. The lookup may use provider indexing or bounded block scanning, but the result must then be independently checked using canonical block, transaction, and receipt reads. If the providers cannot independently identify the same transaction, outcome stays `UNRESOLVED`.

For this release's native-ETH accounting scope, the competing transaction must be measurable as a supported native-ETH transaction. If it invokes unsupported contract/token behavior, has an unsupported transaction type, or has fee components the verifier cannot account for, do not resume under this resolution. A later broader asset-accounting design is required.

The competing transaction's native-ETH debit is unapproved external wallet activity, not a debit authorized by the original policy. The current data model does not define a wallet-to-policy ownership relation or shared-wallet budget semantics. Section 16 records the decision: a wallet-level ledger and explicit policy-to-wallet bindings are prerequisites; until then, this outcome cannot unpause the chain and must remain unresolved. Do not guess a policy owner or free policy budget.

### 4.4 No evidence of re-inclusion or nonce consumption

Absence from a provider, a lower pending nonce, a timeout, or an operator statement that a transaction was dropped is not proof that it can never be mined. Keep the pause and the nonce locked. There is intentionally no `DROPPED_AND_RELEASED` resolution in this design.

## 5. Append-only evidence and accounting model

The original `evm_settlements` table remains the immutable first accepted settlement. Do not update its block, receipt, amount, or checkpoint columns.

Implementation should add two append-only concepts. A separate open design decision is how unapproved external debits map to wallet-level budgets; do not ship the competing-nonce outcome until this is resolved:

### 5.1 Canonical evidence revisions

An `evm_settlement_revisions` (name provisional) record is appended whenever an operator resolution establishes a new canonical anchor. It should contain:
- revision ID and monotonically increasing revision number per settlement;
- settlement ID, chain ID, transaction hash and transaction digest;
- canonical inclusion number/hash and finalized checkpoint number/hash;
- receipt status, gas used, effective gas price, value, gas fee, actual debit, and inclusion UTC day;
- provider IDs, verifier version, evidence digest, resolution/incident IDs, operator principal, and timestamp;
- a unique idempotency key.

Revision 0 is the original immutable `evm_settlements` evidence. Later revisions never overwrite it. The watcher reads the latest accepted revision as the current canonical anchor. A later reorg creates a new incident against that latest anchor. This is required to avoid repeatedly flagging the original block after a valid re-inclusion.

For `NONCE_CONSUMED_EXTERNALLY`, append a terminal nonce-consumption evidence record that identifies the competing transaction and is itself watched for later canonicality changes. If that competing transaction is later reorganized, pause again; do not silently reactivate the old authorization.

### 5.2 Append-only accounting entries

Add an append-only accounting ledger. For settlement corrections, `evm_accounting_entries` is policy-linked under the current schema. External wallet activity requires a separate wallet-scoped record model and must not be forced into this settlement-linked table; see Section 16. Suggested settlement-entry fields:
- entry ID, policy ID, sender, settlement ID (nullable only for non-settlement evidence), incident ID, resolution ID;
- entry kind: `SETTLEMENT_REVERSAL`, `REINCLUSION_DEBIT`, or `EXTERNAL_NONCE_DEBIT`;
- direction: `DEBIT` or `CREDIT`;
- canonical non-negative decimal-string `amount_wei`, budget UTC day, source transaction hash and block reference;
- evidence digest, idempotency key, timestamp.

Use unique idempotency keys and append-only update/delete triggers. Validate canonical decimal strings and the applicable uint256 bounds before storage. Perform arithmetic with Python integers; reject malformed values and overflow at the defined transaction-field boundary. Never use SQLite floating-point arithmetic for wei.

For a re-inclusion:
1. append a `CREDIT` reversing the debit from the immediately preceding accepted canonical evidence revision on that revision's inclusion day;
2. append a `DEBIT` for the newly verified debit on the new inclusion day.

For repeated reorgs, always reverse only the latest accepted revision's debit. Never credit the immutable base settlement more than once. The revision sequence and ledger entries must make this mechanically enforceable.

For a competing nonce:
1. append a `CREDIT` reversing the debit from the immediately preceding accepted canonical evidence revision on that revision's inclusion day;
2. append an `EXTERNAL_NONCE_DEBIT` for the measured competing native-ETH debit on its canonical inclusion day.

Both entries in a correction pair, the evidence revision, occupancy transition, resolution incident, audit event, and pause removal must commit atomically. If any write or audit append fails, none of them may commit.

Daily EVM budget usage must be derived from immutable base settlements plus the signed effect of accounting entries, grouped by the correct wallet/policy budget and UTC day. A credit cannot exceed the unreversed debit it references. Replaying the same resolution must not double-credit or double-debit. The original `daily_reservations` row remains historical; do not mutate it to pretend the first settlement never happened. For an external nonce transaction, measure native-ETH debit as `value_wei + gas_used * effective_gas_price_wei` when the receipt succeeds, or gas fee only when it reverts. If the transaction's native-ETH debit cannot be calculated exactly, do not resolve it.

## 6. Reconciliation snapshot and concurrency

The current settlement-only digest is insufficient for this workflow. A new reconciliation snapshot must bind all local state that can affect the decision:

- every settlement and its authorization snapshot;
- every canonical evidence revision and external nonce-consumption anchor;
- each linked `daily_reservations` row, including amount, UTC day, and status;
- each linked `evm_nonce_occupancies` row, including chain, sender, nonce, and status;
- all accounting entries for the affected policies/senders;
- active pause identity and incident watermark;
- policy identity/version/hash snapshots needed to interpret the accounting.

Use canonical serialization, stable ordering, and SHA-256. The snapshot must be complete or reconciliation must refuse to proceed; no truncated snapshot may be used to resume a chain.

Network reads occur outside the SQLite write transaction. At commit, use `BEGIN IMMEDIATE` and revalidate:
- the active pause still matches;
- the complete snapshot digest and incident watermark are unchanged;
- the reconciliation session/fencing token is still current;
- the expected latest evidence revision is unchanged;
- linked reservation and nonce rows still satisfy their invariants;
- no new watcher incident or settlement was committed.

Only then append revisions/accounting/audit evidence, apply the explicit terminal occupancy transition if applicable, append the resolution record, and remove the pause. Concurrent watcher or settlement activity must either commit before this check and invalidate the snapshot, or observe the pause and fail closed.

A bounded reconciliation session should prevent two operators from independently resolving the same pause at once. Lease expiry may allow a new session, but a monotonically increasing fencing token must make the old session unable to commit.

## 7. Required local invariants

Before any resolution is accepted, validate at least:

- exactly one authorization, reservation, nonce occupancy, and base settlement for each accepted settlement;
- settlement chain/sender/nonce/tx digest match the persisted authorization snapshot;
- reservation amount equals the authorization's maximum debit and its status is consistent with the base settlement;
- nonce occupancy chain/sender/nonce match the authorization and status is valid for its lifecycle;
- no duplicate active `(chain_id, sender, nonce)` occupancy exists;
- all accounting entries reference an existing settlement or an explicitly supported external nonce-consumption record;
- credits are linked to prior debits and never make the effective debit negative;
- latest evidence revision is unique, sequential, and agrees with its referenced resolution;
- all amounts are canonical integer wei strings; no NaN, Infinity, signs in unsigned amount fields, leading zeros, or floating-point conversions.

Any missing row, orphan, impossible status combination, digest mismatch, malformed evidence, or duplicate active nonce is a hard failure. Do not repair corrupted rows as a side effect of reconciliation.

## 8. Audit and operator boundary

The authenticated control-plane principal must come from the authentication boundary, never the request body. Record the selected outcome, incident, evidence digest, snapshot digest, resolution ID, actor, reason, and exact accounting entries.

Current `owner-api` is a shared bearer-token principal; it cannot distinguish multiple humans or provide role separation. This limitation is acceptable only as a documented MVP boundary, not as strong production operator accountability. Before real funds or a production Signer, require stronger operator identity, scoped authorization, secret rotation, and preferably dual control for accounting corrections or chain unpause.

The operator cannot supply arbitrary replacement amounts, block hashes, transaction hashes, provider observations, or actor IDs. Those are verifier-derived values. The operator may choose among outcomes already proven by the verifier and provide a bounded reason.

## 9. Negative and concurrency test plan

The implementation must add tests for:

### Evidence classification
- one provider reports a changed block while the other reports the original block;
- both providers are stale, unavailable, malformed, or disagree on receipt/transaction;
- transaction is absent but finalized account nonce has not advanced;
- account nonce has advanced but the exact competing transaction cannot be found;
- provider index returns a candidate that fails canonical block/receipt verification;
- same transaction hash is re-included but transaction fields differ from the persisted authorization;
- same transaction is re-included with changed receipt status or gas usage;
- competing transaction has the same sender but a different nonce, or same nonce but different sender;
- competing transaction uses unsupported type/data/asset behavior;
- candidate inclusion is above the agreed finalized checkpoint.

### Accounting
- original inclusion day differs from re-inclusion day;
- receipt status changes from success to revert or vice versa;
- gas used/effective gas price changes within and beyond authorization caps;
- reversal plus replacement debit is exact and idempotent;
- external native-ETH debit is counted as unapproved spend;
- credits cannot exceed the referenced original debit;
- malformed, negative, leading-zero, over-bound, or non-integer wei values are rejected;
- daily usage across UTC rollover has no double count or unaccounted gap.

### State, audit, and concurrency
- stale snapshot, changed reservation, changed nonce occupancy, new incident, or new evidence revision blocks commit;
- watcher and reconciliation race in both commit orders;
- settlement that began RPC verification before pause cannot commit after the pause is active;
- two reconciliation sessions race; stale fencing token cannot commit;
- failure while appending either accounting entry, revision, audit event, or resolution rolls back every state change and preserves the pause;
- repeated identical resolution is idempotent;
- external nonce-consumption anchor later reorgs and re-pauses the chain;
- no failure path releases a nonce, reservation, or pause.

## 10. Implementation order

1. **Keep current behavior unchanged.** Existing reconciliation remains limited to rechecking original evidence.
2. Add schema/version design for canonical evidence revisions and append-only accounting entries.
3. Expand the reconciliation snapshot to cover linked reservations, nonce occupancy, policies, and accounting history.
4. Add a verifier result model that distinguishes canonical original evidence, same-tx re-inclusion, proven competing nonce, and unresolved evidence. Keep provider lookup bounded and independently corroborated.
5. Implement runtime accounting for `SAME_TX_REINCLUDED` first. The initial slice appends a corrected settlement revision and accounting entries while keeping the chain paused; `ORIGINAL_STILL_CANONICAL` runtime resolution and safe incident/pause transitions remain future work.
6. Implement `NONCE_CONSUMED_EXTERNALLY` only after exact competing-transaction discovery, supported external-debit accounting, and monitoring of the external canonical anchor are proven.
7. Keep `UNRESOLVED` as a permanent fail-closed outcome until fresh evidence supports a later explicit attempt.

Do not start Signer/Broadcaster implementation until this design is reviewed, the unresolved provider-lookup and operator-identity decisions are accepted, and the required tests pass.


## 11. Current read-only evidence implementation

The current code now includes separate read-only evidence paths:

- verify_reorg_candidate_evidence(accepted) rechecks the originally accepted transaction after a possible reorganization without requiring the old checkpoint hash to remain canonical.
- verify_competing_nonce_evidence(accepted) performs bounded full-block transaction discovery for a different transaction with the same sender and nonce, then independently verifies its transaction, receipt, canonical inclusion, finalized checkpoint, and a final re-read.
- ReorgEvidenceResult.classify_external_nonce(accepted, competing) can construct NONCE_CONSUMED_EXTERNALLY only when the competing evidence is fresh, internally consistent, from the same configured provider pair, has the same sender and nonce, has a different transaction hash, and carries Sepolia chain ID. Without this evidence the result remains UNRESOLVED.

The competing-nonce scan requires an explicit nonce_search_start_block and a bounded max_nonce_search_blocks setting. The configured start must be no later than the accepted inclusion height and must represent an operator-trusted lower boundary for the relevant wallet/nonce history. If the configured range is absent, invalid, exceeds the maximum, produces no candidate, or cannot be corroborated, the verifier fails closed. A no-match result is not proof of non-execution.

The verifier additions above remain read-only by themselves. The first narrow runtime mutation slice for `SAME_TX_REINCLUDED` is documented below. External nonce accounting, automatic nonce transitions, general incident resolution, chain pause removal, signing, and broadcasting remain out of scope. The existing owner reconciliation path remains unchanged. Two provider IDs remain an operational independence assumption, not a consensus proof.


## 12. First runtime mutation slice: same-transaction re-inclusion

`SQLitePolicyStore.resolve_evm_same_tx_reinclusion(...)` is the first runtime accounting mutation for the narrow `SAME_TX_REINCLUDED` outcome.

The operation:

1. Reads a consistent persisted settlement/revision snapshot and reconstructs the accepted transaction evidence from the latest immutable revision and authorization snapshot.
2. Uses the configured `ChainStateVerifier.verify_reorg_candidate_evidence(...)` path to obtain fresh dual-provider evidence for the already-accepted transaction hash. Callers do not provide transaction, receipt, or block evidence.
3. Captures a digest of the linked settlement, authorization, policy, reservation, nonce occupancy, revisions, accounting entries, incidents, and pause state before the network read. Under `BEGIN IMMEDIATE`, it recomputes the digest and refuses to commit if local state changed while verification was in flight.
4. Requires the supplied incident to belong to the settlement and to be the exact currently active Sepolia pause incident.
5. Appends one immutable `SAME_TX_REINCLUDED` settlement revision, one `SETTLEMENT_REVERSAL` credit against the preceding revision's actual debit, and one `REINCLUSION_DEBIT` for the newly verified actual debit. All three writes and the audit event commit atomically.
6. Preserves the existing `SETTLED` maximum-debit reservation and `CONSUMED` nonce occupancy. The same signed transaction is still the nonce-consuming transaction; this slice does not release or reserve a nonce again.
7. Makes new EVM daily-limit evaluations use the latest immutable settlement revision as the current spend record. The append-only reversal/debit entries remain the historical accounting trail; the old inclusion day is no longer charged and the latest inclusion UTC day is charged exactly once.

The method is idempotent for a validated key. A retry reconstructs the accepted predecessor revision and re-runs dual-provider verification; it returns the prior resolution only when the resulting evidence JSON and digest exactly match the stored revision and its two accounting entries remain internally consistent, with the same settlement, incident, and operator attribution. A different candidate block/checkpoint or other evidence change is an idempotency conflict. The chain remains paused after successful accounting. No incident is deleted, no pause row is removed, and no chain-unpause behavior is implied. The durable finality watcher still reads the original immutable settlement anchor; it is not advanced to the latest revision by this operation. Therefore this slice must not be treated as sufficient grounds to unpause: a follow-up must make watcher verification revision-aware before safe resumption can be considered.

`operator_principal` is recorded as audit attribution only. It is not proof of a distinct human identity or an authorization mechanism; the existing shared owner API principal and lack of RBAC remain architectural limitations. The dual-provider result remains corroborating RPC evidence, not a consensus proof.

This slice supports only same-transaction re-inclusion for the currently supported Type 2 native-transfer shape. `NONCE_CONSUMED_EXTERNALLY`, `ORIGINAL_STILL_CANONICAL` runtime resolution, arbitrary contract calls, external debit attribution, reservation/nonce transitions, incident closure, chain unpause, signing, and broadcasting remain unresolved or explicitly out of scope.


## 13. Legacy generic pause-release path retired

The legacy `POST /gateway/evm/finality/reconcile` endpoint and its direct storage completion method are disabled. They rechecked immutable base settlement anchors and then removed the chain pause through a generic all-settlements completion flow. That behavior predates revision-aware monitoring and outcome-specific incident resolution.

The endpoint now returns HTTP 409 after owner authentication. The storage completion method also fails closed when called directly. Existing inspection and incident-history APIs remain read-only. This intentionally means the current MVP has no supported path to unpause Sepolia until a dedicated resolution operation proves a specific outcome against the latest accepted revision, binds the exact active incident/pause, checks that no other unresolved incident remains, and commits the revision/incident/audit/pause transition atomically.

Do not restore generic pause deletion as a workaround. Dual-provider RPC agreement remains corroborating evidence, not cryptographic consensus proof.


## 14. Append-only incident-resolution linkage

Schema version 3 adds `evm_incident_resolutions`. A resolution row links exactly one existing Sepolia incident to the settlement revision that records the matching outcome-specific resolution. The row stores the resolution ID, incident and settlement identities, revision identity, outcome, verifier-evidence digest, operator attribution, idempotency key, and resolution timestamp.

The database enforces one resolution per incident, unique resolution and idempotency identities, matching incident/settlement/revision/outcome linkage, and append-only behavior. A resolution can be inserted only when its referenced revision is the latest revision for that settlement at insertion time. Historical links remain valid if a later incident produces a newer revision.

The finality reconciliation snapshot now includes every resolution row and validates its references and uniqueness invariants. Missing, orphaned, malformed, mismatched, or out-of-watermark links make the snapshot fail closed. Read-only incident inspection exposes each incident's `resolved` state and the matching resolution metadata; incidents without a ledger row remain unresolved. A revision that records a candidate outcome is not, by itself, proof that its incident has been resolved: the explicit linkage row is required. In particular, the existing same-transaction re-inclusion accounting path intentionally leaves its incident and pause active and does not create a resolution link.

This schema change introduced the append-only linkage but did not itself add pause release. The dedicated outcome-specific operation is described in Section 15 below.


## 15. Outcome-specific original-canonical resolution

The owner control plane now has a dedicated `POST /gateway/evm/finality/resolve-original-canonical` operation. Its request contains only the settlement ID, exact incident ID, and idempotency key. Transaction, receipt, block, checkpoint, provider, and evidence fields are reconstructed from persisted settlement authorization/revision data and fetched again by the configured dual-provider verifier. The authenticated API boundary supplies the shared `owner-api` audit principal; the caller cannot choose an actor identity.

The storage operation captures the complete finality snapshot and incident watermark before external RPC reads. It then requires the classifier's exact `ORIGINAL_STILL_CANONICAL` outcome, including unchanged inclusion identity and receipt, and starts `BEGIN IMMEDIATE` to compare the complete snapshot again. It validates the exact active pause/incident, latest revision, approved gateway operation, settled reservation, consumed nonce, and the existing append-only accounting state before writing.

A successful operation appends one immutable canonical-evidence revision and one incident-resolution ledger row, plus the gateway audit event, in the same SQLite transaction. It does not create accounting reversal/debit entries and does not alter the immutable base settlement, `SETTLED` reservation, or `CONSUMED` nonce. The active pause is deleted only when no unresolved Sepolia incident remains. If another incident remains unresolved, the pause is retained and rebound to that remaining incident so that it cannot become an orphaned pause with no resolvable target.

Retries re-run fresh dual-provider verification and return the stored result only when the same incident, settlement, operator principal, idempotency key, and canonical evidence digest match. A changed checkpoint or evidence conflicts. Any verifier failure, unsupported outcome, changed local snapshot, ambiguous state, or failed write aborts the transaction.

The API's `owner-api` principal is still a shared bearer-token attribution value, not a strong human identity or RBAC system. Distinct provider IDs are an operational independence assumption; dual-provider agreement remains corroborating evidence, not cryptographic consensus proof. This operation is Sepolia-only and does not add external-nonce accounting, automatic resolution, signing, broadcasting, or mainnet support.


## 16. External nonce consumption — audit and decision record

**Decision:** `NONCE_CONSUMED_EXTERNALLY` remains a read-only evidence classification. It must not create accounting entries, resolve an incident, change nonce/reservation state, or release a chain pause in schema version 3.

### 16.1 What the current verifier establishes

`ChainStateVerifier.verify_competing_nonce_evidence()` currently:
- requires the accepted evidence to come from the configured provider pair;
- requires an explicit `nonce_search_start_block` no later than the accepted inclusion and refuses a scan larger than `max_nonce_search_blocks`;
- scans every configured block through the agreed finalized checkpoint and requires both providers to return equal full-block transaction observations;
- accepts at most one different transaction with the same sender and nonce;
- independently fetches the candidate transaction and receipt from both providers, checks the supported Sepolia Type 2 native-transfer shape and fee bounds, and checks the inclusion block;
- re-reads the finalized state, accepted transaction, candidate transaction, receipt, inclusion block, and candidate block transaction list before returning evidence.

`ReorgEvidenceResult.classify_external_nonce()` additionally requires fresh, internally consistent evidence, the same provider pair, a non-decreasing finalized checkpoint, a different transaction hash, and the same sender and nonce. This is a positive corroborated observation, not consensus proof.

It does **not** establish who initiated the competing transaction, whether it was authorized by an AgentGuard policy, which policy owns the sender, whether multiple policies share the sender, or whether the two RPC providers have independent upstream infrastructure. A matching sender/nonce is transaction identity evidence, not authorization evidence.

### 16.2 Current implementation gaps confirmed by schema

Schema version 3 does not support the documented external-debit model:
- `evm_settlement_revisions.resolution_type` permits only `INITIAL_SETTLEMENT`, `ORIGINAL_STILL_CANONICAL`, and `SAME_TX_REINCLUDED`;
- `evm_incident_resolutions.resolution_type` permits only the latter two incident outcomes;
- `evm_accounting_entries.entry_kind` permits only `SETTLEMENT_REVERSAL` and `REINCLUSION_DEBIT`;
- accounting rows require a non-null settlement and revision foreign key, so they cannot represent a standalone external wallet transaction;
- reversal/debit triggers bind accounting to the immediately preceding and current settlement revisions. They cannot safely be repurposed for an unrelated transaction.

The current budget/accounting model is policy-scoped, while the authorization sender is bound to an individual operation. There is no durable wallet-to-policy ownership or shared-wallet budget model that proves which policy should absorb unapproved external spend. Assigning the external debit to the original policy would therefore invent an authorization/budget relationship. **Do not do this.**

### 16.3 Accounting and authorization decision

The external transaction must be represented as **unapproved wallet activity**, never as a settlement of the original AgentGuard operation and never as an approved policy debit.

Before any external-nonce outcome can release a pause, AgentGuard must have an explicit wallet-level accounting scope:
- a stable wallet identity keyed at minimum by chain ID and normalized sender;
- an explicit, auditable binding between policies and that wallet, including whether multiple policies share it;
- a wallet-level spend ledger that can record external activity without attributing it to an agent or policy;
- a defined conservative budget rule for all policies sharing the wallet, so an external debit cannot be ignored by another policy and cannot be counted twice;
- append-only reversal linkage to the original settlement revision and an independently keyed external-debit record.

Until that model exists, the safe behavior is to retain the pause. Do not silently reverse the original policy debit and resume: doing so could free budget while the same wallet has already spent funds outside AgentGuard. Do not simply charge the full external debit to the original policy: that falsely attributes an unapproved action to that policy.

For a supported simple native-ETH transaction, the observed debit is exact at the receipt level: value plus gas used times effective gas price on success, gas only on revert. This amount is not sufficient to choose a policy owner. Token transfers, contract execution, unsupported transaction types, and any transaction whose complete native-asset effects cannot be measured remain unsupported and unresolved.

### 16.4 External canonical anchor and watcher decision

The current revision-aware watcher follows the latest accepted **settlement** revision. It does not persist or monitor a separate external transaction anchor. An external debit cannot be safely treated as resolved merely because it was finalized once: a later reorganization of that competing transaction would invalidate the debit evidence and must create a new incident while keeping the chain paused.

The external activity record must therefore have its own immutable canonical anchor containing at least chain, sender, nonce, transaction hash/digest, inclusion block number/hash, receipt identity/status, measured native-ETH debit, finalized checkpoint number/hash, provider IDs, verifier version, and evidence digest. The watcher must monitor this anchor independently of settlement revisions. A reorg, disappearance, provider disagreement, or malformed read must re-pause/fail closed; it must never reactivate the original authorization or release the consumed nonce.

### 16.5 Required state transition

If and only if the wallet-level ledger and external-anchor watcher are implemented and validated:
1. append a reversal of the latest accepted original settlement debit, linked to that exact revision;
2. append a separate unapproved external wallet debit linked to the competing transaction anchor;
3. transition the original nonce occupancy to an explicit terminal `EXTERNALLY_CONSUMED` state; never release or reuse it;
4. preserve the original reservation as historical evidence and apply the wallet-level budget rule rather than pretending the reservation never existed;
5. append the outcome-specific incident-resolution and audit records;
6. remove the pause only if the complete snapshot is unchanged, all relevant incidents are resolved, the external anchor is actively monitored, and every linked wallet/policy accounting invariant passes.

All records and transitions must commit atomically under `BEGIN IMMEDIATE` after fresh external verification and complete snapshot revalidation. Any ambiguity or failure retains the pause. No caller-supplied evidence or amounts are accepted.

### 16.6 Scope decision

This outcome is intentionally **not part of the current MVP's automatic recovery surface**. Schema version 3 and the current watcher are insufficient. The next implementation work must first establish wallet identity/budget semantics and a separately watched external-activity anchor. Until then, `NONCE_CONSUMED_EXTERNALLY` remains an evidence-only result and the chain remains paused.
