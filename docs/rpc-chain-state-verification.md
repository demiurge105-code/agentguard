# RPC & Chain State Verification Specification v0.1

**Status:** Read-only Sepolia JSON-RPC adapters and dual-provider verifier implemented; settlement integration not implemented  
**Initial network:** Ethereum Sepolia  
**Chain ID:** `11155111` (`eip155:11155111`)  
**Scope:** Read-only chain-state verification for a future EVM native-transfer integration

This document specifies a future RPC verification boundary. It does not add RPC access, transaction signing, broadcasting, wallet integration, or real-fund execution to the current simulation-only AgentGuard implementation.

## 1. Goals and non-goals

The RPC layer provides normalized observations from independent Ethereum JSON-RPC providers. A separate verifier determines whether those observations are sufficiently consistent and fresh for a caller to use.

The RPC layer MUST NOT:

- make Policy Engine allow/deny decisions;
- sign or broadcast transactions;
- hold wallet or authorization private keys;
- mutate reservations or perform financial settlement;
- interpret a missing receipt as proof that a transaction never executed.

The verifier returns evidence about observed chain state. A separate settlement component remains responsible for validating the operation's authorization and atomically applying accounting changes.

## 2. Initial provider model

The first integration prototype is intended to use two separately configured Sepolia RPC providers (initial candidates: Alchemy and Infura).

Provider selection is configuration, not a hard-coded dependency. The application MUST NOT silently fall back to a single provider when one source is unavailable or disagrees.

Two providers reduce dependence on one endpoint but do not establish consensus or cryptographic proof. They may share upstream infrastructure, data sources, software defects, or operational dependencies. Their actual independence must be assessed when configuring a deployment.

API credentials MUST be supplied through secret configuration (for example, environment variables or a deployment secret store). They MUST NOT be committed, returned in errors, or written to audit logs.

## 3. Provider interface

A future `RPCProvider` adapter SHOULD expose these normalized read operations:

- `get_chain_id()`
- `get_latest_block()`
- `get_finalized_block()`
- `get_block(number)`
- `get_transaction(tx_hash)`
- `get_transaction_receipt(tx_hash)`

Adapters are responsible for translating provider-specific JSON-RPC responses into shared internal models and typed failures. Provider-specific SDK objects MUST NOT leak into the verifier or settlement layer.

Numeric EVM quantities MUST be parsed as exact integers from validated JSON-RPC quantity encodings. Monetary values and gas quantities MUST never pass through binary floating point.

An absent result (for example, a not-yet-visible receipt) MUST remain distinct from a transport error, malformed response, and verified negative result. None of these conditions alone proves that no transaction was broadcast or executed.

## 4. ChainStateVerifier

The verifier queries both configured providers and applies the following checks:

1. Both providers report chain ID `11155111`.
2. Both return a valid finalized block observation.
3. Their finalized heights are within a configured maximum lag.
4. Let `H = min(finalized_height_provider_1, finalized_height_provider_2)`.
5. The verifier requests block `H` from both providers.
6. Both responses must identify the same block number and exact block hash.
7. Both observations must pass configured freshness and response-validation checks.

Only then may the verifier produce a `VerifiedChainState` containing at least:

- chain ID;
- agreed checkpoint block number and hash;
- each provider's observed finalized height;
- provider identifiers (not secret endpoint URLs);
- observation timestamp;
- verifier/specification version.

Using the lower finalized height avoids treating a block as finalized based only on the provider that is ahead. The maximum-lag check prevents an arbitrarily stale provider from being treated as an acceptable witness.

A matching response from two RPC providers is corroboration, not a cryptographic proof of Ethereum consensus. This limitation MUST remain explicit in security documentation.

## 5. Freshness, timeouts, and retries

Timeouts, retry counts, maximum finalized-head age, and maximum provider lag MUST be configuration values with safe bounds.

Initial operational defaults proposed for the testnet prototype:

- per-request timeout: 5 seconds;
- at most one retry for an idempotent read after a transient transport failure;
- maximum finalized-head age: 30 minutes;
- maximum provider lag: to be measured and configured before integration.

These are operational starting points, not Ethereum protocol guarantees. They must be validated against observed Sepolia behaviour before being treated as production settings.

Retries MUST NOT convert a disagreement or invalid response into success by accepting whichever response arrives last. A provider mismatch requires a fresh complete verification attempt; if the mismatch persists or the verification deadline expires, verification fails closed.

The verifier SHOULD use a bounded overall deadline so repeated slow calls cannot hold workers indefinitely.

## 6. Receipt verification for settlement

A future settlement flow MUST NOT rely on a receipt from only one provider.

For a transaction being considered for settlement:

1. Query the receipt from both providers.
2. Require both providers to return a receipt.
3. Compare at least transaction hash, block number, block hash, status, gas used, and effective gas price.
4. Require the receipt block number to be no greater than the verified finalized checkpoint height.
5. Fetch the block at the receipt height from both providers and require its hash to match the receipt block hash and both provider observations.
6. Validate the transaction and receipt against the exact authorized transaction intent in the trusted execution flow. RPC agreement alone does not prove that the transaction was authorized.

A missing receipt, disagreement, timeout, or malformed response MUST leave the operation unresolved and its maximum reservation retained. It MUST NOT trigger a new transaction submission.

For the supported EIP-1559 native-transfer scope, the actual execution fee is calculated using exact integer arithmetic:

`actual_fee_wei = gas_used * effective_gas_price`

A reverted transaction (`status = 0`) can still incur gas fees. Execution outcome and financial settlement are separate state dimensions. The receipt's status MUST NOT be used as a reason to release the full reservation.

The settlement layer may release the difference between the maximum reserved debit and the verified actual debit only after the finality and canonical-block checks above succeed.

## 7. Failure behaviour

The following conditions MUST prevent settlement and reservation release:

- either provider is unavailable or times out;
- either provider reports a chain ID other than `11155111`;
- a provider response is malformed or fails validation;
- finalized data is stale or provider lag exceeds its configured bound;
- finalized checkpoint hashes disagree;
- receipt data is absent from either provider or differs between providers;
- the receipt block is above the verified finalized checkpoint;
- the receipt block hash does not match the canonical block observed from both providers.

The verifier returns a typed failure; it does not change operation or reservation state itself.

The wider service need not stop all policy-only or simulation-only work. New financial operations may be accepted only when their policy checks can safely account for every outstanding reservation and do not require unavailable or untrusted chain data. If those conditions cannot be established, the operation MUST fail closed.

No timeout-based automatic reservation release is permitted. Unknown outcomes retain their reservations pending reconciliation.

## 8. Reorganizations and recovery

### Before finality

If a transaction's receipt disappears or its block is no longer canonical before finality:

- keep the maximum reservation;
- keep the operation unresolved/unknown as appropriate;
- continue observation and reconciliation;
- do not automatically create or submit a replacement transaction.

Any rebroadcast policy for the exact same signed raw transaction is outside this specification and requires a separate explicit decision. A newly constructed transaction MUST NOT be treated as a safe retry.

### After finality

A reorganization affecting a block previously accepted as finalized is treated as a critical chain-consistency incident:

- pause settlement for the affected chain;
- retain affected reservations;
- record an auditable incident;
- require manual investigation and reconciliation;
- do not automatically reverse ledger entries or release reserves.

After normal finality and provider agreement recover, reconciliation must re-check the canonical transaction, receipt, block hash, and finality before settlement.

## 9. Error taxonomy

Adapters and verifier SHOULD expose stable error codes, including:

- `RPC_UNAVAILABLE`
- `RPC_TIMEOUT`
- `CHAIN_ID_MISMATCH`
- `RPC_STALE_DATA`
- `RPC_PROVIDER_LAG`
- `FINALITY_UNAVAILABLE`
- `BLOCK_HASH_MISMATCH`
- `RECEIPT_NOT_FOUND`
- `RECEIPT_MISMATCH`
- `INVALID_RPC_RESPONSE`
- `VERIFICATION_DEADLINE_EXCEEDED`

Audit records SHOULD include operation/correlation identifiers, provider identifiers, error code, relevant block/transaction identifiers, and timestamps. They MUST NOT include API keys, authorization secrets, private keys, or unrestricted raw provider payloads.

## 10. Required negative tests

Before enabling settlement against RPC data, tests MUST cover:

- one provider unavailable and both providers unavailable;
- timeout and bounded retry exhaustion;
- wrong chain ID;
- stale finalized data;
- finalized-height lag above and below the configured threshold;
- matching and mismatching block hashes at the common finalized height;
- malformed JSON-RPC quantities and malformed block/receipt objects;
- receipt found by only one provider;
- mismatched receipt transaction hash, block number, block hash, status, gas used, or effective gas price;
- receipt above the verified finalized checkpoint;
- receipt block hash inconsistent with the canonical block;
- receipt disappearing before finality;
- finality stopping and later recovering;
- reorganization after a previously accepted finalized checkpoint;
- repeated reconciliation and settlement attempts;
- concurrent workers attempting to settle the same operation;
- verification failure never releasing a reservation;
- RPC responses containing unexpected fields or values that must not influence authorization.

## 11. Explicit v1 boundaries

- Ethereum Sepolia only (`eip155:11155111`).
- EIP-1559 Type 2 transactions only.
- Native ETH transfers only.
- One sender wallet and one recipient per transaction.
- `data = 0x` and `access_list = []`.
- No ERC-20, DeFi, arbitrary contract calls, batching, or L2-specific fee components.
- A native transfer to a contract address with empty calldata can still execute the contract's receive/fallback logic; this scope does not prove the recipient is an EOA.
- No mainnet deployment or real-fund security claim follows from Sepolia testing.

## 12. Implementation boundary

The read-only provider models, JSON-RPC adapters, and dual-provider verifier described here are implemented in `src/agentguard/chains/rpc.py`. Settlement integration, accounting migrations, signing, broadcasting, and reorganization recovery are not implemented. Keep each of those future components as a separate, reviewable change, and inspect the current code before integrating them.

The existing Decimal simulation policy and legacy reservation rows MUST remain compatible. The future wei-based EVM accounting model must be versioned and introduced through an explicit migration; existing reservation amounts MUST NOT be silently reinterpreted.


## 13. Implemented read-only boundary

The initial implementation lives in `src/agentguard/chains/rpc.py` and is exported from
`agentguard.chains`. It uses the Python standard library HTTP client and exposes
immutable normalized block, transaction, receipt, provider-identity, and verified
checkpoint models. Configure exactly two `JSONRPCProvider` instances with distinct
non-secret provider IDs and separately supplied endpoint URLs, then pass both to
`ChainStateVerifier`.

The verifier requires an explicit `max_provider_lag_blocks` configuration; no
unmeasured provider-lag default is silently selected. The 30-minute finalized-head
age and 5-second per-request timeout / one retry defaults remain provisional testnet
starting points. The verifier applies an overall deadline, bounded to 60 seconds.
Provider endpoints are not returned in evidence or included in sanitized failures.

The implementation is read-only and has no storage dependency. It does not perform
settlement, release reservations, infer non-execution from a missing receipt, or
claim that two RPC responses prove consensus. Deployments must assess whether the
two configured endpoints are operationally independent. Live Sepolia behaviour,
provider-specific quirks, and operational lag thresholds still require validation
before any settlement integration.

## 14. Authorization binding

The verifier also exposes `verify_authorized_transaction(tx_hash, chain_state, authorized_transaction)`.
The caller must reconstruct the supplied immutable `EVMTransaction` from the persisted
authorization snapshot. The method first performs the full dual-provider transaction
verification, then compares chain ID, sender, recipient, nonce, value, EIP-1559 type,
gas limit, maximum fee, priority fee, calldata, and access list against the authorized
intent. Any difference raises the stable
`TRANSACTION_AUTHORIZATION_MISMATCH` failure.

This check is deliberately separate from persistence and settlement. It does not load
the authorization row itself, mutate storage, consume the nonce, or release a budget
reservation. Callers MUST NOT build the expected transaction from the incoming RPC
response or from the untrusted request after authorization.

## Post-finality reorganization candidate observations

`ChainStateVerifier.verify_reorg_candidate_evidence(accepted)` is a separate read-only path for obtaining fresh evidence after a possible post-finality reorganization.

Unlike `verify_persisted_settlement`, this path does not require the previously accepted checkpoint hash to remain canonical. It uses the accepted evidence only as the immutable transaction identity/body and minimum previously finalized height, obtains a fresh dual-provider finalized checkpoint, and then independently corroborates the candidate transaction, receipt, and inclusion block against that checkpoint.

The method fails closed on provider-pair mismatch, checkpoint rollback, stale/future finalized observations, missing or disagreeing transaction/receipt data, changed authorized transaction fields, unsupported transaction shapes, inclusion above finality, inconsistent canonical block hashes, and uint256 maximum-debit overflow. It then re-reads the finalized view, transaction, receipt, and inclusion block before returning, narrowing (but not eliminating) the RPC TOCTOU window. RPC failures remain typed and sanitized.

The returned `VerifiedSettlementEvidence` can be passed to `ReorgEvidenceResult.classify(accepted, observed)` to classify only `ORIGINAL_STILL_CANONICAL`, `SAME_TX_REINCLUDED`, or `UNRESOLVED`. This path does not discover competing nonce-consuming transactions and does not mutate settlements, accounting, nonce occupancy, reservations, incidents, or pause state.

Two distinct provider IDs are required, but they do not prove independent upstream infrastructure. Provider independence remains an operational configuration assumption. Dual-provider agreement is corroborating observation, not cryptographic consensus proof.


## Bounded competing-nonce evidence lookup

The ChainStateVerifier.verify_competing_nonce_evidence(accepted) method is a separate read-only path. It derives the sender, nonce, transaction hash, and provider pair exclusively from an existing VerifiedSettlementEvidence. It does not accept caller-supplied transaction identity.

The verifier requires VerifierConfig.nonce_search_start_block to be explicitly configured and no later than the accepted inclusion height. This is an operator-defined lower search boundary; deployments must choose it based on their trusted wallet/nonce history. The inclusive range from that block through the fresh common finalized checkpoint must fit within max_nonce_search_blocks (bounded to 1–10,000). If the start is missing, after the accepted inclusion, or the complete configured range exceeds the bound, verification fails closed. There is no unbounded default scan.

For each block in the configured range, both providers must return full transaction objects and agree on the block identity and normalized transaction identities. A candidate must have the accepted sender and nonce, a different hash, and an explicit Sepolia chain ID. The candidate is then fetched independently by hash; its supported Type 2 native-transfer shape, exact integer fee/debit bounds, receipt, finalized inclusion, and canonical block are checked. The verifier re-reads finalized state and candidate transaction, receipt, inclusion block, and full block transaction list before returning.

A missing candidate is returned as NONCE_SEARCH_NO_MATCH, which is an unresolved observation—not proof that the nonce was not consumed. Provider disagreement, multiple candidates, incomplete coverage, unsupported transaction shape, malformed data, or TOCTOU inconsistency also fail closed. A positive result is evidence of the exact candidate found in the current finalized canonical range; it is still corroborating RPC evidence, not a consensus proof.

Pass the returned evidence to ReorgEvidenceResult.classify_external_nonce(accepted, competing) to obtain NONCE_CONSUMED_EXTERNALLY. That outcome requires a fresh internally consistent candidate with the same sender and nonce, a different transaction hash, the same provider pair, and a Sepolia chain ID. It cannot be constructed without the competing evidence.

This capability remains read-only. It does not change settlements, revisions, accounting, reservations, nonce occupancy, incidents, audit state, or chain pause state. It does not sign, broadcast, release a nonce, or unpause a chain. Full block scanning is intentionally bounded and can be operationally expensive; provider indexing/batched lookup may be a future optimization, but must preserve the same completeness and corroboration contract.
