# JSON-RPC Transaction Object to Canonical Signed Envelope

**Status:** Design contract only; not implemented  
**Scope:** Read-only Ethereum Sepolia transaction evidence and complete block transaction-root reconstruction  
**Related work:** Issue #140; PRs #142–#144  
**Current application boundary:** Simulation-only; no signing, broadcasting, wallet access, custody, or real-fund execution

## 1. Purpose

A JSON-RPC transaction object is a structured description of a transaction. It is not itself the canonical signed transaction envelope committed by Ethereum's transaction trie.

Before AgentGuard can independently reconstruct an envelope from RPC data, it must define a lossless, transaction-type-aware mapping. The mapping must preserve every signed field, reconstruct the exact canonical envelope, and independently verify both the transaction hash and sender.

This work is separate from parsing an authorization-relevant subset, checking an AgentGuard authorization, building a block transaction trie, and corroborating two RPC providers. These checks must not be collapsed into one permissive parser.

## 2. Security invariants

A reconstruction implementation MUST:

1. Select the schema from an explicitly recognized transaction type.
2. Parse numeric JSON-RPC quantities as canonical hexadecimal quantities into exact integers. Reject booleans, floats, decimal strings, leading-zero quantities, negative values, overflow, and implicit coercion.
3. Preserve every field contributing to the signed envelope. Never silently drop, default, or synthesize a signed field.
4. Re-encode the complete signed envelope with a maintained, schema-aware implementation. Do not write a custom typed-transaction serializer.
5. Require keccak256(reconstructed_envelope) to equal the RPC transaction hash.
6. Recover the sender from the reconstructed signed envelope and require it to equal the RPC from value after canonical address normalization.
7. Reject conflicting aliases, duplicate fields with different values, unsupported transaction types, malformed nested structures, and incomplete signatures.
8. Treat block inclusion metadata as observations to validate separately; it is not part of the signed envelope.
9. Fail closed if any transaction in a block cannot be reconstructed. A partial list cannot support a complete transaction-root claim.

Provider agreement is corroboration, not cryptographic proof of consensus or provider independence.

## 3. Transaction-type field contract

The following is the minimum schema mapping to validate against real execution-client fixtures before implementation. Names refer to common JSON-RPC transaction-object fields; exact parity/signature normalization into the selected serializer's public dictionary API must be tested, not guessed.

| Type | Signed payload fields that must be preserved |
|---|---|
| Legacy (0) | chain ID semantics, nonce, gas price, gas limit, destination (including empty destination for contract creation where supported), value, input bytes, legacy v, r, s |
| EIP-2930 (1) | chain ID, nonce, gas price, gas limit, destination, value, input bytes, access list, signature parity, r, s |
| EIP-1559 (2) | chain ID, nonce, max priority fee per gas, max fee per gas, gas limit, destination, value, input bytes, access list, signature parity, r, s |
| EIP-4844 (3) | all type-2-style fields, max fee per blob gas, ordered blob versioned hashes, signature parity, r, s |
| EIP-7702 (4) | all type-2-style fields, authorization list (each entry's chain ID, delegate address, nonce, parity, r, s), outer signature parity, r, s |

### 3.1 Common JSON-RPC metadata (not signed payload fields)

The following values are not inserted into the signed envelope, but must be validated:

- hash: equals Keccak-256 of the complete canonical signed envelope.
- from: equals the independently recovered sender.
- blockHash and blockNumber: inclusion observations; both present or both absent.
- transactionIndex: agrees with the transaction's position in the full block list.
- type: agrees with the schema used to reconstruct the envelope.

Missing or inconsistent inclusion metadata must not be repaired from another provider's response.

### 3.2 Alias and signature normalization

Client variations such as input versus data, or v versus yParity, require explicit normalization rules:

- If both aliases are present, they must encode the same value; otherwise reject.
- If the expected signature-parity field is absent, do not infer it from a lossy or ambiguous value.
- For typed transactions, normalize parity according to the transaction type and the serializer's documented public API. Do not confuse legacy EIP-155 v semantics with typed parity.
- For legacy transactions, derive chain ID only from valid protected-signature semantics; reject unprotected legacy transactions for the current Sepolia verifier unless a separate policy explicitly supports them.
- Do not silently treat an absent transaction type as type 0. Any compatibility inference requires a separate, tested rule that cannot misclassify typed transactions.

The exact accepted aliases and parity rules remain an implementation gate. They must be settled from pinned execution-client fixtures and the selected serializer's public API before production code changes.

## 4. Type-specific requirements

### Legacy and type 1

- Legacy transactions require legacy gas-price/signature rules; typed fee fields must not be substituted.
- Type 1 requires a complete access list, including an explicitly empty list when empty.
- Validate each access-list address and storage key and preserve order.

### Type 2

- Both EIP-1559 fee fields are required.
- Reject priority fee greater than max fee.
- Preserve calldata and access-list contents exactly. The current native-transfer intent is narrower and does not imply that arbitrary block transactions can be parsed by the same model.

### Type 3

- Require max fee per blob gas and the ordered blob versioned-hash list.
- The canonical signed type-3 envelope is distinct from the blob network wrapper/sidecar. Blob contents, commitments, and proofs must not be appended to the envelope used for its transaction hash or transaction-trie value.
- Validate versioned-hash byte length and supported version prefix. Unknown formats fail closed.

### Type 4

- Require the complete authorization list and preserve its order.
- Validate each authorization entry's chain ID, address, nonce, parity, and signature scalars.
- Do not confuse the outer transaction signature with authorization signatures.
- Missing or malformed authorization entries make the entire transaction unsupported.

## 5. Complete block reconstruction

To verify a block's transaction root:

1. Request full transaction objects for the block from each configured provider.
2. Require a complete list and validate each transaction's inclusion metadata and index.
3. Reconstruct every transaction's canonical signed envelope, including types unrelated to AgentGuard's current authorization intent.
4. Require each envelope's hash and recovered sender to match its RPC object.
5. Insert RLP(transaction_index) -> signed_envelope_bytes into the Ethereum hexary Merkle-Patricia trie, preserving block order.
6. Compare the computed root with the block header's transactionsRoot.
7. Require both providers to agree on block identity, transaction count/order, transaction hashes, reconstructed envelopes, and transactionsRoot.
8. Re-read the canonical block/checkpoint before returning evidence to narrow the observation race.

A provider response that omits an unsupported transaction, substitutes a hash-only object, or returns a partial block MUST NOT be accepted. If even one transaction cannot be reconstructed, the root is unverified and nonce evidence remains unresolved.

## 6. Current implementation gap

The current src/agentguard/chains/rpc.py implementation is deliberately narrower:

- RPCTransaction does not preserve signed signature fields.
- get_transaction() currently requires empty input and empty access list and expects EIP-1559 fee fields.
- The normalized model has no legacy/type-1 gas-price representation, blob fee/versioned-hash fields, or EIP-7702 authorization list.
- get_block_transactions() normalizes only transaction hash, sender, nonce, and optional chain ID.
- RPCBlock does not preserve transactionsRoot.

Consequently, the current adapter cannot reconstruct general signed envelopes or independently verify a complete block transaction root from RPC JSON. This is an explicit capability boundary. It does not invalidate the narrow Type-2 Sepolia verification path, but provider agreement in the bounded nonce scanner must not be described as transaction-trie verification.

## 7. Required test plan before implementation

### Positive vectors

Use pinned, independently sourced fixtures covering:
- legacy type 0;
- EIP-2930 type 1;
- EIP-1559 type 2;
- EIP-4844 type 3;
- EIP-7702 type 4;
- empty and non-empty access lists;
- non-empty calldata;
- contract creation where supported by the selected schema;
- large integer fields and boundary signature values;
- multiple transactions in one block and original transaction order.

For each transaction, compare the reconstructed envelope against exact signed fixture bytes, compare its hash against an independently supplied transaction hash, and compare recovered sender against the fixture/RPC sender. For block fixtures, compare the computed root against the independently supplied header root.

### Negative vectors

At minimum:
- missing required field for each type;
- conflicting input/data aliases;
- conflicting v/yParity values;
- non-canonical quantity, bool, float, overflow, or malformed hex;
- wrong type byte, unknown type, malformed access list;
- missing or malformed blob fee/hash list;
- malformed EIP-7702 authorization entry or reordered authorization list;
- missing signature scalar, invalid signature, or recovered sender mismatch;
- reconstructed transaction hash mismatch;
- blob sidecar/network wrapper incorrectly supplied as canonical envelope;
- missing, duplicate, or inconsistent transaction index;
- provider disagreement in full transaction object, envelope, block hash, or root;
- one unsupported transaction among otherwise supported block transactions.

Every negative case must produce an unresolved/typed failure. It must never fall back to a hash-only comparison and call the root verified.

## 8. Implementation sequence and non-goals

Recommended sequence:

1. Keep this contract as the review baseline.
2. Add test-only RPC-object fixtures for each transaction type, sourced from pinned execution-client/EEST data with provenance and checksums.
3. Validate field normalization and exact envelope reconstruction independently from trie construction.
4. Extend block fixtures to cover type 3 and type 4 transaction roots.
5. Only after those tests pass, propose a separately reviewed production model/adapter change.
6. Reassess timeout and response-size bounds: full block transaction objects are materially larger than the current minimal identity list.

No production RPC model, verifier, nonce state, accounting schema, or policy behavior is changed by this document. No mainnet, signing, broadcasting, custody, wallet connection, or real-fund support is authorized by this design.
