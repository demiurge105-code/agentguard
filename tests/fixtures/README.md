# Ethereum transaction-trie test vectors

The curated block RLP samples in transaction_root_vectors.json are extracted from the public Ethereum execution tests repository:

- Repository: https://github.com/ethereum/tests
- Pinned source commit: c67e485ff8b5be9abc8ad15345ec21aa22e290d9
- Files: BlockchainTests/ValidBlocks/bcValidBlockTest/SimpleTx.json and BlockchainTests/ValidBlocks/bcEIP1559/transType.json
- Fixture cases: SimpleTx_Cancun and transType_Cancun
- The fixture records preserve the complete block RLP and the expected transactionsTrie from the corresponding decoded block header.

These samples are test data only. They are used to test transaction-trie construction from exact signed transaction envelopes, not to establish RPC provider independence or production readiness.

Copyright 2014-2025 Ethereum Foundation

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.


## Typed transaction envelope vectors

The type-3 and type-4 signed transaction envelopes in `typed_transaction_vectors.json` are taken from official EEST-generated state-test fixtures distributed in the archived EthereumJS fixture mirror:

- Fixture mirror: https://github.com/ethereumjs/execution-spec-tests-fixtures
- Upstream release: https://github.com/ethereum/execution-spec-tests/releases/tag/v5.4.0
- Type 3: `stable/state_tests/cancun/eip4844_blobs/test_blob_tx_attribute_value_opcode.json`
- Type 4: `stable/state_tests/prague/eip7702_set_code_tx/test_call_into_chain_delegating_set_code.json`
- The exact test identifiers, upstream source URLs, signed `txbytes`, and upstream `post_state_hash` values are recorded in the JSON file. In these state-test fixtures, `post[*].hash` is the post-execution state hash, not the transaction hash.

These are signed transaction envelope vectors, not block fixtures. They validate typed-envelope decoding and exact re-encoding for types 3 and 4. The state-test `post.hash` field is a post-execution state hash and must not be treated as a transaction hash. The test computes the transaction hash as Keccak-256 of the complete signed envelope, but does not claim an independently sourced expected transaction-hash vector. These fixtures do not validate transaction-trie roots, RPC JSON field reconstruction, or provider independence. The type-4 vector's fixture executes under the Osaka fork while exercising the Prague EIP-7702 transaction format.


## Cancun block with a type-3 transaction

The additional block vector in `transaction_root_vectors.json` is extracted from:

- Repository: https://github.com/ethereum/tests
- Pinned source commit: `c67e485ff8b5be9abc8ad15345ec21aa22e290d9`
- File: `BlockchainTests/ValidBlocks/bcEIP4844-blobtransactions/blockWithAllTransactionTypes.json`
- Fixture case: `blockWithAllTransactionTypes_Cancun`
- The complete block RLP and expected `transactionsTrie` are copied from the same official blockchain test case. Its transaction body contains legacy, type-1, type-2, and type-3 envelopes.

This extends the existing trie test to an official type-3 block-body vector. It does not provide an EIP-7702/type-4 block vector, nor does it validate JSON-RPC reconstruction or provider independence.
