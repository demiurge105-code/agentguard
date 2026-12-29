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
