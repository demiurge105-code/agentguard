# EIP-1559 Transaction Encoder v0.1

**Status:** Implemented transaction model and unsigned signing-payload encoder  
**Network:** Ethereum Sepolia (`chain_id = 11155111`, CAIP-2 `eip155:11155111`)

## Supported transaction scope

The current encoder accepts only:

- EIP-1559 Type 2 transactions;
- Ethereum Sepolia;
- one sender and one recipient;
- native ETH value transfers;
- empty transaction data (`data = 0x`);
- empty access lists.

ERC-20 transfers, arbitrary contract calls, batching, other EVM networks, L2 fee models, signing, broadcasting, RPC access, and real-fund execution are not implemented.

A transfer to a contract address with empty calldata can still invoke that contract's receive or fallback function. This scope does not establish that the recipient is an EOA.

## Transaction model

`EVMTransaction` is immutable. Address inputs are validated as 20-byte hexadecimal EVM addresses. Mixed-case addresses must satisfy EIP-55; all-lowercase and all-uppercase inputs remain accepted. Addresses are normalized to lowercase for internal use.

The following values are exact integers:

- `nonce`;
- `max_priority_fee_per_gas`;
- `max_fee_per_gas`;
- `gas_limit`;
- `value`.

Booleans, floats, negative values, and values outside uint256 are rejected. For this native ETH transfer model with empty transaction data and access list, the gas limit must be at least 21,000 (the intrinsic gas requirement). This minimum does not guarantee transaction inclusion or successful execution. The priority fee must not exceed the max fee.

The model exposes:

- `maximum_gas_cost = gas_limit * max_fee_per_gas`;
- `maximum_debit = value + maximum_gas_cost`.

The maximum debit must fit in uint256. These values are in wei.

## Signing payload and digest

The encoder constructs the EIP-1559 unsigned signing payload:

`0x02 || RLP([chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas, gas_limit, to, value, data, access_list])`

Integer fields are encoded as minimal big-endian byte strings before RLP encoding. Zero is encoded as the empty byte string, as required by Ethereum RLP integer encoding.

`tx_digest` is:

`Keccak256(signing_payload)`

This is the unsigned transaction signing digest. It is **not** the hash of a signed or broadcast transaction.

The sender address is intentionally not included in the EIP-1559 unsigned signing payload. A future trusted Signer MUST independently verify that the transaction's `from_address` matches the wallet that will sign it. The digest alone does not bind or prove sender-wallet ownership.

## Security boundary

This component only validates and encodes an immutable transaction intent. It does not authorize the intent, manage keys, sign, submit, query a chain, or prove execution. Passing its validation is not permission to execute a transaction.
