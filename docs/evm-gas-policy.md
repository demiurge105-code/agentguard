# EVM Gas-Aware Policy v1

AgentGuard currently supports simulation and authorization records for native ETH
transfers on Ethereum Sepolia only. This policy does not sign, broadcast, or
execute transactions and does not manage keys or funds.

## Policy fields

EVM policies require the following values. The API accepts each gas cap as a
canonical unsigned decimal string; values are stored as decimal text and
converted to Python integers for exact arithmetic.

- `max_transaction`: maximum transfer value, in wei. It does not include gas.
- `max_gas_cost`: maximum possible gas debit for one transaction, in wei.
- `max_gas_limit`: maximum permitted `gas_limit`, in gas units.
- `max_fee_per_gas`: maximum permitted EIP-1559 `max_fee_per_gas`, in wei per gas.
- `daily_limit`: maximum combined debit, in wei, including transfer value and
  maximum gas cost.

For a transaction:

```text
maximum_gas_cost = gas_limit * max_fee_per_gas
maximum_debit = value_wei + maximum_gas_cost
```

The policy engine rejects a transaction if its transfer value, maximum gas
cost, gas limit, or max fee per gas exceeds the corresponding cap. The daily
reservation uses `maximum_debit`, not the transfer value alone.

EIP-1559 transaction validation also requires
`max_priority_fee_per_gas <= max_fee_per_gas`. There is no separate
`max_priority_fee_per_gas` policy cap in v1.

## API example

```json
{
  "max_transaction": "1000000000000000000",
  "daily_limit": "2000000000000000000",
  "allowed_recipients": ["0x1111111111111111111111111111111111111111"],
  "chain_id": "eip155:11155111",
  "max_gas_cost": "42000000000000",
  "max_gas_limit": "21000",
  "max_fee_per_gas": "2000000000"
}
```

Do not send gas caps as JSON numbers. JSON number consumers can lose precision
for values larger than the exact integer range of common runtimes.

## Compatibility and migration

The SQLite migration adds nullable text columns for the three gas caps. Existing
non-EVM Decimal policies and their fingerprints remain unchanged. Existing
EVM policy rows without gas caps remain readable for compatibility, but the
EVM policy evaluator and gateway reject them. An existing unclaimed EVM
authorization whose policy has no gas caps is returned as `POLICY_STALE`
during Claim.

There is no automatic default for old EVM policies: inventing gas limits would
silently change their risk profile. Create a new EVM policy with explicit caps
before issuing new authorizations. Existing unresolved reservations are not
silently released by this migration.

## Out of scope

This policy does not implement RPC receipt verification, finality, settlement,
wallet signing, transaction broadcasting, L2 fee components, ERC-20 transfers,
or arbitrary contract calls. Those require separate, explicitly reviewed work.
