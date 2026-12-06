# EVM Policy Evaluation v1

**Status:** Implemented policy evaluation primitive  
**Network scope:** Ethereum Sepolia only, matching the current EVM transaction encoder

## Units

For an EVM Policy (a policy whose chain_id is eip155:<id>), both
max_transaction and daily_limit are interpreted as integer wei amounts.
They are still represented by Decimal in the existing Policy model to
preserve the existing policy schema and exact arithmetic behavior.

Callers must not pass ETH-denominated decimal values to the EVM policy
evaluation function. For example, a limit of 0.01 ETH must be supplied as
10000000000000000 wei.

## Evaluation

check_evm_transaction(transaction, policy, daily_spent_wei="0") evaluates
a validated immutable EVMTransaction in the following deterministic order:

1. Require an actual EVMTransaction and Policy.
2. Require the policy chain to exactly match the transaction chain.
3. Validate the previous daily reservation as a finite, non-negative whole
   number of wei.
4. Compare transaction.value against policy.max_transaction.
5. Compare daily_spent_wei + transaction.maximum_debit against
   policy.daily_limit.
6. Check the normalized recipient against the policy allowlist.

The per-transaction limit applies to transfer value only. The daily budget
includes the maximum possible gas debit:
maximum_debit = value + gas_limit * max_fee_per_gas.

A zero-value transaction is valid at this layer, but its maximum gas debit
still counts against the daily budget.

## Compatibility and boundaries

- Existing check_transaction behavior is unchanged.
- This function does not persist reservations or create gateway operations.
- It does not create EVMAuthorizationBinding objects.
- It does not sign, broadcast, or execute transactions.
- Atomic daily-budget reservation and authorization persistence belong to
  the later Gateway integration step.
- No separate configurable gas cap exists in this version.
