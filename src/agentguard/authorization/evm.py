"""Immutable binding between an approved policy decision and an EVM transaction.

This is an in-process authorization data model only. It is not a signed
authorization token and does not protect against an attacker who can rewrite
the application's database or construct arbitrary Python objects.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from uuid import UUID

from agentguard.chains.transactions import EVMTransaction
from agentguard.policy import Decision, DecisionReason

BINDING_VERSION = 1


def _canonical_uuid(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a UUID string.")
    try:
        parsed = UUID(value)
    except (ValueError, TypeError, AttributeError) as error:
        raise ValueError(f"{field_name} must be a valid UUID.") from error
    canonical = str(parsed)
    if value.lower() != canonical:
        raise ValueError(f"{field_name} must use the canonical UUID format.")
    return canonical


def _transaction_snapshot(transaction: EVMTransaction) -> dict[str, object]:
    """Return every supported transaction field in a JSON-safe form."""
    return {
        "access_list": [],
        "chain_id": transaction.chain_id,
        "data": transaction.data,
        "from_address": transaction.from_address,
        "gas_limit": transaction.gas_limit,
        "max_fee_per_gas": transaction.max_fee_per_gas,
        "max_priority_fee_per_gas": transaction.max_priority_fee_per_gas,
        "nonce": transaction.nonce,
        "to": transaction.to,
        "value": transaction.value,
    }


@dataclass(frozen=True, slots=True)
class EVMAuthorizationBinding:
    """Bind an allowed policy decision to one exact EVM transaction.

    The binding includes the sender separately because EIP-1559's unsigned
    signing payload (and therefore tx_digest) does not include from_address.
    The canonical snapshot retains all transaction fields used by v1.

    Constructing this object does not independently execute Policy Engine
    checks. Callers must supply the Decision returned by policy evaluation.
    """

    operation_id: str
    policy_id: str
    transaction: EVMTransaction
    decision: Decision

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "operation_id", _canonical_uuid(self.operation_id, "operation_id")
        )
        object.__setattr__(
            self, "policy_id", _canonical_uuid(self.policy_id, "policy_id")
        )
        if not isinstance(self.transaction, EVMTransaction):
            raise ValueError("transaction must be a validated EVMTransaction.")
        if not isinstance(self.decision, Decision):
            raise ValueError("decision must be a Policy Engine Decision.")
        if (
            self.decision.allowed is not True
            or self.decision.reason_code is not DecisionReason.ALLOWED
        ):
            raise ValueError("An EVM authorization binding requires an allowed decision.")

    @property
    def version(self) -> int:
        """Return the binding schema version."""
        return BINDING_VERSION

    @property
    def chain_id(self) -> int:
        return self.transaction.chain_id

    @property
    def sender(self) -> str:
        """Return the sender retained outside the EIP-1559 signing digest."""
        return self.transaction.from_address

    @property
    def recipient(self) -> str:
        return self.transaction.to

    @property
    def tx_digest(self) -> str:
        """Return the unsigned EIP-1559 signing digest."""
        return self.transaction.tx_digest

    @property
    def value_wei(self) -> int:
        return self.transaction.value

    @property
    def maximum_gas_cost_wei(self) -> int:
        return self.transaction.maximum_gas_cost

    @property
    def maximum_debit_wei(self) -> int:
        return self.transaction.maximum_debit

    @property
    def canonical_transaction(self) -> str:
        """Return deterministic JSON containing every v1 transaction field."""
        return json.dumps(
            _transaction_snapshot(self.transaction),
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )

    @property
    def canonical_json(self) -> str:
        """Return deterministic JSON binding operation, policy and transaction."""
        payload = {
            "operation_id": self.operation_id,
            "policy_id": self.policy_id,
            "decision": self.decision.to_dict(),
            "transaction": _transaction_snapshot(self.transaction),
            "tx_digest": self.tx_digest,
            "version": self.version,
        }
        return json.dumps(
            payload,
            ensure_ascii=True,
            separators=(",", ":"),
            sort_keys=True,
        )

    @property
    def canonical_bytes(self) -> bytes:
        """Return canonical UTF-8 bytes for persistence or future hashing."""
        return self.canonical_json.encode("utf-8")
