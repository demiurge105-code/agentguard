from dataclasses import FrozenInstanceError
import json

import pytest

from agentguard.authorization import EVMAuthorizationBinding
from agentguard.chains.transactions import EVMTransaction
from agentguard.policy import Decision, DecisionReason

OPERATION_ID = "123e4567-e89b-12d3-a456-426614174001"
POLICY_ID = "123e4567-e89b-12d3-a456-426614174000"
SENDER = "0x" + "22" * 20
RECIPIENT = "0x" + "11" * 20


def make_transaction(**overrides):
    values = {
        "from_address": SENDER,
        "to": RECIPIENT,
        "nonce": 7,
        "max_priority_fee_per_gas": 2,
        "max_fee_per_gas": 5,
        "gas_limit": 21_000,
        "value": 100,
    }
    values.update(overrides)
    return EVMTransaction(**values)


def allowed_decision():
    return Decision(
        allowed=True,
        reason_code=DecisionReason.ALLOWED,
        reason="Transaction is allowed by the policy.",
    )


def make_binding(**overrides):
    values = {
        "operation_id": OPERATION_ID,
        "policy_id": POLICY_ID,
        "transaction": make_transaction(),
        "decision": allowed_decision(),
    }
    values.update(overrides)
    return EVMAuthorizationBinding(**values)


def test_binding_exposes_transaction_and_budget_values_in_wei():
    binding = make_binding()

    assert binding.chain_id == 11155111
    assert binding.sender == SENDER
    assert binding.recipient == RECIPIENT
    assert binding.value_wei == 100
    assert binding.maximum_gas_cost_wei == 105_000
    assert binding.maximum_debit_wei == 105_100
    assert binding.tx_digest == binding.transaction.tx_digest


def test_binding_is_immutable():
    binding = make_binding()

    with pytest.raises(FrozenInstanceError):
        binding.policy_id = "123e4567-e89b-12d3-a456-426614174002"


def test_binding_canonical_transaction_contains_all_v1_fields():
    binding = make_binding()
    snapshot = json.loads(binding.canonical_transaction)

    assert snapshot == {
        "access_list": [],
        "chain_id": 11155111,
        "data": "0x",
        "from_address": SENDER,
        "gas_limit": 21_000,
        "max_fee_per_gas": 5,
        "max_priority_fee_per_gas": 2,
        "nonce": 7,
        "to": RECIPIENT,
        "value": 100,
    }


def test_binding_canonical_json_binds_operation_policy_sender_and_digest():
    binding = make_binding()
    payload = json.loads(binding.canonical_json)

    assert payload["version"] == 1
    assert payload["operation_id"] == OPERATION_ID
    assert payload["policy_id"] == POLICY_ID
    assert payload["decision"] == allowed_decision().to_dict()
    assert payload["transaction"]["from_address"] == SENDER
    assert payload["tx_digest"] == binding.tx_digest
    assert binding.canonical_bytes == binding.canonical_json.encode("utf-8")


def test_binding_canonical_json_is_deterministic():
    first = make_binding()
    second = make_binding(
        transaction=make_transaction(),
        decision=allowed_decision(),
    )

    assert first.canonical_json == second.canonical_json


def test_sender_is_bound_even_though_eip1559_digest_excludes_it():
    first = make_binding(transaction=make_transaction(from_address=SENDER))
    other_sender = "0x" + "33" * 20
    second = make_binding(transaction=make_transaction(from_address=other_sender))

    assert first.tx_digest == second.tx_digest
    assert first.canonical_transaction != second.canonical_transaction
    assert first.canonical_json != second.canonical_json
    assert json.loads(second.canonical_json)["transaction"]["from_address"] == other_sender


@pytest.mark.parametrize(
    "field",
    [
        "to",
        "nonce",
        "max_priority_fee_per_gas",
        "max_fee_per_gas",
        "gas_limit",
        "value",
    ],
)
def test_significant_transaction_parameter_changes_binding_identity(field):
    original = make_binding()
    changed_values = {
        "to": "0x" + "44" * 20,
        "nonce": 8,
        "max_priority_fee_per_gas": 3,
        "max_fee_per_gas": 6,
        "gas_limit": 22_000,
        "value": 101,
    }

    changed = make_binding(
        transaction=make_transaction(**{field: changed_values[field]})
    )

    assert original.canonical_json != changed.canonical_json
    assert original.tx_digest != changed.tx_digest


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("operation_id", ""),
        ("operation_id", "not-a-uuid"),
        ("policy_id", ""),
        ("policy_id", "not-a-uuid"),
    ],
)
def test_binding_rejects_invalid_identifiers(field, value):
    with pytest.raises(ValueError, match=field):
        make_binding(**{field: value})


def test_binding_canonicalizes_uppercase_uuid_identifiers():
    binding = make_binding(
        operation_id=OPERATION_ID.upper(),
        policy_id=POLICY_ID.upper(),
    )

    assert binding.operation_id == OPERATION_ID
    assert binding.policy_id == POLICY_ID


def test_binding_rejects_non_evm_transaction():
    with pytest.raises(ValueError, match="validated EVMTransaction"):
        make_binding(transaction=object())


@pytest.mark.parametrize(
    "decision",
    [
        Decision(
            allowed=False,
            reason_code=DecisionReason.AMOUNT_EXCEEDS_MAXIMUM,
            reason="Transaction exceeds the maximum transaction limit.",
        ),
        Decision(
            allowed=False,
            reason_code=DecisionReason.DAILY_LIMIT_EXCEEDED,
            reason="Transaction would exceed the daily spending limit.",
        ),
        Decision(
            allowed=False,
            reason_code=DecisionReason.RECIPIENT_NOT_ALLOWED,
            reason="Recipient is not in the allowed-recipient list.",
        ),
    ],
)
def test_binding_rejects_denied_policy_decisions(decision):
    with pytest.raises(ValueError, match="requires an allowed decision"):
        make_binding(decision=decision)


def test_binding_rejects_non_decision_values():
    with pytest.raises(ValueError, match="Policy Engine Decision"):
        make_binding(decision=True)
