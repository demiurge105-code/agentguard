from decimal import Decimal
import pytest
from agentguard import (
    Decision,
    DecisionReason,
    Policy,
    TransactionRequest,
    check_transaction,
    check_evm_transaction,
)
from agentguard.chains.transactions import EVMTransaction


@pytest.fixture
def policy() -> Policy:
    return Policy(
        max_transaction="50",
        daily_limit="200",
        allowed_recipients=["0xABC", "0xDEF"],
    )


def test_allows_a_valid_transaction(policy: Policy) -> None:
    decision = check_transaction(TransactionRequest("35", "0xABC", "100"), policy)

    assert decision.allowed is True
    assert decision.reason_code is DecisionReason.ALLOWED


def test_denies_an_amount_above_the_per_transaction_limit(policy: Policy) -> None:
    decision = check_transaction(TransactionRequest("50.01", "0xABC", "100"), policy)

    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.AMOUNT_EXCEEDS_MAXIMUM


def test_denies_a_transaction_that_would_exceed_the_daily_limit(policy: Policy) -> None:
    decision = check_transaction(TransactionRequest("35", "0xABC", "170"), policy)

    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.DAILY_LIMIT_EXCEEDED


def test_denies_a_recipient_outside_the_allowlist(policy: Policy) -> None:
    decision = check_transaction(TransactionRequest("35", "0xNOT_ALLOWED", "100"), policy)

    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.RECIPIENT_NOT_ALLOWED


def test_uses_a_deterministic_reason_when_multiple_rules_fail(policy: Policy) -> None:
    decision = check_transaction(TransactionRequest("75", "0xNOT_ALLOWED", "190"), policy)

    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.AMOUNT_EXCEEDS_MAXIMUM


def test_recipient_comparison_is_case_insensitive(policy: Policy) -> None:
    decision = check_transaction(TransactionRequest("35", "0xabc", "100"), policy)

    assert decision.allowed is True


@pytest.mark.parametrize(
    ("amount", "daily_spent"),
    [("0", "0"), ("-1", "0"), ("1", "-1")],
)
def test_rejects_invalid_transaction_amounts(amount: str, daily_spent: str) -> None:
    with pytest.raises(ValueError):
        TransactionRequest(amount, "0xABC", daily_spent)


def test_uses_decimal_not_float_for_amounts(policy: Policy) -> None:
    decision = check_transaction(
        TransactionRequest(Decimal("0.1") + Decimal("0.2"), "0xABC", "0"), policy
    )

    assert decision.allowed is True


def test_allows_amount_exactly_equal_to_max_transaction(policy: Policy) -> None:
    decision = check_transaction(TransactionRequest("50", "0xABC", "0"), policy)

    assert decision.allowed is True
    assert decision.reason_code is DecisionReason.ALLOWED


def test_allows_when_daily_spent_plus_amount_equals_daily_limit(policy: Policy) -> None:
    decision = check_transaction(TransactionRequest("30", "0xABC", "170"), policy)

    assert decision.allowed is True
    assert decision.reason_code is DecisionReason.ALLOWED


def test_empty_allowlist_denies_every_recipient() -> None:
    empty_policy = Policy(
        max_transaction="50",
        daily_limit="200",
        allowed_recipients=[],
    )
    decision = check_transaction(TransactionRequest("10", "0xABC", "0"), empty_policy)

    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.RECIPIENT_NOT_ALLOWED


@pytest.mark.parametrize("recipient", ["", "   ", "\t"])
def test_rejects_empty_recipient_identifiers(recipient: str) -> None:
    with pytest.raises(ValueError, match="recipient identifiers must not be empty"):
        TransactionRequest("10", recipient, "0")


@pytest.mark.parametrize(
    ("max_transaction", "daily_limit"),
    [("-1", "200"), ("50", "-1"), ("-5", "-10")],
)
def test_rejects_negative_limits(max_transaction: str, daily_limit: str) -> None:
    with pytest.raises(ValueError, match="Policy limits must be non-negative"):
        Policy(max_transaction, daily_limit, ["0xABC"])


@pytest.mark.parametrize(
    ("value", "field"),
    [
        ("not-a-number", "max_transaction"),
        ("", "daily_limit"),
        ("12.34.56", "amount"),
        ("abc", "daily_spent"),
    ],
)
def test_rejects_invalid_decimal_values(value: str, field: str) -> None:
    if field in ("max_transaction", "daily_limit"):
        kwargs = {
            "max_transaction": value if field == "max_transaction" else "50",
            "daily_limit": value if field == "daily_limit" else "200",
            "allowed_recipients": ["0xABC"],
        }
        with pytest.raises(ValueError, match="must be a valid decimal value"):
            Policy(**kwargs)
    else:
        amount = value if field == "amount" else "10"
        daily_spent = value if field == "daily_spent" else "0"
        with pytest.raises(ValueError, match="must be a valid decimal value"):
            TransactionRequest(amount, "0xABC", daily_spent)


def test_rule_order_prefers_amount_over_daily_and_recipient(policy: Policy) -> None:
    """Documented order: max amount, then daily limit, then recipient."""
    # amount exceeds max AND would exceed daily AND recipient not allowed
    decision = check_transaction(
        TransactionRequest("100", "0xNOT_ALLOWED", "150"), policy
    )
    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.AMOUNT_EXCEEDS_MAXIMUM

    # amount ok, daily exceeded, recipient not allowed -> daily first
    decision = check_transaction(
        TransactionRequest("40", "0xNOT_ALLOWED", "170"), policy
    )
    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.DAILY_LIMIT_EXCEEDED

    # only recipient fails
    decision = check_transaction(
        TransactionRequest("40", "0xNOT_ALLOWED", "100"), policy
    )
    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.RECIPIENT_NOT_ALLOWED


def test_decision_to_dict_allowed():
    decision = Decision(
        allowed=True,
        reason_code=DecisionReason.ALLOWED,
        reason="Transaction is allowed by the policy."
    )

    result = decision.to_dict()

    assert result == {
        "allowed": True,
        "reason_code": "allowed",
        "reason": "Transaction is allowed by the policy."
    }


def test_decision_to_dict_denied():
    decision = Decision(
        allowed=False,
        reason_code=DecisionReason.AMOUNT_EXCEEDS_MAXIMUM,
        reason="Transaction exceeds the maximum transaction limit."
    )

    result = decision.to_dict()

    assert result == {
        "allowed": False,
        "reason_code": "amount_exceeds_maximum",
        "reason": "Transaction exceeds the maximum transaction limit."
    }


@pytest.mark.parametrize(
    "value",
    [
        "NaN",
        "sNaN",
        "Infinity",
        "-Infinity",
        Decimal("NaN"),
        Decimal("sNaN"),
        Decimal("Infinity"),
        Decimal("-Infinity"),
    ],
)
@pytest.mark.parametrize("field", ["max_transaction", "daily_limit", "amount", "daily_spent"])
def test_rejects_nonfinite_decimal_values(value: Decimal | str, field: str) -> None:
    if field in ("max_transaction", "daily_limit"):
        kwargs = {
            "max_transaction": value if field == "max_transaction" else "50",
            "daily_limit": value if field == "daily_limit" else "200",
            "allowed_recipients": ["0xABC"],
        }
        with pytest.raises(ValueError, match=f"{field} must be a finite decimal value"):
            Policy(**kwargs)
    else:
        amount = value if field == "amount" else "10"
        daily_spent = value if field == "daily_spent" else "0"
        with pytest.raises(ValueError, match=f"{field} must be a finite decimal value"):
            TransactionRequest(amount, "0xABC", daily_spent)


def test_evm_policy_requires_evm_specific_evaluator():
    allowed = "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01"
    policy = Policy("50", "200", [allowed], chain_id="eip155:1")

    with pytest.raises(ValueError, match="use check_evm_transaction"):
        check_transaction(TransactionRequest("10", allowed.lower(), "0"), policy)

    assert policy.chain_id == "eip155:1"
    assert policy.allowed_recipients == frozenset({allowed.lower()})


def test_evm_policy_rejects_malformed_allowlist_address():
    with pytest.raises(ValueError, match="20-byte hexadecimal"):
        Policy("50", "200", ["not-an-address"], chain_id="eip155:1")


def test_evm_policy_rejects_malformed_transaction_address():
    policy = Policy(
        "50",
        "200",
        ["0xAbCdEf0123456789AbCdEf0123456789AbCdEf01"],
        chain_id="eip155:1",
    )

    with pytest.raises(ValueError, match="20-byte hexadecimal"):
        check_transaction(TransactionRequest("10", "Alice", "0"), policy)


def test_policy_rejects_unsupported_chain_namespace():
    with pytest.raises(ValueError, match="chain_id"):
        Policy("50", "200", ["Alice"], chain_id="solana:mainnet")


def test_transaction_request_preserves_legacy_lowercase_recipient_behavior():
    request = TransactionRequest("10", "Alice", "0")
    assert request.recipient == "alice"


def test_evm_policy_validates_original_recipient_before_legacy_normalization():
    address = "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01"
    policy = Policy("50", "200", [address], chain_id="eip155:1")
    request = TransactionRequest("10", "0X" + address[2:], "0")

    # The public legacy recipient field remains lowercase, but chain-aware
    # validation uses the original input rather than that compatibility value.
    assert request.recipient == ("0X" + address[2:]).lower()
    with pytest.raises(ValueError, match="20-byte hexadecimal"):
        check_transaction(request, policy)



@pytest.mark.parametrize("value", [0.1, 1.5, True, False])
def test_rejects_float_and_boolean_money_inputs(value):
    with pytest.raises(ValueError, match="Decimal or decimal string"):
        Policy(value, "200", ["0xABC"])

    with pytest.raises(ValueError, match="Decimal or decimal string"):
        TransactionRequest(value, "0xABC", "0")

    with pytest.raises(ValueError, match="Decimal or decimal string"):
        TransactionRequest("10", "0xABC", value)



def test_daily_limit_check_does_not_round_away_a_small_excess():
    policy = Policy("1E+128", "1E+28", ["Alice"])
    request = TransactionRequest("1", "Alice", "1E+28")

    decision = check_transaction(request, policy)

    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.DAILY_LIMIT_EXCEEDED


def test_daily_limit_check_allows_exact_large_boundary():
    policy = Policy("1E+28", "1E+28", ["Alice"])
    request = TransactionRequest("1", "Alice", "9999999999999999999999999999")

    decision = check_transaction(request, policy)

    assert decision.allowed is True
    assert decision.reason_code is DecisionReason.ALLOWED


@pytest.mark.parametrize("value", ["1E+129", "1E-129", "9" * 129])
def test_rejects_decimal_values_outside_supported_precision_and_exponent(value):
    with pytest.raises(ValueError, match="supported Decimal precision or exponent range"):
        Policy(value, "200", ["Alice"])



def test_transaction_request_accepts_exact_daily_aggregate_with_129_digits():
    # A sum of valid reservations may need more coefficient digits than one input.
    aggregate = Decimal("1." + "0" * 128)

    request = TransactionRequest("1E-128", "Alice", aggregate)

    assert request.daily_spent == Decimal("1")


def test_transaction_request_rejects_daily_aggregate_above_supported_bound():
    with pytest.raises(ValueError, match="supported Decimal precision or exponent range"):
        TransactionRequest("1", "Alice", Decimal("9" * 385))



def _evm_transaction(*, value=100, gas_limit=21_000, max_fee_per_gas=10):
    return EVMTransaction(
        from_address="0x" + "22" * 20,
        to="0x" + "11" * 20,
        nonce=1,
        max_priority_fee_per_gas=1,
        max_fee_per_gas=max_fee_per_gas,
        gas_limit=gas_limit,
        value=value,
    )


def _evm_policy(*, max_transaction="100", daily_limit="210100", recipients=None):
    return Policy(
        max_transaction,
        daily_limit,
        recipients or ["0x" + "11" * 20],
        chain_id="eip155:11155111",
        max_gas_cost=2_100_000,
        max_gas_limit=21_000,
        max_fee_per_gas=100,
    )


def test_evm_policy_allows_transaction_using_value_and_maximum_debit_wei():
    transaction = _evm_transaction()
    policy = _evm_policy()

    decision = check_evm_transaction(transaction, policy)

    assert decision.allowed is True
    assert decision.reason_code is DecisionReason.ALLOWED
    assert transaction.maximum_debit == 210_100


def test_evm_per_transaction_limit_applies_to_value_not_gas():
    transaction = _evm_transaction(value=100, gas_limit=21_000, max_fee_per_gas=100)
    policy = _evm_policy(max_transaction="100", daily_limit="3000000")

    decision = check_evm_transaction(transaction, policy)

    assert decision.allowed is True


def test_evm_daily_limit_includes_maximum_gas_cost():
    transaction = _evm_transaction(value=100, gas_limit=21_000, max_fee_per_gas=10)
    policy = _evm_policy(max_transaction="100", daily_limit="210099")

    decision = check_evm_transaction(transaction, policy)

    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.DAILY_LIMIT_EXCEEDED


def test_evm_daily_limit_allows_exact_maximum_debit_boundary():
    transaction = _evm_transaction()
    policy = _evm_policy(max_transaction="100", daily_limit=str(transaction.maximum_debit))

    decision = check_evm_transaction(transaction, policy)

    assert decision.allowed is True


def test_evm_daily_limit_includes_previously_reserved_wei():
    transaction = _evm_transaction()
    policy = _evm_policy(max_transaction="100", daily_limit="210100")

    decision = check_evm_transaction(transaction, policy, daily_spent_wei="1")

    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.DAILY_LIMIT_EXCEEDED


def test_evm_policy_rejects_value_above_max_transaction():
    transaction = _evm_transaction(value=101)
    policy = _evm_policy(max_transaction="100", daily_limit="1000000")

    decision = check_evm_transaction(transaction, policy)

    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.AMOUNT_EXCEEDS_MAXIMUM


def test_evm_policy_rejects_recipient_outside_allowlist():
    transaction = _evm_transaction()
    policy = _evm_policy(recipients=["0x" + "33" * 20])

    decision = check_evm_transaction(transaction, policy)

    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.RECIPIENT_NOT_ALLOWED


def test_evm_policy_rejects_chain_mismatch():
    transaction = _evm_transaction()
    policy = Policy("100", "300000", ["0x" + "11" * 20], chain_id="eip155:1")

    with pytest.raises(ValueError, match="does not match the policy chain"):
        check_evm_transaction(transaction, policy)


def test_evm_policy_allows_zero_value_but_still_reserves_maximum_gas():
    transaction = _evm_transaction(value=0)
    policy = _evm_policy(max_transaction="0", daily_limit=str(transaction.maximum_debit))

    decision = check_evm_transaction(transaction, policy)

    assert decision.allowed is True
    assert transaction.maximum_debit == transaction.maximum_gas_cost


@pytest.mark.parametrize("daily_spent_wei", [-1, "-1", "NaN", "Infinity", "1.5", 1.5, True])
def test_evm_policy_rejects_invalid_daily_spent_wei(daily_spent_wei):
    transaction = _evm_transaction()
    policy = _evm_policy()

    with pytest.raises(ValueError):
        check_evm_transaction(transaction, policy, daily_spent_wei=daily_spent_wei)


def test_evm_policy_rejects_non_evm_transaction():
    with pytest.raises(ValueError, match="validated EVMTransaction"):
        check_evm_transaction(object(), _evm_policy())



@pytest.mark.parametrize(
    ("max_transaction", "daily_limit"),
    [("1.5", "1000000"), ("100", "210100.1")],
)
def test_evm_policy_rejects_fractional_wei_limits(max_transaction, daily_limit):
    transaction = _evm_transaction()
    policy = _evm_policy(
        max_transaction=max_transaction,
        daily_limit=daily_limit,
    )

    with pytest.raises(ValueError, match="whole numbers of wei"):
        check_evm_transaction(transaction, policy)



EVM_SENDER = "0x" + "22" * 20
EVM_RECIPIENT = "0x" + "11" * 20


def _evm_transaction_with_caps(**overrides):
    values = {
        "from_address": EVM_SENDER,
        "to": EVM_RECIPIENT,
        "nonce": 1,
        "max_priority_fee_per_gas": 1,
        "max_fee_per_gas": 2,
        "gas_limit": 21_000,
        "value": 10,
    }
    values.update(overrides)
    return EVMTransaction(**values)


def _evm_policy_with_caps(**overrides):
    values = {
        "max_transaction": "10",
        "daily_limit": "50000",
        "allowed_recipients": [EVM_RECIPIENT],
        "chain_id": "eip155:11155111",
        "max_gas_cost": 42_000,
        "max_gas_limit": 21_000,
        "max_fee_per_gas": 2,
    }
    values.update(overrides)
    return Policy(**values)


def test_evm_policy_allows_transaction_within_all_gas_caps():
    decision = check_evm_transaction(_evm_transaction_with_caps(), _evm_policy_with_caps())
    assert decision.allowed is True
    assert decision.reason_code is DecisionReason.ALLOWED


def test_evm_policy_enforces_maximum_gas_cost():
    policy = _evm_policy_with_caps(max_gas_cost=41_999)
    decision = check_evm_transaction(_evm_transaction_with_caps(), policy)
    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.GAS_COST_EXCEEDS_MAXIMUM


def test_evm_policy_enforces_gas_limit():
    policy = _evm_policy_with_caps(max_gas_cost=50_000, max_gas_limit=21_000)
    transaction = _evm_transaction_with_caps(gas_limit=21_001)
    decision = check_evm_transaction(transaction, policy)
    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.GAS_LIMIT_EXCEEDS_MAXIMUM


def test_evm_policy_enforces_max_fee_per_gas():
    policy = _evm_policy_with_caps(max_fee_per_gas=1)
    decision = check_evm_transaction(_evm_transaction_with_caps(), policy)
    assert decision.allowed is False
    assert decision.reason_code is DecisionReason.FEE_PER_GAS_EXCEEDS_MAXIMUM


@pytest.mark.parametrize("invalid", [True, 1.5, "1", -1, 2**256])
def test_policy_rejects_invalid_gas_cap_types_and_ranges(invalid):
    with pytest.raises(ValueError):
        _evm_policy_with_caps(max_gas_cost=invalid)


def test_non_evm_policy_rejects_evm_gas_caps():
    with pytest.raises(ValueError, match="only valid for EVM"):
        Policy("10", "20", ["alice"], max_gas_cost=1, max_gas_limit=21_000, max_fee_per_gas=1)



def test_evm_policy_evaluation_rejects_missing_gas_caps():
    legacy_policy = Policy(
        "100",
        "210100",
        [EVM_RECIPIENT],
        chain_id="eip155:11155111",
    )
    with pytest.raises(ValueError, match="all three gas caps"):
        check_evm_transaction(_evm_transaction_with_caps(), legacy_policy)
