"""Deterministic, simulation-only transaction policy evaluation."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from decimal import Decimal, localcontext
from enum import Enum
from typing import Iterable

from agentguard.chains import normalize_chain_id, normalize_recipient
from agentguard.chains.transactions import EVMTransaction, MIN_INTRINSIC_GAS, UINT256_MAX


# Bounds keep exact monetary arithmetic predictable and prevent pathological
# Decimal exponents or coefficient sizes from consuming excessive resources.
MAX_DECIMAL_DIGITS = 128
MAX_DECIMAL_EXPONENT = 128
# A daily aggregate can span the full supported exponent range while remaining
# at or below a 128-digit daily limit. This requires at most 384 coefficient digits.
MAX_AGGREGATE_DECIMAL_DIGITS = MAX_DECIMAL_DIGITS + 2 * MAX_DECIMAL_EXPONENT
EXACT_ARITHMETIC_PRECISION = 512


class DecisionReason(str, Enum):
    """Stable machine-readable reasons returned by the policy engine."""

    ALLOWED = "allowed"
    AMOUNT_EXCEEDS_MAXIMUM = "amount_exceeds_maximum"
    DAILY_LIMIT_EXCEEDED = "daily_limit_exceeded"
    RECIPIENT_NOT_ALLOWED = "recipient_not_allowed"
    GAS_COST_EXCEEDS_MAXIMUM = "gas_cost_exceeds_maximum"
    GAS_LIMIT_EXCEEDS_MAXIMUM = "gas_limit_exceeds_maximum"
    FEE_PER_GAS_EXCEEDS_MAXIMUM = "fee_per_gas_exceeds_maximum"
    NONCE_ALREADY_RESERVED = "nonce_already_reserved"
    CHAIN_PAUSED = "chain_paused"


@dataclass(frozen=True)
class Policy:
    """Rules that apply to a simulated transaction.

    Monetary values use Decimal to avoid float rounding errors. Recipient
    normalization is selected by chain_id. Policies without a chain_id retain
    the legacy case-insensitive identifier behavior.
    """

    max_transaction: Decimal
    daily_limit: Decimal
    allowed_recipients: frozenset[str]
    chain_id: str | None
    max_gas_cost: int | None
    max_gas_limit: int | None
    max_fee_per_gas: int | None

    def __init__(
        self,
        max_transaction: Decimal | str,
        daily_limit: Decimal | str,
        allowed_recipients: Iterable[str],
        chain_id: str | None = None,
        *,
        max_gas_cost: int | None = None,
        max_gas_limit: int | None = None,
        max_fee_per_gas: int | None = None,
    ) -> None:
        max_amount = _as_decimal(max_transaction, "max_transaction")
        daily_amount = _as_decimal(daily_limit, "daily_limit")
        if max_amount < 0 or daily_amount < 0:
            raise ValueError("Policy limits must be non-negative.")

        normalized_chain_id = normalize_chain_id(chain_id)
        gas_caps = {
            "max_gas_cost": _as_uint256_cap(max_gas_cost, "max_gas_cost"),
            "max_gas_limit": _as_uint256_cap(max_gas_limit, "max_gas_limit"),
            "max_fee_per_gas": _as_uint256_cap(max_fee_per_gas, "max_fee_per_gas"),
        }
        configured_caps = sum(value is not None for value in gas_caps.values())
        if configured_caps not in (0, 3):
            raise ValueError("All three EVM gas policy caps must be configured together.")
        if configured_caps and not (
            normalized_chain_id is not None and normalized_chain_id.startswith("eip155:")
        ):
            raise ValueError("Gas policy caps are only valid for EVM policies.")
        if configured_caps and (
            gas_caps["max_gas_cost"] == 0
            or gas_caps["max_gas_limit"] < MIN_INTRINSIC_GAS
            or gas_caps["max_fee_per_gas"] == 0
        ):
            raise ValueError("EVM gas caps must be positive and max_gas_limit must cover intrinsic gas.")
        recipients = frozenset(
            normalize_recipient(value, normalized_chain_id)
            for value in allowed_recipients
        )
        object.__setattr__(self, "max_transaction", max_amount)
        object.__setattr__(self, "daily_limit", daily_amount)
        object.__setattr__(self, "allowed_recipients", recipients)
        object.__setattr__(self, "chain_id", normalized_chain_id)
        for name, value in gas_caps.items():
            object.__setattr__(self, name, value)


@dataclass(frozen=True)
class TransactionRequest:
    """A proposed transaction and the amount already spent in the current day."""

    amount: Decimal
    recipient: str
    daily_spent: Decimal
    _raw_recipient: str = field(repr=False, compare=False)

    def __init__(
        self,
        amount: Decimal | str,
        recipient: str,
        daily_spent: Decimal | str,
    ) -> None:
        transaction_amount = _as_decimal(amount, "amount")
        spent_today = _as_decimal(
            daily_spent,
            "daily_spent",
            max_digits=MAX_AGGREGATE_DECIMAL_DIGITS,
        )
        if transaction_amount <= 0:
            raise ValueError("amount must be greater than zero.")
        if spent_today < 0:
            raise ValueError("daily_spent must be non-negative.")
        if not isinstance(recipient, str) or not recipient.strip():
            raise ValueError("recipient identifiers must not be empty.")

        object.__setattr__(self, "amount", transaction_amount)
        # Preserve the public legacy behavior; chain-aware validation runs again
        # against the policy before the recipient is compared with its allowlist.
        object.__setattr__(self, "recipient", recipient.strip().lower())
        object.__setattr__(self, "_raw_recipient", recipient.strip())
        object.__setattr__(self, "daily_spent", spent_today)


@dataclass(frozen=True)
class Decision:
    """The result of a policy evaluation."""

    allowed: bool
    reason_code: DecisionReason
    reason: str

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "reason_code": self.reason_code.value,
            "reason": self.reason,
        }


def check_transaction(request: TransactionRequest, policy: Policy) -> Decision:
    """Evaluate a proposed transaction against a policy.

    Checks run in this fixed order: per-transaction limit, daily limit, then
    recipient allowlist. This gives one deterministic denial reason when more
    than one rule fails.
    """

    recipient = normalize_recipient(request._raw_recipient, policy.chain_id)
    if policy.chain_id is not None and policy.chain_id.startswith("eip155:"):
        raise ValueError("EVM policies must use check_evm_transaction.")
    if request.amount > policy.max_transaction:
        return _deny(
            DecisionReason.AMOUNT_EXCEEDS_MAXIMUM,
            "Transaction exceeds the maximum transaction limit.",
        )
    # Decimal addition obeys the active context precision (normally 28 digits).
    # Raise it above the maximum exact width permitted by _as_decimal so a small
    # excess can never be rounded away at the daily-limit boundary.
    with localcontext() as context:
        context.prec = EXACT_ARITHMETIC_PRECISION
        exceeds_daily_limit = (
            request.daily_spent + request.amount > policy.daily_limit
        )
    if exceeds_daily_limit:
        return _deny(
            DecisionReason.DAILY_LIMIT_EXCEEDED,
            "Transaction would exceed the daily spending limit.",
        )
    if recipient not in policy.allowed_recipients:
        return _deny(
            DecisionReason.RECIPIENT_NOT_ALLOWED,
            "Recipient is not in the allowed-recipient list.",
        )
    return Decision(True, DecisionReason.ALLOWED, "Transaction is allowed by the policy.")


def _canonical_decimal(value: Decimal) -> str:
    """Encode a finite Decimal without context rounding or scale ambiguity."""
    parts = value.as_tuple()
    digits = list(parts.digits)
    exponent = parts.exponent
    if not any(digits):
        return "0"
    while len(digits) > 1 and digits[-1] == 0:
        digits.pop()
        exponent += 1
    exact_value = Decimal((parts.sign, tuple(digits), exponent))
    return format(exact_value, "f")


def policy_fingerprint(policy: Policy) -> str:
    """Return a stable SHA-256 fingerprint for decision-relevant policy rules.

    The versioned domain separator prevents this digest from being confused
    with hashes used for other AgentGuard objects. Decimal values are encoded
    without context rounding; recipients are normalized by Policy and sorted
    so set iteration order is irrelevant.
    """
    if not isinstance(policy, Policy):
        raise ValueError("policy must be a Policy.")

    canonical = {
        "allowed_recipients": sorted(policy.allowed_recipients),
        "chain_id": policy.chain_id,
        "daily_limit": _canonical_decimal(policy.daily_limit),
        "max_transaction": _canonical_decimal(policy.max_transaction),
    }
    # Omit absent caps so fingerprints of pre-migration policies remain stable.
    if policy.max_gas_cost is not None:
        canonical["max_gas_cost"] = str(policy.max_gas_cost)
    if policy.max_gas_limit is not None:
        canonical["max_gas_limit"] = str(policy.max_gas_limit)
    if policy.max_fee_per_gas is not None:
        canonical["max_fee_per_gas"] = str(policy.max_fee_per_gas)
    payload = json.dumps(
        canonical,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(b"agentguard.policy-rules.v1\x00" + payload).hexdigest()

def _as_uint256_cap(value: int | None, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer or None.")
    if value < 0 or value > UINT256_MAX:
        raise ValueError(f"{field_name} must fit in an unsigned 256-bit integer.")
    return value


def _deny(reason_code: DecisionReason, reason: str) -> Decision:
    return Decision(False, reason_code, reason)


def _as_decimal(
    value: Decimal | str,
    field_name: str,
    *,
    max_digits: int = MAX_DECIMAL_DIGITS,
) -> Decimal:
    if isinstance(value, (bool, float)):
        raise ValueError(
            f"{field_name} must be a Decimal or decimal string, not a float."
        )
    try:
        amount = Decimal(value)
    except Exception as error:
        raise ValueError(f"{field_name} must be a valid decimal value.") from error
    # Reject NaN / ±Infinity / sNaN so policy math stays total and comparable (#9).
    if not amount.is_finite():
        raise ValueError(f"{field_name} must be a finite decimal value.")

    parts = amount.as_tuple()
    if (
        len(parts.digits) > max_digits
        or not -MAX_DECIMAL_EXPONENT <= parts.exponent <= MAX_DECIMAL_EXPONENT
    ):
        raise ValueError(
            f"{field_name} exceeds the supported Decimal precision or exponent range."
        )
    return amount



def check_evm_transaction(
    transaction: EVMTransaction,
    policy: Policy,
    daily_spent_wei: Decimal | str | int = "0",
) -> Decision:
    """Evaluate a validated EVM transaction using wei-denominated policy limits.

    For EVM policies, max_transaction and daily_limit are interpreted as
    integer wei amounts. The per-transaction limit applies to transfer value
    only; the daily limit reserves transfer value plus maximum gas cost.
    Existing check_transaction semantics remain unchanged.
    """
    if not isinstance(transaction, EVMTransaction):
        raise ValueError("transaction must be a validated EVMTransaction.")
    if not isinstance(policy, Policy):
        raise ValueError("policy must be a Policy.")
    if policy.chain_id != transaction.chain_ref:
        raise ValueError("EVM transaction chain does not match the policy chain.")
    if (
        policy.max_transaction != policy.max_transaction.to_integral_value()
        or policy.daily_limit != policy.daily_limit.to_integral_value()
    ):
        raise ValueError("EVM policy limits must be whole numbers of wei.")
    if any(
        cap is None
        for cap in (policy.max_gas_cost, policy.max_gas_limit, policy.max_fee_per_gas)
    ):
        raise ValueError("EVM policies must define all three gas caps before evaluation.")

    spent = _as_decimal(
        daily_spent_wei,
        "daily_spent_wei",
        max_digits=MAX_AGGREGATE_DECIMAL_DIGITS,
    )
    if spent < 0:
        raise ValueError("daily_spent_wei must be non-negative.")
    if spent != spent.to_integral_value():
        raise ValueError("daily_spent_wei must be a whole number of wei.")

    value_wei = Decimal(transaction.value)
    maximum_debit_wei = Decimal(transaction.maximum_debit)
    recipient = normalize_recipient(transaction.to, policy.chain_id)

    if value_wei > policy.max_transaction:
        return _deny(
            DecisionReason.AMOUNT_EXCEEDS_MAXIMUM,
            "Transaction value exceeds the maximum transaction limit.",
        )

    if transaction.maximum_gas_cost > policy.max_gas_cost:
        return _deny(
            DecisionReason.GAS_COST_EXCEEDS_MAXIMUM,
            "Transaction maximum gas cost exceeds the policy limit.",
        )
    if transaction.gas_limit > policy.max_gas_limit:
        return _deny(
            DecisionReason.GAS_LIMIT_EXCEEDS_MAXIMUM,
            "Transaction gas limit exceeds the policy limit.",
        )
    if transaction.max_fee_per_gas > policy.max_fee_per_gas:
        return _deny(
            DecisionReason.FEE_PER_GAS_EXCEEDS_MAXIMUM,
            "Transaction max fee per gas exceeds the policy limit.",
        )

    with localcontext() as context:
        context.prec = EXACT_ARITHMETIC_PRECISION
        exceeds_daily_limit = spent + maximum_debit_wei > policy.daily_limit
    if exceeds_daily_limit:
        return _deny(
            DecisionReason.DAILY_LIMIT_EXCEEDED,
            "Transaction would exceed the daily spending limit including maximum gas cost.",
        )

    if recipient not in policy.allowed_recipients:
        return _deny(
            DecisionReason.RECIPIENT_NOT_ALLOWED,
            "Recipient is not in the allowed-recipient list.",
        )

    return Decision(
        True,
        DecisionReason.ALLOWED,
        "EVM transaction is allowed by the policy.",
    )
