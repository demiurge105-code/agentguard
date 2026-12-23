"""Read-only, fail-closed classification of post-finality EVM observations.

These results are corroborated observations, not consensus proofs and never
authorize storage mutation, accounting changes, or chain unpause.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
import re

from .rpc import RPCProviderError, VerifiedSettlementEvidence

_UINT256_MAX = (1 << 256) - 1


class ReorgOutcome(str, Enum):
    ORIGINAL_STILL_CANONICAL = "ORIGINAL_STILL_CANONICAL"
    SAME_TX_REINCLUDED = "SAME_TX_REINCLUDED"
    NONCE_CONSUMED_EXTERNALLY = "NONCE_CONSUMED_EXTERNALLY"
    UNRESOLVED = "UNRESOLVED"


def _same_transaction_body(left, right) -> bool:
    """Compare signed transaction fields while deliberately excluding inclusion."""
    return (
        left.transaction_hash, left.sender, left.recipient, left.nonce,
        left.value, left.transaction_type, left.gas_limit,
        left.max_fee_per_gas, left.max_priority_fee_per_gas,
        left.data, left.access_list,
    ) == (
        right.transaction_hash, right.sender, right.recipient, right.nonce,
        right.value, right.transaction_type, right.gas_limit,
        right.max_fee_per_gas, right.max_priority_fee_per_gas,
        right.data, right.access_list,
    )


def _within_transaction_fee_bounds(evidence: VerifiedSettlementEvidence) -> bool:
    transaction = evidence.transaction
    receipt = evidence.receipt
    if (
        transaction.transaction_type != 2
        or transaction.recipient is None
        or transaction.gas_limit is None
        or transaction.max_fee_per_gas is None
        or transaction.max_priority_fee_per_gas is None
        or transaction.data != "0x"
        or transaction.access_list
        or transaction.max_priority_fee_per_gas > transaction.max_fee_per_gas
        or receipt.gas_used > transaction.gas_limit
        or receipt.effective_gas_price > transaction.max_fee_per_gas
    ):
        return False
    gas_fee = receipt.gas_used * receipt.effective_gas_price
    actual_debit = gas_fee + (transaction.value if receipt.status == 1 else 0)
    maximum_debit = transaction.value + transaction.gas_limit * transaction.max_fee_per_gas
    return maximum_debit <= _UINT256_MAX and actual_debit <= maximum_debit


def _consistent_dual_provider_evidence(evidence: VerifiedSettlementEvidence) -> bool:
    state = evidence.chain_state
    return (
        _within_transaction_fee_bounds(evidence)
        and evidence.transaction.chain_id in (None, 11155111)
        and state.chain_id == 11155111
        and len(state.provider_ids) == 2
        and all(re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", item) for item in state.provider_ids)
        and state.provider_ids[0] != state.provider_ids[1]
        and state.checkpoint_number == min(state.finalized_heights)
        and evidence.inclusion_block.number <= state.checkpoint_number
        and evidence.transaction.transaction_hash == evidence.receipt.transaction_hash
        and evidence.transaction.block_number == evidence.receipt.block_number
        and evidence.transaction.block_hash == evidence.receipt.block_hash
        and evidence.receipt.block_number == evidence.inclusion_block.number
        and evidence.receipt.block_hash == evidence.inclusion_block.block_hash
    )


def _fresh_dual_provider_observation(
    evidence: VerifiedSettlementEvidence,
    *,
    max_age_seconds: int,
    now: datetime,
) -> bool:
    observed_at = evidence.chain_state.observed_at
    return (
        _consistent_dual_provider_evidence(evidence)
        and observed_at.tzinfo is not None
        and observed_at.utcoffset() is not None
        and observed_at <= now + timedelta(seconds=60)
        and (now - observed_at).total_seconds() <= max_age_seconds
    )


@dataclass(frozen=True, slots=True)
class ReorgEvidenceResult:
    """Validated comparison of accepted evidence with a fresh observation.

    These results are observations, not consensus proofs or authorization to
    mutate storage, accounting, nonce state, or the chain pause.
    """

    outcome: ReorgOutcome
    accepted: VerifiedSettlementEvidence
    observed: VerifiedSettlementEvidence | None = None
    reason_code: str | None = None
    competing_evidence: VerifiedSettlementEvidence | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, ReorgOutcome):
            raise ValueError("outcome must be a ReorgOutcome.")
        if not isinstance(self.accepted, VerifiedSettlementEvidence):
            raise ValueError("accepted must be verified settlement evidence.")
        if self.outcome is ReorgOutcome.NONCE_CONSUMED_EXTERNALLY:
            candidate = self.competing_evidence
            now = datetime.now(timezone.utc)
            if not isinstance(candidate, VerifiedSettlementEvidence):
                raise ValueError("External nonce results require verified competing-transaction evidence.")
            if self.observed is not None or self.reason_code is not None:
                raise ValueError("External nonce results cannot carry same-transaction observation fields.")
            if not _consistent_dual_provider_evidence(self.accepted):
                raise ValueError("Accepted evidence must be internally consistent dual-provider evidence.")
            if not _fresh_dual_provider_observation(candidate, max_age_seconds=1800, now=now):
                raise ValueError("Competing evidence must be fresh and internally consistent.")
            if self.accepted.chain_state.provider_ids != candidate.chain_state.provider_ids:
                raise ValueError("Accepted and competing evidence must use the same provider pair.")
            if candidate.chain_state.checkpoint_number < self.accepted.chain_state.checkpoint_number:
                raise ValueError("Competing evidence checkpoint cannot roll back below accepted evidence.")
            if (
                candidate.transaction.transaction_hash == self.accepted.transaction.transaction_hash
                or candidate.transaction.sender != self.accepted.transaction.sender
                or candidate.transaction.nonce != self.accepted.transaction.nonce
                or candidate.transaction.chain_id != 11155111
            ):
                raise ValueError("Competing evidence must prove a different transaction consumed the accepted sender nonce.")
            return
        if self.competing_evidence is not None:
            raise ValueError("Only external nonce results may carry competing_evidence.")
        if self.outcome is ReorgOutcome.UNRESOLVED:
            if self.observed is not None:
                raise ValueError("UNRESOLVED results must not carry unclassified observed evidence.")
            if (
                not isinstance(self.reason_code, str)
                or not re.fullmatch(r"[A-Z][A-Z0-9_]{1,63}", self.reason_code)
            ):
                raise ValueError("UNRESOLVED results require a sanitized reason_code.")
            return
        if self.reason_code is not None:
            raise ValueError("Positive evidence results must not include a failure reason.")
        if not isinstance(self.observed, VerifiedSettlementEvidence):
            raise ValueError("Positive evidence results require verified observed evidence.")
        now = datetime.now(timezone.utc)
        if not _consistent_dual_provider_evidence(self.accepted):
            raise ValueError("Accepted evidence must be internally consistent dual-provider evidence.")
        if not _fresh_dual_provider_observation(
            self.observed, max_age_seconds=1800, now=now
        ):
            raise ValueError("Observed evidence must be fresh and internally consistent.")
        if self.accepted.chain_state.provider_ids != self.observed.chain_state.provider_ids:
            raise ValueError("Accepted and observed evidence must use the same provider pair.")
        if self.observed.chain_state.checkpoint_number < self.accepted.chain_state.checkpoint_number:
            raise ValueError("Observed finalized checkpoint cannot roll back below the accepted checkpoint.")
        if not _same_transaction_body(self.accepted.transaction, self.observed.transaction):
            raise ValueError("Observed transaction does not match the accepted signed transaction.")
        same_inclusion = (
            self.accepted.inclusion_block.number == self.observed.inclusion_block.number
            and self.accepted.inclusion_block.block_hash == self.observed.inclusion_block.block_hash
        )
        if (
            not same_inclusion
            and self.accepted.inclusion_block.block_hash == self.observed.inclusion_block.block_hash
        ):
            raise ValueError("Different inclusion heights cannot reuse the same block hash.")
        if self.outcome is ReorgOutcome.ORIGINAL_STILL_CANONICAL:
            if not same_inclusion or self.accepted.receipt != self.observed.receipt:
                raise ValueError("Original-canonical outcome must preserve the original inclusion and receipt.")
        elif self.outcome is ReorgOutcome.SAME_TX_REINCLUDED:
            if same_inclusion:
                raise ValueError("Same-tx re-inclusion must have a different inclusion block.")
        else:
            raise ValueError("Unsupported positive reorganization outcome.")

    @classmethod
    def classify(
        cls,
        accepted: VerifiedSettlementEvidence,
        observed: VerifiedSettlementEvidence | None = None,
        *,
        provider_error: RPCProviderError | None = None,
        max_age_seconds: int = 1800,
        now: datetime | None = None,
    ) -> "ReorgEvidenceResult":
        """Classify only the evidence outcomes currently provable by this verifier."""
        if not isinstance(accepted, VerifiedSettlementEvidence):
            raise ValueError("accepted must be verified settlement evidence.")
        if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 1800:
            raise ValueError("max_age_seconds must be an integer between 1 and 1800.")
        if now is not None and (
            not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None
        ):
            raise ValueError("now must be a timezone-aware datetime.")
        timestamp = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)

        if provider_error is not None:
            if not isinstance(provider_error, RPCProviderError):
                raise ValueError("provider_error must be an RPCProviderError.")
            return cls(
                ReorgOutcome.UNRESOLVED,
                accepted,
                reason_code=provider_error.code.value,
            )
        if observed is None:
            return cls(
                ReorgOutcome.UNRESOLVED,
                accepted,
                reason_code="NO_VERIFIED_OBSERVATION",
            )
        if not isinstance(observed, VerifiedSettlementEvidence):
            raise ValueError("observed must be verified settlement evidence or None.")
        if not _consistent_dual_provider_evidence(accepted):
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="ACCEPTED_EVIDENCE_INVALID")
        if not _fresh_dual_provider_observation(
            observed, max_age_seconds=max_age_seconds, now=timestamp
        ):
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="OBSERVATION_STALE_OR_INVALID")
        if accepted.chain_state.provider_ids != observed.chain_state.provider_ids:
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="PROVIDER_PAIR_MISMATCH")
        if observed.chain_state.checkpoint_number < accepted.chain_state.checkpoint_number:
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="FINALIZED_CHECKPOINT_ROLLBACK")
        if not _same_transaction_body(accepted.transaction, observed.transaction):
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="TRANSACTION_IDENTITY_MISMATCH")

        same_inclusion = (
            accepted.inclusion_block.number == observed.inclusion_block.number
            and accepted.inclusion_block.block_hash == observed.inclusion_block.block_hash
        )
        if (
            not same_inclusion
            and accepted.inclusion_block.block_hash == observed.inclusion_block.block_hash
        ):
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="INCLUSION_IDENTITY_INCONSISTENT")
        if same_inclusion:
            if accepted.receipt != observed.receipt:
                return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="RECEIPT_CHANGED_AT_SAME_INCLUSION")
            return cls(ReorgOutcome.ORIGINAL_STILL_CANONICAL, accepted, observed)
        return cls(ReorgOutcome.SAME_TX_REINCLUDED, accepted, observed)

    @classmethod
    def classify_external_nonce(
        cls,
        accepted: VerifiedSettlementEvidence,
        competing: VerifiedSettlementEvidence | None = None,
        *,
        provider_error: RPCProviderError | None = None,
    ) -> "ReorgEvidenceResult":
        """Accept only a fresh, corroborated different transaction with the same sender nonce."""
        if not isinstance(accepted, VerifiedSettlementEvidence):
            raise ValueError("accepted must be verified settlement evidence.")
        if provider_error is not None:
            if not isinstance(provider_error, RPCProviderError):
                raise ValueError("provider_error must be an RPCProviderError.")
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code=provider_error.code.value)
        if competing is None:
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="NO_COMPETING_TRANSACTION_EVIDENCE")
        if not isinstance(competing, VerifiedSettlementEvidence):
            raise ValueError("competing must be verified settlement evidence or None.")
        if not _consistent_dual_provider_evidence(accepted):
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="ACCEPTED_EVIDENCE_INVALID")
        if not _fresh_dual_provider_observation(
            competing, max_age_seconds=1800, now=datetime.now(timezone.utc)
        ):
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="COMPETING_EVIDENCE_INVALID")
        if accepted.chain_state.provider_ids != competing.chain_state.provider_ids:
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="PROVIDER_PAIR_MISMATCH")
        if competing.chain_state.checkpoint_number < accepted.chain_state.checkpoint_number:
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="FINALIZED_CHECKPOINT_ROLLBACK")
        if (
            competing.transaction.transaction_hash == accepted.transaction.transaction_hash
            or competing.transaction.sender != accepted.transaction.sender
            or competing.transaction.nonce != accepted.transaction.nonce
            or competing.transaction.chain_id != 11155111
        ):
            return cls(ReorgOutcome.UNRESOLVED, accepted, reason_code="COMPETING_TRANSACTION_IDENTITY_MISMATCH")
        return cls(ReorgOutcome.NONCE_CONSUMED_EXTERNALLY, accepted, competing_evidence=competing)

    def to_dict(self) -> dict[str, str | None]:
        """Return stable metadata without endpoint URLs or raw RPC payloads."""
        return {
            "outcome": self.outcome.value,
            "reason_code": self.reason_code,
            "accepted_transaction_hash": self.accepted.transaction.transaction_hash,
            "accepted_block_number": str(self.accepted.inclusion_block.number),
            "accepted_block_hash": self.accepted.inclusion_block.block_hash,
            "observed_block_number": (
                str(self.observed.inclusion_block.number) if self.observed else None
            ),
            "observed_block_hash": (
                self.observed.inclusion_block.block_hash if self.observed else None
            ),
            "accepted_checkpoint_number": str(self.accepted.chain_state.checkpoint_number),
            "accepted_checkpoint_hash": self.accepted.chain_state.checkpoint_hash,
            "observed_checkpoint_number": (
                str(self.observed.chain_state.checkpoint_number) if self.observed else None
            ),
            "observed_checkpoint_hash": (
                self.observed.chain_state.checkpoint_hash if self.observed else None
            ),
            "observed_at": (
                self.observed.chain_state.observed_at.astimezone(timezone.utc).isoformat()
                if self.observed else (
                    self.competing_evidence.chain_state.observed_at.astimezone(timezone.utc).isoformat()
                    if self.competing_evidence else None
                )
            ),
            "competing_transaction_hash": (
                self.competing_evidence.transaction.transaction_hash if self.competing_evidence else None
            ),
            "competing_block_number": (
                str(self.competing_evidence.inclusion_block.number) if self.competing_evidence else None
            ),
            "competing_block_hash": (
                self.competing_evidence.inclusion_block.block_hash if self.competing_evidence else None
            ),
            "provider_primary": (
                self.accepted.chain_state.provider_ids[0]
                if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", self.accepted.chain_state.provider_ids[0])
                else None
            ),
            "provider_secondary": (
                self.accepted.chain_state.provider_ids[1]
                if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", self.accepted.chain_state.provider_ids[1])
                else None
            ),
        }
