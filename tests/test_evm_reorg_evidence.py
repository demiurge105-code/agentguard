from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone

import pytest

from agentguard.chains.reorg import ReorgEvidenceResult, ReorgOutcome
from agentguard.chains.rpc import (
    RPCBlock,
    RPCErrorCode,
    RPCProviderError,
    RPCReceipt,
    RPCTransaction,
    VerifiedChainState,
    VerifiedSettlementEvidence,
)

TX_HASH = "0x" + "c" * 64
HASH_A = "0x" + "a" * 64
HASH_B = "0x" + "b" * 64
CHECKPOINT_HASH = "0x" + "d" * 64
PROVIDERS = ("primary", "secondary")


def _evidence(
    *,
    block_number=90,
    block_hash=HASH_A,
    checkpoint_number=100,
    observed_at=None,
    status=1,
    gas_used=21_000,
    effective_gas_price=2_000_000_000,
    gas_limit=30_000,
    max_fee_per_gas=3_000_000_000,
    nonce=7,
    value=123,
    provider_ids=PROVIDERS,
):
    timestamp = observed_at or datetime.now(timezone.utc)
    epoch = int(timestamp.timestamp())
    transaction = RPCTransaction(
        transaction_hash=TX_HASH,
        block_number=block_number,
        block_hash=block_hash,
        sender="0x" + "1" * 40,
        recipient="0x" + "2" * 40,
        nonce=nonce,
        value=value,
        transaction_type=2,
        gas_limit=gas_limit,
        max_fee_per_gas=max_fee_per_gas,
        max_priority_fee_per_gas=1_000_000_000,
        data="0x",
        access_list=(),
    )
    receipt = RPCReceipt(
        transaction_hash=TX_HASH,
        block_number=block_number,
        block_hash=block_hash,
        status=status,
        gas_used=gas_used,
        effective_gas_price=effective_gas_price,
    )
    chain_state = VerifiedChainState(
        chain_id=11155111,
        checkpoint_number=checkpoint_number,
        checkpoint_hash=CHECKPOINT_HASH,
        provider_ids=provider_ids,
        finalized_heights=(checkpoint_number, checkpoint_number),
        observed_at=timestamp,
    )
    return VerifiedSettlementEvidence(
        chain_state=chain_state,
        transaction=transaction,
        receipt=receipt,
        inclusion_block=RPCBlock(block_number, block_hash, epoch),
    )


def test_classifies_original_inclusion_still_canonical():
    accepted = _evidence(observed_at=datetime.now(timezone.utc) - timedelta(days=3))
    observed = _evidence()
    result = ReorgEvidenceResult.classify(accepted, observed)

    assert result.outcome is ReorgOutcome.ORIGINAL_STILL_CANONICAL
    assert result.to_dict()["observed_block_hash"] == HASH_A


def test_classifies_same_transaction_reincluded_with_new_receipt():
    accepted = _evidence(observed_at=datetime.now(timezone.utc) - timedelta(days=3))
    observed = _evidence(
        block_number=95,
        block_hash=HASH_B,
        status=0,
        gas_used=22_000,
        effective_gas_price=2_100_000_000,
    )
    result = ReorgEvidenceResult.classify(accepted, observed)

    assert result.outcome is ReorgOutcome.SAME_TX_REINCLUDED
    assert result.observed.receipt.status == 0
    assert result.observed.receipt.gas_used == 22_000


@pytest.mark.parametrize(
    ("gas_used", "effective_gas_price"),
    [(30_001, 2_000_000_000), (21_000, 3_000_000_001)],
)
def test_reincluded_receipt_outside_authorized_fee_bounds_is_unresolved(
    gas_used, effective_gas_price
):
    accepted = _evidence()
    observed = _evidence(
        block_number=95,
        block_hash=HASH_B,
        gas_used=gas_used,
        effective_gas_price=effective_gas_price,
    )

    result = ReorgEvidenceResult.classify(accepted, observed)

    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == "OBSERVATION_STALE_OR_INVALID"


def test_uint256_overflowing_maximum_debit_is_unresolved():
    accepted = _evidence()
    observed = _evidence(
        block_number=95,
        block_hash=HASH_B,
        gas_limit=(1 << 256) - 1,
        max_fee_per_gas=(1 << 256) - 1,
    )

    result = ReorgEvidenceResult.classify(accepted, observed)

    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == "OBSERVATION_STALE_OR_INVALID"


def test_transaction_body_mismatch_is_unresolved_not_external_nonce_proof():
    accepted = _evidence()
    observed = _evidence(block_number=95, block_hash=HASH_B, nonce=8)

    result = ReorgEvidenceResult.classify(accepted, observed)

    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == "TRANSACTION_IDENTITY_MISMATCH"


def test_reused_block_hash_at_different_inclusion_height_is_unresolved():
    accepted = _evidence(block_number=90, block_hash=HASH_A)
    observed = _evidence(block_number=95, block_hash=HASH_A)

    result = ReorgEvidenceResult.classify(accepted, observed)

    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == "INCLUSION_IDENTITY_INCONSISTENT"


def test_changed_receipt_at_same_inclusion_is_unresolved():
    accepted = _evidence()
    observed = _evidence(status=0)

    result = ReorgEvidenceResult.classify(accepted, observed)

    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == "RECEIPT_CHANGED_AT_SAME_INCLUSION"


def test_provider_failure_is_unresolved():
    accepted = _evidence()
    error = RPCProviderError(RPCErrorCode.RPC_TIMEOUT, "primary", retryable=True)

    result = ReorgEvidenceResult.classify(accepted, provider_error=error)

    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == RPCErrorCode.RPC_TIMEOUT.value


def test_missing_observation_is_unresolved():
    result = ReorgEvidenceResult.classify(_evidence())

    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == "NO_VERIFIED_OBSERVATION"


def test_stale_observation_is_unresolved():
    accepted = _evidence()
    observed = _evidence(observed_at=datetime.now(timezone.utc) - timedelta(hours=2))

    result = ReorgEvidenceResult.classify(accepted, observed, max_age_seconds=300)

    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == "OBSERVATION_STALE_OR_INVALID"


def test_finalized_checkpoint_rollback_is_unresolved():
    accepted = _evidence(checkpoint_number=100)
    observed = _evidence(
        block_number=95,
        block_hash=HASH_B,
        checkpoint_number=99,
    )

    result = ReorgEvidenceResult.classify(accepted, observed)

    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == "FINALIZED_CHECKPOINT_ROLLBACK"


def test_malformed_provider_identifier_is_unresolved():
    accepted = _evidence()
    observed = _evidence(
        block_number=95,
        block_hash=HASH_B,
        provider_ids=("https://secret.example/key", "secondary"),
    )

    result = ReorgEvidenceResult.classify(accepted, observed)

    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == "OBSERVATION_STALE_OR_INVALID"



def test_invalid_accepted_provider_identifiers_are_redacted_from_serialization():
    accepted = _evidence(provider_ids=("https://secret.example/key", "secondary"))
    observed = _evidence()

    result = ReorgEvidenceResult.classify(accepted, observed)
    serialized = result.to_dict()

    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert serialized["provider_primary"] is None
    assert serialized["provider_secondary"] == "secondary"
    assert "secret.example" not in str(serialized)


def test_provider_pair_mismatch_is_unresolved():
    accepted = _evidence()
    observed = _evidence(block_number=95, block_hash=HASH_B, provider_ids=("other-a", "other-b"))

    result = ReorgEvidenceResult.classify(accepted, observed)

    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == "PROVIDER_PAIR_MISMATCH"


def test_external_nonce_outcome_cannot_be_constructed_without_competing_evidence():
    accepted = _evidence()

    with pytest.raises(ValueError, match="competing-transaction evidence"):
        ReorgEvidenceResult(
            ReorgOutcome.NONCE_CONSUMED_EXTERNALLY,
            accepted,
            _evidence(block_number=95, block_hash=HASH_B),
        )


def test_positive_result_is_immutable_and_serializes_stably():
    result = ReorgEvidenceResult.classify(_evidence(), _evidence())

    with pytest.raises(FrozenInstanceError):
        result.outcome = ReorgOutcome.UNRESOLVED

    assert result.to_dict() == result.to_dict()
    assert "endpoint" not in str(result.to_dict()).lower()


@pytest.mark.parametrize("max_age", [True, 0, -1, 1801, 1.5])
def test_classification_rejects_invalid_max_age(max_age):
    with pytest.raises(ValueError):
        ReorgEvidenceResult.classify(_evidence(), _evidence(), max_age_seconds=max_age)
