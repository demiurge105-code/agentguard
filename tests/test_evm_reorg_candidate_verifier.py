from datetime import datetime, timezone

import pytest

from agentguard.chains.rpc import (
    ChainStateVerifier,
    ProviderIdentity,
    RPCBlock,
    RPCErrorCode,
    RPCProviderError,
    RPCReceipt,
    RPCTransaction,
    SEPOLIA_CHAIN_ID,
    VerifierConfig,
)
from agentguard.chains.transactions import EVMTransaction


HASH_OLD = "0x" + "a" * 64
HASH_NEW = "0x" + "b" * 64
TX_HASH = "0x" + "c" * 64
CONFIG = VerifierConfig(max_provider_lag_blocks=16)


class CandidateProvider:
    def __init__(
        self,
        provider_id,
        *,
        height=100,
        checkpoint_hash=HASH_OLD,
        transaction=None,
        receipt=None,
        inclusion_blocks=None,
    ):
        self.identity = ProviderIdentity(provider_id)
        self.height = height
        self.checkpoint_hash = checkpoint_hash
        self.timestamp = int(datetime.now(timezone.utc).timestamp())
        self.transaction = transaction
        self.receipt = receipt
        self.inclusion_blocks = dict(inclusion_blocks or {})
        self.calls = []

    def get_chain_id(self, timeout=None):
        self.calls.append(("chain_id", None))
        return SEPOLIA_CHAIN_ID

    def get_finalized_block(self, timeout=None):
        self.calls.append(("finalized", None))
        return RPCBlock(self.height, self.checkpoint_hash, self.timestamp)

    def get_block(self, number, timeout=None):
        self.calls.append(("block", number))
        block_hash = self.inclusion_blocks.get(number, self.checkpoint_hash)
        return RPCBlock(number, block_hash, self.timestamp)

    def get_transaction(self, tx_hash, timeout=None):
        self.calls.append(("transaction", tx_hash))
        return self.transaction

    def get_transaction_receipt(self, tx_hash, timeout=None):
        self.calls.append(("receipt", tx_hash))
        return self.receipt


def _intent():
    return EVMTransaction(
        from_address="0x" + "1" * 40,
        to="0x" + "2" * 40,
        nonce=7,
        max_priority_fee_per_gas=1_000_000_000,
        max_fee_per_gas=3_000_000_000,
        gas_limit=21_000,
        value=123,
    )


def _transaction(*, block_number=90, block_hash=HASH_OLD, **changes):
    values = dict(
        transaction_hash=TX_HASH,
        block_number=block_number,
        block_hash=block_hash,
        sender="0x" + "1" * 40,
        recipient="0x" + "2" * 40,
        nonce=7,
        value=123,
        transaction_type=2,
        gas_limit=21_000,
        max_fee_per_gas=3_000_000_000,
        max_priority_fee_per_gas=1_000_000_000,
        data="0x",
        access_list=(),
    )
    values.update(changes)
    return RPCTransaction(**values)


def _receipt(*, block_number=90, block_hash=HASH_OLD, **changes):
    values = dict(
        transaction_hash=TX_HASH,
        block_number=block_number,
        block_hash=block_hash,
        status=1,
        gas_used=21_000,
        effective_gas_price=2_000_000_000,
    )
    values.update(changes)
    return RPCReceipt(**values)


def _accepted_evidence():
    transaction = _transaction()
    receipt = _receipt()
    first = CandidateProvider(
        "primary",
        transaction=transaction,
        receipt=receipt,
        inclusion_blocks={90: HASH_OLD},
    )
    second = CandidateProvider(
        "secondary",
        transaction=transaction,
        receipt=receipt,
        inclusion_blocks={90: HASH_OLD},
    )
    verifier = ChainStateVerifier(first, second, CONFIG)
    accepted = verifier.verify_settlement_evidence(TX_HASH, _intent())
    return accepted, verifier, first, second


def _move_to_reincluded_candidate(first, second, *, transaction=None, receipt=None):
    new_tx = transaction or _transaction(block_number=95, block_hash=HASH_NEW)
    new_receipt = receipt or _receipt(block_number=95, block_hash=HASH_NEW)
    for provider in (first, second):
        provider.height = 110
        provider.checkpoint_hash = HASH_NEW
        provider.transaction = new_tx
        provider.receipt = new_receipt
        provider.inclusion_blocks = {95: HASH_NEW}
        provider.calls.clear()


def test_reorg_candidate_verifier_accepts_same_transaction_after_old_checkpoint_changes():
    accepted, verifier, first, second = _accepted_evidence()
    _move_to_reincluded_candidate(first, second)

    observed = verifier.verify_reorg_candidate_evidence(accepted)

    assert observed.transaction.transaction_hash == TX_HASH
    assert observed.inclusion_block.number == 95
    assert observed.inclusion_block.block_hash == HASH_NEW
    assert observed.chain_state.checkpoint_number == 110
    # The old accepted checkpoint (100) is deliberately not revalidated.
    assert ("block", 100) not in first.calls
    assert ("block", 100) not in second.calls
    assert ("transaction", TX_HASH) in first.calls
    assert ("transaction", TX_HASH) in second.calls
    assert ("receipt", TX_HASH) in first.calls
    assert ("receipt", TX_HASH) in second.calls


def test_reorg_candidate_verifier_rejects_changed_authorized_transaction_body():
    accepted, verifier, first, second = _accepted_evidence()
    altered = _transaction(block_number=95, block_hash=HASH_NEW, value=124)
    _move_to_reincluded_candidate(first, second, transaction=altered)

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.TRANSACTION_AUTHORIZATION_MISMATCH


def test_reorg_candidate_verifier_rejects_provider_transaction_disagreement():
    accepted, verifier, first, second = _accepted_evidence()
    _move_to_reincluded_candidate(first, second)
    second.transaction = _transaction(
        block_number=95, block_hash=HASH_NEW, max_fee_per_gas=4_000_000_000
    )

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.RECEIPT_MISMATCH


def test_reorg_candidate_verifier_rejects_receipt_disagreement():
    accepted, verifier, first, second = _accepted_evidence()
    _move_to_reincluded_candidate(first, second)
    second.receipt = _receipt(
        block_number=95, block_hash=HASH_NEW, gas_used=20_999
    )

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.RECEIPT_MISMATCH


def test_reorg_candidate_verifier_rejects_candidate_above_finalized_checkpoint():
    accepted, verifier, first, second = _accepted_evidence()
    future_tx = _transaction(block_number=111, block_hash=HASH_NEW)
    future_receipt = _receipt(block_number=111, block_hash=HASH_NEW)
    _move_to_reincluded_candidate(
        first, second, transaction=future_tx, receipt=future_receipt
    )
    first.height = second.height = 110

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.INVALID_RPC_RESPONSE


def test_reorg_candidate_verifier_rejects_finalized_checkpoint_rollback():
    accepted, verifier, first, second = _accepted_evidence()
    first.height = second.height = 99

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.BLOCK_HASH_MISMATCH


def test_reorg_candidate_verifier_rejects_missing_receipt():
    accepted, verifier, first, second = _accepted_evidence()
    _move_to_reincluded_candidate(first, second)
    second.receipt = None

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.RECEIPT_NOT_FOUND


def test_reorg_candidate_verifier_requires_original_provider_pair():
    accepted, _, _, _ = _accepted_evidence()
    other = ChainStateVerifier(
        CandidateProvider("third"),
        CandidateProvider("fourth"),
        CONFIG,
    )

    with pytest.raises(ValueError):
        other.verify_reorg_candidate_evidence(accepted)

def test_reorg_candidate_verifier_rejects_stale_finalized_observations():
    accepted, verifier, first, second = _accepted_evidence()
    _move_to_reincluded_candidate(first, second)
    stale = int(datetime.now(timezone.utc).timestamp()) - 1801
    first.timestamp = second.timestamp = stale

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.RPC_STALE_DATA


def test_reorg_candidate_verifier_rejects_future_finalized_observations():
    accepted, verifier, first, second = _accepted_evidence()
    _move_to_reincluded_candidate(first, second)
    future = int(datetime.now(timezone.utc).timestamp()) + 61
    first.timestamp = second.timestamp = future

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.RPC_STALE_DATA


def test_reorg_candidate_verifier_rejects_inclusion_block_disagreement():
    accepted, verifier, first, second = _accepted_evidence()
    _move_to_reincluded_candidate(first, second)
    second.inclusion_blocks[95] = HASH_OLD

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.BLOCK_HASH_MISMATCH


def test_reorg_candidate_verifier_rejects_unsupported_transaction_type():
    accepted, verifier, first, second = _accepted_evidence()
    unsupported = _transaction(
        block_number=95, block_hash=HASH_NEW, transaction_type=1
    )
    _move_to_reincluded_candidate(first, second, transaction=unsupported)

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.TRANSACTION_AUTHORIZATION_MISMATCH


def test_reorg_candidate_verifier_rejects_receipt_gas_above_authorized_limit():
    accepted, verifier, first, second = _accepted_evidence()
    excessive_receipt = _receipt(
        block_number=95, block_hash=HASH_NEW, gas_used=21_001
    )
    _move_to_reincluded_candidate(
        first, second, receipt=excessive_receipt
    )

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.RECEIPT_MISMATCH


def test_reorg_candidate_verifier_propagates_rpc_failure_as_sanitized_error():
    accepted, verifier, first, second = _accepted_evidence()
    _move_to_reincluded_candidate(first, second)
    first.get_transaction = lambda tx_hash, timeout=None: (
        (_ for _ in ()).throw(
            RPCProviderError(RPCErrorCode.RPC_TIMEOUT, "primary")
        )
    )

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.RPC_TIMEOUT
    assert "https://" not in str(error.value)

def test_reorg_candidate_verifier_rechecks_inclusion_to_detect_toctou_reorg():
    accepted, verifier, first, second = _accepted_evidence()
    _move_to_reincluded_candidate(first, second)

    original_get_block = first.get_block
    inclusion_reads = 0

    def reorg_during_verification(number, timeout=None):
        nonlocal inclusion_reads
        block = original_get_block(number, timeout)
        if number == 95:
            inclusion_reads += 1
            if inclusion_reads >= 2:
                return RPCBlock(number, HASH_OLD, first.timestamp)
        return block

    first.get_block = reorg_during_verification

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_reorg_candidate_evidence(accepted)

    assert error.value.code is RPCErrorCode.BLOCK_HASH_MISMATCH
