from dataclasses import replace
from datetime import datetime, timezone

import pytest

from agentguard.chains.reorg import ReorgEvidenceResult, ReorgOutcome
from agentguard.chains.rpc import (
    ChainStateVerifier,
    ProviderIdentity,
    RPCBlock,
    RPCBlockTransaction,
    RPCBlockTransactions,
    RPCErrorCode,
    RPCProviderError,
    RPCReceipt,
    RPCTransaction,
    SEPOLIA_CHAIN_ID,
    VerifierConfig,
)
from agentguard.chains.transactions import EVMTransaction

SENDER = "0x" + "1" * 40
RECIPIENT = "0x" + "2" * 40
ACCEPTED_HASH = "0x" + "a" * 64
COMPETING_HASH = "0x" + "b" * 64
NOW = int(datetime.now(timezone.utc).timestamp())


def _block_hash(number):
    return "0x" + format(number + 1, "064x")


def _tx(tx_hash, number, *, block_hash=None, sender=SENDER, nonce=7, value=123):
    return RPCTransaction(
        transaction_hash=tx_hash,
        block_number=number,
        block_hash=block_hash or _block_hash(number),
        sender=sender,
        recipient=RECIPIENT,
        nonce=nonce,
        value=value,
        transaction_type=2,
        gas_limit=21_000,
        max_fee_per_gas=3_000_000_000,
        max_priority_fee_per_gas=1_000_000_000,
        data="0x",
        access_list=(),
        chain_id=SEPOLIA_CHAIN_ID,
    )


def _receipt(tx, *, status=1):
    return RPCReceipt(
        transaction_hash=tx.transaction_hash,
        block_number=tx.block_number,
        block_hash=tx.block_hash,
        status=status,
        gas_used=21_000,
        effective_gas_price=2_000_000_000,
    )


class ScanProvider:
    def __init__(self, provider_id):
        self.identity = ProviderIdentity(provider_id)
        self.height = 100
        self.blocks = {}
        self.full_blocks = {}
        self.transactions = {}
        self.receipts = {}
        self.calls = []

    def get_chain_id(self, timeout=None):
        self.calls.append(("chain_id", None))
        return SEPOLIA_CHAIN_ID

    def get_finalized_block(self, timeout=None):
        self.calls.append(("finalized", None))
        return self.blocks[self.height]

    def get_latest_block(self, timeout=None):
        return self.blocks[self.height]

    def get_block(self, number, timeout=None):
        self.calls.append(("block", number))
        return self.blocks[number]

    def get_block_transactions(self, number, timeout=None):
        self.calls.append(("full_block", number))
        return RPCBlockTransactions(self.blocks[number], self.full_blocks[number])

    def get_transaction(self, tx_hash, timeout=None):
        self.calls.append(("transaction", tx_hash))
        return self.transactions.get(tx_hash)

    def get_transaction_receipt(self, tx_hash, timeout=None):
        self.calls.append(("receipt", tx_hash))
        return self.receipts.get(tx_hash)


def _providers():
    first, second = ScanProvider("primary"), ScanProvider("secondary")
    accepted_tx = _tx(ACCEPTED_HASH, 90)
    accepted_receipt = _receipt(accepted_tx)
    for provider in (first, second):
        provider.height = 100
        provider.blocks = {
            height: RPCBlock(height, _block_hash(height), NOW)
            for height in range(80, 101)
        }
        provider.full_blocks = {height: () for height in range(80, 101)}
        provider.full_blocks[90] = (
            RPCBlockTransaction(ACCEPTED_HASH, SENDER, 7, SEPOLIA_CHAIN_ID),
        )
        provider.transactions = {ACCEPTED_HASH: accepted_tx}
        provider.receipts = {ACCEPTED_HASH: accepted_receipt}
    initial = ChainStateVerifier(
        first, second, VerifierConfig(max_provider_lag_blocks=0)
    )
    intent = EVMTransaction(
        from_address=SENDER,
        to=RECIPIENT,
        nonce=7,
        max_priority_fee_per_gas=1_000_000_000,
        max_fee_per_gas=3_000_000_000,
        gas_limit=21_000,
        value=123,
    )
    accepted = initial.verify_settlement_evidence(ACCEPTED_HASH, intent)
    return accepted, first, second


def _switch_to_competing_branch(first, second, *, candidate=None):
    candidate = candidate or _tx(COMPETING_HASH, 85, value=999)
    candidate = replace(candidate, block_hash=_block_hash(candidate.block_number + 1000))
    receipt = _receipt(candidate, status=0)
    for provider in (first, second):
        provider.height = 110
        provider.blocks = {
            height: RPCBlock(height, _block_hash(height + 1000), NOW)
            for height in range(80, 111)
        }
        provider.full_blocks = {height: () for height in range(80, 111)}
        provider.full_blocks[candidate.block_number] = (
            RPCBlockTransaction(
                candidate.transaction_hash,
                candidate.sender,
                candidate.nonce,
                candidate.chain_id,
            ),
        )
        provider.transactions = {candidate.transaction_hash: candidate}
        provider.receipts = {candidate.transaction_hash: receipt}
    return candidate, receipt


def _verifier(first, second, *, start=80, maximum=64):
    return ChainStateVerifier(
        first,
        second,
        VerifierConfig(
            max_provider_lag_blocks=0,
            nonce_search_start_block=start,
            max_nonce_search_blocks=maximum,
        ),
    )


def test_discovers_competing_transaction_before_accepted_inclusion():
    accepted, first, second = _providers()
    candidate, _ = _switch_to_competing_branch(first, second)

    evidence = _verifier(first, second).verify_competing_nonce_evidence(accepted)
    result = ReorgEvidenceResult.classify_external_nonce(accepted, evidence)

    assert evidence.transaction.transaction_hash == candidate.transaction_hash
    assert evidence.inclusion_block.number == 85
    assert result.outcome is ReorgOutcome.NONCE_CONSUMED_EXTERNALLY
    assert result.to_dict()["competing_transaction_hash"] == COMPETING_HASH


def test_incomplete_or_unconfigured_scan_never_claims_no_competitor():
    accepted, first, second = _providers()
    _switch_to_competing_branch(first, second)

    with pytest.raises(RPCProviderError) as error:
        _verifier(first, second, start=80, maximum=16).verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.NONCE_SEARCH_RANGE_INCOMPLETE


def test_search_start_after_accepted_inclusion_is_rejected():
    accepted, first, second = _providers()

    with pytest.raises(RPCProviderError) as error:
        _verifier(first, second, start=91).verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.NONCE_SEARCH_RANGE_INVALID


def test_no_match_is_a_typed_unresolved_condition_not_proof_of_no_nonce_use():
    accepted, first, second = _providers()
    _switch_to_competing_branch(first, second)
    for provider in (first, second):
        provider.full_blocks = {height: () for height in range(80, 111)}

    with pytest.raises(RPCProviderError) as error:
        _verifier(first, second).verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.NONCE_SEARCH_NO_MATCH
    result = ReorgEvidenceResult.classify_external_nonce(accepted, provider_error=error.value)
    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == "NONCE_SEARCH_NO_MATCH"


def test_provider_disagreement_during_block_scan_fails_closed():
    accepted, first, second = _providers()
    _switch_to_competing_branch(first, second)
    second.full_blocks[85] = ()

    with pytest.raises(RPCProviderError) as error:
        _verifier(first, second).verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.BLOCK_HASH_MISMATCH


def test_wrong_sender_or_nonce_is_not_a_competing_candidate():
    accepted, first, second = _providers()
    candidate = _tx(COMPETING_HASH, 85, sender="0x" + "3" * 40, nonce=7)
    _switch_to_competing_branch(first, second, candidate=candidate)

    with pytest.raises(RPCProviderError) as error:
        _verifier(first, second).verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.NONCE_SEARCH_NO_MATCH


def test_same_hash_is_not_external_nonce_consumption():
    accepted, first, second = _providers()
    _switch_to_competing_branch(first, second, candidate=_tx(ACCEPTED_HASH, 85))

    with pytest.raises(RPCProviderError) as error:
        _verifier(first, second).verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.NONCE_SEARCH_NO_MATCH


def test_competing_evidence_cannot_be_forged_with_wrong_sender_nonce_or_hash():
    accepted, first, second = _providers()
    candidate, _ = _switch_to_competing_branch(first, second)
    evidence = _verifier(first, second).verify_competing_nonce_evidence(accepted)

    wrong_sender_tx = _tx(COMPETING_HASH, 85, sender="0x" + "3" * 40)
    wrong_sender_evidence = type(evidence)(
        evidence.chain_state, wrong_sender_tx, _receipt(wrong_sender_tx),
        RPCBlock(85, wrong_sender_tx.block_hash, NOW),
    )
    result = ReorgEvidenceResult.classify_external_nonce(accepted, wrong_sender_evidence)
    assert result.outcome is ReorgOutcome.UNRESOLVED
    assert result.reason_code == "COMPETING_TRANSACTION_IDENTITY_MISMATCH"


def test_external_outcome_cannot_be_constructed_without_competing_evidence():
    accepted, _, _ = _providers()

    with pytest.raises(ValueError, match="verified competing-transaction evidence"):
        ReorgEvidenceResult(ReorgOutcome.NONCE_CONSUMED_EXTERNALLY, accepted)



def test_candidate_above_finalized_checkpoint_is_rejected():
    accepted, first, second = _providers()
    candidate, _ = _switch_to_competing_branch(first, second)
    above = _tx(COMPETING_HASH, 111)
    for provider in (first, second):
        provider.transactions = {COMPETING_HASH: above}
        provider.receipts = {COMPETING_HASH: _receipt(above)}

    with pytest.raises(RPCProviderError) as error:
        _verifier(first, second).verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.INVALID_RPC_RESPONSE


def test_unsupported_competing_transaction_type_fails_closed():
    accepted, first, second = _providers()
    candidate = _tx(COMPETING_HASH, 85)
    candidate = RPCTransaction(
        transaction_hash=candidate.transaction_hash,
        block_number=candidate.block_number,
        block_hash=candidate.block_hash,
        sender=candidate.sender,
        recipient=candidate.recipient,
        nonce=candidate.nonce,
        value=candidate.value,
        transaction_type=1,
        gas_limit=candidate.gas_limit,
        max_fee_per_gas=candidate.max_fee_per_gas,
        max_priority_fee_per_gas=candidate.max_priority_fee_per_gas,
        data=candidate.data,
        access_list=(),
        chain_id=SEPOLIA_CHAIN_ID,
    )
    _switch_to_competing_branch(first, second, candidate=candidate)

    with pytest.raises(RPCProviderError) as error:
        _verifier(first, second).verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.INVALID_RPC_RESPONSE


def test_competing_transaction_maximum_debit_overflow_fails_closed():
    accepted, first, second = _providers()
    candidate = _tx(
        COMPETING_HASH, 85,
        value=(1 << 256) - 1,
    )
    candidate = RPCTransaction(
        transaction_hash=candidate.transaction_hash,
        block_number=candidate.block_number,
        block_hash=candidate.block_hash,
        sender=candidate.sender,
        recipient=candidate.recipient,
        nonce=candidate.nonce,
        value=candidate.value,
        transaction_type=2,
        gas_limit=(1 << 256) - 1,
        max_fee_per_gas=(1 << 256) - 1,
        max_priority_fee_per_gas=1,
        data="0x",
        access_list=(),
        chain_id=SEPOLIA_CHAIN_ID,
    )
    _switch_to_competing_branch(first, second, candidate=candidate)

    with pytest.raises(RPCProviderError) as error:
        _verifier(first, second).verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.INVALID_RPC_RESPONSE


def test_competing_receipt_disagreement_fails_closed():
    accepted, first, second = _providers()
    candidate, _ = _switch_to_competing_branch(first, second)
    second.receipts[COMPETING_HASH] = _receipt(candidate, status=1)

    with pytest.raises(RPCProviderError) as error:
        _verifier(first, second).verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.RECEIPT_MISMATCH


def test_candidate_block_reorg_during_final_recheck_fails_closed():
    accepted, first, second = _providers()
    _switch_to_competing_branch(first, second)
    original = first.get_block_transactions
    reads = 0

    def change_on_final_read(number, timeout=None):
        nonlocal reads
        observed = original(number, timeout)
        if number == 85:
            reads += 1
            if reads >= 2:
                changed = RPCBlock(number, _block_hash(number + 5000), NOW)
                return RPCBlockTransactions(changed, observed.transactions)
        return observed

    first.get_block_transactions = change_on_final_read

    with pytest.raises(RPCProviderError) as error:
        _verifier(first, second).verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.BLOCK_HASH_MISMATCH


def test_missing_nonce_search_start_block_fails_closed():
    accepted, first, second = _providers()
    _switch_to_competing_branch(first, second)
    verifier = ChainStateVerifier(
        first, second, VerifierConfig(max_provider_lag_blocks=0)
    )

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.NONCE_SEARCH_RANGE_INVALID



def test_accepted_transaction_and_competitor_cannot_both_be_canonical():
    accepted, first, second = _providers()
    _switch_to_competing_branch(first, second)
    for provider in (first, second):
        provider.full_blocks[90] = (
            RPCBlockTransaction(ACCEPTED_HASH, SENDER, 7, SEPOLIA_CHAIN_ID),
        )

    with pytest.raises(RPCProviderError) as error:
        _verifier(first, second).verify_competing_nonce_evidence(accepted)

    assert error.value.code is RPCErrorCode.NONCE_SEARCH_AMBIGUOUS
