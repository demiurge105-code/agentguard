from datetime import datetime, timezone

import pytest

from agentguard.chains.rpc import (
    ChainStateVerifier,
    JSONRPCConfig,
    RPCBlock,
    RPCErrorCode,
    RPCProviderError,
    RPCReceipt,
    ProviderIdentity,
    SEPOLIA_CHAIN_ID,
    VerifierConfig,
    parse_quantity,
)

TEST_CONFIG = VerifierConfig(max_provider_lag_blocks=32)

HASH_A = "0x" + "a" * 64
HASH_B = "0x" + "b" * 64
TX_HASH = "0x" + "c" * 64


class FakeProvider:
    def __init__(self, provider_id, *, chain_id=SEPOLIA_CHAIN_ID, height=100,
                 checkpoint_hash=HASH_A, timestamp=None, receipt=None,
                 receipt_block_hash=None, fail=None):
        self.identity = ProviderIdentity(provider_id)
        self.chain_id = chain_id
        self.height = height
        self.checkpoint_hash = checkpoint_hash
        self.timestamp = int(datetime.now(timezone.utc).timestamp()) if timestamp is None else timestamp
        self.receipt = receipt
        self.receipt_block_hash = receipt_block_hash or (receipt.block_hash if receipt else HASH_A)
        self.fail = fail
        self.calls = []

    def _check(self, method):
        self.calls.append(method)
        if self.fail == method:
            raise RPCProviderError(RPCErrorCode.RPC_TIMEOUT, self.identity.provider_id)

    def get_chain_id(self, timeout=None):
        self._check("chain_id")
        return self.chain_id

    def get_latest_block(self, timeout=None):
        self._check("latest")
        return RPCBlock(self.height + 1, HASH_B, self.timestamp)

    def get_finalized_block(self, timeout=None):
        self._check("finalized")
        return RPCBlock(self.height, self.checkpoint_hash, self.timestamp)

    def get_block(self, number, timeout=None):
        self._check("block")
        return RPCBlock(number, self.receipt_block_hash if self.receipt and number == self.receipt.block_number else self.checkpoint_hash, self.timestamp)

    def get_transaction(self, tx_hash, timeout=None):
        self._check("transaction")
        return None

    def get_transaction_receipt(self, tx_hash, timeout=None):
        self._check("receipt")
        return self.receipt


def test_parse_quantity_accepts_canonical_values_and_uint256_max():
    assert parse_quantity("0x0", "value") == 0
    assert parse_quantity("0x2a", "value") == 42
    assert parse_quantity(hex((1 << 256) - 1), "value") == (1 << 256) - 1


@pytest.mark.parametrize("value", [
    None, 1, True, "0x", "0X1", "0x00", "0x01", "-0x1", "0x-1",
    "0x" + "f" * 65, " 0x1", "0x1 ",
])
def test_parse_quantity_rejects_noncanonical_or_out_of_range_values(value):
    with pytest.raises(ValueError):
        parse_quantity(value, "value")


def test_provider_config_requires_https_and_bounded_retry():
    with pytest.raises(ValueError):
        JSONRPCConfig("primary", "http://example.com/rpc")
    with pytest.raises(ValueError):
        JSONRPCConfig("primary", "https://example.com/rpc", retries=2)
    assert JSONRPCConfig("primary", "https://example.com/rpc").retries == 1


def test_verifier_accepts_matching_finalized_checkpoint():
    a = FakeProvider("primary", height=100)
    b = FakeProvider("secondary", height=98)
    state = ChainStateVerifier(a, b, VerifierConfig(max_provider_lag_blocks=2)).verify_chain_state()
    assert state.chain_id == SEPOLIA_CHAIN_ID
    assert state.checkpoint_number == 98
    assert state.checkpoint_hash == HASH_A
    assert state.finalized_heights == (100, 98)
    assert state.provider_ids == ("primary", "secondary")


def test_verifier_rejects_same_provider_twice():
    provider = FakeProvider("same")
    with pytest.raises(ValueError):
        ChainStateVerifier(provider, provider, TEST_CONFIG)


def test_verifier_rejects_wrong_chain():
    a = FakeProvider("primary", chain_id=1)
    b = FakeProvider("secondary")
    with pytest.raises(RPCProviderError) as error:
        ChainStateVerifier(a, b, TEST_CONFIG).verify_chain_state()
    assert error.value.code is RPCErrorCode.CHAIN_ID_MISMATCH


def test_verifier_rejects_stale_finalized_head():
    old = int(datetime.now(timezone.utc).timestamp()) - 1801
    a = FakeProvider("primary", timestamp=old)
    b = FakeProvider("secondary", timestamp=old)
    with pytest.raises(RPCProviderError) as error:
        ChainStateVerifier(a, b, TEST_CONFIG).verify_chain_state()
    assert error.value.code is RPCErrorCode.RPC_STALE_DATA


def test_verifier_rejects_excessive_provider_lag():
    a = FakeProvider("primary", height=100)
    b = FakeProvider("secondary", height=60)
    with pytest.raises(RPCProviderError) as error:
        ChainStateVerifier(a, b, TEST_CONFIG).verify_chain_state()
    assert error.value.code is RPCErrorCode.RPC_PROVIDER_LAG


def test_verifier_rejects_checkpoint_hash_disagreement():
    a = FakeProvider("primary", checkpoint_hash=HASH_A)
    b = FakeProvider("secondary", checkpoint_hash=HASH_B)
    with pytest.raises(RPCProviderError) as error:
        ChainStateVerifier(a, b, TEST_CONFIG).verify_chain_state()
    assert error.value.code is RPCErrorCode.BLOCK_HASH_MISMATCH


def test_verifier_propagates_provider_timeout_without_fallback():
    a = FakeProvider("primary", fail="finalized")
    b = FakeProvider("secondary")
    with pytest.raises(RPCProviderError) as error:
        ChainStateVerifier(a, b, TEST_CONFIG).verify_chain_state()
    assert error.value.code is RPCErrorCode.RPC_TIMEOUT
    assert "secondary" not in a.calls


def _receipt(block_number=90, block_hash=HASH_A, **changes):
    values = dict(
        transaction_hash=TX_HASH,
        block_number=block_number,
        block_hash=block_hash,
        status=1,
        gas_used=21000,
        effective_gas_price=2_000_000_000,
    )
    values.update(changes)
    return RPCReceipt(**values)


def test_receipt_requires_matching_dual_provider_evidence():
    receipt = _receipt()
    a = FakeProvider("primary", receipt=receipt)
    b = FakeProvider("secondary", receipt=receipt)
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    state = verifier.verify_chain_state()
    assert verifier.verify_receipt(TX_HASH, state) == receipt
    assert "receipt" in a.calls and "receipt" in b.calls


def test_receipt_missing_from_one_provider_is_not_negative_execution_proof():
    receipt = _receipt()
    a = FakeProvider("primary", receipt=receipt)
    b = FakeProvider("secondary", receipt=None)
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    state = verifier.verify_chain_state()
    with pytest.raises(RPCProviderError) as error:
        verifier.verify_receipt(TX_HASH, state)
    assert error.value.code is RPCErrorCode.RECEIPT_NOT_FOUND


@pytest.mark.parametrize("other", [
    _receipt(status=0),
    _receipt(gas_used=21001),
    _receipt(effective_gas_price=2_000_000_001),
    _receipt(block_number=89),
    _receipt(block_hash=HASH_B),
])
def test_receipt_field_disagreement_fails_closed(other):
    a = FakeProvider("primary", receipt=_receipt())
    b = FakeProvider("secondary", receipt=other)
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    state = verifier.verify_chain_state()
    with pytest.raises(RPCProviderError) as error:
        verifier.verify_receipt(TX_HASH, state)
    assert error.value.code is RPCErrorCode.RECEIPT_MISMATCH


def test_receipt_above_finalized_checkpoint_is_rejected():
    receipt = _receipt(block_number=101)
    a = FakeProvider("primary", receipt=receipt)
    b = FakeProvider("secondary", receipt=receipt)
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    state = verifier.verify_chain_state()
    with pytest.raises(RPCProviderError) as error:
        verifier.verify_receipt(TX_HASH, state)
    assert error.value.code is RPCErrorCode.RECEIPT_MISMATCH


def test_receipt_block_must_match_both_canonical_block_observations():
    receipt = _receipt()
    a = FakeProvider("primary", receipt=receipt, receipt_block_hash=HASH_A)
    b = FakeProvider("secondary", receipt=receipt, receipt_block_hash=HASH_B)
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    state = verifier.verify_chain_state()
    with pytest.raises(RPCProviderError) as error:
        verifier.verify_receipt(TX_HASH, state)
    assert error.value.code is RPCErrorCode.BLOCK_HASH_MISMATCH


def test_receipt_evidence_cannot_be_reused_with_other_provider_pair():
    receipt = _receipt()
    a = FakeProvider("primary", receipt=receipt)
    b = FakeProvider("secondary", receipt=receipt)
    state = ChainStateVerifier(a, b, TEST_CONFIG).verify_chain_state()
    other = ChainStateVerifier(FakeProvider("third"), FakeProvider("fourth"), TEST_CONFIG)
    with pytest.raises(ValueError):
        other.verify_receipt(TX_HASH, state)


def test_verification_is_read_only_and_repeatable():
    a = FakeProvider("primary")
    b = FakeProvider("secondary")
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    first = verifier.verify_chain_state()
    second = verifier.verify_chain_state()
    assert first.checkpoint_hash == second.checkpoint_hash
    assert a.calls.count("chain_id") == 2
    assert b.calls.count("chain_id") == 2
    assert all(call in {"chain_id", "finalized", "block"} for call in a.calls + b.calls)
