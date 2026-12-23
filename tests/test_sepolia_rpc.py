from datetime import datetime, timezone
import io
import json
import urllib.error

import pytest

from agentguard.chains.transactions import EVMTransaction

from agentguard.chains.rpc import (
    ChainStateVerifier,
    JSONRPCProvider,
    JSONRPCConfig,
    RPCBlock,
    RPCBlockTransaction,
    RPCBlockTransactions,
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


class FakeOpener:
    def __init__(self, handler):
        self.handler = handler

    def open(self, request, timeout):
        return self.handler(request, timeout)


def patch_rpc_transport(monkeypatch, handler):
    monkeypatch.setattr(
        "urllib.request.build_opener",
        lambda *handlers: FakeOpener(handler),
    )


class FakeProvider:
    def __init__(self, provider_id, *, chain_id=SEPOLIA_CHAIN_ID, height=100,
                 checkpoint_hash=HASH_A, timestamp=None, receipt=None,
                 transaction=None, receipt_block_hash=None, fail=None):
        self.identity = ProviderIdentity(provider_id)
        self.chain_id = chain_id
        self.height = height
        self.checkpoint_hash = checkpoint_hash
        self.timestamp = int(datetime.now(timezone.utc).timestamp()) if timestamp is None else timestamp
        self.receipt = receipt
        self.transaction = transaction
        self.receipt_block_hash = receipt_block_hash or (
            receipt.block_hash if receipt else
            transaction.block_hash if transaction and transaction.block_hash else HASH_A
        )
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
        return self.transaction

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
        JSONRPCConfig("primary", "http://localhost.evil.example/rpc")
    with pytest.raises(ValueError):
        JSONRPCConfig("primary", "http://127.0.0.1.evil.example/rpc")
    with pytest.raises(ValueError):
        JSONRPCConfig("primary", "https://example.com:invalid/rpc")
    with pytest.raises(ValueError):
        JSONRPCConfig("primary", "https://user:pass@example.com/rpc")
    with pytest.raises(ValueError):
        JSONRPCConfig("primary", "https://example.com/rpc", retries=2)
    assert JSONRPCConfig("primary", "https://example.com/rpc").retries == 1
    assert JSONRPCConfig("local", "http://localhost:8545").provider_id == "local"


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
    assert b.calls == ["chain_id"]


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



def test_jsonrpc_adapter_normalizes_chain_id_and_block(monkeypatch):
    responses = [
        {"jsonrpc": "2.0", "id": 1, "result": hex(SEPOLIA_CHAIN_ID)},
        {"jsonrpc": "2.0", "id": 2, "result": {
            "number": "0x64", "hash": HASH_A, "timestamp": "0x1"
        }},
    ]

    def fake_urlopen(request, timeout):
        return io.BytesIO(json.dumps(responses.pop(0)).encode())

    patch_rpc_transport(monkeypatch, fake_urlopen)
    provider = JSONRPCProvider(JSONRPCConfig("primary", "https://rpc.example/key-secret"))
    assert provider.get_chain_id() == SEPOLIA_CHAIN_ID
    assert provider.get_latest_block() == RPCBlock(100, HASH_A, 1)


def test_jsonrpc_provider_error_does_not_leak_endpoint_secret(monkeypatch):
    secret = "super-secret-api-key"

    def fake_urlopen(request, timeout):
        payload = {"jsonrpc": "2.0", "id": 1, "error": {"message": secret}}
        return io.BytesIO(json.dumps(payload).encode())

    patch_rpc_transport(monkeypatch, fake_urlopen)
    config = JSONRPCConfig("primary", f"https://rpc.example/{secret}")
    provider = JSONRPCProvider(config)
    assert secret not in repr(config)
    with pytest.raises(RPCProviderError) as error:
        provider.get_chain_id()
    assert secret not in str(error.value)


def test_verifier_overall_deadline_is_enforced():
    class SlowProvider(FakeProvider):
        def get_chain_id(self, timeout=None):
            import time
            time.sleep(0.06)
            return super().get_chain_id(timeout)

        def get_finalized_block(self, timeout=None):
            import time
            time.sleep(0.06)
            return super().get_finalized_block(timeout)

    a = SlowProvider("primary")
    b = FakeProvider("secondary")
    verifier = ChainStateVerifier(
        a, b, VerifierConfig(max_provider_lag_blocks=32, overall_timeout_seconds=0.1)
    )
    with pytest.raises(RPCProviderError) as error:
        verifier.verify_chain_state()
    assert error.value.code is RPCErrorCode.VERIFICATION_DEADLINE_EXCEEDED


def test_normalized_models_reject_bool_and_invalid_values():
    from agentguard.chains.rpc import RPCTransaction

    with pytest.raises(ValueError):
        RPCBlock(True, HASH_A, 1)
    with pytest.raises(ValueError):
        RPCReceipt(TX_HASH, 1, HASH_A, True, 21000, 1)
    with pytest.raises(ValueError):
        RPCTransaction(TX_HASH, None, HASH_A, "0x" + "1" * 40, None, 0, 0, 2)


def test_receipt_verification_detects_reorg_of_previously_accepted_checkpoint():
    receipt = _receipt()
    a = FakeProvider("primary", receipt=receipt)
    b = FakeProvider("secondary", receipt=receipt)
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    accepted = verifier.verify_chain_state()
    # Both providers now agree on a different hash at the already accepted height.
    a.checkpoint_hash = HASH_B
    b.checkpoint_hash = HASH_B
    with pytest.raises(RPCProviderError) as error:
        verifier.verify_receipt(TX_HASH, accepted)
    assert error.value.code is RPCErrorCode.BLOCK_HASH_MISMATCH


def test_receipt_verification_rejects_finalized_height_rollback():
    receipt = _receipt()
    a = FakeProvider("primary", receipt=receipt)
    b = FakeProvider("secondary", receipt=receipt)
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    accepted = verifier.verify_chain_state()
    a.height = 99
    b.height = 99
    with pytest.raises(RPCProviderError) as error:
        verifier.verify_receipt(TX_HASH, accepted)
    assert error.value.code is RPCErrorCode.BLOCK_HASH_MISMATCH



def test_jsonrpc_adapter_rejects_noncanonical_quantity_response(monkeypatch):
    def fake_urlopen(request, timeout):
        payload = {"jsonrpc": "2.0", "id": 1, "result": "0x01"}
        return io.BytesIO(json.dumps(payload).encode())

    patch_rpc_transport(monkeypatch, fake_urlopen)
    provider = JSONRPCProvider(JSONRPCConfig("primary", "https://rpc.example"))
    with pytest.raises(RPCProviderError) as error:
        provider.get_chain_id()
    assert error.value.code is RPCErrorCode.INVALID_RPC_RESPONSE


def test_jsonrpc_adapter_retries_one_transient_read_within_bound(monkeypatch):
    attempts = []

    def fake_urlopen(request, timeout):
        attempts.append(timeout)
        if len(attempts) == 1:
            raise urllib.error.URLError(TimeoutError())
        payload = {"jsonrpc": "2.0", "id": 1, "result": hex(SEPOLIA_CHAIN_ID)}
        return io.BytesIO(json.dumps(payload).encode())

    patch_rpc_transport(monkeypatch, fake_urlopen)
    provider = JSONRPCProvider(JSONRPCConfig("primary", "https://rpc.example", retries=1))
    assert provider.get_chain_id() == SEPOLIA_CHAIN_ID
    assert len(attempts) == 2


def test_jsonrpc_adapter_stops_after_bounded_retry_exhaustion(monkeypatch):
    attempts = []

    def fake_urlopen(request, timeout):
        attempts.append(timeout)
        raise urllib.error.URLError(TimeoutError())

    patch_rpc_transport(monkeypatch, fake_urlopen)
    provider = JSONRPCProvider(JSONRPCConfig("primary", "https://rpc.example", retries=1))
    with pytest.raises(RPCProviderError) as error:
        provider.get_chain_id()
    assert error.value.code is RPCErrorCode.RPC_TIMEOUT
    assert len(attempts) == 2



def test_jsonrpc_adapter_does_not_follow_redirects(monkeypatch):
    attempts = []

    def fake_open(request, timeout):
        attempts.append(request.full_url)
        raise urllib.error.HTTPError(
            request.full_url, 302, "Found", {}, io.BytesIO(b"")
        )

    patch_rpc_transport(monkeypatch, fake_open)
    provider = JSONRPCProvider(JSONRPCConfig("primary", "https://rpc.example"))
    with pytest.raises(RPCProviderError) as error:
        provider.get_chain_id()
    assert error.value.code is RPCErrorCode.RPC_UNAVAILABLE
    assert attempts == ["https://rpc.example"]


def _transaction(**changes):
    from agentguard.chains.rpc import RPCTransaction

    values = dict(
        transaction_hash=TX_HASH,
        block_number=90,
        block_hash=HASH_A,
        sender="0x" + "1" * 40,
        recipient="0x" + "2" * 40,
        nonce=7,
        value=123,
        transaction_type=2,
        gas_limit=21000,
        max_fee_per_gas=3_000_000_000,
        max_priority_fee_per_gas=1_000_000_000,
        data="0x",
        access_list=(),
    )
    values.update(changes)
    return RPCTransaction(**values)


def test_transaction_verification_requires_matching_full_dual_provider_evidence():
    transaction = _transaction()
    a = FakeProvider("primary", transaction=transaction)
    b = FakeProvider("secondary", transaction=transaction)
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    state = verifier.verify_chain_state()
    assert verifier.verify_transaction(TX_HASH, state) == transaction
    assert "transaction" in a.calls and "transaction" in b.calls


@pytest.mark.parametrize("field,value", [
    ("sender", "0x" + "3" * 40),
    ("recipient", "0x" + "4" * 40),
    ("nonce", 8),
    ("value", 124),
    ("transaction_type", 0),
    ("gas_limit", 22000),
    ("max_fee_per_gas", 4_000_000_000),
    ("max_priority_fee_per_gas", 1_100_000_000),
    ("data", "0x1234"),
])
def test_transaction_verification_rejects_provider_field_disagreement(field, value):
    a = FakeProvider("primary", transaction=_transaction())
    b = FakeProvider("secondary", transaction=_transaction(**{field: value}))
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    state = verifier.verify_chain_state()
    with pytest.raises(RPCProviderError) as error:
        verifier.verify_transaction(TX_HASH, state)
    assert error.value.code is RPCErrorCode.RECEIPT_MISMATCH


def test_transaction_verification_rejects_unmined_transaction():
    transaction = _transaction(block_number=None, block_hash=None)
    a = FakeProvider("primary", transaction=transaction)
    b = FakeProvider("secondary", transaction=transaction)
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    state = verifier.verify_chain_state()
    with pytest.raises(RPCProviderError) as error:
        verifier.verify_transaction(TX_HASH, state)
    assert error.value.code is RPCErrorCode.RECEIPT_MISMATCH


def test_jsonrpc_transaction_parser_requires_complete_supported_type2_fields(monkeypatch):
    response = {
        "jsonrpc": "2.0", "id": 1, "result": {
            "hash": TX_HASH, "blockNumber": "0x5a", "blockHash": HASH_A,
            "from": "0x" + "1" * 40, "to": "0x" + "2" * 40,
            "nonce": "0x7", "value": "0x7b", "type": "0x2",
            "gas": "0x5208", "maxFeePerGas": "0xb2d05e00",
            "maxPriorityFeePerGas": "0x3b9aca00", "input": "0x",
            "accessList": [],
        }
    }

    def fake_urlopen(request, timeout):
        return io.BytesIO(json.dumps(response).encode())

    patch_rpc_transport(monkeypatch, fake_urlopen)
    provider = JSONRPCProvider(JSONRPCConfig("primary", "https://rpc.example"))
    parsed = provider.get_transaction(TX_HASH)
    assert parsed is not None
    assert parsed.gas_limit == 21000
    assert parsed.max_fee_per_gas == 3_000_000_000
    assert parsed.max_priority_fee_per_gas == 1_000_000_000
    assert parsed.data == "0x"
    assert parsed.access_list == ()


@pytest.mark.parametrize("field,value", [
    ("gas", "0x01"),
    ("maxFeePerGas", "0x00"),
    ("maxPriorityFeePerGas", "0x-1"),
    ("input", "0x1234"),
    ("accessList", [{"address": "0x" + "1" * 40, "storageKeys": []}]),
])
def test_jsonrpc_transaction_parser_rejects_unsupported_or_malformed_fields(monkeypatch, field, value):
    result = {
        "hash": TX_HASH, "blockNumber": "0x5a", "blockHash": HASH_A,
        "from": "0x" + "1" * 40, "to": "0x" + "2" * 40,
        "nonce": "0x7", "value": "0x7b", "type": "0x2",
        "gas": "0x5208", "maxFeePerGas": "0xb2d05e00",
        "maxPriorityFeePerGas": "0x3b9aca00", "input": "0x",
        "accessList": [],
    }
    result[field] = value
    response = {"jsonrpc": "2.0", "id": 1, "result": result}

    def fake_urlopen(request, timeout):
        return io.BytesIO(json.dumps(response).encode())

    patch_rpc_transport(monkeypatch, fake_urlopen)
    provider = JSONRPCProvider(JSONRPCConfig("primary", "https://rpc.example"))
    with pytest.raises(RPCProviderError) as error:
        provider.get_transaction(TX_HASH)
    assert error.value.code is RPCErrorCode.INVALID_RPC_RESPONSE


def _authorized_intent(**changes):
    values = dict(
        from_address="0x" + "1" * 40,
        to="0x" + "2" * 40,
        nonce=7,
        max_priority_fee_per_gas=1_000_000_000,
        max_fee_per_gas=3_000_000_000,
        gas_limit=21000,
        value=123,
    )
    values.update(changes)
    return EVMTransaction(**values)


def test_authorized_transaction_verification_binds_all_supported_intent_fields():
    transaction = _transaction()
    a = FakeProvider("primary", transaction=transaction)
    b = FakeProvider("secondary", transaction=transaction)
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    state = verifier.verify_chain_state()

    assert verifier.verify_authorized_transaction(
        TX_HASH, state, _authorized_intent()
    ) == transaction


@pytest.mark.parametrize("field,value", [
    ("from_address", "0x" + "3" * 40),
    ("to", "0x" + "4" * 40),
    ("nonce", 8),
    ("value", 124),
    ("gas_limit", 22000),
    ("max_fee_per_gas", 4_000_000_000),
    ("max_priority_fee_per_gas", 1_100_000_000),
])
def test_authorized_transaction_verification_rejects_intent_mismatch(field, value):
    transaction = _transaction()
    a = FakeProvider("primary", transaction=transaction)
    b = FakeProvider("secondary", transaction=transaction)
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    state = verifier.verify_chain_state()

    with pytest.raises(RPCProviderError) as error:
        verifier.verify_authorized_transaction(
            TX_HASH, state, _authorized_intent(**{field: value})
        )
    assert error.value.code is RPCErrorCode.TRANSACTION_AUTHORIZATION_MISMATCH


def test_settlement_evidence_binds_transaction_receipt_block_and_utc_day():
    from agentguard.chains.rpc import VerifiedSettlementEvidence

    inclusion_timestamp = int(datetime.now(timezone.utc).timestamp()) - 30
    transaction = _transaction()
    receipt = _receipt()
    a = FakeProvider(
        "primary", transaction=transaction, receipt=receipt,
        timestamp=inclusion_timestamp,
    )
    b = FakeProvider(
        "secondary", transaction=transaction, receipt=receipt,
        timestamp=inclusion_timestamp,
    )
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)

    evidence = verifier.verify_settlement_evidence(TX_HASH, _authorized_intent())

    assert isinstance(evidence, VerifiedSettlementEvidence)
    assert evidence.transaction == transaction
    assert evidence.receipt == receipt
    assert evidence.inclusion_block.number == receipt.block_number
    assert evidence.inclusion_block.block_hash == receipt.block_hash
    assert evidence.inclusion_utc_day == datetime.fromtimestamp(
        inclusion_timestamp, timezone.utc
    ).date().isoformat()
    assert "transaction" in a.calls and "receipt" in a.calls and "block" in a.calls
    assert "transaction" in b.calls and "receipt" in b.calls and "block" in b.calls


def test_settlement_evidence_accepts_reverted_receipt_for_fee_accounting():
    transaction = _transaction()
    receipt = _receipt(status=0, gas_used=21000, effective_gas_price=2_000_000_000)
    a = FakeProvider("primary", transaction=transaction, receipt=receipt)
    b = FakeProvider("secondary", transaction=transaction, receipt=receipt)

    evidence = ChainStateVerifier(a, b, TEST_CONFIG).verify_settlement_evidence(
        TX_HASH, _authorized_intent()
    )

    assert evidence.receipt.status == 0
    assert evidence.receipt.gas_used * evidence.receipt.effective_gas_price == 42_000_000_000_000


def test_settlement_evidence_rejects_transaction_receipt_inclusion_mismatch():
    transaction = _transaction()
    receipt = _receipt(block_number=89, block_hash=HASH_B)
    a = FakeProvider("primary", transaction=transaction, receipt=receipt)
    b = FakeProvider("secondary", transaction=transaction, receipt=receipt)

    with pytest.raises(RPCProviderError) as error:
        ChainStateVerifier(a, b, TEST_CONFIG).verify_settlement_evidence(
            TX_HASH, _authorized_intent()
        )
    assert error.value.code is RPCErrorCode.RECEIPT_MISMATCH


def test_settlement_evidence_rejects_inclusion_block_timestamp_disagreement():
    transaction = _transaction()
    receipt = _receipt()
    base_timestamp = int(datetime.now(timezone.utc).timestamp()) - 30
    a = FakeProvider("primary", transaction=transaction, receipt=receipt, timestamp=base_timestamp)
    b = FakeProvider("secondary", transaction=transaction, receipt=receipt, timestamp=base_timestamp + 1)

    with pytest.raises(RPCProviderError) as error:
        ChainStateVerifier(a, b, TEST_CONFIG).verify_settlement_evidence(
            TX_HASH, _authorized_intent()
        )
    assert error.value.code is RPCErrorCode.BLOCK_HASH_MISMATCH


def test_authorized_transaction_verification_rejects_unvalidated_intent_object():
    a = FakeProvider("primary", transaction=_transaction())
    b = FakeProvider("secondary", transaction=_transaction())
    verifier = ChainStateVerifier(a, b, TEST_CONFIG)
    state = verifier.verify_chain_state()

    with pytest.raises(ValueError):
        verifier.verify_authorized_transaction(TX_HASH, state, object())



def test_jsonrpc_adapter_returns_full_block_transaction_identities(monkeypatch):
    full_block = {
        "number": "0x5",
        "hash": HASH_A,
        "timestamp": "0x1",
        "transactions": [{
            "hash": TX_HASH,
            "from": "0x" + "1" * 40,
            "nonce": "0x7",
            "chainId": hex(SEPOLIA_CHAIN_ID),
        }],
    }

    def fake_urlopen(request, timeout):
        payload = {"jsonrpc": "2.0", "id": 1, "result": full_block}
        return io.BytesIO(json.dumps(payload).encode())

    patch_rpc_transport(monkeypatch, fake_urlopen)
    provider = JSONRPCProvider(JSONRPCConfig("primary", "https://rpc.example"))
    observed = provider.get_block_transactions(5)

    assert observed == RPCBlockTransactions(
        RPCBlock(5, HASH_A, 1),
        (RPCBlockTransaction(TX_HASH, "0x" + "1" * 40, 7, SEPOLIA_CHAIN_ID),),
    )


def test_jsonrpc_adapter_rejects_malformed_full_block_transaction(monkeypatch):
    full_block = {
        "number": "0x5",
        "hash": HASH_A,
        "timestamp": "0x1",
        "transactions": [{
            "hash": TX_HASH,
            "nonce": "0x7",
            "chainId": hex(SEPOLIA_CHAIN_ID),
        }],
    }

    def fake_urlopen(request, timeout):
        payload = {"jsonrpc": "2.0", "id": 1, "result": full_block}
        return io.BytesIO(json.dumps(payload).encode())

    patch_rpc_transport(monkeypatch, fake_urlopen)
    provider = JSONRPCProvider(JSONRPCConfig("primary", "https://rpc.example"))
    with pytest.raises(RPCProviderError) as error:
        provider.get_block_transactions(5)

    assert error.value.code is RPCErrorCode.INVALID_RPC_RESPONSE


@pytest.mark.parametrize("kwargs", [
    {"nonce_search_start_block": True},
    {"nonce_search_start_block": -1},
    {"max_nonce_search_blocks": True},
    {"max_nonce_search_blocks": 0},
    {"max_nonce_search_blocks": 10001},
])
def test_verifier_config_rejects_invalid_nonce_search_bounds(kwargs):
    with pytest.raises(ValueError):
        VerifierConfig(max_provider_lag_blocks=0, **kwargs)
