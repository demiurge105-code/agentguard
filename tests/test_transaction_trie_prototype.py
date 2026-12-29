"""Test-only Ethereum transaction-trie prototype.

These tests validate the trie construction from exact signed transaction
envelopes contained in canonical block RLP fixtures. They do not validate
RPC-JSON transaction reconstruction or provider independence.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import rlp
from trie import HexaryTrie

_EMPTY_TRIE_ROOT = bytes.fromhex(
    "56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"
)
_FIXTURE_PATH = Path(__file__).parent / "fixtures" / "transaction_root_vectors.json"


def _load_vectors() -> list[dict[str, Any]]:
    payload = json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))
    assert payload["source_repository"] == "ethereum/tests"
    assert payload["source_commit"]
    return payload["vectors"]


def _decode_block(block_rlp: str) -> tuple[bytes, tuple[bytes, ...]]:
    if not isinstance(block_rlp, str) or not block_rlp.startswith("0x"):
        raise ValueError("block RLP must be 0x-prefixed hex")
    encoded = bytes.fromhex(block_rlp[2:])
    block = rlp.decode(encoded, strict=True)
    if not isinstance(block, list) or len(block) not in (3, 4):
        raise ValueError("block RLP must contain header, transactions, ommers, and optional withdrawals")

    header, transactions = block[0], block[1]
    if not isinstance(header, list) or len(header) < 5:
        raise ValueError("block header is missing transactionsRoot")
    if not isinstance(transactions, list):
        raise ValueError("block transactions must be an RLP list")

    envelopes: list[bytes] = []
    for item in transactions:
        if isinstance(item, list):
            # Legacy transactions are RLP lists inside the block body.
            envelope = rlp.encode(item)
        elif isinstance(item, bytes):
            # EIP-2718 typed transactions are byte-string envelopes.
            if not item or not 0x01 <= item[0] <= 0x7F:
                raise ValueError("typed transaction envelope has an invalid type byte")
            envelope = item
        else:
            raise ValueError("block contains an unsupported transaction RLP item")
        envelopes.append(envelope)

    root = header[4]
    if not isinstance(root, bytes) or len(root) != 32:
        raise ValueError("block header transactionsRoot must be 32 bytes")
    return root, tuple(envelopes)


def _transaction_type(envelope: bytes) -> str:
    # A legacy envelope begins with an RLP list prefix (>= 0xc0).
    if envelope[0] >= 0xC0:
        return "legacy"
    return f"0x{envelope[0]:02x}"


def _calculate_transactions_root(envelopes: tuple[bytes, ...]) -> bytes:
    transaction_trie = HexaryTrie({})
    for index, envelope in enumerate(envelopes):
        transaction_trie[rlp.encode(index)] = envelope
    return transaction_trie.root_hash


def test_empty_transaction_trie_root_matches_ethereum_constant() -> None:
    assert HexaryTrie({}).root_hash == _EMPTY_TRIE_ROOT


def test_official_block_fixtures_reproduce_transactions_root() -> None:
    for vector in _load_vectors():
        header_root, envelopes = _decode_block(vector["block_rlp"])
        expected_root = bytes.fromhex(vector["transactions_root"][2:])
        assert header_root == expected_root, vector["id"]
        assert [_transaction_type(tx) for tx in envelopes] == vector["transaction_types"], vector["id"]
        assert _calculate_transactions_root(envelopes) == expected_root, vector["id"]


def test_transaction_order_is_committed_by_the_trie() -> None:
    vector = next(
        item for item in _load_vectors()
        if item["id"] == "mixed_transaction_types_cancun_block_1"
    )
    _, envelopes = _decode_block(vector["block_rlp"])
    assert len(envelopes) > 1
    assert _calculate_transactions_root(tuple(reversed(envelopes))) != bytes.fromhex(
        vector["transactions_root"][2:]
    )


def test_mutating_a_transaction_changes_the_root() -> None:
    vector = next(
        item for item in _load_vectors()
        if item["id"] == "simple_tx_cancun_block_1"
    )
    _, envelopes = _decode_block(vector["block_rlp"])
    mutated = bytearray(envelopes[0])
    mutated[-1] ^= 0x01
    assert _calculate_transactions_root((bytes(mutated),)) != bytes.fromhex(
        vector["transactions_root"][2:]
    )



def test_eth_account_typed_transaction_dict_round_trip() -> None:
    """Check a maintained schema-aware encoder against pinned signed envelopes.

    This is a serialization compatibility test only. It does not validate
    transaction signatures, RPC provider trust, or JSON-RPC field mapping.
    """
    from eth_account.typed_transactions import TypedTransaction
    from hexbytes import HexBytes

    typed_vectors = []
    for vector in _load_vectors():
        _, envelopes = _decode_block(vector["block_rlp"])
        for transaction_type, envelope in zip(vector["transaction_types"], envelopes, strict=True):
            if transaction_type in ("0x01", "0x02"):
                typed_vectors.append((transaction_type, envelope))

    assert {transaction_type for transaction_type, _ in typed_vectors} == {"0x01", "0x02"}

    for transaction_type, envelope in typed_vectors:
        parsed = TypedTransaction.from_bytes(HexBytes(envelope))
        assert parsed.encode() == envelope, transaction_type

        normalized_fields = parsed.as_dict()
        rebuilt = TypedTransaction.from_dict(normalized_fields)
        assert rebuilt.encode() == envelope, transaction_type



def test_eth_account_type3_and_type4_round_trip_official_vectors() -> None:
    """Round-trip official EIP-4844 and EIP-7702 signed transaction vectors."""
    from eth_account.typed_transactions import TypedTransaction
    from eth_hash.auto import keccak
    from hexbytes import HexBytes

    vector_path = Path(__file__).parent / "fixtures" / "typed_transaction_vectors.json"
    payload = json.loads(vector_path.read_text(encoding="utf-8"))
    assert payload["source_repository"] == "ethereumjs/execution-spec-tests-fixtures"
    assert payload["source_release"] == "ethereum/execution-spec-tests tests-v5.4.0 (fixture archive snapshot)"

    vectors = payload["vectors"]
    assert {item["type"] for item in vectors} == {"0x03", "0x04"}

    for vector in vectors:
        envelope = bytes.fromhex(vector["txbytes"][2:])
        assert envelope[0] == int(vector["type"], 16), vector["id"]
        actual_hash = keccak(envelope).hex()
        parsed = TypedTransaction.from_bytes(HexBytes(envelope))
        if actual_hash != vector["transaction_hash"][2:]:
            payload_items = rlp.decode(envelope[1:], strict=True)
            diagnostics = {
                "full_envelope_keccak": actual_hash,
                "payload_keccak_without_type": keccak(envelope[1:]).hex(),
                "canonical_payload_keccak": keccak(rlp.encode(payload_items)).hex(),
                "signing_hash_without_signature": keccak(
                    bytes([envelope[0]]) + rlp.encode(payload_items[:-3])
                ).hex(),
                "eth_account_hash": parsed.hash().hex(),
                "eth_account_encoded_keccak": keccak(parsed.encode()).hex(),
                "expected": vector["transaction_hash"],
            }
            raise AssertionError(f"{vector['id']} hash mismatch: {diagnostics}")
        assert parsed.encode() == envelope, vector["id"]

        rebuilt = TypedTransaction.from_dict(parsed.as_dict())
        assert rebuilt.encode() == envelope, vector["id"]
