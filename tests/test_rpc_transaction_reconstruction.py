"""Test reconstruction of signed envelopes from official JSON-RPC transaction objects.

The source fixtures are pinned execution-apis request/response exchanges. These
checks exercise field normalization and cryptographic consistency; they do not
claim that the exchange fixture came from two independent providers.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import rlp
from eth_account import Account
from eth_account.typed_transactions import TypedTransaction
from eth_hash.auto import keccak
from hexbytes import HexBytes

_FIXTURE = Path(__file__).parent / "fixtures" / "rpc_transaction_objects.json"


def _quantity(value: str) -> int:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("RPC quantity must be 0x-prefixed")
    digits = value[2:]
    if not digits or (len(digits) > 1 and digits[0] == "0"):
        raise ValueError("RPC quantity is not canonical")
    return int(digits, 16)


def _data(value: str) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("RPC data must be 0x-prefixed")
    return bytes.fromhex(value[2:])


def _access_list(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "address": _data(item["address"]),
            "storageKeys": [int(key, 16) for key in item["storageKeys"]],
        }
        for item in items
    ]


def _typed_envelope(tx: dict[str, Any]) -> bytes:
    tx_type = _quantity(tx["type"])
    parity = _quantity(tx["yParity"])
    if "v" in tx and _quantity(tx["v"]) != parity:
        raise ValueError("v and yParity disagree")

    normalized: dict[str, Any] = {
        "type": tx_type,
        "chainId": _quantity(tx["chainId"]),
        "nonce": _quantity(tx["nonce"]),
        "gas": _quantity(tx["gas"]),
        "to": b"" if tx["to"] is None else _data(tx["to"]),
        "value": _quantity(tx["value"]),
        "data": _data(tx["input"]),
        "accessList": _access_list(tx["accessList"]),
        "v": parity,
        "r": _quantity(tx["r"]),
        "s": _quantity(tx["s"]),
    }
    if tx_type == 1:
        normalized["gasPrice"] = _quantity(tx["gasPrice"])
    else:
        normalized["maxPriorityFeePerGas"] = _quantity(tx["maxPriorityFeePerGas"])
        normalized["maxFeePerGas"] = _quantity(tx["maxFeePerGas"])
    if tx_type == 3:
        normalized["maxFeePerBlobGas"] = _quantity(tx["maxFeePerBlobGas"])
        normalized["blobVersionedHashes"] = [_data(item) for item in tx["blobVersionedHashes"]]
    elif tx_type == 4:
        normalized["authorizationList"] = [
            {
                "chainId": _quantity(item["chainId"]),
                "address": _data(item["address"]),
                "nonce": _quantity(item["nonce"]),
                "yParity": _quantity(item["yParity"]),
                "r": _quantity(item["r"]),
                "s": _quantity(item["s"]),
            }
            for item in tx["authorizationList"]
        ]
    return TypedTransaction.from_dict(normalized).encode()


def _legacy_envelope(tx: dict[str, Any]) -> bytes:
    # Legacy v is not yParity. This vector is an unprotected legacy signature.
    to = b"" if tx["to"] is None else _data(tx["to"])
    return rlp.encode([
        _quantity(tx["nonce"]),
        _quantity(tx["gasPrice"]),
        _quantity(tx["gas"]),
        to,
        _quantity(tx["value"]),
        _data(tx["input"]),
        _quantity(tx["v"]),
        _quantity(tx["r"]),
        _quantity(tx["s"]),
    ])


def _load_vectors() -> list[dict[str, Any]]:
    payload = json.loads(_FIXTURE.read_text(encoding="utf-8"))
    assert payload["source_repository"] == "ethereum/execution-apis"
    assert payload["source_commit"] == "074c220c6a19b89f5c75642c23a44e036c35a60c"
    assert {item["type"] for item in payload["vectors"]} == {
        "0x0", "0x1", "0x2", "0x3", "0x4"
    }
    return payload["vectors"]


def test_official_rpc_transaction_objects_reconstruct_signed_envelopes() -> None:
    for vector in _load_vectors():
        tx = vector["transaction"]
        assert tx["type"] == vector["type"], vector["id"]
        envelope = _legacy_envelope(tx) if vector["type"] == "0x0" else _typed_envelope(tx)

        assert "0x" + keccak(envelope).hex() == tx["hash"], vector["id"]
        assert Account.recover_transaction(HexBytes(envelope)).lower() == tx["from"].lower(), vector["id"]


def test_rpc_metadata_does_not_change_signed_envelope() -> None:
    for vector in _load_vectors():
        tx = vector["transaction"]
        envelope = _legacy_envelope(tx) if vector["type"] == "0x0" else _typed_envelope(tx)
        mutated = dict(tx)
        mutated["blockHash"] = "0x" + "11" * 32
        mutated["blockNumber"] = "0x999"
        mutated["transactionIndex"] = "0x7"
        mutated["from"] = "0x" + "22" * 20
        if vector["type"] in ("0x2", "0x3", "0x4"):
            # gasPrice is execution metadata for dynamic-fee transaction types.
            mutated["gasPrice"] = "0x123456"
        rebuilt = _legacy_envelope(mutated) if vector["type"] == "0x0" else _typed_envelope(mutated)
        assert rebuilt == envelope, vector["id"]


def test_typed_rpc_parity_alias_conflict_is_rejected() -> None:
    tx = next(v["transaction"] for v in _load_vectors() if v["type"] == "0x2")
    conflicting = dict(tx)
    conflicting["v"] = "0x1"
    try:
        _typed_envelope(conflicting)
    except ValueError as exc:
        assert "disagree" in str(exc)
    else:
        raise AssertionError("conflicting v/yParity aliases must be rejected")


def test_rpc_quantity_rejects_noncanonical_and_malformed_values() -> None:
    for value in ("0x", "0x00", "0x01", "1", "0X1", None):
        try:
            _quantity(value)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            pass
        else:
            raise AssertionError(f"accepted invalid RPC quantity: {value!r}")
