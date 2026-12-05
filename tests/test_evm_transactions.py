import pytest

from agentguard.chains.transactions import (
    EVMTransaction,
    SEPOLIA_CHAIN_ID,
    UINT256_MAX,
)
from agentguard.chains.rlp import rlp_encode


SENDER = "0x" + "22" * 20
RECIPIENT = "0x" + "11" * 20


def make_transaction(**overrides):
    values = {
        "from_address": SENDER,
        "to": RECIPIENT,
        "nonce": 0,
        "max_priority_fee_per_gas": 1,
        "max_fee_per_gas": 2,
        "gas_limit": 21_000,
        "value": 1,
    }
    values.update(overrides)
    return EVMTransaction(**values)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (b"", "80"),
        (b"\x00", "00"),
        (b"\x7f", "7f"),
        (b"\x80", "8180"),
        (b"dog", "83646f67"),
        ([], "c0"),
        ([b"cat", b"dog"], "c88363617483646f67"),
    ],
)
def test_rlp_encodes_standard_byte_string_and_list_vectors(value, expected):
    assert rlp_encode(value).hex() == expected


def test_rlp_long_string_uses_length_of_length_prefix():
    value = b"a" * 56
    assert rlp_encode(value) == b"\xb8\x38" + value


def test_transaction_builds_expected_eip1559_signing_payload():
    transaction = make_transaction()
    expected_fields = (
        "83aa36a7"  # chain_id = 11155111
        "80"        # nonce = 0
        "01"        # max_priority_fee_per_gas = 1
        "02"        # max_fee_per_gas = 2
        "825208"    # gas_limit = 21000
        "94" + "11" * 20
        "01"        # value = 1
        "80"        # empty data
        "c0"        # empty access list
    )
    assert transaction.signing_payload.hex() == "02e2" + expected_fields


def test_transaction_digest_is_32_byte_keccak_hex():
    digest = make_transaction().tx_digest
    assert digest.startswith("0x")
    assert len(digest) == 66
    assert all(character in "0123456789abcdef" for character in digest[2:])


def test_transaction_digest_excludes_sender_but_sender_is_validated():
    first = make_transaction(from_address=SENDER)
    second = make_transaction(from_address="0x" + "33" * 20)
    assert first.tx_digest == second.tx_digest
    assert first.from_address != second.from_address


def test_transaction_is_immutable():
    transaction = make_transaction()
    with pytest.raises(AttributeError):
        transaction.value = 2


@pytest.mark.parametrize("field", [
    "nonce",
    "max_priority_fee_per_gas",
    "max_fee_per_gas",
    "gas_limit",
    "value",
])
@pytest.mark.parametrize("invalid", [True, 1.5, -1, UINT256_MAX + 1])
def test_transaction_rejects_invalid_uint256_values(field, invalid):
    with pytest.raises(ValueError):
        make_transaction(**{field: invalid})


def test_transaction_accepts_uint256_maximum():
    transaction = make_transaction(value=UINT256_MAX)
    assert transaction.value == UINT256_MAX


def test_transaction_rejects_non_sepolia_chain():
    with pytest.raises(ValueError, match="Sepolia"):
        make_transaction(chain_id=1)


def test_transaction_rejects_invalid_fee_relationship():
    with pytest.raises(ValueError, match="must not exceed"):
        make_transaction(max_priority_fee_per_gas=3, max_fee_per_gas=2)


def test_transaction_rejects_zero_gas_limit():
    with pytest.raises(ValueError, match="greater than zero"):
        make_transaction(gas_limit=0)


@pytest.mark.parametrize("data", ["", "0X", "0x00", "0x1234", b""])
def test_transaction_rejects_nonempty_or_noncanonical_data(data):
    with pytest.raises(ValueError, match="empty transaction data"):
        make_transaction(data=data)


@pytest.mark.parametrize("access_list", [[], (("address", "storage"),), None])
def test_transaction_rejects_nonempty_or_mutable_access_list(access_list):
    with pytest.raises(ValueError, match="empty access_list"):
        make_transaction(access_list=access_list)


@pytest.mark.parametrize("address", ["", "Alice", "0x1234"])
def test_transaction_rejects_invalid_sender_and_recipient(address):
    with pytest.raises(ValueError):
        make_transaction(from_address=address)
    with pytest.raises(ValueError):
        make_transaction(to=address)


def test_transaction_exposes_caip2_chain_reference():
    assert make_transaction().chain_ref == f"eip155:{SEPOLIA_CHAIN_ID}"
