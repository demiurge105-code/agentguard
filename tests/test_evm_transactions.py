import pytest
from eth_hash.auto import keccak

from agentguard.chains.transactions import (
    EVMTransaction,
    SEPOLIA_CHAIN_ID,
    UINT256_MAX,
)
from agentguard.chains.rlp import rlp_encode


SENDER = "0x" + "22" * 20
RECIPIENT = "0x" + "11" * 20
EIP55_ADDRESS = "0x52908400098527886E0F7030069857D2E4169EE7"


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
        "83aa36a7"
        + "80"
        + "01"
        + "02"
        + "825208"
        + "94" + "11" * 20
        + "01"
        + "80"
        + "c0"
    )
    assert transaction.signing_payload.hex() == "02e2" + expected_fields


def test_keccak_uses_ethereum_keccak_not_nist_sha3():
    assert keccak(b"").hex() == (
        "c5d2460186f7233c927e7db2dcc703c0"
        "e500b653ca82273b7bfad8045d85a470"
    )


def test_transaction_digest_is_keccak_of_signing_payload():
    transaction = make_transaction()
    assert transaction.tx_digest == "0x" + keccak(transaction.signing_payload).hex()


def test_transaction_digest_excludes_sender_but_sender_is_validated():
    first = make_transaction(from_address=SENDER)
    second = make_transaction(from_address="0x" + "33" * 20)
    assert first.tx_digest == second.tx_digest
    assert first.from_address != second.from_address


def test_transaction_accepts_valid_eip55_address_and_normalizes_it():
    transaction = make_transaction(to=EIP55_ADDRESS)
    assert transaction.to == EIP55_ADDRESS.lower()


def test_transaction_rejects_invalid_mixed_case_eip55_address():
    invalid = "0x52908400098527886E0F7030069857D2E4169Ee7"
    with pytest.raises(ValueError, match="EIP-55 checksum"):
        make_transaction(to=invalid)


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


def test_transaction_accepts_uint256_maximum_when_total_debit_fits():
    transaction = make_transaction(value=UINT256_MAX, max_priority_fee_per_gas=0, max_fee_per_gas=0)
    assert transaction.value == UINT256_MAX
    assert transaction.maximum_debit == UINT256_MAX


def test_transaction_rejects_maximum_debit_overflow():
    with pytest.raises(ValueError, match="maximum_debit"):
        make_transaction(value=UINT256_MAX, gas_limit=21_000, max_fee_per_gas=1)


def test_transaction_exposes_maximum_debit_in_wei():
    transaction = make_transaction(
        value=10, gas_limit=21_000, max_fee_per_gas=3
    )
    assert transaction.maximum_gas_cost == 63_000
    assert transaction.maximum_debit == 63_010


def test_transaction_rejects_non_sepolia_chain():
    with pytest.raises(ValueError, match="Sepolia"):
        make_transaction(chain_id=1)


def test_transaction_rejects_invalid_fee_relationship():
    with pytest.raises(ValueError, match="must not exceed"):
        make_transaction(max_priority_fee_per_gas=3, max_fee_per_gas=2)


@pytest.mark.parametrize("gas_limit", [0, 1, 20_999])
def test_transaction_rejects_gas_limit_below_intrinsic_minimum(gas_limit):
    with pytest.raises(ValueError, match="at least 21000"):
        make_transaction(gas_limit=gas_limit)


@pytest.mark.parametrize("gas_limit", [21_000, 21_001])
def test_transaction_accepts_gas_limit_at_or_above_intrinsic_minimum(gas_limit):
    assert make_transaction(gas_limit=gas_limit).gas_limit == gas_limit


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
