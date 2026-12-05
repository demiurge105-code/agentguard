"""Immutable EIP-1559 transaction model and signing-digest encoding.

The v1 encoder is deliberately restricted to Sepolia native ETH transfers.
It creates the unsigned EIP-1559 signing payload; it does not sign or submit
transactions. The sender is validated and retained for authorization checks,
but is not part of the EIP-1559 unsigned signing payload.
"""

from __future__ import annotations

from dataclasses import dataclass

from eth_hash.auto import keccak

from .evm import normalize_evm_address
from .rlp import rlp_encode

SEPOLIA_CHAIN_ID = 11155111
MIN_INTRINSIC_GAS = 21_000
UINT256_MAX = (1 << 256) - 1


def _uint256(value: int, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer.")
    if value < 0 or value > UINT256_MAX:
        raise ValueError(f"{field_name} must fit in an unsigned 256-bit integer.")
    return value


def _int_to_minimal_bytes(value: int) -> bytes:
    if value == 0:
        return b""
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def _normalize_transaction_address(address: str) -> str:
    """Validate address shape and EIP-55 when mixed-case input is supplied."""
    normalized = normalize_evm_address(address)
    body = address.strip()[2:]
    if body.lower() != body and body.upper() != body:
        lowercase = body.lower()
        checksum_hash = keccak(lowercase.encode("ascii")).hex()
        checksummed = "".join(
            character.upper() if int(checksum_hash[index], 16) >= 8 else character
            for index, character in enumerate(lowercase)
        )
        if body != checksummed:
            raise ValueError("Mixed-case EVM address has an invalid EIP-55 checksum.")
    return normalized


@dataclass(frozen=True, slots=True)
class EVMTransaction:
    """A validated Sepolia EIP-1559 native ETH transfer intent.

    Amounts and fee fields are integers in wei / gas units, never floats.
    """

    from_address: str
    to: str
    nonce: int
    max_priority_fee_per_gas: int
    max_fee_per_gas: int
    gas_limit: int
    value: int
    chain_id: int = SEPOLIA_CHAIN_ID
    data: str = "0x"
    access_list: tuple[object, ...] = ()

    def __post_init__(self) -> None:
        if isinstance(self.chain_id, bool) or not isinstance(self.chain_id, int):
            raise ValueError("chain_id must be an integer.")
        if self.chain_id != SEPOLIA_CHAIN_ID:
            raise ValueError("Only Ethereum Sepolia (chain_id 11155111) is supported.")

        object.__setattr__(
            self, "from_address", _normalize_transaction_address(self.from_address)
        )
        object.__setattr__(self, "to", _normalize_transaction_address(self.to))

        for field_name in (
            "nonce",
            "max_priority_fee_per_gas",
            "max_fee_per_gas",
            "gas_limit",
            "value",
        ):
            object.__setattr__(
                self, field_name, _uint256(getattr(self, field_name), field_name)
            )

        if self.gas_limit < MIN_INTRINSIC_GAS:
            raise ValueError(
                f"gas_limit must be at least {MIN_INTRINSIC_GAS} for a native ETH transfer."
            )
        if self.max_priority_fee_per_gas > self.max_fee_per_gas:
            raise ValueError(
                "max_priority_fee_per_gas must not exceed max_fee_per_gas."
            )
        if self.data != "0x":
            raise ValueError("Only empty transaction data ('0x') is supported.")
        if not isinstance(self.access_list, tuple) or self.access_list:
            raise ValueError("Only an empty access_list is supported.")
        if self.maximum_debit > UINT256_MAX:
            raise ValueError("maximum_debit must fit in an unsigned 256-bit integer.")

    @property
    def chain_ref(self) -> str:
        return f"eip155:{self.chain_id}"

    @property
    def maximum_gas_cost(self) -> int:
        """Maximum possible gas debit, in wei."""
        return self.gas_limit * self.max_fee_per_gas

    @property
    def maximum_debit(self) -> int:
        """Transfer value plus maximum possible gas cost, in wei."""
        return self.value + self.maximum_gas_cost

    @property
    def signing_payload(self) -> bytes:
        """Return 0x02 || RLP(unsigned EIP-1559 transaction fields)."""
        fields = [
            _int_to_minimal_bytes(self.chain_id),
            _int_to_minimal_bytes(self.nonce),
            _int_to_minimal_bytes(self.max_priority_fee_per_gas),
            _int_to_minimal_bytes(self.max_fee_per_gas),
            _int_to_minimal_bytes(self.gas_limit),
            bytes.fromhex(self.to[2:]),
            _int_to_minimal_bytes(self.value),
            b"",
            [],
        ]
        return b"\\x02" + rlp_encode(fields)

    @property
    def tx_digest(self) -> str:
        """Return the Keccak-256 signing digest as a 0x-prefixed hex string.

        This is the digest of the unsigned signing payload, not the transaction
        hash of a signed/broadcast transaction. The sender is not included in
        the EIP-1559 signing payload and must be checked separately by the
        trusted signer against the wallet that will sign the transaction.
        """
        return "0x" + keccak(self.signing_payload).hex()
