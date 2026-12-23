"""Read-only, dual-provider Sepolia JSON-RPC observations and verification.

This module deliberately has no dependency on AgentGuard storage or policy code.
Provider URLs are treated as secrets and are never included in public metadata or
exception messages.
"""
from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Protocol

from .transactions import EVMTransaction

SEPOLIA_CHAIN_ID = 11155111
_MAX_UINT256 = (1 << 256) - 1
_QUANTITY_RE = re.compile(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)\Z")
_HASH_RE = re.compile(r"0x[0-9a-fA-F]{64}\Z")


class RPCErrorCode(str, Enum):
    RPC_UNAVAILABLE = "RPC_UNAVAILABLE"
    RPC_TIMEOUT = "RPC_TIMEOUT"
    CHAIN_ID_MISMATCH = "CHAIN_ID_MISMATCH"
    RPC_STALE_DATA = "RPC_STALE_DATA"
    RPC_PROVIDER_LAG = "RPC_PROVIDER_LAG"
    FINALITY_UNAVAILABLE = "FINALITY_UNAVAILABLE"
    BLOCK_HASH_MISMATCH = "BLOCK_HASH_MISMATCH"
    RECEIPT_NOT_FOUND = "RECEIPT_NOT_FOUND"
    RECEIPT_MISMATCH = "RECEIPT_MISMATCH"
    TRANSACTION_AUTHORIZATION_MISMATCH = "TRANSACTION_AUTHORIZATION_MISMATCH"
    INVALID_RPC_RESPONSE = "INVALID_RPC_RESPONSE"
    VERIFICATION_DEADLINE_EXCEEDED = "VERIFICATION_DEADLINE_EXCEEDED"
    NONCE_SEARCH_RANGE_INVALID = "NONCE_SEARCH_RANGE_INVALID"
    NONCE_SEARCH_RANGE_INCOMPLETE = "NONCE_SEARCH_RANGE_INCOMPLETE"
    NONCE_SEARCH_NO_MATCH = "NONCE_SEARCH_NO_MATCH"
    NONCE_SEARCH_AMBIGUOUS = "NONCE_SEARCH_AMBIGUOUS"


class RPCProviderError(RuntimeError):
    """Sanitized typed failure; never stores raw payloads or endpoint URLs."""

    def __init__(
        self,
        code: RPCErrorCode,
        provider_id: str,
        *,
        retryable: bool = False,
        observations: tuple[tuple[str, int | None, str | None], ...] = (),
    ) -> None:
        self.code = code
        self.provider_id = provider_id
        self.retryable = retryable
        self.observations = observations
        super().__init__(f"{code.value} from provider {provider_id}")


def parse_quantity(value: Any, field_name: str, *, max_value: int = _MAX_UINT256) -> int:
    """Parse a canonical JSON-RPC QUANTITY without float or permissive coercion."""
    if not isinstance(value, str) or not _QUANTITY_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a canonical JSON-RPC quantity.")
    result = int(value[2:], 16)
    if result > max_value:
        raise ValueError(f"{field_name} exceeds its allowed range.")
    return result


def _hash(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _HASH_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a 32-byte hexadecimal hash.")
    return value.lower()


@dataclass(frozen=True)
class ProviderIdentity:
    provider_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.provider_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", self.provider_id):
            raise ValueError("provider_id must be a short non-secret identifier.")


def _uint(value: Any, field_name: str, *, max_value: int = _MAX_UINT256) -> int:
    if type(value) is not int or value < 0 or value > max_value:
        raise ValueError(f"{field_name} must be a non-negative integer in range.")
    return value


@dataclass(frozen=True)
class RPCBlock:
    number: int
    block_hash: str
    timestamp: int

    def __post_init__(self) -> None:
        _uint(self.number, "block.number")
        _uint(self.timestamp, "block.timestamp", max_value=(1 << 64) - 1)
        object.__setattr__(self, "block_hash", _hash(self.block_hash, "block.hash"))


@dataclass(frozen=True)
class RPCTransaction:
    transaction_hash: str
    block_number: int | None
    block_hash: str | None
    sender: str
    recipient: str | None
    nonce: int
    value: int
    transaction_type: int | None
    gas_limit: int | None = None
    max_fee_per_gas: int | None = None
    max_priority_fee_per_gas: int | None = None
    data: str | None = None
    access_list: tuple[object, ...] = ()
    chain_id: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "transaction_hash", _hash(self.transaction_hash, "transaction.hash"))
        if self.block_number is not None:
            _uint(self.block_number, "transaction.block_number")
        if self.block_hash is not None:
            object.__setattr__(self, "block_hash", _hash(self.block_hash, "transaction.block_hash"))
        if (self.block_number is None) != (self.block_hash is None):
            raise ValueError("transaction inclusion fields must both be present or absent.")
        if not isinstance(self.sender, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", self.sender):
            raise ValueError("transaction.sender must be a 20-byte address.")
        object.__setattr__(self, "sender", self.sender.lower())
        if self.recipient is not None:
            if not isinstance(self.recipient, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", self.recipient):
                raise ValueError("transaction.recipient must be a 20-byte address or None.")
            object.__setattr__(self, "recipient", self.recipient.lower())
        _uint(self.nonce, "transaction.nonce")
        _uint(self.value, "transaction.value")
        if self.transaction_type is not None:
            _uint(self.transaction_type, "transaction.type", max_value=0x7f)
        if self.chain_id is not None:
            _uint(self.chain_id, "transaction.chain_id")
        for name in ("gas_limit", "max_fee_per_gas", "max_priority_fee_per_gas"):
            value = getattr(self, name)
            if value is not None:
                _uint(value, f"transaction.{name}")
        if self.data is not None and (
            not isinstance(self.data, str)
            or not re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", self.data)
        ):
            raise ValueError("transaction.data must be even-length hexadecimal data.")
        if not isinstance(self.access_list, tuple) or self.access_list:
            raise ValueError("Only an empty access list is supported.")


@dataclass(frozen=True)
class RPCReceipt:
    transaction_hash: str
    block_number: int
    block_hash: str
    status: int
    gas_used: int
    effective_gas_price: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "transaction_hash", _hash(self.transaction_hash, "receipt.transaction_hash"))
        _uint(self.block_number, "receipt.block_number")
        object.__setattr__(self, "block_hash", _hash(self.block_hash, "receipt.block_hash"))
        if type(self.status) is not int or self.status not in (0, 1):
            raise ValueError("receipt.status must be 0 or 1.")
        _uint(self.gas_used, "receipt.gas_used")
        _uint(self.effective_gas_price, "receipt.effective_gas_price")


@dataclass(frozen=True)
class VerifiedSettlementEvidence:
    """Dual-provider finalized evidence for one supported native ETH transfer."""

    chain_state: VerifiedChainState
    transaction: RPCTransaction
    receipt: RPCReceipt
    inclusion_block: RPCBlock

    def __post_init__(self) -> None:
        if not isinstance(self.chain_state, VerifiedChainState):
            raise ValueError("chain_state must be verified.")
        if not isinstance(self.transaction, RPCTransaction):
            raise ValueError("transaction must be a normalized RPCTransaction.")
        if not isinstance(self.receipt, RPCReceipt):
            raise ValueError("receipt must be a normalized RPCReceipt.")
        if not isinstance(self.inclusion_block, RPCBlock):
            raise ValueError("inclusion_block must be a normalized RPCBlock.")
        if (
            self.transaction.block_number != self.receipt.block_number
            or self.transaction.block_hash != self.receipt.block_hash
            or self.receipt.block_number != self.inclusion_block.number
            or self.receipt.block_hash != self.inclusion_block.block_hash
            or self.transaction.transaction_hash != self.receipt.transaction_hash
            or self.inclusion_block.number > self.chain_state.checkpoint_number
        ):
            raise ValueError("Settlement evidence does not describe one finalized inclusion.")
        # datetime supports timestamps only through year 9999. Reject absurd
        # provider values here instead of allowing platform-dependent overflow.
        if self.inclusion_block.timestamp > 253402300799:
            raise ValueError("inclusion block timestamp is outside the supported UTC range.")
        if self.inclusion_block.timestamp > int(datetime.now(timezone.utc).timestamp()) + 60:
            raise ValueError("inclusion block timestamp is unexpectedly in the future.")

    @property
    def inclusion_utc_day(self) -> str:
        return datetime.fromtimestamp(
            self.inclusion_block.timestamp, timezone.utc
        ).date().isoformat()


@dataclass(frozen=True)
class VerifiedChainState:
    chain_id: int
    checkpoint_number: int
    checkpoint_hash: str
    provider_ids: tuple[str, str]
    finalized_heights: tuple[int, int]
    observed_at: datetime
    verifier_version: str = "1"

    def __post_init__(self) -> None:
        if self.chain_id != SEPOLIA_CHAIN_ID:
            raise ValueError("verified chain state must target Sepolia.")
        _uint(self.checkpoint_number, "checkpoint_number")
        object.__setattr__(self, "checkpoint_hash", _hash(self.checkpoint_hash, "checkpoint_hash"))
        if (
            not isinstance(self.provider_ids, tuple)
            or len(self.provider_ids) != 2
            or not all(isinstance(item, str) and item for item in self.provider_ids)
            or self.provider_ids[0] == self.provider_ids[1]
        ):
            raise ValueError("verified chain state requires two distinct provider IDs.")
        if not isinstance(self.finalized_heights, tuple) or len(self.finalized_heights) != 2:
            raise ValueError("verified chain state requires two finalized heights.")
        for height in self.finalized_heights:
            _uint(height, "finalized_height")
        if self.checkpoint_number != min(self.finalized_heights):
            raise ValueError("checkpoint must equal the lower finalized height.")
        if not isinstance(self.observed_at, datetime) or self.observed_at.tzinfo is None or self.observed_at.utcoffset() is None:
            raise ValueError("observed_at must be timezone-aware.")


@dataclass(frozen=True)
class RPCBlockTransaction:
    """Minimal indexed identity from a full block transaction object."""

    transaction_hash: str
    sender: str
    nonce: int
    chain_id: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "transaction_hash", _hash(self.transaction_hash, "block.transaction.hash"))
        if not isinstance(self.sender, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", self.sender):
            raise ValueError("block transaction sender must be a 20-byte address.")
        object.__setattr__(self, "sender", self.sender.lower())
        _uint(self.nonce, "block.transaction.nonce")
        if self.chain_id is not None:
            _uint(self.chain_id, "block.transaction.chain_id")


@dataclass(frozen=True)
class RPCBlockTransactions:
    block: RPCBlock
    transactions: tuple[RPCBlockTransaction, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.block, RPCBlock) or not isinstance(self.transactions, tuple):
            raise ValueError("block transaction response must be normalized and immutable.")
        if not all(isinstance(item, RPCBlockTransaction) for item in self.transactions):
            raise ValueError("block transaction response contains an invalid transaction.")
        hashes = tuple(item.transaction_hash for item in self.transactions)
        if len(hashes) != len(set(hashes)):
            raise ValueError("block transaction hashes must be unique.")


class RPCProvider(Protocol):
    identity: ProviderIdentity

    def get_chain_id(self, timeout: float | None = None) -> int: ...
    def get_latest_block(self, timeout: float | None = None) -> RPCBlock: ...
    def get_finalized_block(self, timeout: float | None = None) -> RPCBlock: ...
    def get_block(self, number: int, timeout: float | None = None) -> RPCBlock: ...
    def get_block_transactions(self, number: int, timeout: float | None = None) -> RPCBlockTransactions: ...
    def get_transaction(self, tx_hash: str, timeout: float | None = None) -> RPCTransaction | None: ...
    def get_transaction_receipt(self, tx_hash: str, timeout: float | None = None) -> RPCReceipt | None: ...


@dataclass(frozen=True)
class JSONRPCConfig:
    provider_id: str
    endpoint_url: str = field(repr=False)
    request_timeout_seconds: float = 5.0
    retries: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.provider_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", self.provider_id):
            raise ValueError("provider_id must be a short non-secret identifier.")
        if (
            not isinstance(self.endpoint_url, str)
            or any(ord(character) <= 32 or ord(character) == 127 or character == "\\" for character in self.endpoint_url)
        ):
            raise ValueError("endpoint_url must be a valid HTTPS endpoint.")
        try:
            parsed_endpoint = urlsplit(self.endpoint_url)
            hostname = parsed_endpoint.hostname
            parsed_endpoint.port  # Force validation of an explicitly supplied port.
            has_userinfo = parsed_endpoint.username is not None or parsed_endpoint.password is not None
        except ValueError:
            raise ValueError("endpoint_url must be a valid HTTPS endpoint.") from None
        secure_https = parsed_endpoint.scheme == "https" and bool(hostname)
        local_http = (
            parsed_endpoint.scheme == "http"
            and hostname in {"localhost", "127.0.0.1", "::1"}
        )
        if not (secure_https or local_http) or parsed_endpoint.fragment or has_userinfo:
            raise ValueError("endpoint_url must use HTTPS (HTTP is allowed only for loopback hosts).")
        if isinstance(self.request_timeout_seconds, bool) or not isinstance(self.request_timeout_seconds, (int, float)):
            raise ValueError("request_timeout_seconds must be numeric.")
        if not 0.1 <= self.request_timeout_seconds <= 30:
            raise ValueError("request_timeout_seconds must be between 0.1 and 30 seconds.")
        if type(self.retries) is not int or self.retries not in (0, 1):
            raise ValueError("retries must be 0 or 1.")


class _RejectRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        # RPC endpoints must not silently redirect to a different host or transport.
        return None


class JSONRPCProvider:
    """Small stdlib JSON-RPC adapter; no provider SDK objects escape this class."""

    def __init__(self, config: JSONRPCConfig) -> None:
        self._config = config
        self.identity = ProviderIdentity(config.provider_id)
        self._opener = urllib.request.build_opener(_RejectRedirects())
        self._id_lock = threading.Lock()
        self._request_id = 0

    def _next_id(self) -> int:
        with self._id_lock:
            self._request_id += 1
            return self._request_id

    def _call(self, method: str, params: list[Any], timeout: float | None = None) -> Any:
        request_id = self._next_id()
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params},
            separators=(",", ":"),
        ).encode("utf-8")
        request_timeout = self._config.request_timeout_seconds if timeout is None else min(
            self._config.request_timeout_seconds, timeout
        )
        if request_timeout <= 0:
            raise RPCProviderError(
                RPCErrorCode.VERIFICATION_DEADLINE_EXCEEDED, self.identity.provider_id
            )
        call_deadline = time.monotonic() + request_timeout
        for attempt in range(self._config.retries + 1):
            attempt_timeout = call_deadline - time.monotonic()
            if attempt_timeout <= 0:
                raise RPCProviderError(RPCErrorCode.RPC_TIMEOUT, self.identity.provider_id, retryable=True)
            request = urllib.request.Request(
                self._config.endpoint_url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with self._opener.open(request, timeout=attempt_timeout) as response:
                    raw = response.read(2_000_001)
                if len(raw) > 2_000_000:
                    raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, self.identity.provider_id)
                decoded = json.loads(raw.decode("utf-8"))
                if (
                    not isinstance(decoded, dict)
                    or decoded.get("jsonrpc") != "2.0"
                    or type(decoded.get("id")) is not int
                    or decoded.get("id") != request_id
                ):
                    raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, self.identity.provider_id)
                if "error" in decoded:
                    # Never expose provider error messages; they may echo credentials or request data.
                    raise RPCProviderError(RPCErrorCode.RPC_UNAVAILABLE, self.identity.provider_id)
                if "result" not in decoded:
                    raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, self.identity.provider_id)
                return decoded["result"]
            except RPCProviderError:
                raise
            except urllib.error.HTTPError as error:
                if attempt < self._config.retries and (error.code == 429 or error.code >= 500):
                    continue
                raise RPCProviderError(RPCErrorCode.RPC_UNAVAILABLE, self.identity.provider_id) from None
            except (TimeoutError, urllib.error.URLError) as error:
                timed_out = isinstance(error, TimeoutError) or isinstance(getattr(error, "reason", None), TimeoutError)
                code = RPCErrorCode.RPC_TIMEOUT if timed_out else RPCErrorCode.RPC_UNAVAILABLE
                if attempt < self._config.retries:
                    continue
                raise RPCProviderError(code, self.identity.provider_id, retryable=True) from None
            except (UnicodeDecodeError, json.JSONDecodeError, OSError, ValueError):
                raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, self.identity.provider_id) from None
        raise RPCProviderError(RPCErrorCode.RPC_UNAVAILABLE, self.identity.provider_id)

    def get_chain_id(self, timeout: float | None = None) -> int:
        try:
            return parse_quantity(self._call("eth_chainId", [], timeout), "chain_id")
        except ValueError:
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, self.identity.provider_id) from None

    def _block(self, value: Any) -> RPCBlock:
        if not isinstance(value, dict):
            raise ValueError("block must be an object")
        number = parse_quantity(value.get("number"), "block.number")
        timestamp = parse_quantity(value.get("timestamp"), "block.timestamp", max_value=(1 << 64) - 1)
        return RPCBlock(number, _hash(value.get("hash"), "block.hash"), timestamp)

    def get_latest_block(self, timeout: float | None = None) -> RPCBlock:
        try:
            return self._block(self._call("eth_getBlockByNumber", ["latest", False], timeout))
        except ValueError:
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, self.identity.provider_id) from None

    def get_finalized_block(self, timeout: float | None = None) -> RPCBlock:
        try:
            result = self._call("eth_getBlockByNumber", ["finalized", False], timeout)
            if result is None:
                raise RPCProviderError(RPCErrorCode.FINALITY_UNAVAILABLE, self.identity.provider_id)
            return self._block(result)
        except ValueError:
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, self.identity.provider_id) from None

    def get_block(self, number: int, timeout: float | None = None) -> RPCBlock:
        if type(number) is not int or number < 0 or number > _MAX_UINT256:
            raise ValueError("block number must be a non-negative uint256 integer.")
        try:
            return self._block(self._call("eth_getBlockByNumber", [hex(number), False], timeout))
        except ValueError:
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, self.identity.provider_id) from None

    def get_block_transactions(self, number: int, timeout: float | None = None) -> RPCBlockTransactions:
        if type(number) is not int or number < 0 or number > _MAX_UINT256:
            raise ValueError("block number must be a non-negative uint256 integer.")
        result = self._call("eth_getBlockByNumber", [hex(number), True], timeout)
        try:
            if not isinstance(result, dict) or not isinstance(result.get("transactions"), list):
                raise ValueError("full block transaction list is required")
            block = self._block(result)
            if block.number != number:
                raise ValueError("returned block number mismatch")
            normalized = []
            for item in result["transactions"]:
                if not isinstance(item, dict):
                    raise ValueError("full transaction objects are required")
                chain_id = None if item.get("chainId") is None else parse_quantity(item["chainId"], "transaction.chainId")
                normalized.append(RPCBlockTransaction(
                    _hash(item.get("hash"), "transaction.hash"),
                    item.get("from"),
                    parse_quantity(item.get("nonce"), "transaction.nonce"),
                    chain_id,
                ))
            return RPCBlockTransactions(block, tuple(normalized))
        except ValueError:
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, self.identity.provider_id) from None

    def get_transaction(self, tx_hash: str, timeout: float | None = None) -> RPCTransaction | None:
        tx_hash = _hash(tx_hash, "transaction_hash")
        result = self._call("eth_getTransactionByHash", [tx_hash], timeout)
        if result is None:
            return None
        try:
            if not isinstance(result, dict):
                raise ValueError("transaction must be an object")
            returned_hash = _hash(result.get("hash"), "transaction.hash")
            if returned_hash != tx_hash:
                raise ValueError("transaction hash mismatch")
            block_number = None if result.get("blockNumber") is None else parse_quantity(result["blockNumber"], "transaction.blockNumber")
            block_hash = None if result.get("blockHash") is None else _hash(result["blockHash"], "transaction.blockHash")
            if (block_number is None) != (block_hash is None):
                raise ValueError("partial transaction inclusion")
            sender = result.get("from")
            recipient = result.get("to")
            if not isinstance(sender, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", sender):
                raise ValueError("invalid sender")
            if recipient is not None and (not isinstance(recipient, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", recipient)):
                raise ValueError("invalid recipient")
            tx_type = None if result.get("type") is None else parse_quantity(result["type"], "transaction.type", max_value=0x7f)
            access_list = result.get("accessList")
            if not isinstance(access_list, list) or access_list:
                raise ValueError("Only an explicitly empty access list is supported.")
            data = result.get("input")
            if not isinstance(data, str) or data != "0x":
                raise ValueError("Only empty transaction input is supported.")
            return RPCTransaction(
                returned_hash, block_number, block_hash, sender.lower(),
                None if recipient is None else recipient.lower(),
                parse_quantity(result.get("nonce"), "transaction.nonce"),
                parse_quantity(result.get("value"), "transaction.value"),
                tx_type,
                parse_quantity(result.get("gas"), "transaction.gas"),
                parse_quantity(result.get("maxFeePerGas"), "transaction.maxFeePerGas"),
                parse_quantity(result.get("maxPriorityFeePerGas"), "transaction.maxPriorityFeePerGas"),
                data,
                (),
                None if result.get("chainId") is None else parse_quantity(result["chainId"], "transaction.chainId"),
            )
        except ValueError:
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, self.identity.provider_id) from None

    def get_transaction_receipt(self, tx_hash: str, timeout: float | None = None) -> RPCReceipt | None:
        tx_hash = _hash(tx_hash, "transaction_hash")
        result = self._call("eth_getTransactionReceipt", [tx_hash], timeout)
        if result is None:
            return None
        try:
            if not isinstance(result, dict):
                raise ValueError("receipt must be an object")
            returned_hash = _hash(result.get("transactionHash"), "receipt.transactionHash")
            if returned_hash != tx_hash:
                raise ValueError("receipt transaction hash mismatch")
            status = parse_quantity(result.get("status"), "receipt.status", max_value=1)
            return RPCReceipt(
                returned_hash,
                parse_quantity(result.get("blockNumber"), "receipt.blockNumber"),
                _hash(result.get("blockHash"), "receipt.blockHash"),
                status,
                parse_quantity(result.get("gasUsed"), "receipt.gasUsed"),
                parse_quantity(result.get("effectiveGasPrice"), "receipt.effectiveGasPrice"),
            )
        except ValueError:
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, self.identity.provider_id) from None


@dataclass(frozen=True)
class VerifierConfig:
    max_provider_lag_blocks: int
    max_finalized_age_seconds: int = 1800
    overall_timeout_seconds: float = 15.0
    nonce_search_start_block: int | None = None
    max_nonce_search_blocks: int = 2048

    def __post_init__(self) -> None:
        if type(self.max_finalized_age_seconds) is not int or not 1 <= self.max_finalized_age_seconds <= 86400:
            raise ValueError("max_finalized_age_seconds must be between 1 and 86400.")
        if type(self.max_provider_lag_blocks) is not int or not 0 <= self.max_provider_lag_blocks <= 10000:
            raise ValueError("max_provider_lag_blocks must be between 0 and 10000.")
        if isinstance(self.overall_timeout_seconds, bool) or not isinstance(self.overall_timeout_seconds, (int, float)):
            raise ValueError("overall_timeout_seconds must be numeric.")
        if not 0.1 <= self.overall_timeout_seconds <= 60:
            raise ValueError("overall_timeout_seconds must be between 0.1 and 60 seconds.")
        if self.nonce_search_start_block is not None:
            _uint(self.nonce_search_start_block, "nonce_search_start_block")
        if type(self.max_nonce_search_blocks) is not int or not 1 <= self.max_nonce_search_blocks <= 10000:
            raise ValueError("max_nonce_search_blocks must be between 1 and 10000.")


class ChainStateVerifier:
    """Corroborates two configured providers; never writes to AgentGuard storage."""

    def __init__(
        self,
        provider_a: RPCProvider,
        provider_b: RPCProvider,
        config: VerifierConfig,
    ) -> None:
        if provider_a is provider_b or provider_a.identity.provider_id == provider_b.identity.provider_id:
            raise ValueError("Two distinct RPC providers with distinct IDs are required.")
        self._providers = (provider_a, provider_b)
        self._config = config

    @property
    def overall_timeout_seconds(self) -> float:
        """Conservative budget for one persisted-settlement recheck."""
        # verify_persisted_settlement performs settlement evidence verification
        # and a second independent accepted-checkpoint verification.
        return 2.0 * float(self._config.overall_timeout_seconds)

    def _timeout(self, deadline: float) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RPCProviderError(RPCErrorCode.VERIFICATION_DEADLINE_EXCEEDED, "verifier")
        return remaining

    def _verify_chain_state(self, deadline: float) -> VerifiedChainState:
        chain_ids = tuple(p.get_chain_id(self._timeout(deadline)) for p in self._providers)
        if any(chain_id != SEPOLIA_CHAIN_ID for chain_id in chain_ids):
            raise RPCProviderError(RPCErrorCode.CHAIN_ID_MISMATCH, "verifier")
        finalized = tuple(p.get_finalized_block(self._timeout(deadline)) for p in self._providers)
        now = datetime.now(timezone.utc)
        now_epoch = int(now.timestamp())
        for provider, block in zip(self._providers, finalized):
            if block.timestamp > now_epoch + 60 or now_epoch - block.timestamp > self._config.max_finalized_age_seconds:
                raise RPCProviderError(RPCErrorCode.RPC_STALE_DATA, provider.identity.provider_id)
        heights = (finalized[0].number, finalized[1].number)
        if abs(heights[0] - heights[1]) > self._config.max_provider_lag_blocks:
            raise RPCProviderError(RPCErrorCode.RPC_PROVIDER_LAG, "verifier")
        checkpoint = min(heights)
        blocks = tuple(p.get_block(checkpoint, self._timeout(deadline)) for p in self._providers)
        if any(block.number != checkpoint for block in blocks):
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, "verifier")
        if blocks[0].block_hash != blocks[1].block_hash:
            raise RPCProviderError(
                RPCErrorCode.BLOCK_HASH_MISMATCH,
                "verifier",
                observations=tuple(
                    (provider.identity.provider_id, block.number, block.block_hash)
                    for provider, block in zip(self._providers, blocks)
                ),
            )
        return VerifiedChainState(
            SEPOLIA_CHAIN_ID, checkpoint, blocks[0].block_hash,
            (self._providers[0].identity.provider_id, self._providers[1].identity.provider_id),
            heights, now,
        )

    def verify_chain_state(self) -> VerifiedChainState:
        deadline = time.monotonic() + self._config.overall_timeout_seconds
        return self._verify_chain_state(deadline)

    def verify_transaction(self, tx_hash: str, chain_state: VerifiedChainState) -> RPCTransaction:
        """Return one transaction corroborated by both providers and the accepted checkpoint."""
        tx_hash = _hash(tx_hash, "transaction_hash")
        now = datetime.now(timezone.utc)
        if (
            not isinstance(chain_state, VerifiedChainState)
            or chain_state.chain_id != SEPOLIA_CHAIN_ID
            or chain_state.provider_ids != tuple(p.identity.provider_id for p in self._providers)
            or chain_state.observed_at.tzinfo is None
            or chain_state.observed_at.utcoffset() is None
            or chain_state.observed_at > now + timedelta(seconds=60)
            or (now - chain_state.observed_at).total_seconds() > self._config.max_finalized_age_seconds
            or chain_state.checkpoint_number != min(chain_state.finalized_heights)
        ):
            raise ValueError("A fresh verified Sepolia chain state from these providers is required.")

        deadline = time.monotonic() + self._config.overall_timeout_seconds
        current_state = self._verify_chain_state(deadline)
        if current_state.checkpoint_number < chain_state.checkpoint_number:
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")
        prior_blocks = tuple(
            p.get_block(chain_state.checkpoint_number, self._timeout(deadline))
            for p in self._providers
        )
        if any(
            block.number != chain_state.checkpoint_number
            or block.block_hash != chain_state.checkpoint_hash
            for block in prior_blocks
        ):
            raise RPCProviderError(
                RPCErrorCode.BLOCK_HASH_MISMATCH,
                "verifier",
                observations=tuple(
                    (provider.identity.provider_id, block.number, block.block_hash)
                    for provider, block in zip(self._providers, prior_blocks)
                ),
            )

        transactions = tuple(
            p.get_transaction(tx_hash, self._timeout(deadline))
            for p in self._providers
        )
        if any(transaction is None for transaction in transactions):
            raise RPCProviderError(RPCErrorCode.RECEIPT_NOT_FOUND, "verifier")
        first, second = transactions
        assert first is not None and second is not None
        if first != second or first.transaction_hash != tx_hash:
            raise RPCProviderError(RPCErrorCode.RECEIPT_MISMATCH, "verifier")
        if (
            first.block_number is None
            or first.block_hash is None
            or first.block_number > current_state.checkpoint_number
        ):
            raise RPCProviderError(RPCErrorCode.RECEIPT_MISMATCH, "verifier")
        included_blocks = tuple(
            p.get_block(first.block_number, self._timeout(deadline))
            for p in self._providers
        )
        if any(block.number != first.block_number or block.block_hash != first.block_hash for block in included_blocks):
            raise RPCProviderError(
                RPCErrorCode.BLOCK_HASH_MISMATCH,
                "verifier",
                observations=tuple(
                    (provider.identity.provider_id, block.number, block.block_hash)
                    for provider, block in zip(self._providers, included_blocks)
                ),
            )
        if first.transaction_type != 2 or any(
            value is None for value in (
                first.gas_limit, first.max_fee_per_gas,
                first.max_priority_fee_per_gas, first.data,
            )
        ):
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, "verifier")
        return first

    def verify_authorized_transaction(
        self,
        tx_hash: str,
        chain_state: VerifiedChainState,
        authorized_transaction: EVMTransaction,
    ) -> RPCTransaction:
        """Verify dual-provider evidence and bind every supported field to the immutable intent.

        The caller must construct authorized_transaction from the persisted
        authorization snapshot, not from untrusted request data. This method
        performs no storage mutation and does not treat the unsigned signing
        digest as the mined transaction hash.
        """
        if not isinstance(authorized_transaction, EVMTransaction):
            raise ValueError("authorized_transaction must be a validated EVMTransaction.")
        observed = self.verify_transaction(tx_hash, chain_state)
        expected = (
            authorized_transaction.chain_id,
            authorized_transaction.from_address,
            authorized_transaction.to,
            authorized_transaction.nonce,
            authorized_transaction.value,
            2,
            authorized_transaction.gas_limit,
            authorized_transaction.max_fee_per_gas,
            authorized_transaction.max_priority_fee_per_gas,
            authorized_transaction.data,
            (),
        )
        actual = (
            SEPOLIA_CHAIN_ID,
            observed.sender,
            observed.recipient,
            observed.nonce,
            observed.value,
            observed.transaction_type,
            observed.gas_limit,
            observed.max_fee_per_gas,
            observed.max_priority_fee_per_gas,
            observed.data,
            observed.access_list,
        )
        if actual != expected:
            raise RPCProviderError(
                RPCErrorCode.TRANSACTION_AUTHORIZATION_MISMATCH, "verifier"
            )
        return observed

    def verify_settlement_evidence(
        self,
        tx_hash: str,
        authorized_transaction: EVMTransaction,
    ) -> VerifiedSettlementEvidence:
        """Corroborate transaction, receipt, canonical inclusion block and finality.

        All provider reads share one overall deadline. The returned object is an
        observation, not cryptographic proof; storage must still bind it to the
        persisted authorization and atomically re-check local lifecycle state.
        """
        tx_hash = _hash(tx_hash, "transaction_hash")
        if not isinstance(authorized_transaction, EVMTransaction):
            raise ValueError("authorized_transaction must be a validated EVMTransaction.")

        deadline = time.monotonic() + self._config.overall_timeout_seconds
        chain_state = self._verify_chain_state(deadline)

        def verifier_with_remaining_deadline() -> "ChainStateVerifier":
            remaining = self._timeout(deadline)
            if remaining < 0.1:
                raise RPCProviderError(
                    RPCErrorCode.VERIFICATION_DEADLINE_EXCEEDED, "verifier"
                )
            config = VerifierConfig(
                max_provider_lag_blocks=self._config.max_provider_lag_blocks,
                max_finalized_age_seconds=self._config.max_finalized_age_seconds,
                overall_timeout_seconds=min(60.0, remaining),
            )
            return ChainStateVerifier(self._providers[0], self._providers[1], config)

        transaction = verifier_with_remaining_deadline().verify_authorized_transaction(
            tx_hash, chain_state, authorized_transaction
        )
        receipt = verifier_with_remaining_deadline().verify_receipt(tx_hash, chain_state)
        if (
            transaction.transaction_hash != receipt.transaction_hash
            or transaction.block_number != receipt.block_number
            or transaction.block_hash != receipt.block_hash
            or receipt.block_number > chain_state.checkpoint_number
        ):
            raise RPCProviderError(RPCErrorCode.RECEIPT_MISMATCH, "verifier")

        blocks = tuple(
            provider.get_block(receipt.block_number, self._timeout(deadline))
            for provider in self._providers
        )
        if (
            blocks[0] != blocks[1]
            or blocks[0].number != receipt.block_number
            or blocks[0].block_hash != receipt.block_hash
        ):
            raise RPCProviderError(
                RPCErrorCode.BLOCK_HASH_MISMATCH,
                "verifier",
                observations=tuple(
                    (provider.identity.provider_id, block.number, block.block_hash)
                    for provider, block in zip(self._providers, blocks)
                ),
            )
        try:
            return VerifiedSettlementEvidence(
                chain_state, transaction, receipt, blocks[0]
            )
        except ValueError:
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, "verifier") from None

    def verify_reorg_candidate_evidence(
        self,
        accepted: VerifiedSettlementEvidence,
    ) -> VerifiedSettlementEvidence:
        """Verify a fresh candidate inclusion without rechecking the old checkpoint.

        The accepted evidence supplies the immutable transaction identity/body and
        the minimum finalized height. A fresh checkpoint is independently obtained
        from both configured providers. This path deliberately does not require the
        previously accepted checkpoint hash to remain canonical.

        Provider independence is an operational configuration assumption: distinct
        provider IDs do not prove distinct upstream infrastructure. The result is
        read-only corroborating evidence, not a consensus proof.
        """
        if not isinstance(accepted, VerifiedSettlementEvidence):
            raise ValueError("accepted must be verified settlement evidence.")
        provider_ids = tuple(provider.identity.provider_id for provider in self._providers)
        if accepted.chain_state.provider_ids != provider_ids:
            raise ValueError("accepted evidence must use this verifier's configured provider pair.")

        accepted_tx = accepted.transaction
        if accepted_tx.transaction_hash != accepted.receipt.transaction_hash:
            raise ValueError("accepted transaction identity is inconsistent.")

        deadline = time.monotonic() + self._config.overall_timeout_seconds
        chain_state = self._verify_chain_state(deadline)
        if chain_state.checkpoint_number < accepted.chain_state.checkpoint_number:
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")

        tx_hash = _hash(accepted_tx.transaction_hash, "transaction_hash")
        transactions = tuple(
            provider.get_transaction(tx_hash, self._timeout(deadline))
            for provider in self._providers
        )
        if any(transaction is None for transaction in transactions):
            raise RPCProviderError(RPCErrorCode.RECEIPT_NOT_FOUND, "verifier")
        first_tx, second_tx = transactions
        assert first_tx is not None and second_tx is not None
        if first_tx != second_tx or first_tx.transaction_hash != tx_hash:
            raise RPCProviderError(RPCErrorCode.RECEIPT_MISMATCH, "verifier")

        expected_body = (
            accepted_tx.transaction_hash,
            accepted_tx.sender,
            accepted_tx.recipient,
            accepted_tx.nonce,
            accepted_tx.value,
            accepted_tx.transaction_type,
            accepted_tx.gas_limit,
            accepted_tx.max_fee_per_gas,
            accepted_tx.max_priority_fee_per_gas,
            accepted_tx.data,
            accepted_tx.access_list,
        )
        observed_body = (
            first_tx.transaction_hash,
            first_tx.sender,
            first_tx.recipient,
            first_tx.nonce,
            first_tx.value,
            first_tx.transaction_type,
            first_tx.gas_limit,
            first_tx.max_fee_per_gas,
            first_tx.max_priority_fee_per_gas,
            first_tx.data,
            first_tx.access_list,
        )
        if observed_body != expected_body:
            raise RPCProviderError(
                RPCErrorCode.TRANSACTION_AUTHORIZATION_MISMATCH, "verifier"
            )
        if (
            first_tx.transaction_type != 2
            or first_tx.recipient is None
            or first_tx.block_number is None
            or first_tx.block_hash is None
            or first_tx.block_number > chain_state.checkpoint_number
            or first_tx.gas_limit is None
            or first_tx.max_fee_per_gas is None
            or first_tx.max_priority_fee_per_gas is None
            or first_tx.data != "0x"
            or first_tx.access_list
            or first_tx.max_priority_fee_per_gas > first_tx.max_fee_per_gas
        ):
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, "verifier")
        maximum_debit = (
            first_tx.value + first_tx.gas_limit * first_tx.max_fee_per_gas
        )
        if maximum_debit > _MAX_UINT256:
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, "verifier")

        receipts = tuple(
            provider.get_transaction_receipt(tx_hash, self._timeout(deadline))
            for provider in self._providers
        )
        if any(receipt is None for receipt in receipts):
            raise RPCProviderError(RPCErrorCode.RECEIPT_NOT_FOUND, "verifier")
        first_receipt, second_receipt = receipts
        assert first_receipt is not None and second_receipt is not None
        if (
            first_receipt != second_receipt
            or first_receipt.transaction_hash != tx_hash
            or first_receipt.block_number != first_tx.block_number
            or first_receipt.block_hash != first_tx.block_hash
            or first_receipt.block_number > chain_state.checkpoint_number
            or first_receipt.gas_used > first_tx.gas_limit
            or first_receipt.effective_gas_price > first_tx.max_fee_per_gas
        ):
            raise RPCProviderError(RPCErrorCode.RECEIPT_MISMATCH, "verifier")

        inclusion_blocks = tuple(
            provider.get_block(first_receipt.block_number, self._timeout(deadline))
            for provider in self._providers
        )
        first_block, second_block = inclusion_blocks
        if (
            first_block != second_block
            or first_block.number != first_receipt.block_number
            or first_block.block_hash != first_receipt.block_hash
        ):
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")

        # Re-observe the finalized view and candidate after the initial reads.
        # This narrows the TOCTOU window and prevents returning evidence whose
        # inclusion ceased to be canonical while the first observation was in flight.
        final_state = self._verify_chain_state(deadline)
        if final_state.checkpoint_number < chain_state.checkpoint_number:
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")
        final_transactions = tuple(
            provider.get_transaction(tx_hash, self._timeout(deadline))
            for provider in self._providers
        )
        final_receipts = tuple(
            provider.get_transaction_receipt(tx_hash, self._timeout(deadline))
            for provider in self._providers
        )
        if (
            any(item is None for item in final_transactions)
            or any(item is None for item in final_receipts)
            or final_transactions[0] != first_tx
            or final_transactions[1] != first_tx
            or final_receipts[0] != first_receipt
            or final_receipts[1] != first_receipt
        ):
            raise RPCProviderError(RPCErrorCode.RECEIPT_MISMATCH, "verifier")
        final_blocks = tuple(
            provider.get_block(first_receipt.block_number, self._timeout(deadline))
            for provider in self._providers
        )
        if (
            final_blocks[0] != final_blocks[1]
            or final_blocks[0].number != first_receipt.block_number
            or final_blocks[0].block_hash != first_receipt.block_hash
        ):
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")

        try:
            return VerifiedSettlementEvidence(
                final_state, first_tx, first_receipt, final_blocks[0]
            )
        except ValueError:
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, "verifier") from None

    def verify_competing_nonce_evidence(
        self,
        accepted: VerifiedSettlementEvidence,
    ) -> VerifiedSettlementEvidence:
        """Find and verify a different finalized transaction consuming the accepted sender nonce.

        The configured nonce_search_start_block is an explicit completeness boundary:
        operators must set it no later than the earliest block in which this sender
        could have had the accepted nonce. The bounded scan is deliberately refused
        when that complete configured range exceeds max_nonce_search_blocks.
        A missing candidate is never treated as proof that the nonce was not consumed.
        """
        if not isinstance(accepted, VerifiedSettlementEvidence):
            raise ValueError("accepted must be verified settlement evidence.")
        provider_ids = tuple(provider.identity.provider_id for provider in self._providers)
        if accepted.chain_state.provider_ids != provider_ids:
            raise ValueError("accepted evidence must use this verifier's configured provider pair.")
        if accepted.transaction.chain_id not in (None, SEPOLIA_CHAIN_ID):
            raise ValueError("accepted transaction must target Sepolia.")
        start = self._config.nonce_search_start_block
        if start is None or start > accepted.inclusion_block.number:
            raise RPCProviderError(RPCErrorCode.NONCE_SEARCH_RANGE_INVALID, "verifier")

        deadline = time.monotonic() + self._config.overall_timeout_seconds
        state = self._verify_chain_state(deadline)
        if state.checkpoint_number < accepted.chain_state.checkpoint_number:
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")
        span = state.checkpoint_number - start + 1
        if span <= 0 or span > self._config.max_nonce_search_blocks:
            raise RPCProviderError(RPCErrorCode.NONCE_SEARCH_RANGE_INCOMPLETE, "verifier")

        matches: list[tuple[str, int, str, int]] = []
        accepted_transaction_seen = False
        for height in range(start, state.checkpoint_number + 1):
            observations = tuple(
                provider.get_block_transactions(height, self._timeout(deadline))
                for provider in self._providers
            )
            left, right = observations
            if left != right or left.block.number != height or right.block.number != height:
                raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")
            for transaction in left.transactions:
                if transaction.transaction_hash == accepted.transaction.transaction_hash:
                    if (
                        transaction.sender != accepted.transaction.sender
                        or transaction.nonce != accepted.transaction.nonce
                    ):
                        raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, "verifier")
                    accepted_transaction_seen = True
                if (
                    transaction.sender == accepted.transaction.sender
                    and transaction.nonce == accepted.transaction.nonce
                    and transaction.transaction_hash != accepted.transaction.transaction_hash
                ):
                    if transaction.chain_id != SEPOLIA_CHAIN_ID:
                        raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, "verifier")
                    matches.append((transaction.transaction_hash, height, left.block.block_hash, transaction.chain_id))
                    if len(matches) > 1:
                        raise RPCProviderError(RPCErrorCode.NONCE_SEARCH_AMBIGUOUS, "verifier")

        if accepted_transaction_seen and matches:
            raise RPCProviderError(RPCErrorCode.NONCE_SEARCH_AMBIGUOUS, "verifier")
        if not matches:
            raise RPCProviderError(RPCErrorCode.NONCE_SEARCH_NO_MATCH, "verifier")
        candidate_hash, discovered_height, discovered_block_hash, discovered_chain_id = matches[0]
        transactions = tuple(
            provider.get_transaction(candidate_hash, self._timeout(deadline))
            for provider in self._providers
        )
        if any(item is None for item in transactions):
            raise RPCProviderError(RPCErrorCode.RECEIPT_NOT_FOUND, "verifier")
        first_tx, second_tx = transactions
        assert first_tx is not None and second_tx is not None
        if first_tx != second_tx or (
            first_tx.transaction_hash != candidate_hash
            or first_tx.sender != accepted.transaction.sender
            or first_tx.nonce != accepted.transaction.nonce
            or first_tx.transaction_hash == accepted.transaction.transaction_hash
        ):
            raise RPCProviderError(RPCErrorCode.RECEIPT_MISMATCH, "verifier")
        if (
            first_tx.chain_id != SEPOLIA_CHAIN_ID
            or first_tx.transaction_type != 2
            or first_tx.recipient is None
            or first_tx.block_number is None
            or first_tx.block_hash is None
            or first_tx.block_number < start
            or first_tx.block_number > state.checkpoint_number
            or first_tx.block_number != discovered_height
            or first_tx.block_hash != discovered_block_hash
            or first_tx.chain_id != discovered_chain_id
            or first_tx.gas_limit is None
            or first_tx.max_fee_per_gas is None
            or first_tx.max_priority_fee_per_gas is None
            or first_tx.data != "0x"
            or first_tx.access_list
            or first_tx.max_priority_fee_per_gas > first_tx.max_fee_per_gas
            or first_tx.value + first_tx.gas_limit * first_tx.max_fee_per_gas > _MAX_UINT256
        ):
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, "verifier")
        receipts = tuple(
            provider.get_transaction_receipt(candidate_hash, self._timeout(deadline))
            for provider in self._providers
        )
        if any(item is None for item in receipts):
            raise RPCProviderError(RPCErrorCode.RECEIPT_NOT_FOUND, "verifier")
        first_receipt, second_receipt = receipts
        assert first_receipt is not None and second_receipt is not None
        if (
            first_receipt != second_receipt
            or first_receipt.transaction_hash != candidate_hash
            or first_receipt.block_number != first_tx.block_number
            or first_receipt.block_hash != first_tx.block_hash
            or first_receipt.block_number > state.checkpoint_number
            or first_receipt.gas_used > first_tx.gas_limit
            or first_receipt.effective_gas_price > first_tx.max_fee_per_gas
        ):
            raise RPCProviderError(RPCErrorCode.RECEIPT_MISMATCH, "verifier")
        blocks = tuple(
            provider.get_block(first_receipt.block_number, self._timeout(deadline))
            for provider in self._providers
        )
        if (
            blocks[0] != blocks[1]
            or blocks[0].number != first_receipt.block_number
            or blocks[0].block_hash != first_receipt.block_hash
        ):
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")

        # Re-read the finalized view, transaction, receipt, inclusion block and
        # the complete candidate block transaction list before returning evidence.
        final_state = self._verify_chain_state(deadline)
        if final_state.checkpoint_number < state.checkpoint_number:
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")
        final_accepted_transactions = tuple(
            provider.get_transaction(accepted.transaction.transaction_hash, self._timeout(deadline))
            for provider in self._providers
        )
        if (
            final_accepted_transactions[0] != final_accepted_transactions[1]
            or any(
                item is not None
                and (
                    item.transaction_hash != accepted.transaction.transaction_hash
                    or item.sender != accepted.transaction.sender
                    or item.recipient != accepted.transaction.recipient
                    or item.nonce != accepted.transaction.nonce
                    or item.value != accepted.transaction.value
                    or item.transaction_type != accepted.transaction.transaction_type
                    or item.gas_limit != accepted.transaction.gas_limit
                    or item.max_fee_per_gas != accepted.transaction.max_fee_per_gas
                    or item.max_priority_fee_per_gas != accepted.transaction.max_priority_fee_per_gas
                    or item.data != accepted.transaction.data
                    or item.access_list != accepted.transaction.access_list
                    or item.chain_id != SEPOLIA_CHAIN_ID
                    or (
                        accepted.transaction.chain_id is not None
                        and item.chain_id != accepted.transaction.chain_id
                    )
                    or item.block_number is not None
                )
                for item in final_accepted_transactions
            )
        ):
            raise RPCProviderError(RPCErrorCode.NONCE_SEARCH_AMBIGUOUS, "verifier")
        final_transactions = tuple(
            provider.get_transaction(candidate_hash, self._timeout(deadline))
            for provider in self._providers
        )
        final_receipts = tuple(
            provider.get_transaction_receipt(candidate_hash, self._timeout(deadline))
            for provider in self._providers
        )
        final_blocks = tuple(
            provider.get_block(first_receipt.block_number, self._timeout(deadline))
            for provider in self._providers
        )
        final_full_blocks = tuple(
            provider.get_block_transactions(first_receipt.block_number, self._timeout(deadline))
            for provider in self._providers
        )
        if (
            any(item != first_tx for item in final_transactions)
            or any(item != first_receipt for item in final_receipts)
            or final_blocks[0] != final_blocks[1]
            or final_blocks[0].number != first_receipt.block_number
            or final_blocks[0].block_hash != first_receipt.block_hash
            or final_full_blocks[0] != final_full_blocks[1]
            or final_full_blocks[0].block.number != first_receipt.block_number
            or final_full_blocks[0].block.block_hash != first_receipt.block_hash
            or sum(
                item.sender == first_tx.sender and item.nonce == first_tx.nonce
                for item in final_full_blocks[0].transactions
            ) != 1
            or not any(
                item.transaction_hash == candidate_hash
                and item.sender == first_tx.sender
                and item.nonce == first_tx.nonce
                and item.chain_id == first_tx.chain_id
                for item in final_full_blocks[0].transactions
            )
        ):
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")
        try:
            return VerifiedSettlementEvidence(final_state, first_tx, first_receipt, final_blocks[0])
        except ValueError:
            raise RPCProviderError(RPCErrorCode.INVALID_RPC_RESPONSE, "verifier") from None

    def verify_persisted_settlement(
        self,
        tx_hash: str,
        authorized_transaction: EVMTransaction,
        accepted_checkpoint_number: int,
        accepted_checkpoint_hash: str,
        accepted_inclusion_number: int,
        accepted_inclusion_hash: str,
    ) -> VerifiedSettlementEvidence:
        """Re-check both the accepted checkpoint and the settlement's inclusion."""
        if type(accepted_checkpoint_number) is not int or accepted_checkpoint_number < 0:
            raise ValueError("accepted_checkpoint_number must be a non-negative integer.")
        if type(accepted_inclusion_number) is not int or accepted_inclusion_number < 0:
            raise ValueError("accepted_inclusion_number must be a non-negative integer.")
        accepted_checkpoint_hash = _hash(accepted_checkpoint_hash, "accepted_checkpoint_hash")
        accepted_inclusion_hash = _hash(accepted_inclusion_hash, "accepted_inclusion_hash")
        if accepted_inclusion_number > accepted_checkpoint_number:
            raise ValueError("accepted inclusion cannot be above its accepted checkpoint.")

        evidence = self.verify_settlement_evidence(tx_hash, authorized_transaction)
        if (
            evidence.inclusion_block.number != accepted_inclusion_number
            or evidence.inclusion_block.block_hash != accepted_inclusion_hash
        ):
            raise RPCProviderError(
                RPCErrorCode.BLOCK_HASH_MISMATCH,
                "verifier",
                observations=tuple(
                    (provider.identity.provider_id,
                     evidence.inclusion_block.number,
                     evidence.inclusion_block.block_hash)
                    for provider in self._providers
                ),
            )

        deadline = time.monotonic() + self._config.overall_timeout_seconds
        current_state = self._verify_chain_state(deadline)
        if current_state.checkpoint_number < accepted_checkpoint_number:
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")
        accepted_blocks = tuple(
            provider.get_block(accepted_checkpoint_number, self._timeout(deadline))
            for provider in self._providers
        )
        if any(
            block.number != accepted_checkpoint_number
            or block.block_hash != accepted_checkpoint_hash
            for block in accepted_blocks
        ):
            raise RPCProviderError(
                RPCErrorCode.BLOCK_HASH_MISMATCH,
                "verifier",
                observations=tuple(
                    (provider.identity.provider_id, block.number, block.block_hash)
                    for provider, block in zip(self._providers, accepted_blocks)
                ),
            )
        return evidence

    def verify_receipt(self, tx_hash: str, chain_state: VerifiedChainState) -> RPCReceipt:
        tx_hash = _hash(tx_hash, "transaction_hash")
        now = datetime.now(timezone.utc)
        if (
            not isinstance(chain_state, VerifiedChainState)
            or chain_state.chain_id != SEPOLIA_CHAIN_ID
            or chain_state.provider_ids != tuple(p.identity.provider_id for p in self._providers)
            or chain_state.observed_at.tzinfo is None
            or chain_state.observed_at.utcoffset() is None
            or chain_state.observed_at > now + timedelta(seconds=60)
            or (now - chain_state.observed_at).total_seconds()
               > self._config.max_finalized_age_seconds
            or chain_state.checkpoint_number != min(chain_state.finalized_heights)
            or not _HASH_RE.fullmatch(chain_state.checkpoint_hash)
        ):
            raise ValueError("A fresh verified Sepolia chain state from these providers is required.")

        deadline = time.monotonic() + self._config.overall_timeout_seconds
        current_state = self._verify_chain_state(deadline)
        if current_state.checkpoint_number < chain_state.checkpoint_number:
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")

        # Re-check the previously accepted checkpoint. A post-finality reorg must
        # not be hidden by a later, otherwise internally consistent checkpoint.
        prior_checkpoint_blocks = tuple(
            p.get_block(chain_state.checkpoint_number, self._timeout(deadline))
            for p in self._providers
        )
        if (
            prior_checkpoint_blocks[0].number != chain_state.checkpoint_number
            or prior_checkpoint_blocks[1].number != chain_state.checkpoint_number
            or prior_checkpoint_blocks[0].block_hash != chain_state.checkpoint_hash
            or prior_checkpoint_blocks[1].block_hash != chain_state.checkpoint_hash
        ):
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")

        receipts = tuple(
            p.get_transaction_receipt(tx_hash, self._timeout(deadline))
            for p in self._providers
        )
        if any(receipt is None for receipt in receipts):
            raise RPCProviderError(RPCErrorCode.RECEIPT_NOT_FOUND, "verifier")
        first, second = receipts
        assert first is not None and second is not None
        if first.transaction_hash != tx_hash or first != second:
            raise RPCProviderError(RPCErrorCode.RECEIPT_MISMATCH, "verifier")
        if first.block_number > current_state.checkpoint_number:
            raise RPCProviderError(RPCErrorCode.RECEIPT_MISMATCH, "verifier")
        blocks = tuple(
            p.get_block(first.block_number, self._timeout(deadline))
            for p in self._providers
        )
        if (
            blocks[0].number != first.block_number
            or blocks[1].number != first.block_number
            or blocks[0].block_hash != blocks[1].block_hash
            or blocks[0].block_hash != first.block_hash
        ):
            raise RPCProviderError(RPCErrorCode.BLOCK_HASH_MISMATCH, "verifier")
        return first
