"""FastAPI interface for simulation-only AgentGuard policy checks."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import uuid
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from agentguard.chains import normalize_chain_id, normalize_recipient
from agentguard.chains.transactions import EVMTransaction, MIN_INTRINSIC_GAS, UINT256_MAX
from agentguard.chains.rpc import (
    ChainStateVerifier,
    JSONRPCConfig,
    JSONRPCProvider,
    RPCProviderError,
    VerifierConfig,
)
from agentguard.checkpoints import (
    CheckpointError,
    CheckpointIntegrityError,
    create_gateway_checkpoint,
    verify_gateway_checkpoint,
)
from agentguard.gateway import GatewayAuthenticationError, PrintOnlyExecutor, TrustedExecutionGateway
from agentguard.intent import ActionIntent
from agentguard.policy import Policy
from agentguard.storage import IdempotencyConflict, SQLitePolicyStore


DEFAULT_MAX_REQUEST_BODY_BYTES = 12 * 1024 * 1024
CHECKPOINT_FIELD_MAX_CHARS = 5_000_000


class RequestBodyLimitMiddleware:
    """Buffer and cap every HTTP request body before calling the application."""

    def __init__(self, app: ASGIApp, max_body_size: int) -> None:
        if (
            isinstance(max_body_size, bool)
            or not isinstance(max_body_size, int)
            or max_body_size <= 0
        ):
            raise ValueError("max_body_size must be a positive integer.")
        self.app = app
        self.max_body_size = max_body_size

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        content_lengths = [
            value for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]
        if content_lengths:
            if len(content_lengths) != 1 or not content_lengths[0].isdigit():
                await self._send_error(send, 400, "Invalid Content-Length header.")
                return
            try:
                declared_length = int(content_lengths[0])
            except ValueError:
                await self._send_error(send, 400, "Invalid Content-Length header.")
                return
            if declared_length > self.max_body_size:
                await self._send_error(send, 413, "Request body too large.")
                return

        body = bytearray()
        disconnected = False
        while True:
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                if len(body) + len(chunk) > self.max_body_size:
                    await self._send_error(send, 413, "Request body too large.")
                    return
                body.extend(chunk)
                if not message.get("more_body", False):
                    break
            elif message["type"] == "http.disconnect":
                disconnected = True
                break
            else:
                raise RuntimeError("Unexpected ASGI receive message.")

        body_bytes = bytes(body)
        del body

        replay_messages: list[Message] = []
        if not disconnected or body_bytes:
            replay_messages.append({
                "type": "http.request",
                "body": body_bytes,
                "more_body": disconnected,
            })
        if disconnected:
            replay_messages.append({"type": "http.disconnect"})

        replay_index = 0

        async def replay_receive() -> Message:
            nonlocal replay_index
            if replay_index < len(replay_messages):
                message = replay_messages[replay_index]
                replay_index += 1
                return message
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _send_error(send: Send, status_code: int, detail: str) -> None:
        body = json.dumps({"detail": detail}, separators=(",", ":")).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        })
        await send({"type": "http.response.body", "body": body})


def _request_body_limit_from_env() -> int:
    raw_value = os.getenv(
        "AGENTGUARD_MAX_REQUEST_BODY_BYTES",
        str(DEFAULT_MAX_REQUEST_BODY_BYTES),
    )
    try:
        value = int(raw_value)
    except (TypeError, ValueError) as error:
        raise ValueError(
            "AGENTGUARD_MAX_REQUEST_BODY_BYTES must be a positive integer."
        ) from error
    if value <= 0:
        raise ValueError(
            "AGENTGUARD_MAX_REQUEST_BODY_BYTES must be a positive integer."
        )
    return value


class PolicyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_transaction: Decimal = Field(ge=0)
    daily_limit: Decimal = Field(ge=0)
    allowed_recipients: list[str]
    chain_id: str | None = None
    max_gas_cost: str | None = None
    max_gas_limit: str | None = None
    max_fee_per_gas: str | None = None

    @field_validator("max_gas_cost", "max_gas_limit", "max_fee_per_gas", mode="before")
    @classmethod
    def require_uint256_decimal_string(cls, value: object) -> object:
        if value is None:
            return None
        if not isinstance(value, str) or not value.isascii() or not value.isdigit():
            raise ValueError("EVM gas caps must be unsigned integer decimal strings.")
        if len(value) > 1 and value.startswith("0"):
            raise ValueError("EVM gas caps must use canonical decimal strings.")
        parsed = int(value)
        if parsed > UINT256_MAX:
            raise ValueError("EVM gas caps must fit in an unsigned 256-bit integer.")
        return value

    @field_validator("max_transaction", "daily_limit", mode="before")
    @classmethod
    def require_decimal_string(cls, value: object) -> object:
        if not isinstance(value, str):
            raise ValueError("Policy amounts must be provided as decimal strings.")
        return value

    @field_validator("max_transaction", "daily_limit")
    @classmethod
    def validate_finite_amounts(cls, value: Decimal) -> Decimal:
        if not value.is_finite():
            raise ValueError("Policy amounts must be finite decimal values.")
        return value

    @field_validator("allowed_recipients")
    @classmethod
    def validate_allowed_recipients(cls, values: list[str]) -> list[str]:
        if any(not recipient.strip() for recipient in values):
            raise ValueError("Allowed recipients must not contain empty values.")
        return values

    @field_validator("chain_id")
    @classmethod
    def validate_chain_id(cls, value: str | None) -> str | None:
        return normalize_chain_id(value)

    @model_validator(mode="after")
    def validate_recipients_for_chain(self) -> "PolicyInput":
        for recipient in self.allowed_recipients:
            normalize_recipient(recipient, self.chain_id)
        evm_chain = self.chain_id is not None and self.chain_id.startswith("eip155:")
        caps = (self.max_gas_cost, self.max_gas_limit, self.max_fee_per_gas)
        if evm_chain and any(value is None for value in caps):
            raise ValueError("EVM policies require max_gas_cost, max_gas_limit, and max_fee_per_gas.")
        if not evm_chain and any(value is not None for value in caps):
            raise ValueError("Gas policy caps are only valid for EVM policies.")
        if evm_chain and self.chain_id != "eip155:11155111":
            raise ValueError("Only Ethereum Sepolia (eip155:11155111) is supported for EVM policies.")
        if evm_chain:
            if (
                self.max_transaction != self.max_transaction.to_integral_value()
                or self.daily_limit != self.daily_limit.to_integral_value()
            ):
                raise ValueError("EVM policy limits must be whole numbers of wei.")
            if int(self.max_gas_cost) <= 0 or int(self.max_gas_limit) < MIN_INTRINSIC_GAS or int(self.max_fee_per_gas) <= 0:
                raise ValueError("EVM gas caps must be positive and max_gas_limit must cover intrinsic gas.")
        return self


class TransactionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_id: str = Field(min_length=1)
    request_id: str = Field(min_length=1, max_length=200)
    amount: Decimal = Field(gt=0)
    recipient: str = Field(min_length=1)

    @field_validator("amount", mode="before")
    @classmethod
    def require_decimal_string(cls, value: object) -> object:
        if not isinstance(value, str):
            raise ValueError("Transaction amount must be provided as a decimal string.")
        return value

    @field_validator("amount")
    @classmethod
    def validate_finite_amount(cls, value: Decimal) -> Decimal:
        if not value.is_finite():
            raise ValueError("Transaction amount must be a finite decimal value.")
        return value

    @field_validator("recipient")
    @classmethod
    def validate_recipient(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Recipient must not be empty or whitespace.")
        return value

    @field_validator("request_id")
    @classmethod
    def validate_request_id(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("request_id must not be empty or whitespace.")
        return value


class GatewayOperationInput(BaseModel):
    """Keep raw field types until after agent authentication."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str = Field(min_length=1)
    amount: object = Field(json_schema_extra={"type": "string"})
    recipient: object = Field(json_schema_extra={"type": "string"})


class EVMGatewayOperationInput(BaseModel):
    """Keep raw EVM fields until the authenticated handler validates them."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str = Field(min_length=1)
    from_address: object
    to: object
    nonce: object
    max_priority_fee_per_gas: object
    max_fee_per_gas: object
    gas_limit: object
    value: object



class GatewayStaleRecoveryInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stale_after_seconds: int = Field(ge=60, le=604800)
    limit: int = Field(default=100, ge=1, le=100)
    reason: str = Field(min_length=1, max_length=500)

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Recovery reason must not be empty or whitespace.")
        return value.strip()

class GatewayReconciliationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=500)

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Reconciliation reason must not be empty or whitespace.")
        return value.strip()


class EVMFinalityReconciliationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=500)

    @field_validator("incident_id", "reason")
    @classmethod
    def validate_non_empty_values(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Values must not be empty or whitespace.")
        return value.strip()


class EVMAuthorizationRevocationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=500)

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Revocation reason must not be empty or whitespace.")
        return value.strip()


class GatewayCheckpointExportInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    previous_checkpoint_json: str | None = Field(default=None, max_length=CHECKPOINT_FIELD_MAX_CHARS)


class GatewayCheckpointVerifyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    checkpoint_json: str = Field(min_length=1, max_length=CHECKPOINT_FIELD_MAX_CHARS)
    previous_checkpoint_json: str | None = Field(default=None, max_length=CHECKPOINT_FIELD_MAX_CHARS)


bearer_scheme = HTTPBearer(auto_error=False)


def _bearer_token(
    credentials: HTTPAuthorizationCredentials | None,
) -> str | None:
    """Extract a Bearer credential without accepting malformed values."""
    if credentials is None:
        return None

    token = credentials.credentials
    if not token or token.strip() != token:
        return None

    return token


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _optional_positive_int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{name} must be an integer in the supported range.") from error
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be an integer in the supported range.")
    return value


def _optional_positive_float_env(
    name: str, default: float, minimum: float, maximum: float
) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{name} must be numeric in the supported range.") from error
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be numeric in the supported range.")
    return value


def _build_evm_finality_verifier_from_env() -> ChainStateVerifier | None:
    primary_url = os.getenv("AGENTGUARD_SEPOLIA_RPC_PRIMARY_URL")
    secondary_url = os.getenv("AGENTGUARD_SEPOLIA_RPC_SECONDARY_URL")
    if not primary_url and not secondary_url:
        return None
    if not primary_url or not secondary_url:
        raise ValueError("Both Sepolia RPC provider URLs must be configured together.")
    if hmac.compare_digest(primary_url, secondary_url):
        raise ValueError("Sepolia RPC providers must use distinct endpoint URLs.")
    request_timeout = _optional_positive_float_env(
        "AGENTGUARD_SEPOLIA_RPC_REQUEST_TIMEOUT_SECONDS", 5.0, 0.1, 30.0
    )
    retries = _optional_positive_int_env(
        "AGENTGUARD_SEPOLIA_RPC_RETRIES", 1, 0, 1
    )
    max_lag = _optional_positive_int_env(
        "AGENTGUARD_SEPOLIA_RPC_MAX_PROVIDER_LAG_BLOCKS", 2, 0, 10000
    )
    max_age = _optional_positive_int_env(
        "AGENTGUARD_SEPOLIA_RPC_MAX_FINALIZED_AGE_SECONDS", 1800, 1, 86400
    )
    overall_timeout = _optional_positive_float_env(
        "AGENTGUARD_SEPOLIA_RPC_OVERALL_TIMEOUT_SECONDS", 10.0, 0.1, 60.0
    )
    provider_a = JSONRPCProvider(JSONRPCConfig(
        "primary", primary_url, request_timeout, retries
    ))
    provider_b = JSONRPCProvider(JSONRPCConfig(
        "secondary", secondary_url, request_timeout, retries
    ))
    return ChainStateVerifier(
        provider_a,
        provider_b,
        VerifierConfig(max_lag, max_age, overall_timeout),
    )


def create_app(
    store: SQLitePolicyStore | None = None,
    admin_token: str | None = None,
    evm_finality_verifier: ChainStateVerifier | None = None,
) -> FastAPI:
    policy_store = store
    finality_verifier = (
        evm_finality_verifier
        if evm_finality_verifier is not None
        else _build_evm_finality_verifier_from_env()
    )

    def get_store() -> SQLitePolicyStore:
        nonlocal policy_store
        if policy_store is None:
            policy_store = SQLitePolicyStore(
                Path(os.getenv("AGENTGUARD_DB_PATH", "agentguard.db"))
            )
        return policy_store

    if admin_token is None:
        admin_token = os.getenv("AGENTGUARD_ADMIN_TOKEN")

    application = FastAPI(title="AgentGuard API")
    application.add_middleware(
        RequestBodyLimitMiddleware,
        max_body_size=_request_body_limit_from_env(),
    )

    def require_admin(
        credentials: HTTPAuthorizationCredentials | None,
    ) -> None:
        supplied_token = _bearer_token(credentials)
        if (
            not admin_token
            or supplied_token is None
            or not hmac.compare_digest(supplied_token, admin_token)
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing admin token.",
            )

    @application.get("/")
    def home() -> dict[str, str]:
        return {"message": "AgentGuard API is running"}

    @application.post("/policies", status_code=status.HTTP_201_CREATED)
    def create_policy(
        data: PolicyInput,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, object]:
        require_admin(credentials)
        policy = Policy(
            data.max_transaction,
            data.daily_limit,
            data.allowed_recipients,
            chain_id=data.chain_id,
            max_gas_cost=(int(data.max_gas_cost) if data.max_gas_cost is not None else None),
            max_gas_limit=(int(data.max_gas_limit) if data.max_gas_limit is not None else None),
            max_fee_per_gas=(int(data.max_fee_per_gas) if data.max_fee_per_gas is not None else None),
        )
        agent_token = secrets.token_urlsafe(32)
        policy_id = get_store().create_policy(policy, _token_hash(agent_token))
        response: dict[str, object] = {
            "policy_id": policy_id,
            "max_transaction": str(policy.max_transaction),
            "daily_limit": str(policy.daily_limit),
            "allowed_recipients": sorted(policy.allowed_recipients),
            "agent_token": agent_token,
        }
        if policy.chain_id is not None:
            response["chain_id"] = policy.chain_id
        if policy.max_gas_cost is not None:
            response["max_gas_cost"] = str(policy.max_gas_cost)
            response["max_gas_limit"] = str(policy.max_gas_limit)
            response["max_fee_per_gas"] = str(policy.max_fee_per_gas)
        return response

    @application.post("/policies/{policy_id}/rotate-agent-token")
    def rotate_agent_token(
        policy_id: str,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, str]:
        require_admin(credentials)
        agent_token = secrets.token_urlsafe(32)
        if not get_store().rotate_agent_token(policy_id, _token_hash(agent_token)):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Policy not found.",
            )
        return {"policy_id": policy_id, "agent_token": agent_token}

    @application.post("/check-transaction")
    def check_transaction_api(
        data: TransactionInput,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, object]:
        agent_token = _bearer_token(credentials)
        if agent_token is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing agent token.",
            )
        try:
            decision = get_store().evaluate_and_reserve_authenticated(
                data.policy_id,
                agent_token,
                data.amount,
                data.recipient,
                data.request_id,
            )
        except IdempotencyConflict as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        if decision is None:
            # Do not reveal whether the policy ID exists or the token is invalid.
            raise HTTPException(status_code=401, detail="Invalid or missing agent token.")
        return decision.to_dict()

    @application.post("/gateway/operations")
    def submit_gateway_operation(
        data: GatewayOperationInput,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, object]:
        agent_token = _bearer_token(credentials)
        if agent_token is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing agent token.",
            )

        try:
            # This authenticated lookup supplies the policy's immutable chain
            # context. The store reauthenticates atomically when it reserves the
            # budget and enqueues the job; this HTTP request never invokes an executor.
            policy = get_store().get_policy_authenticated(data.policy_id, agent_token)
            if policy is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or missing agent token.",
                )
            if policy.chain_id is not None and policy.chain_id.startswith("eip155:"):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="EVM policies must use /gateway/evm/operations.",
                )
            if idempotency_key is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="The Idempotency-Key header is required.",
                )
            if not isinstance(data.amount, str):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Transaction amount must be provided as a decimal string.",
                )
            if not isinstance(data.recipient, str):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="Recipient must be provided as a string.",
                )

            intent = ActionIntent(
                data.policy_id,
                data.amount,
                data.recipient,
                chain_id=policy.chain_id,
            )
            operation = get_store().begin_gateway_operation(
                intent,
                agent_token,
                idempotency_key,
            )
            if operation is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or missing agent token.",
                )
            execution_status = operation["execution_status"]
        except GatewayAuthenticationError as error:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing agent token.",
            ) from error
        except IdempotencyConflict as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(error)) from error
        except sqlite3.Error as error:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Gateway storage is temporarily unavailable.",
            ) from error

        return {
            "operation_id": operation["operation_id"],
            "policy_id": operation["policy_id"],
            "status": operation["status"],
            "execution_status": execution_status or "NOT_QUEUED",
            "allowed": operation["allowed"],
            "reason_code": operation["reason_code"],
            "reason": operation["reason"],
            "result": operation["result"],
            "created_at": operation["created_at"],
            "updated_at": operation["updated_at"],
        }

    @application.post("/gateway/evm/operations")
    def submit_evm_gateway_operation(
        data: EVMGatewayOperationInput,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ) -> dict[str, object]:
        agent_token = _bearer_token(credentials)
        if agent_token is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing agent token.",
            )

        try:
            policy = get_store().get_policy_authenticated(data.policy_id, agent_token)
            if policy is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or missing agent token.",
                )
            if idempotency_key is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="The Idempotency-Key header is required.",
                )
            if not isinstance(data.from_address, str) or not isinstance(data.to, str):
                raise ValueError("EVM sender and recipient must be provided as strings.")

            transaction = EVMTransaction(
                from_address=data.from_address,
                to=data.to,
                nonce=data.nonce,
                max_priority_fee_per_gas=data.max_priority_fee_per_gas,
                max_fee_per_gas=data.max_fee_per_gas,
                gas_limit=data.gas_limit,
                value=data.value,
            )
            operation = get_store().begin_evm_gateway_operation(
                data.policy_id,
                transaction,
                agent_token,
                idempotency_key,
            )
            if operation is None:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or missing agent token.",
                )
        except GatewayAuthenticationError as error:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing agent token.",
            ) from error
        except IdempotencyConflict as error:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(error)) from error
        except ValueError as error:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(error)) from error
        except sqlite3.Error as error:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Gateway storage is temporarily unavailable.",
            ) from error

        return {
            "operation_id": operation["operation_id"],
            "policy_id": operation["policy_id"],
            "status": operation["status"],
            "execution_status": "NOT_QUEUED",
            "allowed": operation["allowed"],
            "reason_code": operation["reason_code"],
            "reason": operation["reason"],
            "tx_digest": transaction.tx_digest,
            "authorization_status": operation.get("authorization_status") or (
                "ACTIVE" if operation["allowed"] else "NOT_ISSUED"
            ),
            "maximum_gas_cost_wei": str(transaction.maximum_gas_cost),
            "maximum_debit_wei": str(transaction.maximum_debit),
            "created_at": operation["created_at"],
            "updated_at": operation["updated_at"],
        }


    @application.post("/gateway/evm/operations/{operation_id}/revoke-authorization")
    def revoke_evm_gateway_authorization(
        operation_id: str,
        data: EVMAuthorizationRevocationInput,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, object]:
        require_admin(credentials)
        try:
            result = get_store().revoke_evm_authorization(
                operation_id,
                data.reason,
            )
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except RuntimeError as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except sqlite3.Error as error:
            raise HTTPException(
                status_code=503,
                detail="Gateway storage is temporarily unavailable.",
            ) from error

        if result is None:
            raise HTTPException(status_code=404, detail="EVM authorization not found.")

        return {
            "operation_id": result["operation_id"],
            "authorization_status": "REVOKED",
            "revoked_at": result["revoked_at"],
            "already_revoked": result["already_revoked"],
        }


    @application.get("/gateway/operations/{operation_id}")
    def get_gateway_operation(
        operation_id: str,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, object]:
        require_admin(credentials)
        try:
            operation = get_store().get_gateway_operation_by_id(operation_id)
        except sqlite3.Error as error:
            raise HTTPException(status_code=503, detail="Gateway storage is temporarily unavailable.") from error
        if operation is None:
            raise HTTPException(status_code=404, detail="Gateway operation not found.")
        response = {
            key: operation[key]
            for key in (
                "operation_id", "policy_id", "status", "reservation_status",
                "authorization_status", "allowed", "reason_code", "reason",
                "result", "created_at", "updated_at",
            )
        }
        response["execution_status"] = operation["execution_status"] or "NOT_QUEUED"
        return response

    @application.get("/gateway/operations/{operation_id}/events")
    def get_gateway_operation_events(
        operation_id: str,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, object]:
        require_admin(credentials)
        try:
            events = get_store().list_gateway_operation_events(operation_id)
        except sqlite3.Error as error:
            raise HTTPException(status_code=503, detail="Gateway storage is temporarily unavailable.") from error
        if events is None:
            raise HTTPException(status_code=404, detail="Gateway operation not found.")
        return {"operation_id": operation_id, "events": events}

    @application.get("/gateway/operations/{operation_id}/events/verify")
    def verify_gateway_operation_events(
        operation_id: str,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, object]:
        require_admin(credentials)
        try:
            result = get_store().verify_gateway_operation_events(operation_id)
        except sqlite3.Error as error:
            raise HTTPException(status_code=503, detail="Gateway storage is temporarily unavailable.") from error
        if result is None:
            raise HTTPException(status_code=404, detail="Gateway operation not found.")
        return {"operation_id": operation_id, **result}

    @application.post("/gateway/operations/recover-stale")
    def recover_stale_gateway_operations(
        data: GatewayStaleRecoveryInput,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, object]:
        require_admin(credentials)
        try:
            recovered = get_store().recover_stale_gateway_operations(
                data.stale_after_seconds,
                limit=data.limit,
                actor_id="owner-api",
                reason=data.reason,
            )
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except sqlite3.Error as error:
            raise HTTPException(status_code=503, detail="Gateway storage is temporarily unavailable.") from error
        return {
            "recovered_count": len(recovered),
            "operation_ids": recovered,
            "status": "UNKNOWN",
            "note": "Recovery does not retry execution or release budget reservations.",
        }

    @application.post("/gateway/operations/{operation_id}/reconcile")
    def reconcile_gateway_operation(
        operation_id: str,
        data: GatewayReconciliationInput,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, object]:
        require_admin(credentials)
        try:
            changed = get_store().reconcile_gateway_operation_unknown(
                operation_id, "owner", data.reason
            )
            operation = get_store().get_gateway_operation_by_id(operation_id)
        except sqlite3.Error as error:
            raise HTTPException(status_code=503, detail="Gateway storage is temporarily unavailable.") from error
        if operation is None:
            raise HTTPException(status_code=404, detail="Gateway operation not found.")
        if not changed:
            raise HTTPException(
                status_code=409,
                detail="Only an EXECUTING operation can be reconciled to UNKNOWN.",
            )
        return {
            "operation_id": operation_id,
            "status": operation["status"],
            "reconciled": True,
            "note": "UNKNOWN does not authorize another execution attempt.",
        }


    @application.post("/gateway/checkpoints/export")
    def export_gateway_checkpoint(
        data: GatewayCheckpointExportInput,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> Response:
        require_admin(credentials)
        try:
            checkpoint_json = create_gateway_checkpoint(
                get_store(), data.previous_checkpoint_json
            )
        except CheckpointIntegrityError as error:
            raise HTTPException(status_code=503, detail=str(error)) from error
        except CheckpointError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except (sqlite3.Error, RuntimeError) as error:
            raise HTTPException(
                status_code=503, detail="Gateway checkpoint storage is unavailable or inconsistent."
            ) from error
        return Response(content=checkpoint_json, media_type="application/json")

    @application.post("/gateway/checkpoints/verify")
    def verify_gateway_checkpoint_api(
        data: GatewayCheckpointVerifyInput,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, object]:
        require_admin(credentials)
        try:
            return verify_gateway_checkpoint(
                get_store(), data.checkpoint_json, data.previous_checkpoint_json
            )
        except sqlite3.Error as error:
            raise HTTPException(
                status_code=503, detail="Gateway storage is temporarily unavailable."
            ) from error

    @application.get("/gateway/evm/finality")
    def get_evm_finality_control_state(
        limit: int = 50,
        offset: int = 0,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, object]:
        """Expose bounded Sepolia incident and pause evidence to the owner."""
        require_admin(credentials)
        try:
            return get_store().get_evm_finality_control_state(limit=limit, offset=offset)
        except ValueError as error:
            raise HTTPException(status_code=422, detail=str(error)) from error
        except sqlite3.Error as error:
            raise HTTPException(
                status_code=503,
                detail="EVM finality state is temporarily unavailable.",
            ) from error

    @application.post("/gateway/evm/finality/reconcile")
    def reconcile_evm_finality(
        data: EVMFinalityReconciliationInput,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, object]:
        """Retired generic resume path; only outcome-specific reconciliation may unpause."""
        require_admin(credentials)
        raise HTTPException(
            status_code=409,
            detail="Generic finality reconciliation is disabled; use the outcome-specific fail-closed recovery path.",
        )
        if finality_verifier is None:
            raise HTTPException(
                status_code=503,
                detail="Dual-provider Sepolia verification is not configured.",
            )
        store_instance = get_store()
        try:
            control_state = store_instance.get_evm_finality_control_state(limit=1, offset=0)
            active_pause = control_state["active_pause"]
            if active_pause is None:
                raise HTTPException(status_code=409, detail="Sepolia is not paused.")
            if active_pause["incident_id"] != data.incident_id:
                raise HTTPException(
                    status_code=409,
                    detail="The supplied incident is not the active Sepolia pause.",
                )
            snapshot = store_instance.get_evm_finality_reconciliation_snapshot(limit=100)
        except HTTPException:
            raise
        except (ValueError, RuntimeError) as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except sqlite3.Error as error:
            raise HTTPException(
                status_code=503, detail="EVM finality state is temporarily unavailable."
            ) from error

        if not snapshot["complete"]:
            raise HTTPException(
                status_code=409,
                detail="Reconciliation is bounded to 100 accepted settlements; the chain remains paused.",
            )
        settlement_count = int(snapshot["settlement_count"])
        if settlement_count * finality_verifier.overall_timeout_seconds > 60:
            raise HTTPException(
                status_code=409,
                detail="The complete recheck exceeds the 60-second request budget; the chain remains paused.",
            )

        reconciliation_id = uuid.uuid4().hex
        for settlement in snapshot["settlements"]:
            settlement_id = str(settlement["settlement_id"])
            if settlement["snapshot_error"] is not None or settlement["transaction"] is None:
                failure_type = "PERSISTED_EVIDENCE_INVALID"
                error_code = "PERSISTED_EVIDENCE_INVALID"
                observations = "[]"
                try:
                    store_instance.record_evm_finality_incident(
                        settlement_id,
                        failure_type,
                        {
                            "error_code": error_code,
                            "settlement_id": settlement_id,
                            "transaction_hash": str(settlement["tx_hash"]),
                            "accepted_checkpoint_number": str(settlement["accepted_checkpoint_number"]),
                            "accepted_checkpoint_hash": str(settlement["accepted_checkpoint_hash"]),
                            "provider_observations": observations,
                            "observed_at": datetime.now(timezone.utc).isoformat(),
                        },
                    )
                except (ValueError, sqlite3.Error) as error:
                    raise HTTPException(
                        status_code=503, detail="Failed to persist reconciliation failure evidence."
                    ) from error
                raise HTTPException(
                    status_code=409,
                    detail="Persisted authorization evidence is invalid; Sepolia remains paused.",
                )

            try:
                verified = finality_verifier.verify_persisted_settlement(
                    str(settlement["tx_hash"]),
                    settlement["transaction"],
                    int(settlement["accepted_checkpoint_number"]),
                    str(settlement["accepted_checkpoint_hash"]),
                    int(settlement["receipt_block_number"]),
                    str(settlement["receipt_block_hash"]),
                )
            except RPCProviderError as error:
                provider_observations = json.dumps(
                    [
                        {
                            "provider_id": provider_id,
                            "block_number": block_number,
                            "block_hash": block_hash,
                        }
                        for provider_id, block_number, block_hash in error.observations
                    ],
                    ensure_ascii=True,
                    separators=(",", ":"),
                    sort_keys=True,
                )
                try:
                    store_instance.record_evm_finality_incident(
                        settlement_id,
                        "FINALITY_RECHECK_FAILED",
                        {
                            "error_code": error.code.value,
                            "provider_id": error.provider_id,
                            "settlement_id": settlement_id,
                            "transaction_hash": str(settlement["tx_hash"]),
                            "accepted_checkpoint_number": str(settlement["accepted_checkpoint_number"]),
                            "accepted_checkpoint_hash": str(settlement["accepted_checkpoint_hash"]),
                            "provider_observations": provider_observations,
                            "observed_at": datetime.now(timezone.utc).isoformat(),
                        },
                    )
                except (ValueError, sqlite3.Error) as persist_error:
                    raise HTTPException(
                        status_code=503, detail="Failed to persist reconciliation failure evidence."
                    ) from persist_error
                raise HTTPException(
                    status_code=409,
                    detail=f"Settlement re-verification failed ({error.code.value}); Sepolia remains paused.",
                ) from error
            except ValueError as error:
                try:
                    store_instance.record_evm_finality_incident(
                        settlement_id,
                        "PERSISTED_EVIDENCE_INVALID",
                        {
                            "error_code": "PERSISTED_EVIDENCE_INVALID",
                            "settlement_id": settlement_id,
                            "transaction_hash": str(settlement["tx_hash"]),
                            "accepted_checkpoint_number": str(settlement["accepted_checkpoint_number"]),
                            "accepted_checkpoint_hash": str(settlement["accepted_checkpoint_hash"]),
                            "provider_observations": "[]",
                            "observed_at": datetime.now(timezone.utc).isoformat(),
                        },
                    )
                except (ValueError, sqlite3.Error) as persist_error:
                    raise HTTPException(
                        status_code=503, detail="Failed to persist invalid-evidence incident."
                    ) from persist_error
                raise HTTPException(
                    status_code=409,
                    detail="Persisted settlement evidence failed validation; Sepolia remains paused.",
                ) from error
            except Exception as error:
                raise HTTPException(
                    status_code=503,
                    detail="Finality verification is unavailable; Sepolia remains paused.",
                ) from error

            evidence = {
                "transaction_hash": str(settlement["tx_hash"]),
                "verified_checkpoint_number": str(verified.chain_state.checkpoint_number),
                "verified_checkpoint_hash": verified.chain_state.checkpoint_hash,
                "provider_ids": json.dumps(verified.chain_state.provider_ids, separators=(",", ":")),
                "finalized_heights": json.dumps(verified.chain_state.finalized_heights, separators=(",", ":")),
                "verified_inclusion_number": str(verified.inclusion_block.number),
                "verified_inclusion_hash": verified.inclusion_block.block_hash,
                "observed_at": verified.chain_state.observed_at.astimezone(timezone.utc).isoformat(),
            }
            try:
                store_instance.record_evm_finality_reconciliation_check(
                    reconciliation_id=reconciliation_id,
                    settlement_id=settlement_id,
                    expected_pause_incident_id=data.incident_id,
                    expected_snapshot_digest=str(snapshot["snapshot_digest"]),
                    expected_incident_watermark=int(snapshot["incident_watermark"]),
                    evidence=evidence,
                )
            except (ValueError, RuntimeError) as error:
                raise HTTPException(status_code=409, detail=str(error)) from error
            except sqlite3.Error as error:
                raise HTTPException(
                    status_code=503,
                    detail="Failed to persist successful reconciliation evidence.",
                ) from error

        try:
            result = store_instance.complete_evm_finality_reconciliation(
                expected_pause_incident_id=data.incident_id,
                expected_snapshot_digest=str(snapshot["snapshot_digest"]),
                expected_incident_watermark=int(snapshot["incident_watermark"]),
                reconciliation_id=reconciliation_id,
                verified_settlement_count=settlement_count,
                actor_id="owner-api",
                reason=data.reason,
            )
        except (ValueError, RuntimeError) as error:
            raise HTTPException(status_code=409, detail=str(error)) from error
        except sqlite3.Error as error:
            raise HTTPException(
                status_code=503,
                detail="The reconciliation record could not be committed; Sepolia remains paused.",
            ) from error
        return {
            "status": "RESUMED",
            "active_pause": None,
            "resolution_id": result["resolution_id"],
            "reconciliation_id": reconciliation_id,
            "verified_settlement_count": result["verified_settlement_count"],
            "actor_id": result["actor_id"],
            "resolved_at": result["resolved_at"],
            "note": "Every accepted settlement was rechecked against both configured providers. This is corroboration, not cryptographic consensus proof.",
        }

    return application


# Simulation only: this app never signs or submits transactions or accesses wallets.
app = create_app()
