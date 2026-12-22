import asyncio
import hashlib
import importlib
import json
import sqlite3
from datetime import datetime, timezone

import pytest
from httpx import ASGITransport, AsyncClient

import agentguard.api as api_module
from agentguard.api import create_app
from agentguard.policy import Policy
from agentguard.storage import SQLitePolicyStore


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def admin_token():
    return "test-admin-token"


@pytest.fixture
def app(tmp_path, admin_token):
    store = SQLitePolicyStore(tmp_path / "p.db")
    application = create_app(store, admin_token)
    application.state.store = store
    return application


async def create_policy(client, token, payload=None):
    payload = payload or {
        "max_transaction": "100",
        "daily_limit": "500",
        "allowed_recipients": ["Alice", "Bob"],
    }
    payload = dict(payload)
    if payload.get("chain_id") == "eip155:11155111" and "max_gas_cost" not in payload:
        # Unrelated legacy EVM endpoint tests use permissive caps; dedicated
        # gas-policy tests supply and assert restrictive values explicitly.
        uint256_max = "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        payload.update({
            "max_gas_cost": uint256_max,
            "max_gas_limit": uint256_max,
            "max_fee_per_gas": uint256_max,
        })
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return await client.post("/policies", json=payload, headers=headers)


def tx(policy_id, key, amount="10", recipient="Alice"):
    return {
        "policy_id": policy_id,
        "request_id": key,
        "amount": amount,
        "recipient": recipient,
    }


async def check(client, policy_id, key, token, amount="10", recipient="Alice"):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return await client.post(
        "/check-transaction",
        json=tx(policy_id, key, amount, recipient),
        headers=headers,
    )


@pytest.mark.anyio
async def test_owner_can_create_policy_and_receives_agent_token(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await create_policy(client, admin_token)

    body = response.json()
    assert response.status_code == 201
    assert body["daily_limit"] == "500"
    assert body["allowed_recipients"] == ["alice", "bob"]
    assert "chain_id" not in body  # Keep the legacy response shape unchanged.
    assert isinstance(body["agent_token"], str) and len(body["agent_token"]) >= 40


@pytest.mark.anyio
async def test_new_policies_receive_unique_agent_tokens(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        first = (await create_policy(client, admin_token)).json()
        second = (await create_policy(client, admin_token)).json()

    assert first["agent_token"] != second["agent_token"]


@pytest.mark.anyio
async def test_only_agent_token_hash_is_stored(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()

    connection = app.state.store._connect()
    try:
        row = connection.execute(
            "SELECT agent_token_hash FROM policies WHERE policy_id = ?",
            (created["policy_id"],),
        ).fetchone()
    finally:
        connection.close()

    assert row["agent_token_hash"] != created["agent_token"]
    assert len(row["agent_token_hash"]) == 64
    assert app.state.store.authenticate_agent(created["policy_id"], created["agent_token"])


@pytest.mark.anyio
async def test_policy_creation_rejects_missing_token(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await create_policy(client, None)
    assert response.status_code == 401


@pytest.mark.anyio
async def test_policy_creation_rejects_wrong_token(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await create_policy(client, "wrong")
    assert response.status_code == 401


@pytest.mark.anyio
async def test_unset_admin_token_fails_closed(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTGUARD_ADMIN_TOKEN", raising=False)
    app = create_app(SQLitePolicyStore(tmp_path / "p.db"))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await create_policy(client, "any")
    assert response.status_code == 401


@pytest.mark.anyio
async def test_check_rejects_missing_agent_token(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        response = await check(client, created["policy_id"], "one", None)
    assert response.status_code == 401


@pytest.mark.anyio
async def test_check_rejects_invalid_agent_token(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        response = await check(client, created["policy_id"], "one", "not-the-token")
    assert response.status_code == 401


@pytest.mark.anyio
async def test_agent_token_is_bound_to_its_policy(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        first = (await create_policy(client, admin_token)).json()
        second = (await create_policy(client, admin_token)).json()
        response = await check(
            client, second["policy_id"], "cross-policy", first["agent_token"]
        )
    assert response.status_code == 401


@pytest.mark.anyio
async def test_unknown_policy_and_invalid_token_both_return_401(app):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await check(client, "does-not-exist", "one", "invalid")
    assert response.status_code == 401


@pytest.mark.anyio
async def test_valid_agent_token_can_check_and_reserve_budget(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (
            await create_policy(
                client,
                admin_token,
                {
                    "max_transaction": "1000",
                    "daily_limit": "500",
                    "allowed_recipients": ["Alice", "Bob"],
                },
            )
        ).json()
        first = await check(
            client, created["policy_id"], "one", created["agent_token"], "300"
        )
        second = await check(
            client, created["policy_id"], "two", created["agent_token"], "250"
        )

    assert first.json()["allowed"] is True
    assert second.json()["reason_code"] == "daily_limit_exceeded"


@pytest.mark.anyio
async def test_owner_can_rotate_agent_token_and_old_token_is_invalidated(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        rotated = await client.post(
            f"/policies/{created['policy_id']}/rotate-agent-token",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        old_check = await check(
            client, created["policy_id"], "old", created["agent_token"]
        )
        new_check = await check(
            client, created["policy_id"], "new", rotated.json()["agent_token"]
        )

    assert rotated.status_code == 200
    assert rotated.json()["agent_token"] != created["agent_token"]
    assert old_check.status_code == 401
    assert new_check.status_code == 200


@pytest.mark.anyio
async def test_token_rotation_requires_owner_authentication(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        response = await client.post(
            f"/policies/{created['policy_id']}/rotate-agent-token",
            headers={"Authorization": "Bearer wrong"},
        )
    assert response.status_code == 401


@pytest.mark.anyio
async def test_rotation_of_unknown_policy_returns_404(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/policies/missing/rotate-agent-token",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
    assert response.status_code == 404


@pytest.mark.anyio
async def test_caller_cannot_supply_daily_spent(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        payload = tx(created["policy_id"], "one")
        payload["daily_spent"] = "0"
        response = await client.post(
            "/check-transaction",
            json=payload,
            headers={"Authorization": f"Bearer {created['agent_token']}"},
        )
    assert response.status_code == 422


@pytest.mark.anyio
async def test_policy_overrides_are_rejected(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        payload = tx(created["policy_id"], "one", "150")
        payload["daily_limit"] = "1000"
        response = await client.post(
            "/check-transaction",
            json=payload,
            headers={"Authorization": f"Bearer {created['agent_token']}"},
        )
    assert response.status_code == 422


@pytest.mark.anyio
async def test_api_retry_is_idempotent(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (
            await create_policy(
                client,
                admin_token,
                {
                    "max_transaction": "1000",
                    "daily_limit": "500",
                    "allowed_recipients": ["Alice", "Bob"],
                },
            )
        ).json()
        first = await check(client, created["policy_id"], "retry", created["agent_token"], "300")
        retry = await check(client, created["policy_id"], "retry", created["agent_token"], "300")
        next_request = await check(client, created["policy_id"], "next", created["agent_token"], "250")

    assert first.json() == retry.json()
    assert next_request.json()["reason_code"] == "daily_limit_exceeded"


@pytest.mark.anyio
async def test_concurrent_api_retries_with_same_request_id_reserve_once(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (
            await create_policy(
                client,
                admin_token,
                {
                    "max_transaction": "1000",
                    "daily_limit": "500",
                    "allowed_recipients": ["Alice", "Bob"],
                },
            )
        ).json()

        responses = await asyncio.gather(
            *[
                check(
                    client,
                    created["policy_id"],
                    "concurrent-retry",
                    created["agent_token"],
                    "300",
                )
                for _ in range(8)
            ]
        )
        next_request = await check(
            client,
            created["policy_id"],
            "after-concurrent-retry",
            created["agent_token"],
            "250",
        )

    assert all(response.status_code == 200 for response in responses)
    assert all(response.json() == responses[0].json() for response in responses)
    assert responses[0].json()["allowed"] is True
    assert next_request.status_code == 200
    assert next_request.json()["reason_code"] == "daily_limit_exceeded"


@pytest.mark.anyio
async def test_reused_request_id_with_different_payload_returns_409(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        await check(client, created["policy_id"], "same", created["agent_token"])
        response = await check(
            client, created["policy_id"], "same", created["agent_token"], "11"
        )
    assert response.status_code == 409


@pytest.mark.anyio
async def test_negative_amount_rejected(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        response = await check(
            client, created["policy_id"], "negative", created["agent_token"], "-1"
        )
    assert response.status_code == 422


@pytest.mark.anyio
async def test_empty_recipient_rejected(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        response = await check(
            client, created["policy_id"], "empty", created["agent_token"], recipient="   "
        )
    assert response.status_code == 422


def test_existing_database_migrates_and_legacy_policy_needs_rotation(tmp_path):
    path = tmp_path / "legacy.db"
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            """CREATE TABLE policies (
                policy_id TEXT PRIMARY KEY,
                max_transaction TEXT NOT NULL,
                daily_limit TEXT NOT NULL,
                allowed_recipients TEXT NOT NULL,
                created_at TEXT NOT NULL
            )"""
        )
        connection.execute(
            "INSERT INTO policies VALUES (?, ?, ?, ?, ?)",
            ("legacy-policy", "100", "500", '["alice"]', datetime.now(timezone.utc).isoformat()),
        )
        connection.commit()
    finally:
        connection.close()

    store = SQLitePolicyStore(path)
    assert store.get_policy("legacy-policy") is not None
    assert not store.authenticate_agent("legacy-policy", "any-token")
    assert store.rotate_agent_token("legacy-policy", "a" * 64)
    assert store.authenticate_agent("legacy-policy", "a-token-that-does-not-match") is False


@pytest.mark.anyio
async def test_default_database_is_lazy(tmp_path, monkeypatch):
    path = tmp_path / "configured" / "db.sqlite"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(path))
    importlib.reload(api_module)
    assert not path.exists()
    app = api_module.create_app(admin_token="test-admin-token")
    assert not path.exists()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get("/")).status_code == 200
        assert not path.exists()
        created = await create_policy(client, "test-admin-token")
    assert created.status_code == 201
    assert path.is_file()


def test_injected_store_does_not_create_default_database(tmp_path, monkeypatch):
    path = tmp_path / "default.db"
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(path))
    create_app(SQLitePolicyStore(tmp_path / "injected.db"), "test-admin-token")
    assert not path.exists()


@pytest.mark.anyio
async def test_create_evm_policy_and_reject_legacy_check_endpoint(app, admin_token):
    address = "0x" + "11" * 20
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created_response = await create_policy(
            client,
            admin_token,
            {
                "max_transaction": "100",
                "daily_limit": "1000000",
                "allowed_recipients": [address],
                "chain_id": "eip155:11155111",
            },
        )
        created = created_response.json()
        response = await check(
            client,
            created["policy_id"],
            "evm-case",
            created["agent_token"],
            recipient=address,
        )

    assert created_response.status_code == 201
    assert created["chain_id"] == "eip155:11155111"
    assert created["allowed_recipients"] == [address]
    assert response.status_code == 422
    assert "EVM transaction evaluation" in response.json()["detail"]


@pytest.mark.anyio
async def test_create_evm_policy_rejects_malformed_allowlist_address(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await create_policy(
            client,
            admin_token,
            {
                "max_transaction": "100",
                "daily_limit": "500",
                "allowed_recipients": ["Alice"],
                "chain_id": "eip155:1",
            },
        )

    assert response.status_code == 422


@pytest.mark.anyio
async def test_create_policy_rejects_unsupported_chain_namespace(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await create_policy(
            client,
            admin_token,
            {
                "max_transaction": "100",
                "daily_limit": "500",
                "allowed_recipients": ["Alice"],
                "chain_id": "solana:mainnet",
            },
        )

    assert response.status_code == 422


@pytest.mark.anyio
async def test_check_evm_policy_rejects_malformed_recipient(app, admin_token):
    address = "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (
            await create_policy(
                client,
                admin_token,
                {
                    "max_transaction": "100",
                    "daily_limit": "500",
                    "allowed_recipients": [address],
                    "chain_id": "eip155:11155111",
                },
            )
        ).json()
        response = await check(
            client,
            created["policy_id"],
            "bad-evm-address",
            created["agent_token"],
            recipient="not-an-address",
        )

    assert response.status_code == 422


@pytest.mark.anyio
async def test_check_transaction_uses_atomic_storage_authentication(app, admin_token, monkeypatch):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()

        def separate_authentication_must_not_be_used(*args, **kwargs):
            raise AssertionError("API must not authenticate outside the reservation transaction")

        monkeypatch.setattr(
            app.state.store, "authenticate_agent", separate_authentication_must_not_be_used
        )
        response = await check(
            client, created["policy_id"], "atomic-auth", created["agent_token"]
        )

    assert response.status_code == 200
    assert response.json()["allowed"] is True



def test_bearer_authentication_is_declared_in_openapi(app):
    schema = app.openapi()

    assert schema["components"]["securitySchemes"]["HTTPBearer"] == {
        "type": "http",
        "scheme": "bearer",
    }

    for path in (
        "/policies",
        "/policies/{policy_id}/rotate-agent-token",
        "/check-transaction",
        "/gateway/operations",
    ):
        assert {"HTTPBearer": []} in schema["paths"][path]["post"]["security"]

@pytest.mark.anyio
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("max_transaction", 0.1),
        ("max_transaction", 1),
        ("max_transaction", True),
        ("daily_limit", 0.1),
        ("daily_limit", 1),
        ("daily_limit", True),
    ],
)
async def test_policy_creation_rejects_json_numeric_money_values(
    app, admin_token, field, value
):
    payload = {
        "max_transaction": "100",
        "daily_limit": "500",
        "allowed_recipients": ["Alice", "Bob"],
    }
    payload[field] = value

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await create_policy(client, admin_token, payload)

    assert response.status_code == 422


@pytest.mark.anyio
@pytest.mark.parametrize("value", [0.1, 1, True])
async def test_transaction_api_rejects_json_numeric_amount_without_reserving(
    app, admin_token, value
):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()

        rejected = await check(
            client,
            created["policy_id"],
            "strict-decimal-input",
            created["agent_token"],
            amount=value,
        )
        accepted = await check(
            client,
            created["policy_id"],
            "strict-decimal-input",
            created["agent_token"],
            amount="10",
        )

    assert rejected.status_code == 422
    assert accepted.status_code == 200
    assert accepted.json()["allowed"] is True



def gateway_headers(token, idempotency_key):
    headers = {"Idempotency-Key": idempotency_key}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def submit_gateway(
    client,
    policy_id,
    idempotency_key,
    token,
    amount="10",
    recipient="Alice",
    extra=None,
):
    payload = {
        "policy_id": policy_id,
        "amount": amount,
        "recipient": recipient,
    }
    if extra:
        payload.update(extra)
    return await client.post(
        "/gateway/operations",
        json=payload,
        headers=gateway_headers(token, idempotency_key),
    )


async def submit_evm_gateway(
    client,
    policy_id,
    idempotency_key,
    token,
    *,
    nonce=1,
    value=100,
    max_fee_per_gas=10,
    recipient=None,
):
    return await client.post(
        "/gateway/evm/operations",
        json={
            "policy_id": policy_id,
            "from_address": "0x" + "22" * 20,
            "to": recipient or ("0x" + "11" * 20),
            "nonce": nonce,
            "max_priority_fee_per_gas": 1,
            "max_fee_per_gas": max_fee_per_gas,
            "gas_limit": 21_000,
            "value": value,
        },
        headers=gateway_headers(token, idempotency_key),
    )


@pytest.mark.anyio
async def test_gateway_endpoint_queues_allowed_action_without_inline_execution(app, admin_token, monkeypatch):
    calls = []

    class CountingExecutor:
        def __call__(self, intent, operation_id):
            calls.append((intent, operation_id))
            return None

    monkeypatch.setattr(api_module, "PrintOnlyExecutor", CountingExecutor)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        response = await submit_gateway(
            client, created["policy_id"], "gateway-allowed", created["agent_token"]
        )

    body = response.json()
    assert response.status_code == 200
    assert body["status"] == "APPROVED"
    assert body["execution_status"] == "QUEUED"
    assert body["allowed"] is True
    assert body["operation_id"]
    assert calls == []
    assert app.state.store.get_gateway_execution_status(body["operation_id"]) == "QUEUED"


@pytest.mark.anyio
async def test_api_enqueue_then_separate_worker_completes_operation(app, admin_token):
    from agentguard.gateway import ExecutionOutcome, OperationStatus
    from agentguard.worker import ExecutionWorker

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        submitted = await submit_gateway(
            client, created["policy_id"], "api-worker-integration", created["agent_token"]
        )
        operation_id = submitted.json()["operation_id"]
        assert submitted.json()["status"] == "APPROVED"
        assert submitted.json()["execution_status"] == "QUEUED"

        worker = ExecutionWorker(
            app.state.store,
            lambda intent, operation_id: ExecutionOutcome(OperationStatus.SUCCEEDED),
            "integration-worker",
        )
        assert worker.run_once() == operation_id
        inspected = await client.get(
            f"/gateway/operations/{operation_id}",
            headers={"Authorization": f"Bearer {admin_token}"},
        )

    assert inspected.status_code == 200
    assert inspected.json()["status"] == "SUCCEEDED"
    assert inspected.json()["execution_status"] == "COMPLETED"
    assert inspected.json()["reservation_status"] == "SETTLED"


@pytest.mark.anyio
async def test_gateway_endpoint_denial_never_calls_executor(app, admin_token, monkeypatch):
    calls = []

    class CountingExecutor:
        def __call__(self, intent, operation_id):
            calls.append(operation_id)

    monkeypatch.setattr(api_module, "PrintOnlyExecutor", CountingExecutor)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (
            await create_policy(
                client,
                admin_token,
                {
                    "max_transaction": "5",
                    "daily_limit": "100",
                    "allowed_recipients": ["Alice"],
                },
            )
        ).json()
        response = await submit_gateway(
            client,
            created["policy_id"],
            "gateway-denied",
            created["agent_token"],
            amount="10",
        )

    assert response.status_code == 200
    assert response.json()["status"] == "DENIED"
    assert response.json()["allowed"] is False
    assert calls == []


@pytest.mark.anyio
async def test_gateway_endpoint_retry_is_idempotent_and_conflict_returns_409(
    app, admin_token, monkeypatch
):
    calls = []

    class CountingExecutor:
        def __call__(self, intent, operation_id):
            calls.append(operation_id)

    monkeypatch.setattr(api_module, "PrintOnlyExecutor", CountingExecutor)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        first = await submit_gateway(
            client, created["policy_id"], "gateway-retry", created["agent_token"]
        )
        retry = await submit_gateway(
            client, created["policy_id"], "gateway-retry", created["agent_token"]
        )
        conflict = await submit_gateway(
            client,
            created["policy_id"],
            "gateway-retry",
            created["agent_token"],
            amount="11",
        )

    assert first.status_code == retry.status_code == 200
    assert first.json() == retry.json()
    assert conflict.status_code == 409
    assert calls == []
    assert first.json()["execution_status"] == "QUEUED"


@pytest.mark.anyio
async def test_gateway_endpoint_rejects_missing_invalid_and_cross_policy_tokens(
    app, admin_token
):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        first = (await create_policy(client, admin_token)).json()
        second = (await create_policy(client, admin_token)).json()
        missing = await submit_gateway(
            client, first["policy_id"], "missing-token", None
        )
        invalid = await submit_gateway(
            client, first["policy_id"], "invalid-token", "wrong-token"
        )
        cross_policy = await submit_gateway(
            client, second["policy_id"], "cross-policy", first["agent_token"]
        )
        unknown = await submit_gateway(
            client, "unknown-policy", "unknown-policy", "wrong-token"
        )

    assert [missing.status_code, invalid.status_code, cross_policy.status_code, unknown.status_code] == [
        401, 401, 401, 401
    ]
    assert missing.json() == invalid.json() == cross_policy.json() == unknown.json()


@pytest.mark.anyio
@pytest.mark.parametrize("amount", [0.1, 1, True, "NaN", "Infinity", "-1", "not-a-number"])
async def test_gateway_endpoint_rejects_invalid_money_without_reserving(
    app, admin_token, amount
):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        response = await submit_gateway(
            client,
            created["policy_id"],
            "invalid-gateway-amount",
            created["agent_token"],
            amount=amount,
        )

    assert response.status_code == 422
    connection = app.state.store._connect()
    try:
        count = connection.execute(
            "SELECT COUNT(*) FROM gateway_operations"
        ).fetchone()[0]
    finally:
        connection.close()
    assert count == 0


@pytest.mark.anyio
async def test_gateway_endpoint_authenticates_before_money_validation(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        response = await submit_gateway(
            client,
            created["policy_id"],
            "invalid-token-numeric-amount",
            "wrong-token",
            amount=1,
        )

    assert response.status_code == 401


@pytest.mark.anyio
async def test_gateway_endpoint_requires_idempotency_key(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        response = await client.post(
            "/gateway/operations",
            json={
                "policy_id": created["policy_id"],
                "amount": "10",
                "recipient": "Alice",
            },
            headers={"Authorization": f"Bearer {created['agent_token']}"},
        )

    assert response.status_code == 422


@pytest.mark.anyio
@pytest.mark.parametrize(
    "extra",
    [
        {"chain_id": "eip155:1"},
        {"daily_spent": "0"},
        {"daily_limit": "1000"},
        {"max_transaction": "1000"},
        {"executor": "arbitrary"},
    ],
)
async def test_gateway_endpoint_rejects_caller_overrides(app, admin_token, extra):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        response = await submit_gateway(
            client,
            created["policy_id"],
            "forbidden-field-" + next(iter(extra)),
            created["agent_token"],
            extra=extra,
        )

    assert response.status_code == 422


@pytest.mark.anyio
async def test_evm_gateway_uses_policy_chain_context_and_validates_recipient(app, admin_token):
    address = "0x" + "11" * 20
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created_response = await create_policy(
            client,
            admin_token,
            {
                "max_transaction": "100",
                "daily_limit": "210100",
                "allowed_recipients": [address],
                "chain_id": "eip155:11155111",
            },
        )
        created = created_response.json()
        valid = await submit_evm_gateway(
            client,
            created["policy_id"],
            "evm-valid",
            created["agent_token"],
            recipient=address,
        )
        invalid = await submit_evm_gateway(
            client,
            created["policy_id"],
            "evm-invalid",
            created["agent_token"],
            recipient="not-an-address",
        )

    assert valid.status_code == 200
    assert valid.json()["status"] == "APPROVED"
    assert valid.json()["execution_status"] == "NOT_QUEUED"
    assert invalid.status_code == 422


@pytest.mark.anyio
async def test_gateway_endpoint_revalidates_token_inside_atomic_enqueue(
    app, admin_token, monkeypatch
):
    calls = []
    new_token = "rotated-before-claim"

    class CountingExecutor:
        def __call__(self, intent, operation_id):
            calls.append(operation_id)

    monkeypatch.setattr(api_module, "PrintOnlyExecutor", CountingExecutor)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        store = app.state.store
        original_begin = store.begin_gateway_operation

        def rotate_then_enqueue(intent, token, idempotency_key):
            store.rotate_agent_token(
                created["policy_id"],
                hashlib.sha256(new_token.encode("utf-8")).hexdigest(),
            )
            return original_begin(intent, token, idempotency_key)

        monkeypatch.setattr(store, "begin_gateway_operation", rotate_then_enqueue)
        response = await submit_gateway(
            client,
            created["policy_id"],
            "rotate-during-gateway",
            created["agent_token"],
        )

    assert response.status_code == 401
    assert calls == []


@pytest.mark.anyio
async def test_gateway_endpoint_storage_failure_during_enqueue_fails_closed(
    app, admin_token, monkeypatch
):
    calls = []

    class CountingExecutor:
        def __call__(self, intent, operation_id):
            calls.append(operation_id)

    monkeypatch.setattr(api_module, "PrintOnlyExecutor", CountingExecutor)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()

        def fail_enqueue(intent, agent_token, idempotency_key):
            raise sqlite3.OperationalError("database unavailable")

        monkeypatch.setattr(app.state.store, "begin_gateway_operation", fail_enqueue)
        response = await submit_gateway(
            client,
            created["policy_id"],
            "gateway-storage-failure",
            created["agent_token"],
        )

    assert response.status_code == 503
    assert calls == []
    operation = app.state.store.get_gateway_operation(
        created["policy_id"], "gateway-storage-failure"
    )
    assert operation is None


@pytest.mark.anyio
async def test_gateway_endpoint_concurrent_retries_enqueue_once(app, admin_token, monkeypatch):
    from threading import Lock
    import time

    calls = []
    lock = Lock()

    class SlowExecutor:
        def __call__(self, intent, operation_id):
            with lock:
                calls.append(operation_id)
            time.sleep(0.05)

    monkeypatch.setattr(api_module, "PrintOnlyExecutor", SlowExecutor)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        responses = await asyncio.gather(
            *[
                submit_gateway(
                    client,
                    created["policy_id"],
                    "gateway-concurrent",
                    created["agent_token"],
                )
                for _ in range(8)
            ]
        )

    assert all(response.status_code == 200 for response in responses)
    assert calls == []
    assert len({response.json()["operation_id"] for response in responses}) == 1
    assert all(response.json()["execution_status"] == "QUEUED" for response in responses)
    assert app.state.store.get_gateway_operation(
        created["policy_id"], "gateway-concurrent"
    )["status"] == "APPROVED"


@pytest.mark.anyio
async def test_gateway_audit_endpoints_require_owner(app, admin_token):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        submitted = await submit_gateway(client, created["policy_id"], "owner-audit", created["agent_token"])
        operation_id = submitted.json()["operation_id"]
        agent_headers = {"Authorization": f"Bearer {created['agent_token']}"}
        denied = await client.get(f"/gateway/operations/{operation_id}", headers=agent_headers)
        denied_events = await client.get(f"/gateway/operations/{operation_id}/events", headers=agent_headers)
        denied_verify = await client.get(f"/gateway/operations/{operation_id}/events/verify", headers=agent_headers)
        denied_reconcile = await client.post(f"/gateway/operations/{operation_id}/reconcile", json={"reason": "checked"}, headers=agent_headers)
        owner_headers = {"Authorization": f"Bearer {admin_token}"}
        read = await client.get(f"/gateway/operations/{operation_id}", headers=owner_headers)
        events = await client.get(f"/gateway/operations/{operation_id}/events", headers=owner_headers)
        verified = await client.get(f"/gateway/operations/{operation_id}/events/verify", headers=owner_headers)
    assert [denied.status_code, denied_events.status_code, denied_verify.status_code, denied_reconcile.status_code] == [401, 401, 401, 401]
    assert read.status_code == events.status_code == verified.status_code == 200
    assert read.json()["reservation_status"] == "RESERVED"
    assert read.json()["execution_status"] == "QUEUED"
    assert events.json()["events"][0]["event_type"] == "OPERATION_CREATED"
    assert verified.json()["valid"] is True
    assert verified.json()["event_count"] == 1
    assert "agent_token" not in read.json()


@pytest.mark.anyio
async def test_owner_can_reconcile_unresolved_operation_to_unknown(app, admin_token):
    from agentguard.intent import ActionIntent

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        store = app.state.store
        pending = store.begin_gateway_operation(ActionIntent(created["policy_id"], "10", "Alice"), created["agent_token"], "pending-owner-reconcile")
        assert store.claim_gateway_operation(pending["operation_id"], created["agent_token"]) is True
        headers = {"Authorization": f"Bearer {admin_token}"}
        missing = await client.post(f"/gateway/operations/{pending['operation_id']}/reconcile", json={"reason": "   "}, headers=headers)
        reconciled = await client.post(f"/gateway/operations/{pending['operation_id']}/reconcile", json={"reason": "Process restarted; outcome unknown."}, headers=headers)
        duplicate = await client.post(f"/gateway/operations/{pending['operation_id']}/reconcile", json={"reason": "Second attempt."}, headers=headers)
        events = await client.get(f"/gateway/operations/{pending['operation_id']}/events", headers=headers)
    assert missing.status_code == 422
    assert reconciled.status_code == 200 and reconciled.json()["status"] == "UNKNOWN"
    assert duplicate.status_code == 409
    assert events.json()["events"][-1]["event_type"] == "MANUAL_RECONCILIATION"


@pytest.mark.anyio
async def test_gateway_audit_owner_endpoints_return_404_for_unknown_operation(app, admin_token):
    headers = {"Authorization": f"Bearer {admin_token}"}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        operation = await client.get("/gateway/operations/not-found", headers=headers)
        events = await client.get("/gateway/operations/not-found/events", headers=headers)
        verified = await client.get("/gateway/operations/not-found/events/verify", headers=headers)
        reconcile = await client.post("/gateway/operations/not-found/reconcile", json={"reason": "Investigated."}, headers=headers)
    assert [operation.status_code, events.status_code, verified.status_code, reconcile.status_code] == [404, 404, 404, 404]


@pytest.mark.anyio
async def test_owner_can_recover_stale_operations_but_agent_cannot(app, admin_token):
    from datetime import timedelta
    from agentguard.intent import ActionIntent
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        store = app.state.store
        pending = store.begin_gateway_operation(ActionIntent(created["policy_id"], "10", "Alice"), created["agent_token"], "stale-api")
        assert store.claim_gateway_operation(pending["operation_id"], created["agent_token"]) is True
        connection = store._connect()
        try:
            connection.execute("UPDATE gateway_operations SET updated_at = ? WHERE operation_id = ?", ((datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(), pending["operation_id"]))
            connection.commit()
        finally:
            connection.close()
        agent_headers = {"Authorization": f"Bearer {created['agent_token']}"}
        owner_headers = {"Authorization": f"Bearer {admin_token}"}
        denied = await client.post("/gateway/operations/recover-stale", json={"stale_after_seconds": 300, "reason": "Restarted."}, headers=agent_headers)
        recovered = await client.post("/gateway/operations/recover-stale", json={"stale_after_seconds": 300, "reason": "Process restarted; inspect outcome."}, headers=owner_headers)
        operation = await client.get(f"/gateway/operations/{pending['operation_id']}", headers=owner_headers)
    assert denied.status_code == 401
    assert recovered.status_code == 200
    assert recovered.json()["recovered_count"] == 1
    assert recovered.json()["operation_ids"] == [pending["operation_id"]]
    assert operation.json()["status"] == "UNKNOWN"
    assert operation.json()["reservation_status"] == "RESERVED"


@pytest.mark.anyio
async def test_stale_recovery_api_rejects_invalid_age_and_empty_reason(app, admin_token):
    headers = {"Authorization": f"Bearer {admin_token}"}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        short_age = await client.post("/gateway/operations/recover-stale", json={"stale_after_seconds": 5, "reason": "test"}, headers=headers)
        empty_reason = await client.post("/gateway/operations/recover-stale", json={"stale_after_seconds": 300, "reason": "  "}, headers=headers)
    assert short_age.status_code == 422
    assert empty_reason.status_code == 422



@pytest.mark.anyio
async def test_gateway_checkpoint_endpoints_are_owner_only_and_support_chained_export(
    app, admin_token
):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        submitted = await submit_gateway(
            client, created["policy_id"], "checkpoint-api", created["agent_token"]
        )
        assert submitted.status_code == 200

        agent_headers = {"Authorization": f"Bearer {created['agent_token']}"}
        owner_headers = {"Authorization": f"Bearer {admin_token}"}
        denied_export = await client.post(
            "/gateway/checkpoints/export", json={}, headers=agent_headers
        )
        denied_verify = await client.post(
            "/gateway/checkpoints/verify",
            json={"checkpoint_json": "{}"},
            headers=agent_headers,
        )
        first = await client.post(
            "/gateway/checkpoints/export", json={}, headers=owner_headers
        )
        assert first.status_code == 200
        assert first.headers["content-type"].startswith("application/json")

        verified_first = await client.post(
            "/gateway/checkpoints/verify",
            json={"checkpoint_json": first.text},
            headers=owner_headers,
        )
        second = await client.post(
            "/gateway/checkpoints/export",
            json={"previous_checkpoint_json": first.text},
            headers=owner_headers,
        )
        verified_second = await client.post(
            "/gateway/checkpoints/verify",
            json={
                "checkpoint_json": second.text,
                "previous_checkpoint_json": first.text,
            },
            headers=owner_headers,
        )
        missing_predecessor = await client.post(
            "/gateway/checkpoints/verify",
            json={"checkpoint_json": second.text},
            headers=owner_headers,
        )

    assert denied_export.status_code == denied_verify.status_code == 401
    assert verified_first.status_code == 200
    assert verified_first.json()["valid"] is True
    assert second.status_code == 200
    assert json.loads(second.text)["sequence"] == 2
    assert verified_second.json()["valid"] is True
    assert missing_predecessor.json() == {
        "valid": False, "reason_code": "CHECKPOINT_INVALID"
    }


@pytest.mark.anyio
async def test_gateway_checkpoint_verify_rejects_invalid_json_document(app, admin_token):
    headers = {"Authorization": f"Bearer {admin_token}"}
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/gateway/checkpoints/verify",
            json={"checkpoint_json": '{"format_version":1,"format_version":1}'},
            headers=headers,
        )
    assert response.status_code == 200
    assert response.json() == {"valid": False, "reason_code": "CHECKPOINT_INVALID"}



@pytest.mark.anyio
async def test_gateway_checkpoint_export_fails_closed_on_local_audit_corruption(
    app, admin_token
):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (await create_policy(client, admin_token)).json()
        submitted = await submit_gateway(
            client, created["policy_id"], "checkpoint-corrupt-api", created["agent_token"]
        )
        operation_id = submitted.json()["operation_id"]

        connection = app.state.store._connect()
        try:
            connection.execute(
                "UPDATE gateway_operation_events SET reason = 'tampered' WHERE operation_id = ?",
                (operation_id,),
            )
            connection.commit()
        finally:
            connection.close()

        response = await client.post(
            "/gateway/checkpoints/export",
            json={},
            headers={"Authorization": f"Bearer {admin_token}"},
        )

    assert response.status_code == 503
    assert "refusing to export" in response.json()["detail"]


@pytest.mark.anyio
async def test_request_body_limit_rejects_oversized_unauthenticated_content_length(
    tmp_path, monkeypatch
):
    payload = json.dumps({
        "max_transaction": "1",
        "daily_limit": "1",
        "allowed_recipients": ["Alice"],
    })
    monkeypatch.setenv("AGENTGUARD_MAX_REQUEST_BODY_BYTES", str(len(payload)))
    app = create_app(SQLitePolicyStore(tmp_path / "body-limit.db"), "owner-token")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        exact = await client.post(
            "/policies",
            content=payload,
            headers={"Content-Type": "application/json"},
        )
        oversized = await client.post("/policies", content=payload + " ")
        oversized_checkpoint = await client.post(
            "/gateway/checkpoints/verify",
            content='{"checkpoint_json":"' + ("x" * 100) + '"}',
        )

    assert exact.status_code == 401
    assert oversized.status_code == 413
    assert oversized_checkpoint.status_code == 413
    assert oversized.json() == oversized_checkpoint.json() == {
        "detail": "Request body too large."
    }


@pytest.mark.anyio
async def test_request_body_limit_rejects_oversized_stream_without_content_length(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("AGENTGUARD_MAX_REQUEST_BODY_BYTES", "64")
    app = create_app(SQLitePolicyStore(tmp_path / "stream-limit.db"), "owner-token")

    async def body_chunks():
        yield b'{"checkpoint_json":"' + (b"x" * 40)
        yield (b"x" * 40) + b'"}'

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/gateway/checkpoints/verify", content=body_chunks()
        )

    assert response.status_code == 413
    assert response.json() == {"detail": "Request body too large."}


@pytest.mark.anyio
async def test_request_body_limit_configuration_must_be_positive(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("AGENTGUARD_MAX_REQUEST_BODY_BYTES", "0")
    with pytest.raises(ValueError, match="must be a positive integer"):
        create_app(SQLitePolicyStore(tmp_path / "invalid-limit.db"), "owner-token")


@pytest.mark.anyio
async def test_body_limit_checks_stream_before_calling_app_even_if_app_ignores_body():
    middleware_app_called = False
    sent = []
    messages = [
        {"type": "http.request", "body": b"1234", "more_body": True},
        {"type": "http.request", "body": b"5", "more_body": False},
    ]
    message_index = 0

    async def receive():
        nonlocal message_index
        message = messages[message_index]
        message_index += 1
        return message

    async def app(scope, receive, send):
        nonlocal middleware_app_called
        middleware_app_called = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    async def send(message):
        sent.append(message)

    middleware = api_module.RequestBodyLimitMiddleware(app, max_body_size=4)
    await middleware(
        {"type": "http", "method": "GET", "path": "/does-not-read-body",
         "headers": [(b"content-length", b"4")]},
        receive,
        send,
    )

    starts = [message for message in sent if message["type"] == "http.response.start"]
    assert middleware_app_called is False
    assert len(starts) == 1
    assert starts[0]["status"] == 413


@pytest.mark.anyio
@pytest.mark.parametrize(
    "headers",
    [
        [(b"content-length", b"4"), (b"content-length", b"4")],
        [(b"content-length", b"four")],
        [(b"content-length", b"-1")],
    ],
)
async def test_body_limit_rejects_invalid_or_duplicate_content_length(headers):
    app_called = False
    sent = []

    async def receive():
        raise AssertionError("Request body must not be read for invalid headers")

    async def app(scope, receive, send):
        nonlocal app_called
        app_called = True

    async def send(message):
        sent.append(message)

    middleware = api_module.RequestBodyLimitMiddleware(app, max_body_size=10)
    await middleware(
        {"type": "http", "method": "POST", "path": "/",
         "headers": headers},
        receive,
        send,
    )

    starts = [message for message in sent if message["type"] == "http.response.start"]
    assert app_called is False
    assert len(starts) == 1
    assert starts[0]["status"] == 400


@pytest.mark.anyio
async def test_body_limit_allows_exact_boundary_and_sends_only_one_response():
    sent = []
    messages = [{"type": "http.request", "body": b"1234", "more_body": False}]

    async def receive():
        if messages:
            return messages.pop(0)
        return {"type": "http.disconnect"}

    async def app(scope, receive, send):
        # Deliberately do not consume the request body.
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def send(message):
        sent.append(message)

    middleware = api_module.RequestBodyLimitMiddleware(app, max_body_size=4)
    await middleware(
        {"type": "http", "method": "GET", "path": "/",
         "headers": [(b"content-length", b"4")]},
        receive,
        send,
    )

    starts = [message for message in sent if message["type"] == "http.response.start"]
    assert len(starts) == 1
    assert starts[0]["status"] == 204



@pytest.mark.anyio
async def test_evm_gateway_endpoint_atomically_authorizes_and_persists_without_queueing(
    app, admin_token, monkeypatch
):
    calls = []

    class UnexpectedExecutor:
        def __call__(self, intent, operation_id):
            calls.append(operation_id)

    monkeypatch.setattr(api_module, "PrintOnlyExecutor", UnexpectedExecutor)
    recipient = "0x" + "11" * 20
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (
            await create_policy(
                client,
                admin_token,
                {
                    "max_transaction": "100",
                    "daily_limit": "210100",
                    "allowed_recipients": [recipient],
                    "chain_id": "eip155:11155111",
                },
            )
        ).json()
        response = await submit_evm_gateway(
            client, created["policy_id"], "evm-api-atomic", created["agent_token"]
        )

    body = response.json()
    assert response.status_code == 200
    assert body["status"] == "APPROVED"
    assert body["allowed"] is True
    assert body["execution_status"] == "NOT_QUEUED"
    assert body["maximum_debit_wei"] == "210100"
    assert body["tx_digest"].startswith("0x")
    assert calls == []
    stored = app.state.store.get_evm_authorization(body["operation_id"])
    assert stored is not None
    assert stored["maximum_debit_wei"] == "210100"
    assert app.state.store.get_gateway_operation_by_id(body["operation_id"])[
        "reservation_status"
    ] == "RESERVED"
    assert app.state.store.get_gateway_execution_status(body["operation_id"]) is None


@pytest.mark.anyio
async def test_evm_gateway_idempotency_rejects_changed_transaction_fields(app, admin_token):
    recipient = "0x" + "11" * 20
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (
            await create_policy(
                client,
                admin_token,
                {
                    "max_transaction": "100",
                    "daily_limit": "1000000",
                    "allowed_recipients": [recipient],
                    "chain_id": "eip155:11155111",
                },
            )
        ).json()
        first = await submit_evm_gateway(
            client, created["policy_id"], "evm-idempotency", created["agent_token"]
        )
        same = await submit_evm_gateway(
            client, created["policy_id"], "evm-idempotency", created["agent_token"]
        )
        changed = await submit_evm_gateway(
            client,
            created["policy_id"],
            "evm-idempotency",
            created["agent_token"],
            nonce=2,
        )

    assert first.status_code == same.status_code == 200
    assert first.json()["operation_id"] == same.json()["operation_id"]
    assert changed.status_code == 409


@pytest.mark.anyio
async def test_evm_gateway_daily_denial_does_not_persist_authorization(app, admin_token):
    recipient = "0x" + "11" * 20
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (
            await create_policy(
                client,
                admin_token,
                {
                    "max_transaction": "100",
                    "daily_limit": "210099",
                    "allowed_recipients": [recipient],
                    "chain_id": "eip155:11155111",
                },
            )
        ).json()
        response = await submit_evm_gateway(
            client, created["policy_id"], "evm-daily-denied", created["agent_token"]
        )

    body = response.json()
    assert response.status_code == 200
    assert body["status"] == "DENIED"
    assert body["reason_code"] == "daily_limit_exceeded"
    assert body["execution_status"] == "NOT_QUEUED"
    assert app.state.store.get_evm_authorization(body["operation_id"]) is None
    assert app.state.store.get_gateway_operation_by_id(body["operation_id"])[
        "reservation_status"
    ] == "NOT_RESERVED"


@pytest.mark.anyio
async def test_evm_gateway_rejects_non_integer_and_boolean_transaction_fields(app, admin_token):
    recipient = "0x" + "11" * 20
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (
            await create_policy(
                client,
                admin_token,
                {
                    "max_transaction": "100",
                    "daily_limit": "1000000",
                    "allowed_recipients": [recipient],
                    "chain_id": "eip155:11155111",
                },
            )
        ).json()
        floating = await client.post(
            "/gateway/evm/operations",
            json={
                "policy_id": created["policy_id"],
                "from_address": "0x" + "22" * 20,
                "to": recipient,
                "nonce": 1,
                "max_priority_fee_per_gas": 1,
                "max_fee_per_gas": 10,
                "gas_limit": 21_000,
                "value": 1.0,
            },
            headers=gateway_headers(created["agent_token"], "evm-float"),
        )
        boolean = await client.post(
            "/gateway/evm/operations",
            json={
                "policy_id": created["policy_id"],
                "from_address": "0x" + "22" * 20,
                "to": recipient,
                "nonce": True,
                "max_priority_fee_per_gas": 1,
                "max_fee_per_gas": 10,
                "gas_limit": 21_000,
                "value": 1,
            },
            headers=gateway_headers(created["agent_token"], "evm-bool"),
        )

    assert floating.status_code == boolean.status_code == 422


@pytest.mark.anyio
async def test_generic_gateway_endpoint_cannot_bypass_evm_policy_evaluation(app, admin_token):
    recipient = "0x" + "11" * 20
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (
            await create_policy(
                client,
                admin_token,
                {
                    "max_transaction": "100",
                    "daily_limit": "1000000",
                    "allowed_recipients": [recipient],
                    "chain_id": "eip155:11155111",
                },
            )
        ).json()
        response = await submit_gateway(
            client,
            created["policy_id"],
            "legacy-route-on-evm-policy",
            created["agent_token"],
            amount="1",
            recipient=recipient,
        )

    assert response.status_code == 422
    assert "EVM policies must use" in response.json()["detail"]


@pytest.mark.anyio
async def test_evm_policy_creation_rejects_fractional_wei_limits(app, admin_token):
    recipient = "0x" + "11" * 20
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await create_policy(
            client,
            admin_token,
            {
                "max_transaction": "1.5",
                "daily_limit": "1000000",
                "allowed_recipients": [recipient],
                "chain_id": "eip155:11155111",
            },
        )

    assert response.status_code == 422



@pytest.mark.anyio
async def test_legacy_check_transaction_endpoint_cannot_bypass_evm_policy_engine(
    app, admin_token
):
    recipient = "0x" + "11" * 20
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        created = (
            await create_policy(
                client,
                admin_token,
                {
                    "max_transaction": "100",
                    "daily_limit": "1000000",
                    "allowed_recipients": [recipient],
                    "chain_id": "eip155:11155111",
                },
            )
        ).json()
        response = await check(
            client,
            created["policy_id"],
            "legacy-check-on-evm-policy",
            created["agent_token"],
            amount="1",
            recipient=recipient,
        )

    assert response.status_code == 422
    assert "EVM transaction evaluation" in response.json()["detail"]



@pytest.mark.anyio
async def test_evm_policy_creation_requires_and_persists_integer_gas_caps(app, admin_token):
    payload = {
        "max_transaction": "1000000000000000000",
        "daily_limit": "2000000000000000000",
        "allowed_recipients": ["0x" + "11" * 20],
        "chain_id": "eip155:11155111",
        "max_gas_cost": "42000000000000",
        "max_gas_limit": "21000",
        "max_fee_per_gas": "2000000000",
    }
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await create_policy(client, admin_token, payload)

    assert response.status_code == 201
    body = response.json()
    assert body["max_gas_cost"] == payload["max_gas_cost"]
    assert body["max_gas_limit"] == payload["max_gas_limit"]
    assert body["max_fee_per_gas"] == payload["max_fee_per_gas"]
    stored = app.state.store.get_policy(body["policy_id"])
    assert stored is not None
    assert stored.max_gas_cost == int(payload["max_gas_cost"])
    assert stored.max_gas_limit == int(payload["max_gas_limit"])
    assert stored.max_fee_per_gas == int(payload["max_fee_per_gas"])


@pytest.mark.anyio
async def test_evm_policy_creation_rejects_missing_gas_caps(app, admin_token):
    payload = {
        "max_transaction": "100",
        "daily_limit": "500",
        "allowed_recipients": ["0x" + "11" * 20],
        "chain_id": "eip155:11155111",
        "max_gas_cost": "42000",
        "max_gas_limit": "21000",
    }
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/policies",
            json=payload,
            headers={"Authorization": f"Bearer {admin_token}"},
        )
    assert response.status_code == 422


@pytest.mark.anyio
async def test_evm_policy_creation_rejects_numeric_json_gas_caps(app, admin_token):
    payload = {
        "max_transaction": "100",
        "daily_limit": "500",
        "allowed_recipients": ["0x" + "11" * 20],
        "chain_id": "eip155:11155111",
        "max_gas_cost": 42000,
        "max_gas_limit": "21000",
        "max_fee_per_gas": "2",
    }
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await create_policy(client, admin_token, payload)
    assert response.status_code == 422


@pytest.mark.anyio
async def test_evm_finality_inspection_is_owner_only_and_returns_bounded_incidents(
    app, admin_token
):
    connection = app.state.store._connect()
    try:
        connection.execute(
            """INSERT INTO evm_chain_incidents (
                incident_id, chain_id, settlement_id, incident_type,
                evidence_json, detected_at, created_at
            ) VALUES (?, '11155111', NULL, ?, ?, ?, ?)""",
            (
                "inspection-incident",
                "MANUAL_TEST_INCIDENT",
                json.dumps({"error_code": "TEST", "provider_observations": "[]"}),
                "2026-12-22T00:00:00+00:00",
                "2026-12-22T00:00:00+00:00",
            ),
        )
        connection.execute(
            """INSERT INTO evm_chain_pauses (
                chain_id, incident_id, pause_reason, paused_at
            ) VALUES ('11155111', ?, ?, ?)""",
            (
                "inspection-incident",
                "MANUAL_TEST_INCIDENT",
                "2026-12-22T00:00:00+00:00",
            ),
        )
        connection.commit()
    finally:
        connection.close()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        denied = await client.get("/gateway/evm/finality")
        allowed = await client.get(
            "/gateway/evm/finality?limit=1&offset=0",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        invalid = await client.get(
            "/gateway/evm/finality?limit=101",
            headers={"Authorization": f"Bearer {admin_token}"},
        )

    assert denied.status_code == 401
    assert allowed.status_code == 200
    body = allowed.json()
    assert body["active_pause"]["incident_id"] == "inspection-incident"
    assert body["incident_count"] == 1
    assert body["settlement_count"] == 0
    assert body["incidents"][0]["evidence"]["error_code"] == "TEST"
    assert invalid.status_code == 422


@pytest.mark.anyio
async def test_evm_finality_reconciliation_requires_owner_auth_and_dual_provider_config(
    app, admin_token
):
    payload = {
        "incident_id": "active-incident",
        "reason": "Reviewed provider observations and accepted settlement history.",
    }
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        denied = await client.post("/gateway/evm/finality/reconcile", json=payload)
        unavailable = await client.post(
            "/gateway/evm/finality/reconcile",
            json=payload,
            headers={"Authorization": f"Bearer {admin_token}"},
        )

    assert denied.status_code == 401
    assert unavailable.status_code == 503
    assert "not configured" in unavailable.json()["detail"]


def test_sepolia_finality_verifier_rejects_same_provider_endpoint(monkeypatch):
    monkeypatch.setenv(
        "AGENTGUARD_SEPOLIA_RPC_PRIMARY_URL", "https://rpc.example.test/v1/key"
    )
    monkeypatch.setenv(
        "AGENTGUARD_SEPOLIA_RPC_SECONDARY_URL", "https://rpc.example.test/v1/key"
    )

    with pytest.raises(ValueError, match="distinct endpoint URLs"):
        api_module._build_evm_finality_verifier_from_env()
