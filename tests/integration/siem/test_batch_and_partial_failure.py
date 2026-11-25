"""AEGIS ONE Phase 6 — Polymorphic Batch Ingestion & Partial Failure Tests.

Validates:
- Single-event payload format.
- List batch payload format.
- Wrapped dict batch payload format ({"events": [...]}).
- Partial failure behavior: valid items are processed, malformed items are flagged in errors list without blocking the batch.
- High-volume burst ingestion.
"""

import uuid
from datetime import datetime, timezone
import pytest
import pytest_asyncio
from httpx import AsyncClient

from backend.app.services.iam_service import iam_service


@pytest_asyncio.fixture
async def analyst_token(async_client: AsyncClient):
    email = f"ingest_analyst_{uuid.uuid4().hex[:6]}@test.com"
    pw = "BatchSecure2026!"
    await iam_service.create_tenant(tenant_id="org-batch-test", display_name="Batch Test Org")
    await iam_service.register_user(
        email=email,
        password=pw,
        organization_id="org-batch-test",
        roles=["Security Analyst"],
    )
    res = await async_client.post("/api/v1/auth/login", json={"email": email, "password": pw})
    assert res.status_code == 200
    return res.json()["access_token"]


@pytest.mark.asyncio
async def test_polymorphic_batch_and_partial_failures(
    async_client: AsyncClient,
    analyst_token: str,
):
    headers = {"Authorization": f"Bearer {analyst_token}"}

    # 1. Single dict payload
    res_single = await async_client.post(
        "/api/v1/siem/events/ingest",
        json={
            "source": "api_test",
            "category": "system",
            "event_type": "single_event_test",
            "details": {"test": "single"},
        },
        headers=headers,
    )
    assert res_single.status_code == 200
    assert res_single.json()["accepted"] == 1
    assert res_single.json()["rejected"] == 0

    # 2. Raw list batch
    batch_list = [
        {
            "source": "sensor_fim",
            "category": "endpoint_fim",
            "event_type": "file_created",
            "asset_id": f"srv-{i}",
            "details": {"index": i, "nonce": uuid.uuid4().hex},
        }
        for i in range(5)
    ]
    res_list = await async_client.post(
        "/api/v1/siem/events/ingest",
        json=batch_list,
        headers=headers,
    )
    assert res_list.status_code == 200
    assert res_list.json()["accepted"] == 5
    assert res_list.json()["rejected"] == 0

    # 3. Wrapped batch with partial failure: 3 valid dicts, 2 invalid items (string and int)
    mixed_batch = {
        "events": [
            {
                "source": "sensor_fim",
                "category": "endpoint_fim",
                "event_type": "file_modified",
                "asset_id": "srv-valid-1",
                "details": {"status": "ok", "nonce": uuid.uuid4().hex},
            },
            "INVALID_STRING_ITEM",  # Should be rejected
            {
                "source": "sensor_fim",
                "category": "endpoint_fim",
                "event_type": "file_deleted",
                "asset_id": "srv-valid-2",
                "details": {"status": "ok", "nonce": uuid.uuid4().hex},
            },
            12345,  # Should be rejected
            {
                "source": "iam_auth",
                "category": "iam_auth",
                "event_type": "user_logged_in",
                "user_id": "usr-valid-3",
                "details": {"status": "ok", "nonce": uuid.uuid4().hex},
            },
        ]
    }
    res_mixed = await async_client.post(
        "/api/v1/siem/events/ingest",
        json=mixed_batch,
        headers=headers,
    )
    assert res_mixed.status_code == 200
    body = res_mixed.json()
    assert body["accepted"] == 3
    assert body["rejected"] == 2
    assert len(body["errors"]) == 2
    assert "Expected dict" in body["errors"][0]

    # 4. Burst performance ingestion: 50 events in wrapped batch
    burst_batch = {
        "events": [
            {
                "source": "network_sensor",
                "category": "network",
                "event_type": "flow_record",
                "ip_address": f"10.0.{i // 256}.{i % 256}",
                "details": {"bytes": 1024 + i, "nonce": uuid.uuid4().hex},
            }
            for i in range(50)
        ]
    }
    res_burst = await async_client.post(
        "/api/v1/siem/events/ingest",
        json=burst_batch,
        headers=headers,
    )
    assert res_burst.status_code == 200
    assert res_burst.json()["accepted"] == 50
    assert res_burst.json()["rejected"] == 0
