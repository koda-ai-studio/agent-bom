"""Shared connector lifecycle. Vendor reads never mutate devices or enroll agents."""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone

from agent_bom.api.stored_secrets.binding import ENDPOINT_CONNECTOR, ConnectionSecretError, encrypt_secret, open_stored_secret
from agent_bom.device_posture import DeviceSignal

from .models import Connection, ConnectionCreate, ConnectionSpec, EndpointCoverage, SyncRequest, SyncState, now
from .providers import falcon_page, freshness, jamf_page
from .store import EndpointStore
from .transport import CollectionError, EndpointClient


def seal_client_secret(connection: Connection, client_secret: str) -> str:
    """Encrypt the vendor client secret bound to the connection's tenant and id."""
    return encrypt_secret(client_secret, tenant_id=connection.tenant_id, record_id=connection.id)


def open_client_secret(connection: Connection, encrypted: str) -> str:
    """Decrypt the vendor client secret under the connection's own tenant and id."""
    return open_stored_secret(encrypted, kind=ENDPOINT_CONNECTOR, tenant_id=connection.tenant_id, record_id=connection.id)


def create_connection(store: EndpointStore, tenant: str, body: ConnectionCreate) -> Connection:
    connection = Connection(
        **ConnectionSpec.model_validate(body.model_dump(exclude={"client_secret"})).model_dump(),
        id=str(uuid.uuid5(uuid.NAMESPACE_URL, json.dumps([tenant, body.provider, body.account_id, body.origin]))),
        tenant_id=tenant,
        created_at=now(),
    )
    store.create(connection, seal_client_secret(connection, body.client_secret.get_secret_value()))
    return connection


def require_connection(store: EndpointStore, tenant: str, connection_id: str) -> tuple[Connection, str]:
    record = store.get(tenant, connection_id)
    if record is None:
        raise CollectionError("connection_not_found")
    if not record[0].enabled:
        raise CollectionError("connection_disabled")
    return record


def _resume_state(store: EndpointStore, connection: Connection, restart: bool) -> SyncState:
    state = store.latest(connection.tenant_id, connection.id)
    if state and connection.provider == "crowdstrike" and state.cursor_at:
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(state.cursor_at)).total_seconds()
        restart = restart or age >= 110  # Falcon scroll offsets expire after two minutes.
    if state is None or restart or state.status == "complete":
        at = now()
        return SyncState(
            run_id=str(uuid.uuid4()), connection_id=connection.id, tenant_id=connection.tenant_id, started_at=at, updated_at=at
        )
    return state.model_copy(update={"status": "collecting", "gap": ""})


def sync_connection(store: EndpointStore, tenant: str, connection_id: str, request: SyncRequest) -> SyncState:
    connection, encrypted = require_connection(store, tenant, connection_id)
    owner = str(uuid.uuid4())
    store.claim(tenant, connection_id, owner)
    client: EndpointClient | None = None
    try:
        state = _resume_state(store, connection, request.restart)
        store.checkpoint(state, [], owner)
        try:
            client = EndpointClient(connection, open_client_secret(connection, encrypted))
        except ConnectionSecretError:
            raise CollectionError("credential_decryption_unavailable") from None
        started = time.monotonic()
        fetch_page = jamf_page if connection.provider == "jamf" else falcon_page
        for _ in range(request.max_pages):
            at = now()
            page = fetch_page(client, connection, state.cursor, at)
            if state.expected_count is not None and state.expected_count != page.expected:
                raise CollectionError("inventory_changed_during_collection")
            count = state.device_count + len(page.devices)
            if count > 100_000:
                raise CollectionError("inventory_limit_exceeded")
            if page.complete and count != page.expected:
                raise CollectionError("inventory_count_mismatch")
            candidate = state.model_copy(
                update={
                    "updated_at": now(),
                    "cursor_at": at,
                    "cursor": page.cursor,
                    "device_count": count,
                    "expected_count": page.expected,
                    "pages": state.pages + 1,
                    "status": "complete" if page.complete else "partial",
                    "gap": "" if page.complete else "more_pages_required",
                }
            )
            store.checkpoint(candidate, page.devices, owner)
            state = candidate
            if page.complete or time.monotonic() - started >= 45:
                break
        return state
    except CollectionError as exc:
        state = state.model_copy(update={"status": "partial" if state.pages else "failed", "gap": exc.args[0], "updated_at": now()})
        store.checkpoint(state, [], owner)
        return state
    finally:
        if client:
            client.close()
        store.release(tenant, connection_id, owner)


def fresh_device(signal: DeviceSignal) -> DeviceSignal:
    """Evaluate age at read/decision time, so cached success cannot live forever."""
    hours = signal.attributes.get("freshness_hours", 24)
    signal.attributes["freshness"] = freshness(signal.last_seen, hours, now())
    if signal.attributes["freshness"] != "fresh":
        signal.managed = signal.compliant = signal.disk_encrypted = None
        if "sensor_healthy" in signal.attributes:
            signal.attributes["sensor_healthy"] = None
    return signal


def device_page(store: EndpointStore, tenant: str, connection_id: str, *, limit: int = 100, offset: int = 0) -> dict:
    if store.get(tenant, connection_id) is None:
        raise CollectionError("connection_not_found")
    state = store.latest(tenant, connection_id)
    devices = store.devices(tenant, connection_id, state.run_id, limit=limit, offset=offset) if state else []
    bindings = store.bindings_for_devices(tenant, [device.device_id for device in devices])
    for device in devices:
        device.attributes["agent_bindings"] = bindings.get(device.device_id, [])
    devices = [fresh_device(device) for device in devices]
    expected = state.expected_count if state else None
    observed = state.device_count if state else 0
    coverage = EndpointCoverage(
        expected_devices=expected,
        observed_devices=observed,
        not_observed_devices=max(0, expected - observed) if expected is not None else None,
        page_devices=len(devices),
        page_stale_devices=sum(device.attributes.get("freshness") == "stale" for device in devices),
        page_unknown_freshness_devices=sum(
            device.attributes.get("freshness") != "fresh" and device.attributes.get("freshness") != "stale" for device in devices
        ),
        page_unbound_devices=sum(
            not any(binding.get("active") is True for binding in bindings.get(device.device_id, [])) for device in devices
        ),
        collection_status=state.status if state else "not_started",
        collection_gap=state.gap if state else "",
    )
    return {
        "schema_version": "endpoint.inventory.v1",
        "recent_receipts": [state.model_dump() for state in store.history(tenant, connection_id)],
        "sync": state.model_dump() if state else None,
        "devices": [signal.to_public_dict() for signal in devices],
        "coverage": coverage.model_dump(),
        "offset": offset,
        "limit": limit,
    }


def connection_list(store: EndpointStore, tenant: str) -> dict:
    """One API/MCP listing contract includes completeness and collection gaps."""
    result = []
    for connection in store.connections(tenant):
        state = store.latest(tenant, connection.id)
        result.append({"connection": connection.model_dump(), "sync": state.model_dump() if state else None})
    return {"connections": result}
