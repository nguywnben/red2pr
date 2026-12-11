"""PAND-29 (S2A) unit evidence: egress bounds, KEK isolation, fail-closed keys."""

from __future__ import annotations

import hashlib
from collections.abc import AsyncIterator

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from py_contracts.crypto import MasterKeyRing
from red2pr_control.core.egress import (
    EgressBlockedError,
    EgressPolicyEngine,
    EgressSafeHttpClient,
)
from red2pr_control.notifications.telegram.adapter import TelegramApiClient
from red2pr_control.runtime import _derive_long_lived_key_material, _resolve_master_key_ring
from red2pr_control.triage_evidence.artifact_store import S3CompatibleArtifactStore
from red2pr_control.triage_evidence.s3_sigv4 import S3Credentials


def _public_bytes(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def test_long_lived_keys_anchor_to_stable_kek_version_across_rotation() -> None:
    ring_v2 = MasterKeyRing(active_version=2, keys={1: b"\x01" * 32, 2: b"\x02" * 32})
    iam_seed, intent_key, signer, keyring, _kid, _domain = _derive_long_lived_key_material(ring_v2)
    assert iam_seed == hashlib.sha256(b"red2pr:iam:seed:v1:" + b"\x01" * 32).digest()
    expected_intent = hashlib.sha256(b"red2pr:publisher:intent:v1:" + b"\x01" * 32).digest()
    assert intent_key == expected_intent
    assert keyring.get("runtime-manifest-key-v1") is not None

    ring_v3 = MasterKeyRing(
        active_version=3, keys={1: b"\x01" * 32, 2: b"\x02" * 32, 3: b"\x03" * 32}
    )
    iam_seed_v3, _intent_v3, signer_v3, _keyring_v3, _kid3, _domain3 = (
        _derive_long_lived_key_material(ring_v3)
    )
    assert iam_seed_v3 == iam_seed
    assert _public_bytes(signer_v3) == _public_bytes(signer)


def test_long_lived_keys_bind_versioned_manifest_key_id_with_legacy_pub() -> None:
    ring = MasterKeyRing(active_version=3, keys={2: b"\x02" * 32, 3: b"\x03" * 32})
    _iam, _intent, _signer, keyring, _kid, _domain = _derive_long_lived_key_material(ring)
    assert keyring.get("runtime-manifest-key-v2") is not None
    assert keyring.get("runtime-manifest-key-v1") is not None


def test_master_key_resolution_fails_closed_outside_dev_test(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RED2PR_MASTER_KEY_FILE", raising=False)
    monkeypatch.setenv("RED2PR_BOOTSTRAP_ISSUER_SECRET", "bootstrap-secret-for-test")
    monkeypatch.delenv("RED2PR_ENV", raising=False)
    with pytest.raises(RuntimeError, match="RED2PR_MASTER_KEY_FILE"):
        _resolve_master_key_ring()
    monkeypatch.setenv("RED2PR_ENV", "production")
    with pytest.raises(RuntimeError, match="RED2PR_MASTER_KEY_FILE"):
        _resolve_master_key_ring()
    monkeypatch.setenv("RED2PR_ENV", "test")
    ring = _resolve_master_key_ring()
    assert ring.active_version == 1
    assert ring.get(1) is not None


async def test_egress_max_bytes_rejects_declared_and_streamed_oversize() -> None:
    def declared_handler(request: httpx.Request) -> httpx.Response:
        body = b"x" * 4096
        return httpx.Response(200, content=body, headers={"content-length": str(len(body))})

    async def chunked_handler(request: httpx.Request) -> httpx.Response:
        async def gen() -> AsyncIterator[bytes]:
            for _ in range(4):
                yield b"y" * 700

        return httpx.Response(200, content=gen())

    client = EgressSafeHttpClient(adapter="oidc", policy_engine=EgressPolicyEngine())
    await client._client.aclose()
    client._client = httpx.AsyncClient(transport=httpx.MockTransport(declared_handler))
    try:
        ok = await client.request("GET", "https://issuer.example.com/jwks", max_bytes=8192)
        assert ok.status_code == 200
        assert len(ok.content) == 4096
        with pytest.raises(EgressBlockedError) as declared_exc:
            await client.request("GET", "https://issuer.example.com/jwks", max_bytes=1024)
        assert declared_exc.value.code == "egress_response_too_large"
        with pytest.raises(ValueError):
            await client.request("GET", "https://issuer.example.com/jwks", max_bytes=-1)
    finally:
        await client.aclose()

    client = EgressSafeHttpClient(adapter="oidc", policy_engine=EgressPolicyEngine())
    await client._client.aclose()
    client._client = httpx.AsyncClient(transport=httpx.MockTransport(chunked_handler))
    try:
        with pytest.raises(EgressBlockedError) as streamed_exc:
            await client.request("GET", "https://issuer.example.com/jwks", max_bytes=1024)
        assert streamed_exc.value.code == "egress_response_too_large"
        ok = await client.request("GET", "https://issuer.example.com/jwks", max_bytes=4096)
        assert ok.content == b"y" * 2800
    finally:
        await client.aclose()


async def test_s3_store_routes_through_pinned_egress_client() -> None:
    store = S3CompatibleArtifactStore(
        endpoint_url="https://s3.invalid",
        bucket="artifacts",
        credentials=S3Credentials(access_key_id="ak", secret_access_key="sk-secret-value"),
        key_ring=MasterKeyRing(active_version=1, keys={1: b"\x03" * 32}),
        egress_policy=EgressPolicyEngine(),
    )
    with pytest.raises(EgressBlockedError):
        await store.ensure_bucket_exists()


async def test_telegram_client_routes_through_pinned_egress_client() -> None:
    api = TelegramApiClient(
        token="12345:" + "A" * 32,
        api_base_url="http://127.0.0.1:9",
        egress_policy=EgressPolicyEngine(),
    )
    try:
        # PAND-46: egress blocks map to an explicit 403 result instead of
        # bubbling into the dispatcher's generic adapter_error.
        result = await api.call("sendMessage", {"chat_id": "1", "text": "x"})
        assert result.ok is False
        assert result.error_code == 403
    finally:
        await api.aclose()
