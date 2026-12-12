"""C4b (PAND-58) container receiver smokes: Mailpit + dex.

Env-gated receiver-infrastructure checks for the CI dress job: the
job starts real Mailpit and dex containers and sets
``RED2PR_DRESS_MAILPIT_HTTP_URL`` / ``RED2PR_DRESS_DEX_ISSUER``.
Without those env vars (local runs without containers) both tests
skip. These smokes prove the receiver containers behave (Mailpit
capture via its HTTP API; dex PKCE code issuance + token exchange
validated with the production ID-token validator). They are NOT the
product-path dress rehearsal — that is
``test_dress_notifications.py`` / ``test_dress_oidc.py`` through the
real dispatcher and API. Plain SMTP submission here is test-only
transport to Mailpit's capture port; the production adapter requires
TLS submission relays, which loopback containers cannot satisfy
under ADR-037 egress policy.
"""

from __future__ import annotations

import base64
import json
import os
import smtplib
import time
import uuid
from email.message import EmailMessage
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx
import pytest


def _mailpit_env() -> tuple[str, str, int] | None:
    http_url = os.environ.get("RED2PR_DRESS_MAILPIT_HTTP_URL", "").strip()
    if not http_url:
        return None
    host = os.environ.get("RED2PR_DRESS_MAILPIT_SMTP_HOST", "127.0.0.1").strip()
    port = int(os.environ.get("RED2PR_DRESS_MAILPIT_SMTP_PORT", "1025"))
    return http_url.rstrip("/"), host, port


def test_mailpit_container_captures_submitted_message() -> None:
    env = _mailpit_env()
    if env is None:
        pytest.skip("Mailpit container not configured (RED2PR_DRESS_MAILPIT_HTTP_URL unset)")
    http_url, smtp_host, smtp_port = env
    correlation_id = f"c4b-mailpit-{uuid.uuid4().hex[:12]}"
    message = EmailMessage()
    message["From"] = "alerts@example.test"
    message["To"] = "cert-owner@example.test"
    # Mailpit's API exposes subject/recipient/body but not custom
    # headers; the correlation marker rides the subject for this
    # receiver-infra smoke (product-path header capture is proven by
    # the STARTTLS capture double in the dress walk).
    message["Subject"] = f"Red2PR dress container smoke {correlation_id}"
    message["X-Red2PR-Correlation-Id"] = correlation_id
    message.set_content("container smoke body")
    with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as client:
        client.send_message(message)

    deadline = time.monotonic() + 20.0
    found = False
    with httpx.Client(timeout=10.0, trust_env=False) as http_client:
        while time.monotonic() < deadline and not found:
            listing = http_client.get(f"{http_url}/api/v1/messages")
            if listing.status_code == 200 and correlation_id in listing.text:
                found = True
                break
            if listing.status_code == 200:
                payload = listing.json()
                messages = payload.get("messages") if isinstance(payload, dict) else []
                if isinstance(messages, list):
                    for item in messages:
                        if not isinstance(item, dict):
                            continue
                        message_id = str(item.get("ID") or item.get("Id") or "")
                        if not message_id:
                            continue
                        detail = http_client.get(f"{http_url}/api/v1/message/{message_id}")
                        if detail.status_code == 200 and correlation_id in detail.text:
                            found = True
                            break
            time.sleep(0.5)
    assert found, "Mailpit HTTP API never exposed the submitted correlation id"


def test_dex_container_pkce_code_and_token_exchange() -> None:
    issuer = os.environ.get("RED2PR_DRESS_DEX_ISSUER", "").strip().rstrip("/")
    if not issuer:
        pytest.skip("dex container not configured (RED2PR_DRESS_DEX_ISSUER unset)")
    client_id = os.environ.get("RED2PR_DRESS_DEX_CLIENT_ID", "red2pr-dress").strip()
    client_secret = os.environ.get("RED2PR_DRESS_DEX_CLIENT_SECRET", "").strip()
    redirect_uri = os.environ.get(
        "RED2PR_DRESS_DEX_REDIRECT_URI", "http://127.0.0.1:18099/callback"
    ).strip()

    from red2pr_control.iam.oidc import (
        create_pkce_pair,
        create_state_nonce,
        validate_id_token,
    )

    verifier, challenge = create_pkce_pair()
    state, nonce = create_state_nonce()
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "openid email profile groups",
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "response_mode": "form_post",
    }
    with httpx.Client(follow_redirects=False, trust_env=False, timeout=15.0) as client:
        discovery = client.get(f"{issuer}/.well-known/openid-configuration")
        assert discovery.status_code == 200, discovery.text[:300]
        metadata = discovery.json()
        assert metadata.get("issuer") == issuer
        authorize_endpoint = str(metadata["authorization_endpoint"])
        jwks_uri = str(metadata["jwks_uri"])
        token_endpoint = str(metadata["token_endpoint"])

        response = client.get(authorize_endpoint, params=params)
        code: str | None = None
        for _hop in range(8):
            if response.status_code == 200 and "<form" in response.text.lower():
                # form_post approval variant: hidden code/state fields.
                from notify_cert_orchestrator import NotifyCertOrchestrator

                for form in NotifyCertOrchestrator._parse_html_forms(response.text):
                    fields = {str(item["name"]): str(item["value"]) for item in form["inputs"]}
                    if fields.get("code"):
                        code = fields["code"]
                        assert fields.get("state") == state
                        break
                break
            location = response.headers.get("location", "")
            if not location:
                break
            target = urljoin(str(response.url), location)
            parts = urlsplit(target)
            redirect_parts = urlsplit(redirect_uri)
            is_final_callback = (
                parts.scheme == redirect_parts.scheme
                and parts.netloc == redirect_parts.netloc
                and parts.path == redirect_parts.path
            )
            if is_final_callback:
                query = parse_qs(parts.query)
                if query.get("code"):
                    code = query["code"][0]
                    assert query.get("state") == [state]
                break
            response = client.get(target)
        assert code, f"dex did not issue a PKCE code (last status {response.status_code})"

        basic = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
        token_response = client.post(
            token_endpoint,
            headers={"Authorization": f"Basic {basic}"},
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert token_response.status_code == 200, token_response.text[:300]
        id_token = token_response.json().get("id_token")
        assert isinstance(id_token, str) and id_token.count(".") == 2
        jwks = client.get(jwks_uri).json()
        claims = validate_id_token(
            id_token, jwks=jwks, issuer=issuer, audience=client_id, nonce=nonce
        )
        assert claims["iss"] == issuer
        assert claims["aud"] == client_id
        assert claims["email_verified"] is True
        _blob = json.dumps(claims)  # claims are JSON-safe evidence material
        assert "nonce" in _blob
