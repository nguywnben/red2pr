"""C4b (PAND-58) local doubles for the notification/OIDC dress rehearsal.

* Slack/Discord/webhook: loopback TLS capture servers reached through
  the production ``EgressSafeHttpClient`` DNS-pinning path (scripted
  public DNS + registered-endpoint rule + tunnel backend), mirroring
  the C4a Meta double. The doubles record exactly what the production
  adapters sent; the webhook double additionally verifies deliveries
  with the production ``verify_webhook_delivery``.
* Email: a threaded STARTTLS SMTP capture server (Mailpit-equivalent
  capture semantics) reached through the production
  ``SmtpNotificationAdapter``. Egress resolution runs the full
  production policy; only the final socket connect is tunnelled to
  loopback (the smtplib transport has no httpcore backend to tunnel).
* Telegram: a loopback Bot API HTTP double (``sendMessage`` capture,
  ``getMe``/``getUpdates``) behind the production
  ``TelegramApiClient`` loopback-test origin.
* OIDC: an in-process IdP double behind ``httpx.MockTransport``
  (discovery, JWKS, PKCE-verifying token endpoint, ES256 ID tokens),
  mirroring the fake provider in the W-10 suite. Dex-container smoke
  coverage lives in ``test_dress_containers.py``.

Dress rehearsal only: live runs never bind these transports.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import re
import secrets
import socketserver
import ssl
import tempfile
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote_plus, urlsplit

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DRESS_PUBLIC_IP = "151.101.1.69"
DRESS_SLACK_URL = "https://hooks.slack.com/services/T0123456/B0123456/abcdefghijklmnopqrstuv"
DRESS_DISCORD_URL = (
    "https://discord.com/api/webhooks/1234567890123456789012/abcdefghijklmnopqrstuvwx"
)
DRESS_WEBHOOK_URL = "https://receiver.example.test/notify"
DRESS_SMTP_HOST = "smtp.example.test"
DRESS_SMTP_PORT = 587
DRESS_SMTP_SENDER = "alerts@example.test"
DRESS_SMTP_USERNAME = "dress-smtp-user"
DRESS_SMTP_PASSWORD = "dress-smtp-password"
DRESS_EMAIL_ADDRESS = "cert-owner@example.test"
DRESS_TELEGRAM_CHAT_ID = "90210"
DRESS_TELEGRAM_BOT_TOKEN = "12345:" + "A" * 32
DRESS_TELEGRAM_BOT_USERNAME = "red2pr_dress_bot"
DRESS_OIDC_ISSUER = "https://idp.example.test/tenant"
DRESS_OIDC_CLIENT_ID = "red2pr-dress-client"
DRESS_OIDC_CLIENT_SECRET = "cert-dress-oidc-secret"
DRESS_OIDC_PROVIDER_ID = "corp"
DRESS_OIDC_GROUP = "red2pr-reviewers"
DRESS_OIDC_GROUP_ROLE = "reviewer"

RouteFn = Callable[[str, str, dict[str, str], bytes], tuple[int, bytes, dict[str, str]]]


def _now() -> datetime:
    return datetime.now(tz=UTC)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_dress_ca_and_leaf(host: str) -> tuple[str, str, str]:
    """Return (ca_pem, leaf_pem, leaf_key_pem) for a dress TLS host."""
    now = _now()
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Red2PR Dress CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = leaf_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return ca_pem, leaf_pem, key_pem


@dataclass
class RecordedHttpRequest:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes


class TlsCaptureDouble:
    """Loopback TLS server recording requests and answering via a route fn."""

    def __init__(self, *, host: str, route: RouteFn) -> None:
        self._host = host
        self._route = route
        self.requests: list[RecordedHttpRequest] = []
        self.sni_seen: list[str] = []
        self.ca_pem, leaf_pem, key_pem = make_dress_ca_and_leaf(host)
        self._leaf_pem = leaf_pem
        self._key_pem = key_pem
        self.port: int | None = None
        self._server: asyncio.AbstractServer | None = None
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None

    async def start(self) -> TlsCaptureDouble:
        if self._server is not None:
            return self
        self._tmpdir = tempfile.TemporaryDirectory(prefix="red2pr_notify_tls_")
        cert_path = Path(self._tmpdir.name) / "cert.pem"
        key_path = Path(self._tmpdir.name) / "key.pem"
        cert_path.write_text(self._leaf_pem, encoding="ascii")
        key_path.write_text(self._key_pem, encoding="ascii")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2

        def _sni(ssl_obj: ssl.SSLObject, server_name: str | None, _ctx: ssl.SSLContext) -> None:
            _ = ssl_obj
            if server_name:
                self.sni_seen.append(server_name)

        ctx.sni_callback = _sni
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        self._server = await asyncio.start_server(
            self._handle_client, host="127.0.0.1", port=0, ssl=ctx
        )
        sockets = self._server.sockets
        assert sockets
        self.port = int(sockets[0].getsockname()[1])
        return self

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10.0)
            lines = raw_head.decode("latin1").split("\r\n")
            parts = lines[0].split(" ") if lines else ["GET", "/"]
            method = parts[0]
            path = parts[1] if len(parts) > 1 else "/"
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()
            content_len = int(headers.get("content-length", "0") or "0")
            body = await reader.readexactly(content_len) if content_len > 0 else b""
            self.requests.append(RecordedHttpRequest(method, path, headers, body))
            status, resp_body, extra = self._route(method, path, dict(headers), body)
            reason = {200: "OK", 201: "Created", 400: "Bad Request", 404: "Not Found"}.get(
                status, "Response"
            )
            head_lines = [
                f"HTTP/1.1 {status} {reason}",
                "Content-Type: application/json",
                f"Content-Length: {len(resp_body)}",
                "Connection: close",
            ]
            for key, value in extra.items():
                head_lines.append(f"{key}: {value}")
            writer.write(("\r\n".join(head_lines) + "\r\n\r\n").encode("latin1") + resp_body)
            await writer.drain()
        except (OSError, ssl.SSLError, TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(OSError, ssl.SSLError):
                await writer.wait_closed()


@dataclass
class CapturedMail:
    mail_from: str
    rcpts: list[str]
    raw: bytes


class _SmtpHandler(socketserver.StreamRequestHandler):
    double: SmtpCaptureDouble
    _tls_active: bool
    _mail_from: str
    _rcpts: list[str]

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._tls_active = False
        self._mail_from = ""
        self._rcpts = []

    def _send_line(self, line: str) -> None:
        self.wfile.write(line.encode("ascii") + b"\r\n")
        self.wfile.flush()

    def _readline(self) -> str:
        raw = self.rfile.readline()
        if not raw:
            raise ConnectionError("client closed")
        return raw.decode("utf-8", errors="replace").rstrip("\r\n")

    def handle(self) -> None:
        self._tls_active = False
        self._mail_from = ""
        self._rcpts = []
        try:
            self._send_line("220 dress.example.test ESMTP dress")
            while True:
                line = self._readline()
                upper = line.upper()
                if upper.startswith(("EHLO", "HELO")):
                    if self._tls_active:
                        self._send_line("250-dress.example.test")
                        self._send_line("250 AUTH LOGIN")
                    else:
                        self._send_line("250-dress.example.test")
                        self._send_line("250-STARTTLS")
                        self._send_line("250 AUTH LOGIN")
                elif upper.startswith("STARTTLS"):
                    self._send_line("220 2.0.0 Ready to start TLS")
                    self.connection = self.double.server_context.wrap_socket(
                        self.connection, server_side=True
                    )
                    self.rfile = self.connection.makefile("rb")
                    self.wfile = self.connection.makefile("wb")
                    self._tls_active = True
                elif upper.startswith("AUTH LOGIN"):
                    self._send_line("334 VXNlcm5hbWU6")
                    self._readline()
                    self._send_line("334 UGFzc3dvcmQ6")
                    self._readline()
                    self._send_line("235 2.7.0 Authentication successful")
                elif upper.startswith("MAIL FROM:"):
                    self._mail_from = line.split(":", 1)[1].strip()
                    self._send_line("250 2.1.0 OK")
                elif upper.startswith("RCPT TO:"):
                    self._rcpts.append(line.split(":", 1)[1].strip())
                    self._send_line("250 2.1.5 OK")
                elif upper.startswith("DATA"):
                    self._send_line("354 End data with <CR><LF>.<CR><LF>")
                    chunks: list[bytes] = []
                    while True:
                        data_line = self.rfile.readline()
                        if not data_line or data_line in (b".\r\n", b".\n", b"."):
                            break
                        chunks.append(data_line)
                    with self.double.lock:
                        self.double.captured.append(
                            CapturedMail(self._mail_from, list(self._rcpts), b"".join(chunks))
                        )
                    self._mail_from = ""
                    self._rcpts = []
                    self._send_line("250 2.0.0 OK: queued")
                elif upper.startswith("RSET"):
                    self._mail_from = ""
                    self._rcpts = []
                    self._send_line("250 2.0.0 OK")
                elif upper.startswith("NOOP"):
                    self._send_line("250 2.0.0 OK")
                elif upper.startswith("QUIT"):
                    self._send_line("221 2.0.0 Bye")
                    break
                else:
                    self._send_line("502 5.5.2 Command not implemented")
        except (ConnectionError, OSError, ssl.SSLError):
            return


class SmtpCaptureDouble:
    """Threaded STARTTLS SMTP capture server (Mailpit-equivalent semantics)."""

    def __init__(self, *, host: str = DRESS_SMTP_HOST) -> None:
        self.ca_pem, leaf_pem, key_pem = make_dress_ca_and_leaf(host)
        self._leaf_pem = leaf_pem
        self._key_pem = key_pem
        self.captured: list[CapturedMail] = []
        self.lock = threading.Lock()
        self._server: socketserver.ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server_context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.port: int | None = None

    def start(self) -> SmtpCaptureDouble:
        if self._server is not None:
            return self
        self._tmpdir = tempfile.TemporaryDirectory(prefix="red2pr_notify_smtp_")
        cert_path = Path(self._tmpdir.name) / "cert.pem"
        key_path = Path(self._tmpdir.name) / "key.pem"
        cert_path.write_text(self._leaf_pem, encoding="ascii")
        key_path.write_text(self._key_pem, encoding="ascii")
        self.server_context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        handler = type("BoundSmtpHandler", (_SmtpHandler,), {"double": self})
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        self._server = server
        self.port = int(server.server_address[1])
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None


@dataclass
class RecordedTelegramCall:
    method: str
    payload: dict[str, Any]


class TelegramBotDouble:
    """Loopback Telegram Bot API double behind the production client."""

    def __init__(self, *, token: str = DRESS_TELEGRAM_BOT_TOKEN) -> None:
        self._token = token
        self.calls: list[RecordedTelegramCall] = []
        self.sent_messages: list[dict[str, Any]] = []
        self.updates: list[dict[str, Any]] = []
        self._next_message_id = 100
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int | None = None

    @property
    def base_url(self) -> str:
        assert self.port is not None
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> TelegramBotDouble:
        if self._server is not None:
            return self
        double = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return None

            def _reply(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                parsed = urlsplit(self.path)
                match = re.fullmatch(r"/bot([^/]+)/([A-Za-z]+)", parsed.path)
                if match is None:
                    self._reply(404, {"ok": False, "error_code": 404})
                    return
                token, method = match.group(1), match.group(2)
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    payload = json.loads(raw.decode("utf-8") or "{}")
                except (ValueError, UnicodeDecodeError):
                    payload = {}
                if not isinstance(payload, dict):
                    payload = {}
                if token != double._token:
                    self._reply(
                        401,
                        {"ok": False, "error_code": 401, "description": "unauthorized"},
                    )
                    return
                with double._lock:
                    double.calls.append(RecordedTelegramCall(method, dict(payload)))
                    if method == "sendMessage":
                        message_id = double._next_message_id
                        double._next_message_id += 1
                        double.sent_messages.append(dict(payload))
                        result: Any = {
                            "message_id": message_id,
                            "chat": {"id": payload.get("chat_id"), "type": "private"},
                            "text": payload.get("text", ""),
                        }
                    elif method == "getMe":
                        result = {
                            "id": 12345,
                            "is_bot": True,
                            "first_name": "Red2PR Dress",
                            "username": DRESS_TELEGRAM_BOT_USERNAME,
                        }
                    elif method == "getUpdates":
                        result = list(double.updates)
                        double.updates = []
                    elif method == "getWebhookInfo":
                        result = {"url": ""}
                    else:
                        result = True
                self._reply(200, {"ok": True, "result": result})

            def do_GET(self) -> None:
                self._reply(200, {"ok": True, "result": True})

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        self._server = server
        self.port = int(server.server_address[1])
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


@dataclass
class IdpTokenRecord:
    client_auth_ok: bool
    pkce_verified: bool
    redirect_uri_ok: bool


@dataclass
class _PendingCode:
    challenge: str
    nonce: str
    redirect_uri: str
    subject: str
    email: str
    groups: list[str]
    name: str


class IdpDouble:
    """In-process OIDC IdP double: discovery, JWKS, PKCE token endpoint."""

    def __init__(
        self,
        *,
        issuer: str = DRESS_OIDC_ISSUER,
        client_id: str = DRESS_OIDC_CLIENT_ID,
        client_secret: str = DRESS_OIDC_CLIENT_SECRET,
    ) -> None:
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self._client_secret = client_secret
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._codes: dict[str, _PendingCode] = {}
        self.token_records: list[IdpTokenRecord] = []
        self.authorize_records: list[dict[str, str]] = []

    @property
    def jwks(self) -> dict[str, Any]:
        numbers = self._key.public_key().public_numbers()
        return {
            "keys": [
                {
                    "kid": "dress-key",
                    "kty": "EC",
                    "crv": "P-256",
                    "x": _b64url(numbers.x.to_bytes(32, "big")),
                    "y": _b64url(numbers.y.to_bytes(32, "big")),
                    "use": "sig",
                    "alg": "ES256",
                }
            ]
        }

    def authorize(
        self,
        params: Mapping[str, str],
        *,
        subject: str,
        email: str,
        groups: list[str],
        name: str = "Dress User",
    ) -> str:
        """Validate the authorize request (incl. PKCE) and mint a code."""
        self.authorize_records.append(dict(params))
        if params.get("response_type") != "code":
            raise ValueError("authorize: response_type must be code")
        if params.get("client_id") != self.client_id:
            raise ValueError("authorize: client_id mismatch")
        if params.get("code_challenge_method") != "S256" or not params.get("code_challenge"):
            raise ValueError("authorize: PKCE S256 challenge required")
        if not params.get("state") or not params.get("nonce"):
            raise ValueError("authorize: state and nonce required")
        redirect_uri = params.get("redirect_uri", "")
        if not redirect_uri.endswith("/callback"):
            raise ValueError("authorize: redirect_uri must be the product callback")
        code = secrets.token_urlsafe(24)
        self._codes[code] = _PendingCode(
            challenge=params["code_challenge"],
            nonce=params["nonce"],
            redirect_uri=redirect_uri,
            subject=subject,
            email=email,
            groups=list(groups),
            name=name,
        )
        return code

    def _sign_id_token(self, pending: _PendingCode, *, now: int) -> str:
        claims = {
            "iss": self.issuer,
            "aud": self.client_id,
            "exp": now + 300,
            "iat": now,
            "nonce": pending.nonce,
            "sub": pending.subject,
            "email": pending.email,
            "email_verified": True,
            "name": pending.name,
            "groups": pending.groups,
        }
        header = _b64url(json.dumps({"alg": "ES256", "kid": "dress-key", "typ": "JWT"}).encode())
        payload = _b64url(json.dumps(claims).encode())
        signature_der = self._key.sign(
            f"{header}.{payload}".encode("ascii"), ec.ECDSA(hashes.SHA256())
        )
        r_value, s_value = decode_dss_signature(signature_der)
        signature = r_value.to_bytes(32, "big") + s_value.to_bytes(32, "big")
        return f"{header}.{payload}.{_b64url(signature)}"

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self._handle)

    def _handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url == f"{self.issuer}/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": self.issuer,
                    "authorization_endpoint": "https://idp.example.test/authorize",
                    "token_endpoint": "https://idp.example.test/token",
                    "jwks_uri": "https://idp.example.test/keys",
                    "response_modes_supported": ["query", "form_post"],
                    "token_endpoint_auth_methods_supported": ["client_secret_basic"],
                },
            )
        if request.method == "GET" and url == "https://idp.example.test/keys":
            return httpx.Response(200, json=self.jwks)
        if request.method == "POST" and url == "https://idp.example.test/token":
            return self._handle_token(request)
        return httpx.Response(404, json={"error": "not_found"})

    def _handle_token(self, request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("Authorization", "")
        client_auth_ok = False
        if auth.startswith("Basic "):
            decoded = base64.b64decode(auth[6:]).decode("utf-8", errors="replace")
            expected = f"{quote_plus(self.client_id)}:{quote_plus(self._client_secret)}"
            client_auth_ok = secrets.compare_digest(decoded, expected)
        form = parse_qs(request.content.decode("ascii", errors="replace"))
        code = (form.get("code") or [""])[0]
        verifier = (form.get("code_verifier") or [""])[0]
        redirect_uri = (form.get("redirect_uri") or [""])[0]
        pending = self._codes.pop(code, None)
        pkce_verified = bool(
            pending is not None
            and verifier
            and secrets.compare_digest(
                _b64url(hashlib.sha256(verifier.encode("ascii")).digest()), pending.challenge
            )
        )
        redirect_ok = pending is not None and redirect_uri == pending.redirect_uri
        self.token_records.append(IdpTokenRecord(client_auth_ok, pkce_verified, redirect_ok))
        if pending is None or not client_auth_ok or not pkce_verified or not redirect_ok:
            return httpx.Response(400, json={"error": "invalid_grant"})
        now = int(time.time())
        return httpx.Response(
            200,
            json={
                "access_token": "dress-access-token-discarded",
                "token_type": "Bearer",
                "id_token": self._sign_id_token(pending, now=now),
            },
        )


@dataclass
class WebhookReceiverState:
    """Receiver-side state for the signed-webhook dress double."""

    secret: bytes | None = None
    consumed: set[str] = field(default_factory=set)
    verified: list[bool] = field(default_factory=list)
    receipts: list[str] = field(default_factory=list)


def make_webhook_route(state: WebhookReceiverState) -> RouteFn:
    """Route verifying deliveries with the production verifier contract."""
    from red2pr_control.notifications.channels.webhook_signer import verify_webhook_delivery

    def route(
        method: str, path: str, headers: dict[str, str], body: bytes
    ) -> tuple[int, bytes, dict[str, str]]:
        _ = method, path
        if state.secret is None:
            return 500, b'{"error":"receiver_not_configured"}', {}
        verified = verify_webhook_delivery(
            secret=state.secret,
            headers=headers,
            body=body,
            now=int(time.time()),
            consumed_delivery_ids=state.consumed,
        )
        state.verified.append(verified)
        if not verified:
            return 400, b'{"error":"verification_failed"}', {}
        delivery_id = headers.get("red2pr-delivery-id", "unknown")
        receipt = f"rcpt-{delivery_id}"
        state.receipts.append(receipt)
        extra = {"Red2PR-Receipt-Id": receipt}
        try:
            payload = json.loads(body.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            payload = {}
        if isinstance(payload, dict) and payload.get("type") == "red2pr.webhook.test":
            challenge = payload.get("challenge")
            if isinstance(challenge, str) and challenge:
                extra["Red2PR-Challenge"] = challenge
        return 200, b'{"received":true}', extra

    return route


@dataclass
class SlackReceiverState:
    texts: list[str] = field(default_factory=list)


def make_slack_route(state: SlackReceiverState) -> RouteFn:
    """Slack incoming-webhook double: captures text, answers plain ``ok``."""

    def route(
        method: str, path: str, headers: dict[str, str], body: bytes
    ) -> tuple[int, bytes, dict[str, str]]:
        _ = method, path, headers
        try:
            payload = json.loads(body.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return 400, b"invalid_payload", {}
        text = payload.get("text") if isinstance(payload, dict) else None
        if not isinstance(text, str):
            return 400, b"invalid_payload", {}
        state.texts.append(text)
        return 200, b"ok", {}

    return route


@dataclass
class DiscordReceiverState:
    ids: list[str] = field(default_factory=list)
    contents: list[str] = field(default_factory=list)


def make_discord_route(state: DiscordReceiverState) -> RouteFn:
    """Discord webhook double: captures content, returns a message receipt id."""

    def route(
        method: str, path: str, headers: dict[str, str], body: bytes
    ) -> tuple[int, bytes, dict[str, str]]:
        _ = method, path, headers
        try:
            payload = json.loads(body.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return 400, b'{"message":"invalid payload"}', {}
        content = payload.get("content") if isinstance(payload, dict) else None
        if not isinstance(content, str):
            return 400, b'{"message":"invalid payload"}', {}
        message_id = f"dress-discord-{len(state.ids) + 1}"
        state.ids.append(message_id)
        state.contents.append(content)
        return 200, json.dumps({"id": message_id, "channel_id": "cert-channel"}).encode(), {}

    return route
