"""C4a (PAND-56) local provider doubles for the live-cert dress rehearsal.

GitHub/GitLab doubles are httpx.MockTransport handlers that verify the
same credentials the production adapters present (RS256 App JWT for
GitHub, PRIVATE-TOKEN for GitLab) and serve the exact REST shapes the
adapters parse. The Meta double is a loopback TLS server (SNI
``api.meta.ai``, self-signed cert) reached through the production
EgressSafeHttpClient DNS-pinning path. Dress rehearsal only: live runs
never bind these transports.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import ssl
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote

import httpcore
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from py_contracts.crypto import (
    sign_github_app_jwt_rs256,
    verify_gitlab_legacy_token,
    verify_gitlab_webhook_v19,
    verify_hmac_sha256_hex,
    verify_rs256_jwt,
)

DRESS_GITHUB_REPO = "cert-owner/cert-repo"
DRESS_REQUIRED_CHECKS = ("cert-ci", "cert-unit")
DRESS_BASE_SHA = "a" * 40
DRESS_WEBHOOK_SECRET = b"cert-dress-webhook-secret-0123456789ab"
DRESS_GITLAB_TOKEN = "cert-dress-gitlab-token-0123456789ab"
DRESS_META_API_KEY = "cert-dress-meta-key"


def _now() -> datetime:
    return datetime.now(tz=UTC)


def _sha(counter: int) -> str:
    return f"{counter:040x}"


class ScriptedDnsResolver:
    """Deterministic DNS answers so egress pinning sees public IPs."""

    def __init__(self, answers: Mapping[str, Sequence[str]]) -> None:
        self._answers = {k.lower(): tuple(v) for k, v in answers.items()}

    async def resolve(self, host: str, port: int) -> tuple[str, ...]:
        _ = port
        return self._answers.get(host.strip().lower(), (host,))


def generate_rsa_keypair() -> tuple[bytes, bytes]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem, pub


@dataclass
class _VaultEntry:
    secret: bytes
    purpose: str
    revoked: bool = False


class InMemoryCertVault:
    """ProviderCredentialVaultProtocol over dicts (session arg ignored).

    Reuses the production py_contracts crypto for JWT minting and
    webhook verification so dress-rehearsal auth semantics match the
    Z2 SecretBrokerProviderVault exactly.
    """

    def __init__(self) -> None:
        self._entries: dict[str, _VaultEntry] = {}
        self._jit: dict[tuple[str, str, str, str], tuple[str, datetime]] = {}
        self._counter = 0
        self.last_minted_token: str | None = None

    def _new_ref(self) -> str:
        self._counter += 1
        return f"sec_cert_{self._counter:04d}"

    def seed(self, secret: bytes, *, purpose: str) -> str:
        ref = self._new_ref()
        self._entries[ref] = _VaultEntry(secret=secret, purpose=purpose)
        return ref

    def _entry(self, secret_ref: str, purpose: str) -> _VaultEntry | None:
        entry = self._entries.get(secret_ref)
        if entry is None or entry.revoked or entry.purpose != purpose:
            return None
        return entry

    async def store_provider_credential(
        self,
        session: Any,
        *,
        workspace_id: str,
        plaintext: bytes,
        purpose: str,
        require_rsa_pem: bool = False,
        now: datetime | None = None,
    ) -> tuple[str, int]:
        _ = (session, workspace_id, require_rsa_pem, now)
        return self.seed(plaintext, purpose=purpose), 1

    async def inspect_secret_presence(
        self,
        session: Any,
        *,
        workspace_id: str,
        secret_ref: str,
        expected_purpose: str,
    ) -> tuple[bool, int | None]:
        _ = (session, workspace_id)
        return self._entry(secret_ref, expected_purpose) is not None, 1

    async def revoke_provider_credential(
        self,
        session: Any,
        *,
        workspace_id: str,
        secret_ref: str,
        connection_id: str | None = None,
        now: datetime | None = None,
    ) -> None:
        _ = (session, workspace_id, connection_id, now)
        entry = self._entries.get(secret_ref)
        if entry is not None:
            entry.revoked = True

    async def mint_github_app_jwt(
        self,
        session: Any,
        *,
        workspace_id: str,
        secret_ref: str,
        issuer: str,
        now: datetime,
    ) -> str:
        _ = (session, workspace_id)
        entry = self._entry(secret_ref, "provider_read")
        if entry is None:
            raise ValueError("cert vault: credential secret unavailable")
        return sign_github_app_jwt_rs256(private_key_pem=entry.secret, issuer=issuer, now=now)

    async def verify_webhook_hmac(
        self,
        session: Any,
        *,
        workspace_id: str,
        secret_ref: str,
        raw_body: bytes,
        signature_header: str,
        prefetched_secret: tuple[dict[str, Any] | None, dict[str, Any] | None, bool, str | None]
        | None = None,
    ) -> bool:
        _ = (session, workspace_id, prefetched_secret)
        entry = self._entry(secret_ref, "webhook_auth")
        if entry is None:
            verify_hmac_sha256_hex(b"__cert_dummy__", raw_body, signature_header)
            return False
        return verify_hmac_sha256_hex(entry.secret, raw_body, signature_header)

    async def rotate_provider_credential(
        self,
        session: Any,
        *,
        workspace_id: str,
        secret_ref: str,
        new_plaintext: bytes,
        purpose: str,
        retain_previous_for_overlap: bool = False,
        now: datetime | None = None,
    ) -> tuple[str, int]:
        _ = (session, workspace_id, retain_previous_for_overlap, now)
        entry = self._entries.get(secret_ref)
        if entry is None or entry.revoked:
            return self.seed(new_plaintext, purpose=purpose), 1
        entry.secret = new_plaintext
        entry.purpose = purpose
        return secret_ref, 2

    async def resolve_provider_access_token(
        self,
        session: Any,
        *,
        workspace_id: str,
        secret_ref: str,
    ) -> str:
        _ = (session, workspace_id)
        entry = self._entry(secret_ref, "provider_read")
        if entry is None:
            raise ValueError("cert vault: access token unavailable")
        return entry.secret.decode("utf-8").strip()

    async def verify_gitlab_webhook_auth(
        self,
        session: Any,
        *,
        workspace_id: str,
        secret_ref: str,
        pinned_auth_mode: str,
        headers: Mapping[str, str],
        raw_body: bytes,
        now: datetime,
        prefetched_secret: tuple[dict[str, Any] | None, dict[str, Any] | None, bool, str | None]
        | None = None,
    ) -> bool:
        _ = (session, workspace_id, prefetched_secret)
        entry = self._entry(secret_ref, "webhook_auth")
        if entry is None:
            return False
        lowered = {k.strip().lower(): v for k, v in headers.items()}
        if pinned_auth_mode in {"gitlab_signed_v19", "signed_webhook"}:
            return verify_gitlab_webhook_v19(
                secrets=[entry.secret],
                webhook_id=lowered.get("webhook-id"),
                webhook_timestamp=lowered.get("webhook-timestamp"),
                webhook_signature=lowered.get("webhook-signature"),
                raw_body=raw_body,
                now_unix=int(now.astimezone(UTC).timestamp()),
            )
        if pinned_auth_mode in {"gitlab_legacy_token", "secret_token"}:
            return verify_gitlab_legacy_token(
                secrets=[entry.secret], header_token=lowered.get("x-gitlab-token")
            )
        return False

    def get_cached_jit_installation_token(
        self,
        *,
        workspace_id: str,
        connection_id: str,
        installation_id: str,
        scope_key: str,
        now: datetime,
    ) -> str | None:
        key = (workspace_id, connection_id, installation_id, scope_key)
        cached = self._jit.get(key)
        if cached is None:
            return None
        token, expires_at = cached
        if now.astimezone(UTC) + timedelta(seconds=60) >= expires_at.astimezone(UTC):
            del self._jit[key]
            return None
        return token

    def cache_jit_installation_token(
        self,
        *,
        workspace_id: str,
        connection_id: str,
        installation_id: str,
        scope_key: str,
        token: str,
        expires_at: datetime,
        now: datetime,
    ) -> None:
        _ = now
        key = (workspace_id, connection_id, installation_id, scope_key)
        self._jit[key] = (token, expires_at.astimezone(UTC))
        self.last_minted_token = token

    def invalidate_cached_tokens(
        self,
        *,
        workspace_id: str,
        connection_id: str | None = None,
    ) -> int:
        doomed = [
            k
            for k in self._jit
            if k[0] == workspace_id and (connection_id is None or k[1] == connection_id)
        ]
        for key in doomed:
            del self._jit[key]
        if doomed:
            self.last_minted_token = None
        return len(doomed)

    def cached_token_count(self, workspace_id: str) -> int:
        return sum(1 for k in self._jit if k[0] == workspace_id)


@dataclass
class GitHubDouble:
    """Hermetic GitHub REST double verifying RS256 App JWTs + JIT tokens."""

    app_id: str = "340122"
    installation_id: str = "99001"
    repo_full_name: str = DRESS_GITHUB_REPO
    required_checks: tuple[str, ...] = DRESS_REQUIRED_CHECKS
    revoked: bool = False
    public_key_pem: bytes = field(default=b"")
    private_key_pem: bytes = field(default=b"")
    meta_double: Any = None
    branches: dict[str, str] = field(default_factory=dict)
    issued_tokens: set[str] = field(default_factory=set)
    pulls: list[dict[str, Any]] = field(default_factory=list)
    commit_tree: dict[str, str] = field(default_factory=dict)
    last_commit_sha: str = DRESS_BASE_SHA
    _counter: int = field(default=1000, repr=False)
    _token_counter: int = field(default=0, repr=False)
    _pull_counter: int = field(default=0, repr=False)

    def __post_init__(self) -> None:
        if not self.public_key_pem:
            self.private_key_pem, self.public_key_pem = generate_rsa_keypair()
        self.branches.setdefault("main", DRESS_BASE_SHA)
        self.commit_tree.setdefault(DRESS_BASE_SHA, _sha(42))

    def branch_sha(self, branch: str) -> str | None:
        return self.branches.get(branch.removeprefix("refs/heads/"))

    def draft_state(self, number: str) -> str | None:
        for pull in self.pulls:
            if str(pull.get("number")) == str(number):
                return str(pull.get("state"))
        return None

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def _next_sha(self) -> str:
        self._counter += 1
        return _sha(self._counter)

    def _unauthorized(self) -> httpx.Response:
        return httpx.Response(401, json={"message": "Bad credentials"})

    def _check_app_jwt(self, request: httpx.Request) -> bool:
        if self.revoked:
            return False
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False
        try:
            claims = verify_rs256_jwt(
                auth.removeprefix("Bearer ").strip(),
                public_key_pem=self.public_key_pem,
                now=_now(),
            )
        except Exception:
            return False
        return str(claims.get("iss")) == self.app_id

    def _check_installation(self, request: httpx.Request) -> bool:
        if self.revoked:
            return False
        auth = request.headers.get("Authorization", "")
        token = auth.removeprefix("Bearer ").strip()
        return auth.startswith("Bearer ") and token in self.issued_tokens

    def handler(self, request: httpx.Request) -> httpx.Response:
        method = request.method.upper()
        path = request.url.path
        parts = [unquote(p) for p in path.split("/") if p]
        body: dict[str, Any] = {}
        if request.content:
            try:
                parsed = json.loads(request.content.decode("utf-8"))
                body = parsed if isinstance(parsed, dict) else {}
            except (ValueError, UnicodeDecodeError):
                body = {}
        query = parse_qs(request.url.query.decode("ascii", errors="replace"))
        if parts[:1] == ["app"]:
            return self._handle_app(method, parts, request, body)
        if parts[:1] == ["repos"] and len(parts) >= 3:
            return self._handle_repo(method, parts, request, body, query)
        return httpx.Response(404, json={"message": "Not Found"})

    def _handle_app(
        self, method: str, parts: list[str], request: httpx.Request, body: dict[str, Any]
    ) -> httpx.Response:
        if not self._check_app_jwt(request):
            return self._unauthorized()
        if method == "GET" and parts == ["app"]:
            return httpx.Response(
                200,
                json={
                    "id": int(self.app_id),
                    "name": "Red2PR Cert Dress App",
                    "owner": {"login": "cert-owner"},
                    "permissions": {
                        "metadata": "read",
                        "contents": "write",
                        "actions": "read",
                        "checks": "read",
                        "pull_requests": "write",
                    },
                },
                headers={"X-GitHub-Enterprise-Version": "github.com"},
            )
        if len(parts) == 3 and parts[1] == "installations" and method == "GET":
            if parts[2] != self.installation_id:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(
                200,
                json={
                    "id": int(self.installation_id),
                    "app_id": int(self.app_id),
                    "suspended_at": None,
                    "permissions": {
                        "metadata": "read",
                        "contents": "write",
                        "actions": "read",
                        "checks": "read",
                        "pull_requests": "write",
                    },
                    "account": {"login": "cert-owner"},
                },
            )
        if (
            len(parts) == 4
            and parts[1:3] == ["installations", self.installation_id]
            and parts[3] == "access_tokens"
            and method == "POST"
        ):
            _ = body
            self._token_counter += 1
            token = f"ghs_cert_{self._token_counter:04d}_dresssecretvalue"
            self.issued_tokens.add(token)
            expires = (_now() + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
            return httpx.Response(
                201, json={"token": token, "expires_at": expires, "permissions": {}}
            )
        return httpx.Response(404, json={"message": "Not Found"})

    def _handle_repo(
        self,
        method: str,
        parts: list[str],
        request: httpx.Request,
        body: dict[str, Any],
        query: Mapping[str, list[str]],
    ) -> httpx.Response:
        if not self._check_installation(request):
            return self._unauthorized()
        owner, repo = parts[1], parts[2]
        rest = parts[3:]
        if method == "GET" and not rest:
            return httpx.Response(
                200,
                json={
                    "id": 501001,
                    "full_name": f"{owner}/{repo}",
                    "default_branch": "main",
                },
            )
        if rest[:2] == ["git", "refs"] and method == "POST":
            ref = str(body.get("ref") or "")
            branch = ref.removeprefix("refs/heads/")
            sha = str(body.get("sha") or "")
            self.branches[branch] = sha
            return httpx.Response(201, json={"ref": ref, "object": {"sha": sha}})
        if rest[:3] == ["git", "ref", "heads"] and method == "GET":
            branch = "/".join(rest[3:])
            head_sha = self.branches.get(branch)
            if head_sha is None:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(
                200, json={"ref": f"refs/heads/{branch}", "object": {"sha": head_sha}}
            )
        if rest[:3] == ["git", "refs", "heads"] and method == "PATCH":
            branch = "/".join(rest[3:])
            sha = str(body.get("sha") or "")
            self.branches[branch] = sha
            return httpx.Response(200, json={"ref": f"refs/heads/{branch}", "object": {"sha": sha}})
        if rest[:3] == ["git", "refs", "heads"] and method == "DELETE":
            branch = "/".join(rest[3:])
            self.branches.pop(branch, None)
            return httpx.Response(204)
        if rest[:2] == ["git", "commits"] and len(rest) == 3 and method == "GET":
            sha = rest[2]
            tree = self.commit_tree.get(sha, _sha(42))
            return httpx.Response(200, json={"sha": sha, "tree": {"sha": tree}})
        if rest[:2] == ["git", "trees"] and len(rest) == 3 and method == "GET":
            return httpx.Response(200, json={"sha": rest[2], "tree": []})
        if rest == ["git", "trees"] and method == "POST":
            return httpx.Response(201, json={"sha": self._next_sha()})
        if rest == ["git", "commits"] and method == "POST":
            commit_sha = self._next_sha()
            tree_sha = str(body.get("tree") or "")
            self.commit_tree[commit_sha] = tree_sha
            self.last_commit_sha = commit_sha
            return httpx.Response(201, json={"sha": commit_sha, "tree": {"sha": tree_sha}})
        if rest == ["pulls"] and method == "POST":
            self._pull_counter += 1
            number = str(8000 + self._pull_counter)
            head = str(body.get("head") or "")
            record = {
                "id": 7000 + self._pull_counter,
                "number": int(number),
                "html_url": f"https://github.com/{owner}/{repo}/pull/{number}",
                "state": "open",
                "draft": bool(body.get("draft", True)),
                "title": str(body.get("title") or ""),
                "body": str(body.get("body") or ""),
                "head": {"ref": head, "sha": self.branches.get(head, "")},
                "base": {"ref": str(body.get("base") or "main")},
            }
            self.pulls.append(record)
            return httpx.Response(201, json=record)
        if rest == ["pulls"] and method == "GET":
            head_q = (query.get("head") or [""])[0]
            wanted = head_q.split(":", 1)[-1]
            items = [p for p in self.pulls if not wanted or str(p["head"].get("ref")) == wanted]
            return httpx.Response(200, json=items)
        if len(rest) == 2 and rest[0] == "pulls" and method == "PATCH":
            for pull in self.pulls:
                if str(pull.get("number")) == rest[1]:
                    if body.get("state"):
                        pull["state"] = str(body["state"])
                    return httpx.Response(200, json=pull)
            return httpx.Response(404, json={"message": "Not Found"})
        if rest == ["actions", "runs"] and method == "GET":
            return httpx.Response(
                200,
                json={
                    "total_count": 1,
                    "workflow_runs": [
                        {
                            "id": 424242,
                            "run_attempt": 1,
                            "head_sha": self.last_commit_sha,
                            "head_branch": "main",
                            "event": "push",
                            "status": "completed",
                            "conclusion": "failure",
                            "created_at": "2026-01-01T00:00:00Z",
                            "updated_at": "2026-01-01T00:01:00Z",
                            "head_repository": {"id": 501001, "fork": False},
                            "repository": {"id": 501001},
                        }
                    ],
                },
            )
        if rest[:2] == ["actions", "runs"] and len(rest) == 3 and method == "GET":
            return httpx.Response(
                200,
                json={
                    "id": int(rest[2]) if rest[2].isdigit() else 424242,
                    "run_attempt": 1,
                    "head_sha": self.last_commit_sha,
                    "head_branch": "main",
                    "event": "push",
                    "status": "completed",
                    "conclusion": "failure",
                    "head_repository": {"id": 501001, "fork": False},
                    "repository": {"id": 501001},
                },
            )
        if (
            len(rest) == 4
            and rest[:2] == ["actions", "runs"]
            and rest[3] == "jobs"
            and method == "GET"
        ):
            return httpx.Response(
                200,
                json={
                    "total_count": 1,
                    "jobs": [
                        {
                            "id": 77001,
                            "name": self.required_checks[0],
                            "status": "completed",
                            "conclusion": "failure",
                            "started_at": "2026-01-01T00:00:00Z",
                            "completed_at": "2026-01-01T00:01:00Z",
                        }
                    ],
                },
            )
        if len(rest) == 3 and rest[0] == "commits" and rest[2] == "check-runs" and method == "GET":
            sha = rest[1]
            return httpx.Response(
                200,
                json={
                    "total_count": len(self.required_checks),
                    "check_runs": [
                        {
                            "id": 9000 + i,
                            "name": name,
                            "head_sha": sha,
                            "status": "completed",
                            "conclusion": "success",
                        }
                        for i, name in enumerate(self.required_checks)
                    ],
                },
            )
        if len(rest) == 3 and rest[0] == "commits" and rest[2] == "status" and method == "GET":
            return httpx.Response(200, json={"total_count": 0, "statuses": []})
        return httpx.Response(404, json={"message": "Not Found"})


@dataclass
class GitLabDouble:
    """Hermetic GitLab v4 double verifying PRIVATE-TOKEN auth."""

    token: str = DRESS_GITLAB_TOKEN
    repo_full_name: str = DRESS_GITHUB_REPO
    required_checks: tuple[str, ...] = DRESS_REQUIRED_CHECKS
    revoked: bool = False
    pat_revoked: bool = False
    branches: dict[str, str] = field(default_factory=dict)
    merge_requests: list[dict[str, Any]] = field(default_factory=list)
    last_commit_sha: str = DRESS_BASE_SHA
    meta_double: Any = None
    _counter: int = field(default=2000, repr=False)
    _mr_counter: int = field(default=0, repr=False)

    def __post_init__(self) -> None:
        self.branches.setdefault("main", DRESS_BASE_SHA)

    def branch_sha(self, branch: str) -> str | None:
        return self.branches.get(branch.removeprefix("refs/heads/"))

    def mr_title(self, number: str) -> str | None:
        for mr in self.merge_requests:
            if str(mr.get("iid")) == str(number):
                return str(mr.get("title"))
        return None

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def _next_sha(self) -> str:
        self._counter += 1
        return _sha(self._counter)

    def _project_suffix(self, path: str) -> str | None:
        prefix = "/api/v4/projects/"
        if not path.startswith(prefix):
            return None
        rest = path[len(prefix) :]
        for candidate in (quote(self.repo_full_name, safe=""), self.repo_full_name):
            if rest == candidate:
                return ""
            if rest.startswith(candidate + "/"):
                return rest[len(candidate) :]
        return None

    def handler(self, request: httpx.Request) -> httpx.Response:
        if self.revoked or request.headers.get("PRIVATE-TOKEN") != self.token:
            return httpx.Response(401, json={"message": "401 Unauthorized"})
        method = request.method.upper()
        path = request.url.path
        body: dict[str, Any] = {}
        if request.content:
            try:
                parsed = json.loads(request.content.decode("utf-8"))
                body = parsed if isinstance(parsed, dict) else {}
            except (ValueError, UnicodeDecodeError):
                body = {}
        query = parse_qs(request.url.query.decode("ascii", errors="replace"))
        if path == "/api/v4/version" and method == "GET":
            return httpx.Response(200, json={"version": "19.1.0", "enterprise": False})
        if path == "/api/v4/personal_access_tokens/self" and method == "GET":
            return httpx.Response(
                200,
                json={
                    "name": "cert-dress-token",
                    "active": not self.pat_revoked,
                    "revoked": self.pat_revoked,
                    "scopes": ["api"],
                },
            )
        suffix = self._project_suffix(path)
        if suffix is None:
            return httpx.Response(404, json={"message": "404 Not found"})
        return self._handle_project(method, suffix, body, query, request)

    def _handle_project(
        self,
        method: str,
        suffix: str,
        body: dict[str, Any],
        query: Mapping[str, list[str]],
        request: httpx.Request,
    ) -> httpx.Response:
        dec = unquote(suffix)
        if suffix == "" and method == "GET":
            return httpx.Response(
                200,
                json={
                    "id": 4242,
                    "path_with_namespace": self.repo_full_name,
                    "default_branch": "main",
                },
            )
        if dec == "/repository/branches" and method == "POST":
            branch = str(body.get("branch") or "")
            ref = str(body.get("ref") or "")
            self.branches[branch] = ref
            return httpx.Response(201, json={"name": branch, "commit": {"id": ref}})
        if dec.startswith("/repository/branches/"):
            branch = dec.removeprefix("/repository/branches/")
            if method == "GET":
                sha = self.branches.get(branch)
                if sha is None:
                    return httpx.Response(404, json={"message": "404 Not found"})
                return httpx.Response(200, json={"name": branch, "commit": {"id": sha}})
            if method == "DELETE":
                self.branches.pop(branch, None)
                return httpx.Response(204)
        if dec.startswith("/repository/files/") and method == "GET":
            return httpx.Response(404, json={"message": "404 Not found"})
        if dec == "/repository/commits" and method == "POST":
            branch = str(body.get("branch") or "")
            parent = self.branches.get(branch, DRESS_BASE_SHA)
            new_sha = self._next_sha()
            self.branches[branch] = new_sha
            self.last_commit_sha = new_sha
            return httpx.Response(201, json={"id": new_sha, "parent_ids": [parent]})
        if dec.startswith("/repository/commits/") and dec.endswith("/statuses") and method == "GET":
            sha = dec.removeprefix("/repository/commits/").removesuffix("/statuses")
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 9100 + i,
                        "name": name,
                        "status": "success",
                        "sha": sha,
                        "allow_failure": False,
                    }
                    for i, name in enumerate(self.required_checks)
                ],
            )
        if dec == "/merge_requests" and method == "POST":
            self._mr_counter += 1
            source = str(body.get("source_branch") or "")
            record = {
                "id": 9500 + self._mr_counter,
                "iid": 60 + self._mr_counter,
                "web_url": (
                    f"https://gitlab.com/{self.repo_full_name}"
                    f"/-/merge_requests/{60 + self._mr_counter}"
                ),
                "source_branch": source,
                "target_branch": str(body.get("target_branch") or "main"),
                "title": str(body.get("title") or ""),
                "description": str(body.get("description") or ""),
                "sha": self.branches.get(source, ""),
                "draft": True,
                "state": "opened",
            }
            self.merge_requests.append(record)
            return httpx.Response(201, json=record)
        if dec == "/merge_requests" and method == "GET":
            wanted = (query.get("source_branch") or [""])[0]
            items = [m for m in self.merge_requests if not wanted or m["source_branch"] == wanted]
            return httpx.Response(200, json=items)
        if dec.startswith("/merge_requests/") and method == "PUT":
            iid = dec.removeprefix("/merge_requests/")
            for mr in self.merge_requests:
                if str(mr.get("iid")) == iid:
                    if body.get("state_event") == "close":
                        mr["state"] = "closed"
                    return httpx.Response(200, json=mr)
            return httpx.Response(404, json={"message": "404 Not found"})
        if dec == "/pipelines" and method == "GET":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": 9876,
                        "status": "failed",
                        "sha": self.last_commit_sha,
                        "ref": "main",
                        "source": "push",
                        "project_id": 4242,
                        "created_at": "2026-01-01T00:00:00Z",
                        "updated_at": "2026-01-01T00:01:00Z",
                    }
                ],
            )
        if (
            dec.startswith("/pipelines/")
            and "/bridges" not in dec
            and "/jobs" not in dec
            and method == "GET"
        ):
            pipe_id = dec.removeprefix("/pipelines/")
            if not pipe_id.isdigit():
                return httpx.Response(404, json={"message": "404 Not found"})
            return httpx.Response(
                200,
                json={
                    "id": int(pipe_id),
                    "status": "failed",
                    "sha": self.last_commit_sha,
                    "ref": "main",
                    "source": "push",
                    "project_id": 4242,
                },
            )
        if dec.startswith("/pipelines/") and dec.endswith("/bridges") and method == "GET":
            return httpx.Response(200, json=[])
        _ = request
        return httpx.Response(404, json={"message": "404 Not found"})


@dataclass
class RecordedMetaRequest:
    method: str
    path: str
    authorization_present: bool


def _self_signed_cert_pem(host: str) -> tuple[str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = _now()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    return cert_pem, key_pem


class MetaTlsDouble:
    """Loopback TLS double for api.meta.ai (SNI + Bearer key verified)."""

    def __init__(
        self, *, expected_key: str = DRESS_META_API_KEY, host: str = "api.meta.ai"
    ) -> None:
        self._expected_key = expected_key
        self._host = host
        self.requests: list[RecordedMetaRequest] = []
        self.sni_seen: list[str] = []
        self.ca_pem, self._key_pem = _self_signed_cert_pem(host)
        self.port: int | None = None
        self._server: asyncio.AbstractServer | None = None
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None

    async def start(self) -> MetaTlsDouble:
        if self._server is not None:
            return self
        self._tmpdir = tempfile.TemporaryDirectory(prefix="red2pr_meta_tls_")
        cert_path = Path(self._tmpdir.name) / "cert.pem"
        key_path = Path(self._tmpdir.name) / "key.pem"
        cert_path.write_text(self.ca_pem, encoding="ascii")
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

    async def _route(
        self, method: str, path: str, headers: dict[str, str], body: bytes
    ) -> tuple[int, bytes]:
        self.requests.append(
            RecordedMetaRequest(
                method=method,
                path=path,
                authorization_present=headers.get("authorization")
                == f"Bearer {self._expected_key}",
            )
        )
        if headers.get("authorization") != f"Bearer {self._expected_key}":
            return 401, json.dumps({"error": {"message": "invalid api key"}}).encode()
        if method == "GET" and path.startswith("/v1/models"):
            payload = {"object": "list", "data": [{"id": "muse-spark-1.3", "object": "model"}]}
            return 200, json.dumps(payload).encode()
        if method == "POST" and path.startswith("/v1/chat/completions"):
            try:
                req = json.loads(body.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                req = {}
            model = str(req.get("model") or "muse-spark-1.3")
            diagnosis = {
                "root_cause": "add() in src/calc.py returns 0 instead of a + b",
                "failing_behavior": "pytest expects add(2, 2) == 4, got 0",
                "fix_summary": "return a + b",
            }
            chat_payload = {
                "id": "chatcmpl-cert-dress",
                "object": "chat.completion",
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": json.dumps(diagnosis)},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 120, "completion_tokens": 40, "total_tokens": 160},
            }
            return 200, json.dumps(chat_payload).encode()
        return 404, json.dumps({"error": {"message": "not found"}}).encode()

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
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            content_len = int(headers.get("content-length", "0") or "0")
            body = await reader.readexactly(content_len) if content_len > 0 else b""
            status, resp_body = await self._route(method, path, headers, body)
            reason = {200: "OK", 401: "Unauthorized", 404: "Not Found"}.get(status, "Response")
            head = (
                f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n"
            )
            writer.write(head.encode("latin1") + resp_body)
            await writer.drain()
        except (OSError, ssl.SSLError, TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(OSError, ssl.SSLError):
                await writer.wait_closed()


class LoopbackTunnelNetworkBackend(httpcore.AsyncNetworkBackend):
    """Tunnel pinned-IP connects to the loopback TLS double port."""

    def __init__(self, *, local_port: int) -> None:
        self._local_port = local_port
        self._delegate = httpcore.AnyIOBackend()
        self.connected_targets: list[tuple[str, int]] = []

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        _ = (timeout, local_address, socket_options)
        ipaddress.ip_address(host)
        self.connected_targets.append((host, port))
        return await self._delegate.connect_tcp(host="127.0.0.1", port=self._local_port)

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        _ = (path, timeout, socket_options)
        raise RuntimeError("Unix sockets not used by cert doubles")

    async def sleep(self, seconds: float) -> None:
        await self._delegate.sleep(seconds)


def make_dress_github_stack(*, meta_api_key: str = DRESS_META_API_KEY) -> Any:
    """Deferred-import factory (orchestrator imports this module)."""
    from cert_orchestrator import make_dress_github_stack as _make

    return _make(meta_api_key=meta_api_key)


def make_dress_gitlab_stack(*, meta_api_key: str = DRESS_META_API_KEY) -> Any:
    """Deferred-import factory (orchestrator imports this module)."""
    from cert_orchestrator import make_dress_gitlab_stack as _make

    return _make(meta_api_key=meta_api_key)
