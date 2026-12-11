"""CLI request/exit mapping kept independent of HTTP or terminal runtimes."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import urllib.error
import urllib.request
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, urlsplit

from py_contracts.primitives import new_uuid7
from py_contracts.purge_path import UnsafePurgePath, validate_owned_purge_path
from red2pr_cli.exit_codes import (
    AUTH_OR_STEP_UP,
    BACKUP_OR_RESTORE_INTEGRITY,
    CONFLICT,
    EXTERNAL_DEPENDENCY_BLOCKED,
    OK,
    PREREQUISITE_OR_SIGNATURE,
    RUNTIME_DEGRADED,
    USAGE_OR_CONFIG,
)

__all__ = ["COMMANDS", "CliResult", "UnsafePurgePath", "execute_command"]

COMMANDS = (
    "install",
    "setup",
    "status",
    "doctor",
    "logs",
    "worker",
    "update",
    "backup",
    "restore",
    "rotate-secrets",
    "uninstall",
)


@dataclass(frozen=True)
class CliResult:
    exit_code: int
    output: str


HttpCall = Callable[[str, str, bytes | None, dict[str, str]], tuple[int, bytes]]


def _validate_purge_path(target: Path, roots: tuple[Path, ...]) -> Path:
    # Canonical implementation lives in py_contracts.purge_path and is shared
    # with the control-plane operations module (PAND-35 dedupe).
    return validate_owned_purge_path(target, roots)


def _uninstall(args: Sequence[str], env: dict[str, str]) -> CliResult:
    if "--purge" not in args:
        return _uninstall_services(args)
    try:
        path_raw = _flag_value(args, "--path")
        if path_raw is None:
            raise ValueError("--path is required for purge.")
        target = Path(path_raw)
        roots_list: list[Path] = []
        seen_roots: set[str] = set()
        for key in ("RED2PR_DATA_DIR", "RED2PR_DATA_DIRECTORY", "RED2PR_BACKUP_DIRECTORY"):
            value = env.get(key)
            if value and value not in seen_roots:
                seen_roots.add(value)
                roots_list.append(Path(value))
        roots = tuple(roots_list)
        if not roots:
            raise UnsafePurgePath("Owned data roots are not configured.")
        resolved = _validate_purge_path(target, roots)
        root_warning = ""
        for root in roots:
            if resolved == root.resolve(strict=False):
                root_warning = " Warning: the target is an entire configured Red2PR root."
                break
    except (IndexError, OSError, ValueError):
        return CliResult(
            USAGE_OR_CONFIG,
            "Purge requires --path within a configured Red2PR data or backup directory.",
        )
    if "--dry-run" in args:
        service_plan = _uninstall_services(("--dry-run",))
        if service_plan.exit_code != OK:
            return service_plan
        return CliResult(
            OK,
            f"{service_plan.output} Purge target is confined and would be removed: "
            f"{resolved}.{root_warning}",
        )
    if "--confirm-purge" not in args:
        return CliResult(
            USAGE_OR_CONFIG,
            f"Add --confirm-purge to remove the confined target.{root_warning}",
        )
    if "--confirm-uninstall" not in args:
        return CliResult(
            USAGE_OR_CONFIG,
            "Add --confirm-uninstall as well as --confirm-purge to remove services and data.",
        )
    service_result = _uninstall_services(("--confirm-uninstall",))
    if service_result.exit_code != OK:
        return service_result
    try:
        if resolved.exists():
            shutil.rmtree(resolved)
    except OSError:
        return CliResult(
            RUNTIME_DEGRADED,
            "Services were removed but the confined data purge failed; inspect the target "
            "before retrying.",
        )
    return CliResult(OK, "Confined Red2PR data directory was removed.")


def _uninstall_services(args: Sequence[str]) -> CliResult:
    """Remove only the planned Red2PR systemd units; retain all instance data."""
    systemctl = shutil.which("systemctl")
    if os.name != "posix" or not systemctl:
        if "--dry-run" in args:
            return CliResult(
                OK,
                "Dry run: service uninstall is supported on systemd hosts only; "
                "no services, instance data, backups, or encryption keys would be removed.",
            )
        return CliResult(
            RUNTIME_DEGRADED,
            "Service uninstall is supported on systemd hosts only. "
            "Instance data, backups, and encryption keys were preserved.",
        )
    return _uninstall_systemd_units(
        args,
        systemctl_path=systemctl,
        unit_roots=(Path("/etc/systemd/system"), Path("/usr/local/lib/systemd/system")),
    )


def _uninstall_systemd_units(
    args: Sequence[str],
    *,
    systemctl_path: str,
    unit_roots: tuple[Path, ...],
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> CliResult:
    """Systemd implementation separated for hermetic operation tests."""
    units = ("red2pr-control.service", "red2pr-worker.service")
    installed: list[tuple[str, Path]] = []
    try:
        for unit in units:
            result = run(
                [systemctl_path, "show", "--property=FragmentPath", "--value", unit],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if result.returncode != 0:
                if "--dry-run" in args:
                    return CliResult(
                        OK,
                        "Dry run: installed Red2PR services could not be inspected on "
                        "this host; no services, instance data, backups, or encryption "
                        "keys would be removed.",
                    )
                return CliResult(
                    RUNTIME_DEGRADED,
                    "Could not inspect installed services; no files were removed. "
                    "Instance data, backups, and encryption keys were preserved.",
                )
            fragment = result.stdout.strip()
            if not fragment:
                continue
            path = Path(fragment)
            resolved = path.resolve(strict=True)
            if (
                path.name != unit
                or resolved.name != unit
                or not any(
                    resolved.is_relative_to(root.resolve(strict=False)) for root in unit_roots
                )
            ):
                return CliResult(
                    RUNTIME_DEGRADED,
                    f"Service definition for {unit} is outside managed systemd directories; "
                    "nothing was removed.",
                )
            if path.is_symlink() or not resolved.is_file():
                return CliResult(
                    RUNTIME_DEGRADED,
                    f"Service definition for {unit} is not a regular managed file; "
                    "nothing was removed.",
                )
            installed.append((unit, resolved))
    except (OSError, subprocess.SubprocessError, RuntimeError):
        if "--dry-run" in args:
            return CliResult(
                OK,
                "Dry run: installed Red2PR services could not be inspected on "
                "this host; no services, instance data, backups, or encryption "
                "keys would be removed.",
            )
        return CliResult(
            RUNTIME_DEGRADED,
            "Could not inspect installed services; no files were removed. "
            "Instance data, backups, and encryption keys were preserved.",
        )

    if not installed:
        return CliResult(
            OK,
            "No Red2PR services are installed. Instance data, backups, and encryption keys "
            "were preserved.",
        )
    if "--dry-run" in args:
        names = ", ".join(unit for unit, _ in installed)
        return CliResult(
            OK,
            f"Would stop and remove {names}. Instance data, backups, and encryption keys "
            "would be preserved.",
        )
    if "--confirm-uninstall" not in args:
        return CliResult(
            USAGE_OR_CONFIG,
            "Add --confirm-uninstall to stop and remove the listed Red2PR services; "
            "instance data, backups, and encryption keys are preserved.",
        )

    try:
        for unit, _ in installed:
            for action in ("stop", "disable"):
                result = run(
                    [systemctl_path, action, unit],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if result.returncode != 0:
                    return CliResult(
                        RUNTIME_DEGRADED,
                        f"Could not {action} {unit}; service definitions and instance data "
                        "were preserved.",
                    )
        for _, path in installed:
            path.unlink()
        result = run(
            [systemctl_path, "daemon-reload"],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            return CliResult(
                RUNTIME_DEGRADED,
                "Service definitions were removed but systemd reload failed. "
                "Instance data, backups, and encryption keys were preserved.",
            )
    except (OSError, subprocess.SubprocessError):
        return CliResult(
            RUNTIME_DEGRADED,
            "Service removal was interrupted; instance data, backups, and encryption keys "
            "were preserved. Inspect systemd state before retrying.",
        )
    return CliResult(
        OK,
        "Red2PR services were stopped and removed. Instance data, backups, and encryption "
        "keys were preserved.",
    )


def _http_call(
    url: str, method: str, body: bytes | None, headers: dict[str, str]
) -> tuple[int, bytes]:
    if not _safe_api_url(url):
        return 0, b""
    request = urllib.request.Request(url, data=body, headers=headers, method=method)  # noqa: S310
    try:
        # Redirects are deliberately disabled to prevent credentials being forwarded to
        # another origin; _safe_api_url restricts the initial URL to HTTPS/loopback HTTP.
        opener = urllib.request.build_opener(_NoRedirect)
        with opener.open(request, timeout=15) as response:
            return response.status, response.read(8 * 1024 * 1024 + 1)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(64 * 1024)
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, b""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


def _safe_api_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        return bool(
            parsed.scheme == "https"
            and parsed.hostname
            and parsed.username is None
            and parsed.password is None
            and not parsed.fragment
        ) or bool(
            parsed.scheme == "http"
            and parsed.hostname in {"localhost", "127.0.0.1", "::1"}
            and parsed.username is None
            and parsed.password is None
            and not parsed.fragment
        )
    except ValueError:
        return False


def _load_bootstrap_issuer_secret(env: dict[str, str]) -> str:
    """Read the installer issuer secret from the protected data directory when not supplied."""
    direct = env.get("RED2PR_BOOTSTRAP_ISSUER_SECRET", "").strip()
    if direct:
        return direct if re.fullmatch(r"[0-9a-f]{64}", direct) else ""
    configured_path = env.get("RED2PR_BOOTSTRAP_ISSUER_SECRET_FILE", "").strip()
    if configured_path:
        secret_path = Path(configured_path)
    elif env.get("RED2PR_DATA_DIR", "").strip():
        secret_path = Path(env["RED2PR_DATA_DIR"]) / "secrets" / "bootstrap_issuer"
    elif os.name == "nt":
        secret_path = (
            Path(env.get("ProgramData", r"C:\ProgramData"))
            / "Red2PR"
            / "secrets"
            / "bootstrap_issuer"
        )
    else:
        secret_path = Path("/var/lib/red2pr/secrets/bootstrap_issuer")
    try:
        if secret_path.is_symlink() or not secret_path.is_file():
            return ""
        if os.name != "nt" and stat.S_IMODE(secret_path.stat().st_mode) & 0o077:
            return ""
        secret = secret_path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        return ""
    return secret if re.fullmatch(r"[0-9a-f]{64}", secret) else ""


def _status_to_exit(status: int, payload: bytes) -> int:
    """Map HTTP outcomes onto the docs/16 exit contract (see exit_codes.py)."""
    if status in (200, 201, 202, 204):
        return OK
    if status in (401, 403):
        return AUTH_OR_STEP_UP
    if status in (409, 412):
        try:
            code = str(json.loads(payload).get("code", ""))
        except (ValueError, AttributeError):
            code = ""
        if any(
            term in code for term in ("backup", "restore", "signature", "integrity", "artifact")
        ):
            return BACKUP_OR_RESTORE_INTEGRITY
        return CONFLICT
    if status == 422:
        return USAGE_OR_CONFIG
    if status == 503:
        return EXTERNAL_DEPENDENCY_BLOCKED
    if status == 0 or status >= 500:
        return RUNTIME_DEGRADED
    return PREREQUISITE_OR_SIGNATURE


def _cookie_with_csrf(cookie_header: str, csrf_token: str) -> str:
    """Return a Cookie header carrying the session cookies plus a matching CSRF pair.

    The server requires the `red2pr_csrf` cookie to equal the `X-CSRF-Token`
    header (double-submit, SEC-026); any stale pair supplied by the operator
    environment is replaced.
    """
    parts = [
        part.strip()
        for part in cookie_header.split(";")
        if part.strip() and not part.strip().startswith("red2pr_csrf=")
    ]
    parts.append(f"red2pr_csrf={csrf_token}")
    return "; ".join(parts)


class _UsageError(ValueError):
    """A flag was present but malformed; maps to exit 2 without a network call."""


def _flag_value(args: Sequence[str], name: str) -> str | None:
    """Return the value of `--name value` or `--name=value`, else None.

    Raises _UsageError when the flag is present without a value.
    """
    prefix = f"{name}="
    for index, token in enumerate(args):
        if token.startswith(prefix):
            value = token[len(prefix) :]
            if not value:
                raise _UsageError(f"{name} requires a value.")
            return value
        if token == name:
            if index + 1 >= len(args) or args[index + 1].startswith("--"):
                raise _UsageError(f"{name} requires a value.")
            return args[index + 1]
    return None


def _parse_since(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


_LOG_TIMESTAMP_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)


def _doctor_config_valid(path: Path) -> bool:
    """Bounded local YAML sanity check for `doctor --config` (no network, no secrets echoed)."""
    try:
        if path.is_symlink() or not path.is_file():
            return False
        raw = path.read_bytes()
    except OSError:
        return False
    if not raw or len(raw) > 1024 * 1024 or b"\x00" in raw:
        return False
    try:
        import yaml
    except ImportError:
        return False
    try:
        loaded = yaml.safe_load(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, yaml.YAMLError):
        return False
    return isinstance(loaded, dict) and bool(loaded)


def _line_timestamp(line: str) -> datetime | None:
    match = _LOG_TIMESTAMP_RE.match(line)
    if match is None:
        return None
    try:
        return _parse_since(match.group(1))
    except ValueError:
        return None


def _redact_response(value: object, *, depth: int = 0) -> object:
    if depth > 12:
        return "[REDACTED:DEPTH_LIMIT]"
    if isinstance(value, dict):
        sensitive = {
            "token",
            "secret",
            "password",
            "authorization",
            "cookie",
            "private_key",
            "client_secret",
            "api_key",
        }
        return {
            key: "[REDACTED]"
            if key.lower() in sensitive
            or any(part in key.lower() for part in ("secret", "token", "password", "credential"))
            else _redact_response(item, depth=depth + 1)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_response(item, depth=depth + 1) for item in value[:10_000]]
    if isinstance(value, str):
        return re.sub(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}", r"\1[REDACTED]", value)[:16_384]
    return value


def _read_local_logs(
    env: dict[str, str],
    *,
    tail: int = 200,
    since: datetime | None = None,
    component: str | None = None,
) -> CliResult:
    raw_path = env.get("RED2PR_LOG_FILE", "").strip()
    raw_root = env.get("RED2PR_LOG_DIRECTORY", "").strip()
    if not raw_path or not raw_root:
        return CliResult(
            USAGE_OR_CONFIG,
            "Set RED2PR_LOG_FILE and RED2PR_LOG_DIRECTORY to the owned Red2PR log file "
            "and directory.",
        )
    try:
        root = Path(raw_root).resolve(strict=True)
    except OSError:
        return CliResult(
            PREREQUISITE_OR_SIGNATURE, "Configured local log directory is unavailable."
        )
    path = Path(raw_path)
    absolute = Path(os.path.abspath(path))
    if not absolute.is_relative_to(root) or absolute == root:
        return CliResult(
            PREREQUISITE_OR_SIGNATURE, "Configured local log file is missing or unsafe."
        )
    cursor = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        cursor = cursor / part
        if cursor.is_symlink():
            return CliResult(
                PREREQUISITE_OR_SIGNATURE, "Configured local log file is missing or unsafe."
            )
    if not absolute.is_file():
        return CliResult(
            PREREQUISITE_OR_SIGNATURE, "Configured local log file is missing or unsafe."
        )
    try:
        lines: deque[str] = deque(maxlen=tail)
        with absolute.open("r", encoding="utf-8", errors="replace") as stream:
            lines.extend(stream)
    except OSError:
        return CliResult(PREREQUISITE_OR_SIGNATURE, "Configured local log file could not be read.")
    component_re = (
        re.compile(
            r"(?<![A-Za-z0-9_-])" + re.escape(component) + r"(?![A-Za-z0-9_-])",
            re.IGNORECASE,
        )
        if component
        else None
    )
    redacted = []
    last_stamp: datetime | None = None
    for line in lines:
        if since is not None:
            stamp = _line_timestamp(line)
            if stamp is not None:
                last_stamp = stamp
            # Untimestamped continuation lines inherit the previous entry's
            # timestamp so pre-`since` stack traces do not leak through.
            effective_stamp = stamp if stamp is not None else last_stamp
            if effective_stamp is not None and effective_stamp < since:
                continue
        if component_re is not None and component_re.search(line) is None:
            continue
        line = re.sub(
            r"(?i)(authorization|cookie|password|secret|token|api[_-]?key)(\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+",
            r"\1\2[REDACTED]",
            line,
        )
        line = re.sub(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}", r"\1[REDACTED]", line)
        redacted.append(line.rstrip("\r\n")[:16_384])
    return CliResult(OK, "\n".join(redacted))


def execute_command(
    command: str,
    *,
    args: Sequence[str] = (),
    environ: dict[str, str] | None = None,
    http_call: HttpCall = _http_call,
) -> CliResult:
    env = environ if environ is not None else dict(os.environ)
    if command not in COMMANDS:
        return CliResult(USAGE_OR_CONFIG, "Unknown command.")
    base = env.get("RED2PR_API_URL", "").rstrip("/")
    if base and not _safe_api_url(base):
        return CliResult(
            USAGE_OR_CONFIG,
            "RED2PR_API_URL must use HTTPS or loopback HTTP without credentials.",
        )
    if command == "setup" and "--bootstrap-link" in args:
        parsed_base = urlsplit(base)
        issuer_secret = _load_bootstrap_issuer_secret(env)
        if parsed_base.scheme != "http" or parsed_base.hostname not in {
            "localhost",
            "127.0.0.1",
            "::1",
        }:
            return CliResult(
                USAGE_OR_CONFIG, "Bootstrap links can only be issued through a loopback API URL."
            )
        if not re.fullmatch(r"[0-9a-f]{64}", issuer_secret):
            return CliResult(
                USAGE_OR_CONFIG, "Installer bootstrap issuer secret is missing or invalid."
            )
        origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
        csrf_status, csrf_response = http_call(
            base + "/api/v1/auth/csrf", "GET", None, {"Accept": "application/json"}
        )
        if csrf_status != 200:
            return CliResult(
                _status_to_exit(csrf_status, csrf_response), "Control plane is not ready for setup."
            )
        try:
            csrf_token = json.loads(csrf_response.decode("utf-8"))["csrf_token"]
        except (ValueError, UnicodeDecodeError, KeyError, TypeError):
            return CliResult(
                RUNTIME_DEGRADED, "Control plane returned an invalid setup CSRF response."
            )
        issue_headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Cookie": f"red2pr_csrf={csrf_token}",
            "Origin": origin,
            "X-CSRF-Token": csrf_token,
            "X-Red2PR-Bootstrap-Issuer": issuer_secret,
        }
        issue_status, issue_response = http_call(
            base + "/api/v1/setup/bootstrap-token", "POST", b"{}", issue_headers
        )
        if issue_status == 409:
            return CliResult(OK, "Instance owner is already claimed; no bootstrap link was issued.")
        if issue_status != 200:
            return CliResult(
                _status_to_exit(issue_status, issue_response), _safe_json_output(issue_response)
            )
        try:
            issued = json.loads(issue_response.decode("utf-8"))
            token = issued["bootstrap_token"]
            expires_at = issued["expires_at"]
            if not isinstance(token, str) or not token.startswith("r2pr" + "_boot_"):
                raise ValueError("invalid token")
        except (ValueError, UnicodeDecodeError, KeyError, TypeError):
            return CliResult(
                RUNTIME_DEGRADED, "Control plane returned an invalid bootstrap token response."
            )
        setup_url = f"{origin}/setup#bootstrap_token={quote(token, safe='')}"
        return CliResult(OK, f"One-use setup link (expires {expires_at}): {setup_url}")
    if command == "uninstall":
        return _uninstall(args, env)
    if command == "logs":
        try:
            since_raw = _flag_value(args, "--since")
            component = _flag_value(args, "--component")
            since = _parse_since(since_raw) if since_raw else None
        except (ValueError, _UsageError):
            return CliResult(
                USAGE_OR_CONFIG,
                "Usage: red2pr logs [--since <ISO8601>] [--component <name>]",
            )
        return _read_local_logs(env, since=since, component=component)
    idempotency_key: str | None = None
    backup_output: Path | None = None
    confirmed_manifest: str | None = None
    confirmed_plan: str | None = None
    if command == "install":
        if not base:
            return CliResult(
                USAGE_OR_CONFIG, "Set RED2PR_API_URL to the installed control plane URL."
            )
        endpoint, method, body = "/api/v1/setup", "GET", None
    elif command == "setup":
        endpoint, method, body = "/api/v1/setup", "GET", None
    elif command == "status":
        if "--reconcile" in args:
            try:
                ws_ref = (
                    _flag_value(args, "--workspace-id")
                    or env.get("RED2PR_WORKSPACE_ID", "").strip()
                )
                conn_ref = (
                    _flag_value(args, "--connection-id")
                    or env.get("RED2PR_CONNECTION_ID", "").strip()
                )
            except _UsageError as exc:
                return CliResult(USAGE_OR_CONFIG, str(exc))
            if not ws_ref or not conn_ref:
                return CliResult(
                    USAGE_OR_CONFIG,
                    "status --reconcile requires --workspace-id and --connection-id "
                    "(or RED2PR_WORKSPACE_ID / RED2PR_CONNECTION_ID).",
                )
            endpoint, method, body = (
                f"/api/v1/workspaces/{quote(ws_ref, safe='')}"
                f"/integrations/{quote(conn_ref, safe='')}/reconcile",
                "POST",
                b"{}",
            )
            idempotency_key = new_uuid7()
        else:
            endpoint, method, body = "/api/v1/system/status", "GET", None
    elif command == "doctor":
        try:
            config_path = _flag_value(args, "--config")
        except _UsageError as exc:
            return CliResult(USAGE_OR_CONFIG, str(exc))
        if config_path is not None and not _doctor_config_valid(Path(config_path)):
            return CliResult(
                USAGE_OR_CONFIG,
                "Doctor --config file is missing, unreadable, or invalid YAML.",
            )
        endpoint, method, body = "/api/v1/system/doctor", "GET", None
    elif command == "worker":
        if args and args[0] == "drain":
            try:
                worker_id = (
                    _flag_value(args, "--worker-id") or env.get("RED2PR_WORKER_ID", "").strip()
                )
                reason = _flag_value(args, "--reason")
            except _UsageError as exc:
                return CliResult(USAGE_OR_CONFIG, str(exc))
            if not worker_id or not reason:
                return CliResult(
                    USAGE_OR_CONFIG,
                    "Usage: red2pr worker drain --worker-id <id> --reason <text>",
                )
            endpoint, method, body = (
                f"/api/v1/system/workers/{quote(worker_id, safe='')}/actions",
                "POST",
                json.dumps({"action": "drain", "reason": reason}).encode(),
            )
            idempotency_key = new_uuid7()
        elif args:
            return CliResult(
                USAGE_OR_CONFIG,
                "Usage: red2pr worker [drain --worker-id <id> --reason <text>]",
            )
        else:
            endpoint, method, body = "/api/v1/system/workers", "GET", None
    elif command == "update":
        try:
            version = env["RED2PR_TARGET_VERSION"]
            revision = env["RED2PR_TARGET_SCHEMA_REVISION"]
            protocols = json.loads(env["RED2PR_TARGET_WORKER_PROTOCOLS"])
            body = json.dumps(
                {
                    "target_version": version,
                    "target_schema_revision": revision,
                    "target_worker_protocols": protocols,
                }
            ).encode()
        except (KeyError, ValueError):
            return CliResult(
                USAGE_OR_CONFIG,
                "Set target version, schema revision, and worker protocols for preflight.",
            )
        endpoint, method = "/api/v1/system/upgrade-preflight", "POST"
    elif command == "backup":
        try:
            output_raw = _flag_value(args, "--output")
        except _UsageError as exc:
            return CliResult(USAGE_OR_CONFIG, str(exc))
        if output_raw:
            backup_output = Path(output_raw)
        endpoint, method, body = "/api/v1/system/backups", "POST", b"{}"
    elif command == "restore":
        try:
            backup_id = _flag_value(args, "--backup-id")
            if backup_id is None:
                raise _UsageError("--backup-id requires a value.")
        except _UsageError:
            return CliResult(
                USAGE_OR_CONFIG,
                "Usage: red2pr restore --backup-id <id> [--dry-run | "
                "--confirm-manifest-digest <sha256> --confirm-plan-digest <sha256>]",
            )
        confirmed_manifest = None
        confirmed_plan = None
        try:
            confirmed_manifest = _flag_value(args, "--confirm-manifest-digest")
            confirmed_plan = _flag_value(args, "--confirm-plan-digest")
        except _UsageError:
            return CliResult(
                USAGE_OR_CONFIG,
                "Both --confirm-manifest-digest and --confirm-plan-digest are required.",
            )
        if "--dry-run" in args and (confirmed_manifest is not None or confirmed_plan is not None):
            return CliResult(
                USAGE_OR_CONFIG, "Dry-run and restore confirmation are mutually exclusive."
            )
        if confirmed_manifest is not None or confirmed_plan is not None:
            if confirmed_manifest is None or confirmed_plan is None:
                return CliResult(
                    USAGE_OR_CONFIG,
                    "Both --confirm-manifest-digest and --confirm-plan-digest are required.",
                )
            if not re.fullmatch(r"[0-9a-f]{64}", confirmed_manifest) or not re.fullmatch(
                r"[0-9a-f]{64}", confirmed_plan
            ):
                return CliResult(
                    USAGE_OR_CONFIG, "Restore confirmation digests must be SHA-256 hex."
                )
        endpoint, method, body = (
            "/api/v1/system/restore/dry-run",
            "POST",
            json.dumps({"backup_id": backup_id}).encode(),
        )
    elif command == "rotate-secrets":
        workspace_id = env.get("RED2PR_WORKSPACE_ID", "").strip()
        if not workspace_id:
            return CliResult(
                USAGE_OR_CONFIG, "Set RED2PR_WORKSPACE_ID for the owner key-rotation operation."
            )
        endpoint, method, body = (
            f"/api/v1/workspaces/{quote(workspace_id, safe='')}/security/secrets/rotate",
            "POST",
            b"{}",
        )
    else:
        return CliResult(USAGE_OR_CONFIG, "Command configuration is invalid.")
    if not base:
        return CliResult(USAGE_OR_CONFIG, "Set RED2PR_API_URL to the control plane URL.")
    headers = {"Accept": "application/json"}
    session_cookie = env.get("RED2PR_SESSION_COOKIE", "")
    csrf_token = env.get("RED2PR_CSRF_TOKEN", "")
    if session_cookie:
        headers["Cookie"] = session_cookie
    if body is not None:
        headers["Content-Type"] = "application/json"
    if method != "GET":
        if not csrf_token:
            return CliResult(
                AUTH_OR_STEP_UP, "A browser owner session CSRF token is required for this mutation."
            )
        headers["X-CSRF-Token"] = csrf_token
        parsed_base = urlsplit(base)
        headers["Origin"] = f"{parsed_base.scheme}://{parsed_base.netloc}"
        headers["Cookie"] = _cookie_with_csrf(headers.get("Cookie", ""), csrf_token)
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    if command == "restore" and confirmed_manifest is not None and confirmed_plan is not None:
        if not csrf_token:
            return CliResult(
                AUTH_OR_STEP_UP,
                "A fresh owner session, step-up, and CSRF token are required to execute restore.",
            )
        status, response = http_call(base + endpoint, method, body, headers)
        dry_run_exit = _status_to_exit(status, response)
        if dry_run_exit != OK:
            return CliResult(dry_run_exit, _safe_json_output(response))
        try:
            plan = json.loads(response.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return CliResult(RUNTIME_DEGRADED, "Control plane returned an invalid restore plan.")
        if (
            plan.get("manifest_digest") != confirmed_manifest
            or plan.get("plan_digest") != confirmed_plan
            or plan.get("compatible") is not True
        ):
            return CliResult(
                BACKUP_OR_RESTORE_INTEGRITY,
                "Restore confirmation does not match the current compatible dry-run plan.",
            )
        endpoint = "/api/v1/system/restore"
        body = json.dumps(
            {
                "backup_id": backup_id,
                "manifest_digest": confirmed_manifest,
                "plan_digest": confirmed_plan,
            }
        ).encode()
    status, response = http_call(base + endpoint, method, body, headers)
    exit_code = _status_to_exit(status, response)
    rendered = _safe_json_output(response, exit_code=exit_code)
    if command == "backup" and backup_output is not None and exit_code == OK:
        try:
            backup_output.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(backup_output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(rendered + "\n")
        except OSError:
            return CliResult(
                RUNTIME_DEGRADED,
                "Backup succeeded but writing the --output receipt failed; "
                "inspect the output path before retrying.",
            )
    return CliResult(exit_code, rendered)


def _safe_json_output(response: bytes, *, exit_code: int = OK) -> str:
    try:
        parsed = json.loads(response.decode("utf-8")) if response else {}
        return json.dumps(_redact_response(parsed), ensure_ascii=False, indent=2)
    except (ValueError, UnicodeDecodeError):
        return "Control plane returned an invalid response."
