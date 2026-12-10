"""Deterministic capability inventory for optional extension modules (W-10)."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, TypeGuard

CapabilityStatus = Literal["enabled", "disabled", "not_configured", "unsupported"]


def is_capability_status(value: str) -> TypeGuard[CapabilityStatus]:
    """Validate a persisted capability status before exposing it in the API."""
    return value in {"enabled", "disabled", "not_configured", "unsupported"}


@dataclass(frozen=True, slots=True)
class ExtensionCapability:
    """Public, non-secret summary of an optional extension's availability."""

    id: str
    status: CapabilityStatus
    reason: str


# Optional capabilities are deliberately closed by default. A module is enabled only by
# an explicit runtime integration, never by UI assumptions or a successful health check.
_DEFAULT_CAPABILITIES: tuple[ExtensionCapability, ...] = (
    ExtensionCapability("iam-03-oidc", "not_configured", "provider_not_configured"),
    ExtensionCapability("src-05-relay", "disabled", "feature_disabled"),
    ExtensionCapability("agt-04-model-fallback", "disabled", "feature_disabled"),
    ExtensionCapability("san-04-fleet-sandbox", "unsupported", "runtime_not_supported"),
    ExtensionCapability("ext-02-mcp", "disabled", "feature_disabled"),
)


def list_capabilities(
    configured_oidc_providers: tuple[str, ...] = (),
    *,
    oidc_status: CapabilityStatus | None = None,
    oidc_reason: str | None = None,
    mcp_enabled: bool = False,
    stored: Mapping[str, ExtensionCapability] | None = None,
) -> tuple[ExtensionCapability, ...]:
    """Return a stable capability list; OIDC is enabled only when an active provider exists.

    ``stored`` carries the live ``extension_capabilities`` rows for the
    relay, model-fallback, and fleet-sandbox capabilities so their status
    is database-backed instead of hardcoded. MCP stays gated by the
    explicit runtime flag, which is the only enablement path.
    """
    resolved_status = oidc_status or ("enabled" if configured_oidc_providers else "not_configured")
    resolved_reason = oidc_reason or (
        "provider_probed" if configured_oidc_providers else "provider_not_configured"
    )
    stored = stored or {}
    return (
        ExtensionCapability("iam-03-oidc", resolved_status, resolved_reason),
        stored.get("src-05-relay", _DEFAULT_CAPABILITIES[1]),
        stored.get("agt-04-model-fallback", _DEFAULT_CAPABILITIES[2]),
        stored.get("san-04-fleet-sandbox", _DEFAULT_CAPABILITIES[3]),
        ExtensionCapability(
            "ext-02-mcp",
            "enabled" if mcp_enabled else "disabled",
            "enabled_by_instance_config" if mcp_enabled else "feature_disabled",
        ),
    )
