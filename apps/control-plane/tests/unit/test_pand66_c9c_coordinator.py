"""PAND-66 (C9c) coordinator margin tests.

A permanent provider failure during ``ci_run.triage`` collection (for
example ``UNSUPPORTED`` when a connection has no GitHub App credentials
configured) must fail the lease non-recoverably: retrying it only
churns the loop leader that also serves ingest (docs/37 NFR-03).
Transient provider failures stay recoverable, mirroring the collector's
own triage classification.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

import pytest

from red2pr_control.integrations.base import ProviderError
from red2pr_control.runtime_pipeline import RuntimePipelineCoordinator


class _FakeQueue:
    def __init__(self) -> None:
        self.job = SimpleNamespace(
            id="job-1",
            workspace_id="ws-1",
            resource_id="trigger-1",
            correlation_id="corr-1",
            lease_epoch=1,
        )
        self.leased = SimpleNamespace(job=self.job, payload={})
        self.fail_kwargs: dict[str, Any] | None = None
        self.completed = False

    async def acquire_next_lease(self, **_kwargs: Any) -> Any:
        return self.leased

    async def mark_lease_running(self, **_kwargs: Any) -> None:
        return None

    async def complete_lease(self, **_kwargs: Any) -> None:
        self.completed = True

    async def fail_lease(self, **kwargs: Any) -> None:
        self.fail_kwargs = kwargs


class _RaisingCollector:
    def __init__(self, exc: Exception) -> None:
        self._exc = exc

    async def collect_from_trigger(self, **_kwargs: Any) -> Any:
        raise self._exc


def _coordinator(queue: _FakeQueue, collector: _RaisingCollector) -> RuntimePipelineCoordinator:
    # Fakes never touch the DB or state machine on the triage-failure path.
    return RuntimePipelineCoordinator(
        session_factory=cast(Any, None),
        queue_service=cast(Any, queue),
        collector_service=cast(Any, collector),
        state_machine=cast(Any, None),
    )


@pytest.mark.asyncio
async def test_permanent_provider_failure_is_not_recoverable() -> None:
    queue = _FakeQueue()
    collector = _RaisingCollector(
        ProviderError(
            code="UNSUPPORTED",
            detail="GitHub App ID and private key secret reference are required.",
        )
    )
    handled = await _coordinator(queue, collector).run_once()
    assert handled is True
    assert queue.completed is False
    assert queue.fail_kwargs is not None
    assert queue.fail_kwargs["recoverable"] is False
    assert queue.fail_kwargs["error_code"] == "provider_unsupported"


@pytest.mark.asyncio
async def test_transient_provider_failure_stays_recoverable() -> None:
    queue = _FakeQueue()
    collector = _RaisingCollector(
        ProviderError(code="TRANSIENT", detail="connection reset", status_code=502)
    )
    handled = await _coordinator(queue, collector).run_once()
    assert handled is True
    assert queue.fail_kwargs is not None
    assert queue.fail_kwargs["recoverable"] is True
    assert queue.fail_kwargs["error_code"] == "provider_transient"
