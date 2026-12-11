"""Unit tests for the NFR benchmark harness (`scripts/benchmark_nfr.py`, PAND-25).

Covers percentile math (errors INCLUDED, never excluded), probe accounting,
config validation, host/process collectors, and evidence rendering/writing.
The full pgserver-backed run is exercised by `--ci-smoke` in CI, not here.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]
SCRIPT_PATH = REPO_ROOT / "scripts" / "benchmark_nfr.py"


def _load_benchmark_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("benchmark_nfr", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses resolve their module via sys.modules
    spec.loader.exec_module(module)
    return module


bench = _load_benchmark_module()


def test_percentile_empty_single_and_interpolation() -> None:
    assert bench.percentile([], 50.0) is None
    assert bench.percentile([42.0], 95.0) == 42.0
    samples = [float(v) for v in range(1, 101)]  # 1..100 ms
    assert bench.percentile(samples, 0.0) == 1.0
    assert bench.percentile(samples, 100.0) == 100.0
    assert bench.percentile(samples, 50.0) == pytest.approx(50.5)
    assert bench.percentile(samples, 95.0) == pytest.approx(95.05)
    assert bench.percentile(samples, 99.0) == pytest.approx(99.01)
    # Unsorted input must not matter.
    assert bench.percentile(list(reversed(samples)), 50.0) == pytest.approx(50.5)
    with pytest.raises(ValueError, match=r"0\.\.100"):
        bench.percentile(samples, 100.1)


def test_probe_collector_includes_error_latencies() -> None:
    """
    @covers T-NFR-03
    """
    collector = bench.ProbeCollector()
    for value in (10.0, 20.0, 30.0, 40.0):
        collector.record(value, ok=True)
    collector.record(500.0, ok=False)  # slow failure must stay in percentiles
    stats = collector.to_dict()
    assert stats["count"] == 5
    assert stats["errors"] == 1
    assert stats["error_rate"] == pytest.approx(0.2)
    assert stats["p50_ms"] == pytest.approx(30.0)
    assert stats["max_ms"] == pytest.approx(500.0)
    # p95 interpolates toward the error sample instead of dropping it.
    assert stats["p95_ms"] > 100.0


def test_probe_collector_empty_is_zeroed_not_fabricated() -> None:
    stats = bench.ProbeCollector().to_dict()
    assert stats["count"] == 0
    assert stats["errors"] == 0
    assert stats["error_rate"] == 0.0
    assert stats["p50_ms"] is None
    assert stats["p95_ms"] is None
    assert stats["p99_ms"] is None


def test_benchmark_config_validation() -> None:
    bench.BenchmarkConfig().validate()
    bench.BenchmarkConfig(ci_smoke=True, reads=1, writes=0).validate()
    with pytest.raises(ValueError, match="reads"):
        bench.BenchmarkConfig(reads=-1).validate()
    with pytest.raises(ValueError, match="seeded_workspaces"):
        bench.BenchmarkConfig(seeded_workspaces=0).validate()
    payload = bench.BenchmarkConfig(ci_smoke=True).to_dict()
    assert payload["ci_smoke"] is True
    assert payload["reads"] == 60


def test_host_and_process_collectors_report_real_facts() -> None:
    host = bench.collect_host_info()
    for key in ("os", "machine", "cpu_count", "python_version"):
        assert host[key]
    usage = bench.collect_process_usage()
    assert usage["peak_rss_bytes"] > 0
    assert usage["scope"]  # labeled harness-process scope, not a worker claim


def test_evidence_writers_roundtrip_and_label_external_gates(tmp_path: Path) -> None:
    """
    @covers T-NFR-09
    """
    collector = bench.ProbeCollector()
    collector.record(12.5, ok=True)
    collector.record(30.0, ok=False)
    report = {
        "schema_version": 1,
        "generated_at": "2026-12-10T00:00:00+00:00",
        "mode": "ci-smoke",
        "host": bench.collect_host_info(),
        "postgres": {
            "server_version": "16.x",
            "server_version_num": "160004",
            "engine": "pgserver",
        },
        "probes": {"health_read": collector.to_dict()},
        "backup": {"consistent_backup_seconds": 0.25, "object_count": 2, "size_bytes": 1024},
        "restore": {"pg_dump_seconds": 0.1, "pg_restore_seconds": 0.2},
        "redis_wipe_recovery": {
            "eligible_jobs": 5,
            "published_wakeups": 5,
            "rebuild_seconds": 0.01,
        },
        "harness_process": bench.collect_process_usage(),
        "notes": ["NFR-09: UNMEASURED / EXTERNAL_GATE."],
    }
    json_path, md_path = bench.write_evidence(report, tmp_path)
    assert json_path.name == bench.evidence_basename() + ".json"
    assert md_path.name == bench.evidence_basename() + ".md"
    assert json_path.name.startswith("nfr-baseline-v1.1.0-")
    loaded = json.loads(json_path.read_text(encoding="utf-8"))
    assert loaded["probes"]["health_read"]["errors"] == 1
    assert loaded["probes"]["health_read"]["count"] == 2
    markdown = md_path.read_text(encoding="utf-8")
    assert "health_read" in markdown
    assert "EXTERNAL_GATE" in markdown
    assert "not an SLA" in markdown


def test_main_rejects_invalid_config_without_running() -> None:
    assert bench.main(["--reads", "-1"]) == 2
    assert bench.main(["--seeded-workspaces", "0"]) == 2


def _stub_main_run(
    monkeypatch: pytest.MonkeyPatch,
    *,
    probe_errors: int = 0,
) -> dict[str, Any]:
    """Stub run_benchmark/write_evidence; capture the config main() builds."""
    captured: dict[str, Any] = {}

    async def _fake_run(config: Any) -> dict[str, object]:
        captured["config"] = config
        return {
            "mode": "ci-smoke" if config.ci_smoke else "full",
            "probes": {
                "health_read": {
                    "count": 1,
                    "errors": probe_errors,
                    "p50_ms": 1.0,
                    "p95_ms": 1.0,
                    "p99_ms": 1.0,
                }
            },
        }

    def _fake_write(report: object, output_dir: Path, **_kwargs: object) -> tuple[Path, Path]:
        captured["output_dir"] = output_dir
        return Path("x.json"), Path("x.md")

    monkeypatch.setattr(bench, "run_benchmark", _fake_run)
    monkeypatch.setattr(bench, "write_evidence", _fake_write)
    return captured


def test_main_override_flags_map_to_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each override flag lands on its own config field (review regression)."""
    captured = _stub_main_run(monkeypatch)
    assert bench.main(["--writes", "5"]) == 0
    config = captured["config"]  # BenchmarkConfig captured from main()
    assert config.writes == 5
    assert config.webhooks == 30
    assert config.reads == 60

    captured = _stub_main_run(monkeypatch)
    assert bench.main(["--webhooks", "7"]) == 0
    config = captured["config"]  # BenchmarkConfig captured from main()
    assert config.webhooks == 7
    assert config.writes == 30

    captured = _stub_main_run(monkeypatch)
    assert bench.main(["--ci-smoke", "--webhooks", "3", "--writes", "2"]) == 0
    config = captured["config"]  # BenchmarkConfig captured from main()
    assert config.ci_smoke is True
    assert config.webhooks == 3
    assert config.writes == 2
    assert config.reads == 10


def test_main_returns_nonzero_on_probe_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    """CI smoke must fail when probes error (evidence still written first)."""
    _stub_main_run(monkeypatch, probe_errors=1)
    assert bench.main(["--ci-smoke"]) == 1
    _stub_main_run(monkeypatch, probe_errors=0)
    assert bench.main(["--ci-smoke"]) == 0


def test_evidence_basename_platform_slugs() -> None:
    """macOS/Windows hosts must not stamp a ``-linux`` evidence filename."""
    assert bench.platform_slug("Linux") == "linux"
    assert bench.platform_slug("Darwin") == "macos"
    assert bench.platform_slug("Windows") == "windows"
    assert bench.evidence_basename(system="Darwin") == "nfr-baseline-v1.1.0-macos"
    assert bench.evidence_basename(version="9.9.9", system="Windows") == (
        "nfr-baseline-v9.9.9-windows"
    )


def test_process_usage_rss_units_match_host_platform(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ru_maxrss is KiB on Linux but bytes on macOS; never apply both."""
    import sys as _sys
    from types import SimpleNamespace

    fake_usage = SimpleNamespace(ru_maxrss=2048, ru_utime=1.5, ru_stime=0.5)

    def fake_getrusage(_who: object) -> SimpleNamespace:
        return fake_usage

    monkeypatch.setattr(bench.resource, "getrusage", fake_getrusage)
    original_platform = _sys.platform
    try:
        monkeypatch.setattr(_sys, "platform", "linux")
        assert bench.collect_process_usage()["peak_rss_bytes"] == 2048 * 1024
        monkeypatch.setattr(_sys, "platform", "darwin")
        assert bench.collect_process_usage()["peak_rss_bytes"] == 2048
    finally:
        monkeypatch.setattr(_sys, "platform", original_platform)


def test_webhook_fixture_path_exists() -> None:
    assert bench.FIXTURE_PATH.is_file()
    fixture = json.loads(bench.FIXTURE_PATH.read_text(encoding="utf-8"))
    # Seeded benchmark connection must match these fixture facts.
    assert fixture["repository"]["id"] == 700101
    assert fixture["installation"]["id"] == 99001
