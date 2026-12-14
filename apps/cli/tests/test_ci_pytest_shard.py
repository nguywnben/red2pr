"""Unit tests for the CI pytest shard selector (`scripts/ci_pytest_shard.py`).

The selector decides which tests each CI shard job runs; a parsing or
modulo regression would silently drop or duplicate tests, so its
determinism, partition properties, collection parsing, and argument
validation are pinned here (S7B Code Reviewer Required).
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
SELECTOR = ROOT / "scripts" / "ci_pytest_shard.py"


def _load_selector() -> ModuleType:
    spec = importlib.util.spec_from_file_location("red2pr_ci_pytest_shard", SELECTOR)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _fake_run_factory(stdout: str, returncode: int = 0) -> Any:
    def _run(*_args: object, **_kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="fake-stderr")

    return _run


def test_shard_index_is_deterministic_and_in_range() -> None:
    selector = _load_selector()
    sample = [f"tests/test_x.py::test_case_{i}" for i in range(50)]
    for nodeid in sample:
        first = selector.shard_index(nodeid, 4)
        assert first == selector.shard_index(nodeid, 4)
        assert 0 <= first < 4
    assert all(selector.shard_index(nodeid, 1) == 0 for nodeid in sample)


def test_shard_partition_is_disjoint_and_complete() -> None:
    selector = _load_selector()
    nodeids = [f"tests/test_x.py::test_case_{i}" for i in range(200)]
    shards = [
        {nodeid for nodeid in nodeids if selector.shard_index(nodeid, 4) == index}
        for index in range(4)
    ]
    assert set().union(*shards) == set(nodeids)
    for left in range(4):
        assert shards[left]
        for right in range(left + 1, 4):
            assert shards[left].isdisjoint(shards[right])


def test_collect_nodeids_parses_and_filters_junk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    selector = _load_selector()
    stdout = "\n".join(
        [
            "packages/py-contracts/tests/test_a.py::test_one",
            "<Function test_x>",
            "============================= test session starts ==============================",
            "apps/cli/tests/test_b.py::test_two[param]",
            "",
            "7 tests collected in 0.5s",
        ]
    )
    monkeypatch.setattr(selector.subprocess, "run", _fake_run_factory(stdout))
    assert selector.collect_nodeids() == [
        "packages/py-contracts/tests/test_a.py::test_one",
        "apps/cli/tests/test_b.py::test_two[param]",
    ]


def test_collect_nodeids_refuses_empty_result(monkeypatch: pytest.MonkeyPatch) -> None:
    selector = _load_selector()
    monkeypatch.setattr(selector.subprocess, "run", _fake_run_factory("no tests collected\n"))
    with pytest.raises(SystemExit, match="no node IDs"):
        selector.collect_nodeids()


def test_collect_nodeids_propagates_collection_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    selector = _load_selector()
    monkeypatch.setattr(selector.subprocess, "run", _fake_run_factory("boom\n", returncode=2))
    with pytest.raises(SystemExit, match="exit 2"):
        selector.collect_nodeids()


def test_main_rejects_invalid_shard_arguments(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    selector = _load_selector()
    monkeypatch.setattr(selector, "collect_nodeids", lambda: ["a.py::t"])
    with pytest.raises(SystemExit):
        selector.main(["--shards", "4", "--index", "4"])
    with pytest.raises(SystemExit):
        selector.main(["--shards", "0", "--index", "0"])


def test_main_selects_only_requested_shard(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    selector = _load_selector()
    nodeids = [f"tests/test_x.py::test_case_{i}" for i in range(80)]
    monkeypatch.setattr(selector, "collect_nodeids", lambda: list(nodeids))
    assert selector.main(["--shards", "4", "--index", "1"]) == 0
    selected = capsys.readouterr().out.splitlines()
    expected = [nodeid for nodeid in nodeids if selector.shard_index(nodeid, 4) == 1]
    assert selected == expected
    assert selected


CRITERION_NODEID = (
    "apps/control-plane/tests/perf/test_tcp_load_and_burst.py::test_nfr03_criterion_percentiles"
)
DIAGNOSTIC_NODEID = (
    "apps/control-plane/tests/perf/test_tcp_load_and_burst.py"
    "::test_nfr03_loops_off_diagnostic_percentiles"
)


def test_perf_certification_excluded_from_every_shard(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """PAND-85: only the R-13 criterion leaves the functional shards.

    The partition stays complete-minus-certification, disjoint, and
    the loops-off diagnostic (functional scope) stays sharded.
    """
    selector = _load_selector()
    assert selector.PERF_CERTIFICATION_NODEIDS == (CRITERION_NODEID,)
    nodeids = [f"tests/test_x.py::test_case_{i}" for i in range(80)]
    nodeids += [CRITERION_NODEID, DIAGNOSTIC_NODEID]
    monkeypatch.setattr(selector, "collect_nodeids", lambda: list(nodeids))
    selected_shards: list[set[str]] = []
    for index in range(4):
        assert selector.main(["--shards", "4", "--index", str(index)]) == 0
        selected = set(capsys.readouterr().out.splitlines())
        assert CRITERION_NODEID not in selected
        selected_shards.append(selected)
    union = set().union(*selected_shards)
    assert union == set(nodeids) - {CRITERION_NODEID}
    assert DIAGNOSTIC_NODEID in union
    for left in range(4):
        for right in range(left + 1, 4):
            assert selected_shards[left].isdisjoint(selected_shards[right])


def test_perf_certification_workflow_is_the_only_criterion_home() -> None:
    """The criterion must execute somewhere, unchanged, after leaving CI shards.

    Pins the separation contract: dedicated workflow_dispatch-only
    workflow (D4=A, PAND-148) on the labelled 8-vCPU reference
    runner, 3-of-3 samples, artifact emission, nodeid resolved from
    the PERF_CERTIFICATION_NODEIDS SSOT (no literal copy); the
    functional ci.yml keeps every other gate (same ci-guard needs)
    and never names the criterion.
    """
    selector = _load_selector()
    workflow = (ROOT / ".github" / "workflows" / "perf-certification.yml").read_text(
        encoding="utf-8"
    )
    assert selector.PERF_CERTIFICATION_NODEIDS == (CRITERION_NODEID,)
    assert CRITERION_NODEID not in workflow
    assert "from ci_pytest_shard import PERF_CERTIFICATION_NODEIDS" in workflow
    document = yaml.safe_load(workflow)
    assert isinstance(document, dict)
    triggers = document.get(True) or document.get("on")
    assert isinstance(triggers, dict)
    assert set(triggers) == {"workflow_dispatch"}
    assert "reference-8vcpu" in workflow
    assert "pull_request" not in workflow
    assert "RED2PR_NFR03_ARTIFACT" in workflow
    assert "for sample in 1 2 3" in workflow
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    # ci.yml may name the workflow in a comment, but it must never
    # select the criterion nodeid for execution (shards run shard.txt).
    assert "::test_nfr03_criterion_percentiles" not in ci
    assert "ci_pytest_shard.py" in ci


def test_perf_nodeids_ssot_refuses_empty_or_malformed(monkeypatch: pytest.MonkeyPatch) -> None:
    """PAND-148 (SA): the selector refuses an empty/malformed SSOT.

    An empty tuple would silently run the R-13 criterion in the
    functional shards; a leading-dash entry would become a pytest
    option. Both refuse before collection.
    """
    selector = _load_selector()
    monkeypatch.setattr(selector, "PERF_CERTIFICATION_NODEIDS", ())
    with pytest.raises(SystemExit):
        selector.main(["--shards", "1", "--index", "0"])
    monkeypatch.setattr(selector, "PERF_CERTIFICATION_NODEIDS", ("--deselect::test_x",))
    with pytest.raises(SystemExit):
        selector.main(["--shards", "1", "--index", "0"])
    monkeypatch.setattr(selector, "PERF_CERTIFICATION_NODEIDS", ("tests/test_x.py::test_ok",))
    assert selector.validate_perf_certification_nodeids() == ("tests/test_x.py::test_ok",)


def test_selector_invokes_pytest_collect_only(monkeypatch: pytest.MonkeyPatch) -> None:
    selector = _load_selector()
    calls: dict[str, Any] = {}

    def _run(argv: list[str], **kwargs: Any) -> SimpleNamespace:
        calls["argv"] = argv
        calls["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="a.py::t\n", stderr="")

    monkeypatch.setattr(selector.subprocess, "run", _run)
    assert selector.collect_nodeids() == ["a.py::t"]
    assert calls["argv"][1:] == ["-m", "pytest", "--collect-only", "-q"]
    assert calls["kwargs"]["capture_output"] is True
    assert isinstance(calls["kwargs"]["text"], bool)
    assert calls["kwargs"]["text"] is True
