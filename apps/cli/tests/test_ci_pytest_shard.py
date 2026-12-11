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
