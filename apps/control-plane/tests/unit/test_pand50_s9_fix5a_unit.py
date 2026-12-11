"""PAND-50 (S9-Fix5A) control-plane unit regressions (no PostgreSQL).

Schema-v1 release manifests may omit the optional `runner_images` map
(ADR-058): both loaders must allow clean git-pin fallback instead of
iterating top-level metadata keys and crashing startup, while a present
but malformed or partial `runner_images` still fails closed.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from red2pr_control.core.errors import UnprocessableEntityError
from red2pr_control.orchestrator.reproducer import (
    RunnerProfileRegistry,
    _load_release_runner_digests,
)

_GIT_DIGESTS = {
    "python-pytest-linux",
    "node-jest-linux",
    "node-vitest-linux",
    "custom-linux-declared",
}


def _write_manifest(tmp_path: Path, payload: object) -> Path:
    path = tmp_path / "release-manifest.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _schema_v1(**extra: object) -> dict[str, object]:
    payload: dict[str, object] = {
        "schema_version": 1,
        "images": {
            "python-pytest-linux": {
                "repository": "ghcr.io/nguywnben/red2pr-runner-python-pytest-linux",
                "digest": "sha256:" + "ab" * 32,
            }
        },
    }
    payload.update(extra)
    return payload


def test_schema_v1_without_runner_images_falls_back_to_git_pins(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("RED2PR_RELEASE_MANIFEST", str(_write_manifest(tmp_path, _schema_v1())))
    assert _load_release_runner_digests() is None
    registry = RunnerProfileRegistry()
    for profile_id in _GIT_DIGESTS:
        manifest = registry.get_manifest(profile_id)
        assert manifest.image_digest  # git pin resolved, no startup crash
    # Git-pin mode must yield the identical digest for the same profile.
    monkeypatch.delenv("RED2PR_RELEASE_MANIFEST")
    git_registry = RunnerProfileRegistry()
    assert (
        registry.get_manifest("python-pytest-linux").image_digest
        == git_registry.get_manifest("python-pytest-linux").image_digest
    )


def test_schema_v1_with_none_runner_images_falls_back_to_git_pins(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(
        "RED2PR_RELEASE_MANIFEST",
        str(_write_manifest(tmp_path, _schema_v1(runner_images=None))),
    )
    assert _load_release_runner_digests() is None
    registry = RunnerProfileRegistry()
    assert registry.get_manifest("python-pytest-linux").image_digest


@pytest.mark.parametrize("malformed", ["not-a-map", 42, ["python-pytest-linux"]])
def test_malformed_runner_images_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, malformed: object
) -> None:
    monkeypatch.setenv(
        "RED2PR_RELEASE_MANIFEST",
        str(_write_manifest(tmp_path, _schema_v1(runner_images=malformed))),
    )
    with pytest.raises(ValueError, match="JSON object map"):
        RunnerProfileRegistry()


def test_partial_runner_images_fails_closed_on_missing_profile(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(
        "RED2PR_RELEASE_MANIFEST",
        str(_write_manifest(tmp_path, _schema_v1(runner_images={}))),
    )
    registry = RunnerProfileRegistry()
    with pytest.raises(UnprocessableEntityError) as excinfo:
        registry.get_manifest("python-pytest-linux")
    assert excinfo.value.code == "release_manifest_missing_profile"


def test_schema_v1_with_runner_images_applies_release_pin(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pinned = "cd" * 32
    monkeypatch.setenv(
        "RED2PR_RELEASE_MANIFEST",
        str(
            _write_manifest(
                tmp_path,
                _schema_v1(runner_images={"python-pytest-linux": {"digest": f"sha256:{pinned}"}}),
            )
        ),
    )
    registry = RunnerProfileRegistry()
    assert registry.get_manifest("python-pytest-linux").image_digest == pinned
