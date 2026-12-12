"""Clean-machine OS certification harness (U33, gate R-09; PAND-60/C5).

Approval-gated: live (non-dry-run) execution requires
``RED2PR_CERT_LAB_APPROVAL_ID`` (owner-approved lab VMs/hosts).
Mutating installer steps additionally require ``--execute-install``
and are otherwise reported ``BLOCKED`` — never silently claimed PASS.

Self-driving lifecycle (PAND-60): ``--execute-install`` runs the C2
published-upgrade lifecycle driver (ADR-060,
``apps/cli/tests/published_upgrade_rehearsal.sh``) on the target host
itself, with no operator-supplied command:

- ``ubuntu2404`` / ``distributed-linux``: the C2 driver directly
  under ``bash`` on a Linux host;
- ``win11-wsl2``: the same driver inside WSL2 (``wsl.exe --exec bash``
  with the driver path mapped via ``wslpath``) on a Windows host;
- ``macos15-arm64``: the same driver under ``bash`` on a macOS host,
  after a prerequisite probe (bash/docker/cosign/uv/curl/sha256sum).

Physical-host variants fail closed: a profile/host mismatch or a
missing prerequisite is ``BLOCKED`` (never a fabricated PASS), and a
nonzero driver exit is ``FAIL``. ``--candidate-dir`` forwards a
prebuilt candidate bundle to the C2 driver. Two explicit, recorded
alternatives stay available for lab/CI plumbing and are labelled in
the report (``install_source``): ``--lifecycle-driver PATH`` (a driver
script run under ``bash``; the container fixture is one) and the
legacy ``--install-command "<argv>"``. They are mutually exclusive
with each other, and ``--candidate-dir`` applies only to the default
self-driving driver.

Usage:
    python deploy/cert_lab/run_os_cert_suite.py --profile ubuntu2404 --dry-run
    RED2PR_CERT_LAB_APPROVAL_ID=<ticket> python deploy/cert_lab/run_os_cert_suite.py \
        --profile ubuntu2404 --execute-install --output evidence.json
    RED2PR_CERT_LAB_APPROVAL_ID=<ticket> python deploy/cert_lab/run_os_cert_suite.py \
        --profile win11-wsl2 --execute-install --candidate-dir /path/to/bundle

``overall = "PASS"`` is reachable only on an approved
``--execute-install`` run whose lifecycle driver/command succeeds
and where every step passes (zero BLOCKED/NOT_RUN/FAIL). The report
records ``install_source``, the resolved ``lifecycle_command``, and
whether approval was present (never the approval value itself).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = Path(__file__).resolve().parent / "os_matrix_report_schema.json"
PROFILES = ("ubuntu2404", "win11-wsl2", "macos15-arm64", "distributed-linux")
LINUX_PROFILES = ("ubuntu2404", "distributed-linux")
APPROVAL_ENV = "RED2PR_CERT_LAB_APPROVAL_ID"
# C2 (PAND-57, ADR-060) published-upgrade lifecycle driver — the
# self-driving target for every profile variant (PAND-60).
C2_DRIVER = REPO_ROOT / "apps" / "cli" / "tests" / "published_upgrade_rehearsal.sh"
SELF_DRIVING_SOURCE = "self-driving:c2-published-upgrade"
EXPLICIT_DRIVER_SOURCE = "explicit-lifecycle-driver"
EXPLICIT_COMMAND_SOURCE = "explicit-install-command"
# The real C2 rehearsal builds images and drives a full upgrade cycle;
# the legacy explicit install command kept its shorter bound.
LIFECYCLE_TIMEOUT_SECONDS = 3600
EXPLICIT_COMMAND_TIMEOUT_SECONDS = 600
# Prerequisites probed on a physical macOS lab host before the C2
# driver is attempted (the driver itself needs all of them).
MACOS_PREREQUISITES = ("bash", "docker", "cosign", "uv", "curl", "sha256sum")


def _step(step_id: str, status: str, detail: str) -> dict[str, str]:
    return {"id": step_id, "status": status, "detail": detail[:300]}


def _run_text(argv: list[str], timeout: int = 30) -> tuple[int, str]:
    try:
        proc = subprocess.run(  # noqa: S603 - argv from fixed probe list
            argv, capture_output=True, text=True, timeout=timeout, check=False
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return 127, str(exc)
    return int(proc.returncode), (proc.stdout + proc.stderr).strip()


def probe_host() -> dict[str, Any]:
    docker = shutil.which("docker")
    docker_version: str | None = None
    if docker is not None:
        rc, out = _run_text([docker, "--version"])
        docker_version = out if rc == 0 else None
    return {
        "hostname": platform.node(),
        "os": f"{platform.system()} {platform.release()}",
        "kernel": platform.version(),
        "cpu_count": os.cpu_count() or 1,
        "python_version": platform.python_version(),
        "docker_version": docker_version,
    }


def validate_report(report: dict[str, Any]) -> list[str]:
    """Hand-rolled subset check mirroring os_matrix_report_schema.json."""
    errors: list[str] = []
    for key in ("profile", "hostname", "os", "kernel", "cpu_count", "steps", "overall"):
        if key not in report:
            errors.append(f"missing:{key}")
    if report.get("profile") not in PROFILES:
        errors.append(f"bad-profile:{report.get('profile')!r}")
    if not isinstance(report.get("cpu_count"), int) or (
        isinstance(report.get("cpu_count"), int) and report["cpu_count"] < 1
    ):
        errors.append("bad-cpu_count")
    for step in report.get("steps") or []:
        if not isinstance(step, dict) or not {"id", "status", "detail"} <= set(step):
            errors.append(f"bad-step:{step!r}")
        elif step.get("status") not in {"PASS", "FAIL", "BLOCKED", "NOT_RUN"}:
            errors.append(f"bad-step-status:{step.get('status')!r}")
    if report.get("overall") not in {"PASS", "FAIL", "BLOCKED", "NOT_RUN"}:
        errors.append(f"bad-overall:{report.get('overall')!r}")
    # PAND-60 provenance fields are optional (older reports validate),
    # but when present they must be well-typed; the approval value
    # itself is never recorded.
    if "install_source" in report and not isinstance(report["install_source"], str):
        errors.append("bad-install_source")
    if "lifecycle_command" in report and not isinstance(report["lifecycle_command"], str):
        errors.append("bad-lifecycle_command")
    if "approval_present" in report and not isinstance(report["approval_present"], bool):
        errors.append("bad-approval_present")
    return errors


def _pwsh_parse_command(ps_installer: Path) -> str:
    """PowerShell snippet that syntax-parses ``install.ps1`` (exit 1 on errors)."""
    escaped = str(ps_installer).replace("'", "''")
    return (
        "$tokens=$null;$errors=$null;"
        f"[void][System.Management.Automation.Language.Parser]::ParseFile('{escaped}',[ref]$tokens,[ref]$errors);"
        "if ($errors -and $errors.Count -gt 0) { exit 1 }"
    )


def _candidate_args(candidate_dir: Path | None) -> list[str]:
    if candidate_dir is None:
        return []
    return ["--candidate-dir", str(candidate_dir)]


def _wsl_map_path(wsl: str, windows_path: Path) -> tuple[str | None, str]:
    """Map a Windows path into WSL via ``wslpath --unix`` (probe only)."""
    rc, out = _run_text([wsl, "--exec", "wslpath", "--unix", str(windows_path)])
    mapped = out.strip().splitlines()[0].strip() if out.strip() else ""
    if rc != 0 or not mapped.startswith("/"):
        return None, f"cannot map {windows_path} into WSL (wslpath rc={rc}: {out[:120]})"
    return mapped, ""


def resolve_lifecycle_driver(
    profile: str,
    *,
    candidate_dir: Path | None = None,
    lifecycle_driver: Path | None = None,
) -> tuple[list[str] | None, str, str | None]:
    """Resolve the self-driving lifecycle argv for ``profile``.

    Returns ``(argv, install_source, blocked_reason)``; exactly one of
    ``argv``/``blocked_reason`` is set. Resolution never executes the
    lifecycle — the only subprocess is the WSL2 ``wslpath`` probe on a
    Windows host. A profile needing a different physical host than
    this one resolves to ``BLOCKED`` so physical variants fail closed
    everywhere except their own lab host.
    """
    host = platform.system()
    if lifecycle_driver is not None:
        if profile in ("win11-wsl2", "macos15-arm64"):
            expected = "Windows" if profile == "win11-wsl2" else "Darwin"
            if host != expected:
                return (
                    None,
                    EXPLICIT_DRIVER_SOURCE,
                    f"profile {profile} requires a {expected} host "
                    f"(this host: {host}); physical-host runs only",
                )
        if not lifecycle_driver.is_file():
            return (
                None,
                EXPLICIT_DRIVER_SOURCE,
                f"lifecycle driver not found: {lifecycle_driver}",
            )
        bash = shutil.which("bash")
        if bash is None:
            return None, EXPLICIT_DRIVER_SOURCE, "bash absent on this host"
        return [bash, str(lifecycle_driver)], EXPLICIT_DRIVER_SOURCE, None

    if profile in LINUX_PROFILES:
        if host != "Linux":
            return (
                None,
                SELF_DRIVING_SOURCE,
                f"profile {profile} requires a Linux host (this host: {host})",
            )
        if not C2_DRIVER.is_file():
            return None, SELF_DRIVING_SOURCE, f"C2 lifecycle driver missing: {C2_DRIVER}"
        bash = shutil.which("bash")
        if bash is None:
            return None, SELF_DRIVING_SOURCE, "bash absent on this host"
        argv = [bash, str(C2_DRIVER), *_candidate_args(candidate_dir)]
        return argv, SELF_DRIVING_SOURCE, None

    if profile == "win11-wsl2":
        source = f"{SELF_DRIVING_SOURCE}-wsl2"
        if host != "Windows":
            return (
                None,
                source,
                "win11-wsl2 self-driving variant requires a Windows host "
                f"with WSL2 (this host: {host}); physical-host runs only",
            )
        wsl = shutil.which("wsl.exe") or shutil.which("wsl")
        if wsl is None:
            return None, source, "wsl.exe absent on this Windows host; WSL2 variant cannot run"
        if not C2_DRIVER.is_file():
            return None, source, f"C2 lifecycle driver missing: {C2_DRIVER}"
        mapped_driver, reason = _wsl_map_path(wsl, C2_DRIVER)
        if mapped_driver is None:
            return None, source, reason
        argv = [wsl, "--exec", "bash", mapped_driver]
        if candidate_dir is not None:
            mapped_candidate, reason = _wsl_map_path(wsl, candidate_dir)
            if mapped_candidate is None:
                return None, source, reason
            argv += ["--candidate-dir", mapped_candidate]
        return argv, source, None

    if profile == "macos15-arm64":
        source = f"{SELF_DRIVING_SOURCE}-macos"
        if host != "Darwin":
            return (
                None,
                source,
                "macos15-arm64 self-driving variant requires a macOS host "
                f"(this host: {host}); physical-host runs only",
            )
        missing = [name for name in MACOS_PREREQUISITES if shutil.which(name) is None]
        if missing:
            return (
                None,
                source,
                "macOS lab prerequisites missing: " + ", ".join(missing),
            )
        if not C2_DRIVER.is_file():
            return None, source, f"C2 lifecycle driver missing: {C2_DRIVER}"
        bash = shutil.which("bash")
        if bash is None:  # covered by the probe above; defensive
            return None, source, "bash absent on this host"
        argv = [bash, str(C2_DRIVER), *_candidate_args(candidate_dir)]
        return argv, source, None

    return None, SELF_DRIVING_SOURCE, f"unknown profile: {profile}"


def _collect_steps(
    *,
    profile: str = "ubuntu2404",
    dry_run: bool,
    execute_install: bool,
    install_command: list[str] | None = None,
    lifecycle_driver: Path | None = None,
    candidate_dir: Path | None = None,
) -> tuple[list[dict[str, str]], str, list[str]]:
    """Collect steps plus lifecycle provenance ``(source, argv)``.

    ``argv`` is the resolved command that was (or, dry-run, would be)
    executed; it is empty when the lifecycle is blocked before any
    command could be resolved.
    """
    steps: list[dict[str, str]] = []
    steps.append(_step("host_probe", "PASS", "platform/cpu/python captured"))
    schema = REPO_ROOT / "deploy" / "cert_lab" / "os_matrix_report_schema.json"
    try:
        parsed = json.loads(schema.read_text(encoding="utf-8"))
        ok = bool(parsed.get("required"))
    except (OSError, ValueError) as exc:
        ok = False
        steps.append(_step("schema_check", "FAIL", f"schema unreadable: {exc}"))
    if ok:
        steps.append(_step("schema_check", "PASS", "report schema parses with required keys"))
    bash = shutil.which("bash")
    installer = REPO_ROOT / "deploy" / "install" / "install.sh"
    if bash is not None and installer.is_file():
        rc, out = _run_text([bash, "-n", str(installer)])
        steps.append(_step("installer_syntax", "PASS" if rc == 0 else "FAIL", out or "bash -n"))
    else:
        steps.append(_step("installer_syntax", "NOT_RUN", "bash or installer absent"))
    if profile == "win11-wsl2":
        pwsh = shutil.which("pwsh")
        ps_installer = REPO_ROOT / "deploy" / "install" / "install.ps1"
        if pwsh is not None and ps_installer.is_file():
            rc, out = _run_text(
                [
                    pwsh,
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    _pwsh_parse_command(ps_installer),
                ]
            )
            steps.append(
                _step(
                    "installer_ps_syntax",
                    "PASS" if rc == 0 else "FAIL",
                    out or "pwsh ParseFile",
                )
            )
        else:
            steps.append(
                _step(
                    "installer_ps_syntax",
                    "NOT_RUN",
                    "pwsh or install.ps1 absent; PowerShell syntax not validated",
                )
            )
    docker = shutil.which("docker")
    steps.append(
        _step(
            "docker_probe",
            "PASS" if docker else "NOT_RUN",
            "docker present" if docker else "docker absent on this host",
        )
    )

    # Lifecycle provenance: the legacy explicit command wins when
    # given (recorded as such); otherwise the self-driving driver is
    # resolved for this profile/host. Resolution itself never runs
    # the lifecycle, so dry-run can report the plan safely.
    if install_command:
        source = EXPLICIT_COMMAND_SOURCE
        argv: list[str] = list(install_command)
        blocked_reason: str | None = None
    else:
        argv_resolved, source, blocked_reason = resolve_lifecycle_driver(
            profile, candidate_dir=candidate_dir, lifecycle_driver=lifecycle_driver
        )
        argv = argv_resolved or []

    if dry_run:
        if blocked_reason:
            detail = (
                f"dry-run: execution skipped; self-driving variant blocked here: {blocked_reason}"
            )
        else:
            detail = f"dry-run: execution skipped; planned lifecycle: {shlex.join(argv)}"
        steps.append(_step("install_lifecycle", "NOT_RUN", detail))
    elif execute_install:
        if blocked_reason:
            steps.append(_step("install_lifecycle", "BLOCKED", blocked_reason))
        elif not argv:
            steps.append(
                _step(
                    "install_lifecycle",
                    "BLOCKED",
                    "no lifecycle command resolved; installer not executed",
                )
            )
        else:
            timeout = (
                EXPLICIT_COMMAND_TIMEOUT_SECONDS
                if source == EXPLICIT_COMMAND_SOURCE
                else LIFECYCLE_TIMEOUT_SECONDS
            )
            rc, out = _run_text(argv, timeout=timeout)
            steps.append(
                _step(
                    "install_lifecycle",
                    "PASS" if rc == 0 else "FAIL",
                    out or f"lifecycle command rc={rc}",
                )
            )
    else:
        steps.append(
            _step(
                "install_lifecycle",
                "BLOCKED",
                "approval present; pass --execute-install on a lab VM "
                "(self-driving C2 lifecycle driver runs on this host)",
            )
        )
    return steps, source, argv


def collect_steps(
    *,
    profile: str = "ubuntu2404",
    dry_run: bool,
    execute_install: bool,
    install_command: list[str] | None = None,
    lifecycle_driver: Path | None = None,
    candidate_dir: Path | None = None,
) -> list[dict[str, str]]:
    steps, _source, _argv = _collect_steps(
        profile=profile,
        dry_run=dry_run,
        execute_install=execute_install,
        install_command=install_command,
        lifecycle_driver=lifecycle_driver,
        candidate_dir=candidate_dir,
    )
    return steps


def build_report(
    profile: str,
    *,
    dry_run: bool,
    execute_install: bool,
    install_command: list[str] | None = None,
    lifecycle_driver: Path | None = None,
    candidate_dir: Path | None = None,
) -> dict[str, Any]:
    host = probe_host()
    steps, source, argv = _collect_steps(
        profile=profile,
        dry_run=dry_run,
        execute_install=execute_install,
        install_command=install_command,
        lifecycle_driver=lifecycle_driver,
        candidate_dir=candidate_dir,
    )
    statuses = [s["status"] for s in steps]
    if any(status == "FAIL" for status in statuses):
        overall = "FAIL"
    elif any(status == "BLOCKED" for status in statuses):
        overall = "BLOCKED"
    elif any(status == "NOT_RUN" for status in statuses):
        overall = "NOT_RUN"
    elif steps and all(status == "PASS" for status in statuses):
        overall = "PASS"
    else:
        overall = "NOT_RUN"
    report: dict[str, Any] = {
        "profile": profile,
        **host,
        "steps": steps,
        "overall": overall,
        "dry_run": dry_run,
        "execute_install": execute_install,
        "install_source": source,
        "lifecycle_command": shlex.join(argv) if argv else "",
        "approval_present": bool(os.environ.get(APPROVAL_ENV, "").strip()),
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=list(PROFILES), required=True)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--execute-install", action="store_true")
    parser.add_argument(
        "--install-command",
        type=str,
        default=None,
        help=(
            "legacy explicit lab installer argv (already approved for this host); "
            "mutually exclusive with --lifecycle-driver; omit for the default "
            "self-driving C2 published-upgrade lifecycle driver"
        ),
    )
    parser.add_argument(
        "--lifecycle-driver",
        type=Path,
        default=None,
        help=(
            "explicit lifecycle driver script run under bash instead of the "
            "default self-driving C2 driver (recorded as install_source="
            "explicit-lifecycle-driver); mutually exclusive with --install-command"
        ),
    )
    parser.add_argument(
        "--candidate-dir",
        type=Path,
        default=None,
        help=(
            "prebuilt candidate bundle dir forwarded to the default "
            "self-driving C2 driver as --candidate-dir; not combinable "
            "with --install-command or --lifecycle-driver"
        ),
    )
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.install_command and args.lifecycle_driver is not None:
        print(
            "error: --install-command and --lifecycle-driver are mutually exclusive",
            file=sys.stderr,
        )
        return 2
    if args.candidate_dir is not None and (
        args.install_command or args.lifecycle_driver is not None
    ):
        print(
            "error: --candidate-dir applies only to the default self-driving "
            "C2 driver; drop --install-command/--lifecycle-driver to use it",
            file=sys.stderr,
        )
        return 2

    if not args.dry_run and not os.environ.get(APPROVAL_ENV, "").strip():
        print(
            f"error: live lab execution requires {APPROVAL_ENV} "
            "(owner-approved clean VMs/hosts); use --dry-run for harness self-test",
            file=sys.stderr,
        )
        return 2

    install_command = shlex.split(args.install_command) if args.install_command else None
    report = build_report(
        args.profile,
        dry_run=args.dry_run,
        execute_install=args.execute_install,
        install_command=install_command,
        lifecycle_driver=args.lifecycle_driver,
        candidate_dir=args.candidate_dir,
    )
    errors = validate_report(report)
    if errors:
        print(f"error: report failed schema subset check: {errors}", file=sys.stderr)
        return 1
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text + "\n", encoding="utf-8")
    print(text)
    # Dry-run is a harness self-test: green unless a step FAILed.
    # Live runs must not exit 0 while certification is FAIL/BLOCKED.
    if args.dry_run:
        return 1 if report["overall"] == "FAIL" else 0
    return 0 if report["overall"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
