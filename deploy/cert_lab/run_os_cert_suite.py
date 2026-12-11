"""Clean-machine OS certification harness (U33, gate R-09).

Approval-gated: live (non-dry-run) execution requires
``RED2PR_CERT_LAB_APPROVAL_ID`` (owner-approved lab VMs/hosts).
Mutating installer steps additionally require ``--execute-install``
and are otherwise reported ``BLOCKED`` — never silently claimed PASS.

Usage:
    python deploy/cert_lab/run_os_cert_suite.py --profile ubuntu2404 --dry-run
    RED2PR_CERT_LAB_APPROVAL_ID=<ticket> python deploy/cert_lab/run_os_cert_suite.py \
        --profile ubuntu2404 --execute-install \
        --install-command "<lab installer argv>" --output evidence.json

``overall = "PASS"`` is reachable only on an approved
``--execute-install`` run whose explicit ``--install-command``
succeeds and where every step passes (zero BLOCKED/NOT_RUN/FAIL).
Without an explicit install command the lifecycle step stays
``BLOCKED``; the harness never fabricates an install it did not run.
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
APPROVAL_ENV = "RED2PR_CERT_LAB_APPROVAL_ID"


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
    return errors


def _pwsh_parse_command(ps_installer: Path) -> str:
    """PowerShell snippet that syntax-parses ``install.ps1`` (exit 1 on errors)."""
    escaped = str(ps_installer).replace("'", "''")
    return (
        "$tokens=$null;$errors=$null;"
        f"[void][System.Management.Automation.Language.Parser]::ParseFile('{escaped}',[ref]$tokens,[ref]$errors);"
        "if ($errors -and $errors.Count -gt 0) { exit 1 }"
    )


def collect_steps(
    *,
    profile: str = "ubuntu2404",
    dry_run: bool,
    execute_install: bool,
    install_command: list[str] | None = None,
) -> list[dict[str, str]]:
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
    if dry_run:
        steps.append(_step("install_lifecycle", "NOT_RUN", "dry-run: execution skipped"))
    elif execute_install:
        if install_command:
            rc, out = _run_text(install_command, timeout=600)
            steps.append(
                _step(
                    "install_lifecycle",
                    "PASS" if rc == 0 else "FAIL",
                    out or f"install command rc={rc}",
                )
            )
        else:
            steps.append(
                _step(
                    "install_lifecycle",
                    "BLOCKED",
                    "execute-install requires an explicit --install-command "
                    "for the lab runbook in docs/15; installer not executed",
                )
            )
    else:
        steps.append(
            _step(
                "install_lifecycle",
                "BLOCKED",
                "approval present; pass --execute-install on a lab VM",
            )
        )
    return steps


def build_report(
    profile: str,
    *,
    dry_run: bool,
    execute_install: bool,
    install_command: list[str] | None = None,
) -> dict[str, Any]:
    host = probe_host()
    steps = collect_steps(
        profile=profile,
        dry_run=dry_run,
        execute_install=execute_install,
        install_command=install_command,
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
            "explicit lab installer argv (already approved for this host); "
            "required with --execute-install to reach overall PASS"
        ),
    )
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)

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
