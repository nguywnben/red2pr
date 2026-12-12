#!/usr/bin/env bash
# PAND-60 (C5) container/CI plumbing fixture — NOT the C2 driver.
#
# Stands in for the published-upgrade lifecycle driver only where the
# real driver cannot run (the Linux-container execution smoke in CI
# and unit tests): it proves the self-driving resolution, approval
# gating, and report plumbing end to end. Reports produced with this
# fixture carry install_source=explicit-lifecycle-driver and this
# path in lifecycle_command, so a fixture PASS can never be mistaken
# for a real published-upgrade PASS. Set CERT_LAB_FIXTURE_FAIL=1 to
# exercise the FAIL branch.
set -Eeuo pipefail

printf '%s\n' 'fixture lifecycle driver: step 1/2 fresh install (fixture)'
printf '%s\n' 'fixture lifecycle driver: step 2/2 upgrade/rollback (fixture)'
if [[ "${CERT_LAB_FIXTURE_FAIL:-0}" == 1 ]]; then
  printf '%s\n' 'fixture lifecycle driver: forced failure (CERT_LAB_FIXTURE_FAIL=1)' >&2
  exit 3
fi
printf '%s\n' 'fixture lifecycle driver: passed (fixture only; not the C2 published-upgrade rehearsal)'
