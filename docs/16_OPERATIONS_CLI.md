# CLI lifecycle, backups, recovery and system operations

> **v1.1.0 RC reconciliation (S8, PAND-44; S9-Fix4, PAND-49):** The 11-command `red2pr` CLI is completed and INTEGRATION VERIFIED under preserved `ADR-045` (`S3C`); the actual root commands are listed below (there are no root `start`/`stop`/`restart`, `config validate`, or `repair reconcile` commands). Current verified state is consolidated in [33](33_RELEASE_EVIDENCE_LEDGER.md), [24](24_RELEASE_READINESS.md), and [38](38_REQUIREMENTS_TRACEABILITY.md); historical design text below is preserved except where S8/S9-Fix4 corrected stale version, command, or status claims.

## Unified CLI
Expected cross-platform `red2pr` executable after successful installer:

| Command | Actual semantics (`apps/cli/src/red2pr_cli/commands.py`, ADR-045) |
|---|---|
| `red2pr install` | installed-control-plane setup-state probe (requires `RED2PR_API_URL`); host lifecycle itself runs through the signed `deploy/install/install.sh` |
| `red2pr setup [--bootstrap-link]` | setup wizard state; prints the one-use bootstrap link from the protected issuer secret when requested |
| `red2pr status [--reconcile --workspace-id <id> --connection-id <id>]` | version, service health, provider readiness; `--reconcile` posts the connection reconcile action |
| `red2pr doctor` | safe diagnostics, preflight of runtime, network, DB, worker and credentials metadata |
| `red2pr logs [--since <ISO8601> --component <name>]` | authorized sanitized logs from the local data directory |
| `red2pr worker [drain --worker-id <id> --reason <text>]` | list workers (bare form); `drain` posts a fenced drain action with reason |
| `red2pr update` | upgrade preflight for the signed target (`RED2PR_TARGET_VERSION`, `RED2PR_TARGET_SCHEMA_REVISION`, `RED2PR_TARGET_WORKER_PROTOCOLS`) before installer-driven upgrade |
| `red2pr backup [--output <path>]` | consistent encrypted DB + artifact snapshot + manifest via control-plane backup API |
| `red2pr restore --backup-id <id> [--dry-run] [--confirm-*]` | verify version/key/dependencies, dry-run plan digest, then confirmed safe restore |
| `red2pr rotate-secrets` | rotate instance secrets through the control-plane operations API |
| `red2pr uninstall [--purge --confirm-purge --path <dir>]` | remove planned systemd units; data preserved unless explicit purge with confirmation |

## Configuration and versions
- Strict schema and precedence: instance default < persisted settings < workspace/repo policy; process env only for safe bootstrap pointers and secrets injection, never universal overrides of global deny.
- Pinned release versions and image digests; semantic versioning; DB migration compatibility policy, support windows and migration safety.
- Update channel stable/beta, no background auto-upgrade without operator opt-in. Notification about security patches allowed.

## Backup and restore
- Back up PostgreSQL, object store, policies, encryption metadata and deployment manifest in consistent snapshot. Master encryption key/backups protected separately and documented.
- Scheduled retention/rotation with encryption, restore drill, integrity manifest and status notification.
- Restore preflight blocks overwriting live data without confirmations, checks schema version, encryption key availability, and last-known external publisher intents. A restore must NOT blindly replay PR creation.

## Operational incidents
| Incident | Detection | Recovery |
|---|---|---|
| GitHub/GitLab 429 | provider error trend | backoff, reduce polling, bounded queue |
| Provider auth revoked | failed token refresh/permission | suspend integration, notify admin; don't delete data |
| Meta unavailable | timeouts/rate limit | pause agent stage; diagnosis history preserved |
| Worker disconnected | heartbeat gap | drain lease/fencing, schedule resumption only if safe |
| Postgres unavailable | readiness failure | stop writes, retries, no false success |
| Redis failure | queue health | republish from DB transactional outbox |
| Storage full | quota alert | pause new sandboxes, cleanup, evidence retention safeguards |
| PR creation timeout | publishing ambiguous | provider reconcile before any retry |
| Malicious repo detected | isolation/security alert | quarantine worker, revoke creds, preserve evidence |
| Upgrade regression | health, canary failure | rollback compatible code, restore if necessary |

## Monitoring/maintenance
Document port map, TLS renewal, resource sizing and workload quotas, cron sweeps, data retention, token rotation, dependency patching, stale approvals, backup success and worker upgrades. System pause mode should keep read-only dashboard usable and not auto-merge or publish during maintenance.

## P2 operational command contract
All 11 commands are implemented (`apps/cli/src/red2pr_cli/`) and INTEGRATION VERIFIED through the CLI contract suites and installer rehearsal. There are no root `start`/`stop`/`restart`, `config validate`, or `repair reconcile` commands: host lifecycle runs through the signed installer and Compose/systemd units. CLI authenticates to same operation service A-18 or local owner recovery mode; no bypass of RBAC/approval.
status reports component/readiness/last observation, doctor is read-only probes by default (external/paid probes opt-in); logs require scope/redaction/time bounds; update verifies signed manifest and dry-run compatibility; backup records consistent manifest; restore requires isolated dry-run then confirmed digest; uninstall preserves data unless explicit purge. Output supports human and JSON schema_version with operation/correlation IDs; secrets never in argv/history.
Implemented stable exits (PAND-35, `apps/cli/src/red2pr_cli/exit_codes.py`):0 successful requested operation (not merely queued);2 invalid args/config;3 auth/permission;4 prerequisite/unsupported;5 dependency unavailable;6 verification/integrity;7 partial/unknown outcome;8 operation conflict. HTTP mapping: 401/403→3, 422→2, other 4xx→4, 409/412→8 (backup/restore/signature/integrity codes→6), 503→5, transport failure and other 5xx→7. Async submit prints receipt/status URL, exit0 means accepted only when --async explicitly selected. Poll/status indicates final outcome separately; Ctrl-C cancels waiting, not automatically remote operation.
Runbooks must include symptom, diagnostic command, containment, authorized recovery, verification, escalation and data-loss implications for each incident in [37](37_NFR_AND_RECOVERY.md). Backup/update/restore/uninstall paths are exercised against disposable isolated test installations in the installer rehearsal and CLI contract suites; execution against production data remains operator-gated.


[← Specification index](00_INDEX.md) · [Decisions](20_DECISIONS_ADR.md) · [Traceability](38_REQUIREMENTS_TRACEABILITY.md)
