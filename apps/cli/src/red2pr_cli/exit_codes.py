"""Stable `red2pr` process exit contract, aligned with docs/16_OPERATIONS_CLI.md.

0 successful requested operation; 2 invalid args/config; 3 auth/permission;
4 prerequisite/unsupported; 5 dependency unavailable; 6 verification/integrity;
7 partial/unknown outcome; 8 operation conflict.
"""

OK = 0
USAGE_OR_CONFIG = 2
AUTH_OR_STEP_UP = 3
PREREQUISITE_OR_SIGNATURE = 4
MIGRATION_OR_COMPATIBILITY = 4
EXTERNAL_DEPENDENCY_BLOCKED = 5
BACKUP_OR_RESTORE_INTEGRITY = 6
RUNTIME_DEGRADED = 7
CONFLICT = 8
