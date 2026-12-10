"""Shared pytest bootstrap for control-plane suites.

The suite runs in an explicit test environment so dev/test-only key
fallbacks stay available to fixtures; production-like deployments must
set ``RED2PR_MASTER_KEY_FILE`` (fail-closed outside dev/test).
"""

import os

os.environ.setdefault("RED2PR_ENV", "test")
