"""Shared pytest bootstrap for control-plane suites.

The suite runs in an explicit test environment so dev/test-only key
fallbacks stay available to fixtures; production-like deployments must
set ``RED2PR_MASTER_KEY_FILE`` (fail-closed outside dev/test).
"""

import os
import sys
from pathlib import Path

os.environ.setdefault("RED2PR_ENV", "test")

# C4a (PAND-56): live_cert sibling modules (cert_orchestrator/cert_doubles)
# import each other by bare name; under --import-mode=importlib the test
# dir is not on sys.path, so add it here (single shared conftest module).
_LIVE_CERT_DIR = str(Path(__file__).resolve().parent / "live_cert")
if _LIVE_CERT_DIR not in sys.path:
    sys.path.insert(0, _LIVE_CERT_DIR)
