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


def pytest_ignore_collect(collection_path: Path) -> bool:
    # PAND-157 (I2): product_e2e_scenario/ holds a seeded disposable-repo
    # test file (intentionally red) exercised via subprocess copies in
    # test_product_e2e_gates.py; never collect it in the repo suite.
    return "product_e2e_scenario" in collection_path.parts
