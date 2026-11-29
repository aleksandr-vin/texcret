import atexit
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# texcret.constants creates ~/.config/texcrets at import time. Point HOME at a
# throwaway directory before anything imports the package, so tests never
# touch the real state file.
os.environ["HOME"] = tempfile.mkdtemp(prefix="texcret-test-home-")
atexit.register(shutil.rmtree, os.environ["HOME"], ignore_errors=True)

ROOT = Path(__file__).resolve().parents[2]
VECTORS_DIR = ROOT / "tests" / "vectors"
sys.path.insert(0, str(VECTORS_DIR))


@pytest.fixture(scope="session")
def v2():
    return json.loads((VECTORS_DIR / "v2.json").read_text(encoding="utf-8"))
