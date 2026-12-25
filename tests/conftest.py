import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# Must run before anything imports server.py, so tests never touch real state.
_state = tempfile.mkdtemp(prefix="ti-test-")
os.environ["CACHE_DB_PATH"] = f"{_state}/cache.db"
os.environ["AUDIT_LOG_PATH"] = f"{_state}/audit.jsonl"
