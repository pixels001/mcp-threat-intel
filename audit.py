import json
import logging
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path


class AuditLog:
    def __init__(self, path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._logger = logging.getLogger("threat_intel.audit")
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        if not self._logger.handlers:
            handler = RotatingFileHandler(
                path, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._logger.addHandler(handler)

    @contextmanager
    def call(self, tool, indicator):
        rec = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": tool,
            "indicator": indicator,
            "status": "ok",
            "sources": [],
        }
        start = time.perf_counter()
        try:
            yield rec
        except Exception as e:
            rec["status"] = "exception"
            rec["error"] = f"{type(e).__name__}: {e}"
            raise
        finally:
            rec["duration_ms"] = round((time.perf_counter() - start) * 1000)
            self._logger.info(json.dumps(rec, ensure_ascii=False, default=str))
