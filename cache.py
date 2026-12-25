import json
import sqlite3
import sys
import time
from pathlib import Path

# Time-to-live in seconds per kind of lookup (custom design choices)
TTL = {
    "ip": 3600,           # reputation of an IP can change quickly
    "domain": 6 * 3600,
    "hash": 24 * 3600,    # a file's verdict changes slowly
    "cve": 24 * 3600,
}
UNKNOWN_TTL = 15 * 60     # "not found / not analyzed yet" results should refresh soon


class ResultCache:
    def __init__(self, db_path):
        self.hits = 0
        self.misses = 0
        self._db = None
        try:
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(db_path, check_same_thread=False)
            self._db.execute(
                """CREATE TABLE IF NOT EXISTS cache (
                       source     TEXT NOT NULL,
                       kind       TEXT NOT NULL,
                       key        TEXT NOT NULL,
                       payload    TEXT NOT NULL,
                       stored_at  REAL NOT NULL,
                       expires_at REAL NOT NULL,
                       PRIMARY KEY (source, kind, key)
                   )"""
            )
            self._db.execute("DELETE FROM cache WHERE expires_at <= ?", (time.time(),))
            self._db.commit()
        except sqlite3.Error as e:
            print(f"[cache] disabled: {e}", file=sys.stderr)
            self._db = None

    def get(self, source, kind, key):
        if self._db is None:
            return None
        try:
            row = self._db.execute(
                "SELECT payload FROM cache "
                "WHERE source = ? AND kind = ? AND key = ? AND expires_at > ?",
                (source, kind, key, time.time()),
            ).fetchone()
        except sqlite3.Error as e:
            print(f"[cache] read failed: {e}", file=sys.stderr)
            return None
        if row:
            self.hits += 1
            return json.loads(row[0])
        self.misses += 1
        return None

    def set(self, source, kind, key, payload, outcome=None):
        if self._db is None:
            return
        ttl = UNKNOWN_TTL if outcome == "unknown" else TTL.get(kind, 3600)
        now = time.time()
        try:
            self._db.execute(
                "INSERT OR REPLACE INTO cache VALUES (?, ?, ?, ?, ?, ?)",
                (source, kind, key, json.dumps(payload), now, now + ttl),
            )
            self._db.commit()
        except sqlite3.Error as e:
            print(f"[cache] write failed: {e}", file=sys.stderr)

    def stats(self) -> dict:
        out = {"session_hits": self.hits, "session_misses": self.misses, "entries": {}}
        if self._db is not None:
            try:
                rows = self._db.execute(
                    "SELECT source, COUNT(*) FROM cache WHERE expires_at > ? GROUP BY source",
                    (time.time(),),
                )
                out["entries"] = {source: n for source, n in rows}
            except sqlite3.Error as e:
                print(f"[cache] stats failed: {e}", file=sys.stderr)
        return out
