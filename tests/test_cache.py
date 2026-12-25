import time

import cache as cache_module
from cache import ResultCache


def test_roundtrip(tmp_path):
    c = ResultCache(tmp_path / "c.db")
    c.set("vt", "ip", "1.2.3.4", {"verdict": "clean"}, "clean")
    assert c.get("vt", "ip", "1.2.3.4") == {"verdict": "clean"}


def test_unknown_expires_sooner_than_clean(tmp_path, monkeypatch):
    c = ResultCache(tmp_path / "c.db")
    c.set("vt", "hash", "a" * 64, {"verdict": "unknown"}, "unknown")
    c.set("vt", "ip", "1.2.3.4", {"verdict": "clean"}, "clean")
    later = time.time() + 16 * 60                      # 16 minutes from now
    monkeypatch.setattr(cache_module.time, "time", lambda: later)
    assert c.get("vt", "hash", "a" * 64) is None       # 15-minute TTL has passed
    assert c.get("vt", "ip", "1.2.3.4") is not None    # 1-hour TTL has not
