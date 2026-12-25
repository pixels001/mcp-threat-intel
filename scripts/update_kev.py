import json
import os
import sys
import time
from pathlib import Path

import httpx

URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
ROOT = Path(__file__).resolve().parent.parent
PATH = Path(os.getenv("KEV_PATH", ROOT / "data" / "kev.json"))
MAX_AGE = 24 * 3600


def main() -> int:
    if "--if-stale" in sys.argv and PATH.exists() and time.time() - PATH.stat().st_mtime < MAX_AGE:
        print(f"[kev] {PATH} is fresh, skipping", file=sys.stderr)
        return 0
    try:
        r = httpx.get(URL, timeout=60, follow_redirects=True,
                      headers={"User-Agent": "threat-intel-mcp/1.0"})
        r.raise_for_status()
        data = r.json()
        if "vulnerabilities" not in data:
            raise ValueError("unexpected feed format")
    except Exception as e:
        print(f"[kev] download failed: {e}", file=sys.stderr)
        return 1
    PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(data), encoding="utf-8")
    tmp.replace(PATH)        # atomic: the server never reads a half-written file
    print(f"[kev] saved {len(data['vulnerabilities'])} entries "
          f"(catalog {data.get('catalogVersion')})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
