#!/bin/sh
python scripts/update_kev.py --if-stale >&2 || echo "[entrypoint] KEV refresh skipped" >&2
exec python server.py
