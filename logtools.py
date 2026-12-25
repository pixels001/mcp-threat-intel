import ipaddress
import re
from collections import Counter
from pathlib import Path

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FAILED = re.compile(r"Failed password.*?from (\d{1,3}(?:\.\d{1,3}){3})")
MAX_BYTES = 5_000_000


def resolve_log(log_dir: Path, name: str) -> Path:
    if not name or name != Path(name).name:               # a file name only, no folders
        raise ValueError("give a file name only, not a path")
    base = log_dir.resolve()
    path = (log_dir / name).resolve()                     # follows symlinks
    if not path.is_relative_to(base) or not path.is_file():
        raise ValueError("file not found in the allowed log folder")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"file is larger than {MAX_BYTES // 1_000_000} MB")
    return path


def _public(token: str):
    try:
        ip = ipaddress.ip_address(token)
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def extract_ips(path: Path):
    seen, failed = Counter(), Counter()
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            for token in IPV4.findall(line):
                ip = _public(token)
                if ip:
                    seen[ip] += 1
            match = FAILED.search(line)
            if match:
                ip = _public(match.group(1))
                if ip:
                    failed[ip] += 1
    return seen, failed
