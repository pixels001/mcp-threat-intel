import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

LOG = Path(sys.argv[1]) if len(sys.argv) > 1 else (
    Path(__file__).resolve().parent.parent / "logs" / "audit.jsonl"
)
calls = [json.loads(line) for line in LOG.read_text(encoding="utf-8").splitlines() if line.strip()]


def med(values):
    return f"{statistics.median(values):.0f} ms" if values else "-"


print(f"Total tool calls: {len(calls)}")
print("Status:", dict(Counter(c.get("status") for c in calls)))

print("\nPer tool (calls, median total duration):")
by_tool = defaultdict(list)
for c in calls:
    by_tool[c["tool"]].append(c.get("duration_ms", 0))
for tool, times in sorted(by_tool.items()):
    print(f"  {tool:<26}{len(times):>4}  {med(times)}")

by_source = defaultdict(lambda: {"n": 0, "hits": 0, "errors": 0, "cold": [], "warm": []})
latest = {}
for c in calls:
    for s in c.get("sources", []):
        if s["source"].startswith("mitre"):
            continue
        b = by_source[s["source"]]
        b["n"] += 1
        b["hits"] += bool(s.get("from_cache"))
        b["errors"] += bool(s.get("error"))
        (b["warm"] if s.get("from_cache") else b["cold"]).append(s.get("duration_ms", 0))
        if s.get("outcome") and not s.get("error"):
            latest[(s["source"], s.get("indicator"))] = s["outcome"]

print("\nPer source:")
print(f"  {'source':<12}{'lookups':>8}{'hit rate':>10}{'errors':>8}{'cold median':>13}{'warm median':>13}")
for name, b in sorted(by_source.items()):
    rate = f"{100 * b['hits'] / b['n']:.0f}%" if b["n"] else "-"
    print(f"  {name:<12}{b['n']:>8}{rate:>10}{b['errors']:>8}{med(b['cold']):>13}{med(b['warm']):>13}")

pairs = [(ind, latest[("virustotal", ind)], out)
         for (src, ind), out in latest.items()
         if src == "abuseipdb" and ("virustotal", ind) in latest]
if pairs:
    agree = sum(1 for _, a, b in pairs if a == b)
    print(f"\nVirusTotal vs AbuseIPDB on {len(pairs)} IPs: agreed on {agree}")
    for ind, a, b in pairs:
        if a != b:
            print(f"  disagree: {ind}  virustotal={a}  abuseipdb={b}")
