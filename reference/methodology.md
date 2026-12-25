# Threat Intelligence MCP Server: Methodology

## Sources
- **VirusTotal** (IP, domain, file hash): aggregates verdicts from many security engines.
- **AbuseIPDB** (IP only): crowdsourced abuse reports; only reports from the last 90 days count.
- **NVD** (CVE): the US National Vulnerability Database, with CVSS scores.
- **MITRE ATT&CK** (local dataset): adversary behaviors; makes no network call.

## Verdict rules (design decisions, not vendor standards)
**VirusTotal**
- 3 or more engines flag it malicious: `malicious`
- 1-2 malicious, or any suspicious: `suspicious`
- no detections, at least one engine says harmless: `clean`
- no data, or not found (HTTP 404): `unknown`

**AbuseIPDB** (abuse confidence score, 0-100)
- 75 or higher: `malicious`
- 25 to 74: `suspicious`
- exactly 0: `clean`
- 1 to 24: `unknown` (some reports, too weak to call)

## Combining sources
- Each source is reported separately and never hidden.
- `overall` is the most severe verdict among sources that responded:
  malicious > suspicious > unknown > clean. Sources that errored are ignored.
- `sources_disagree` is true when one source says malicious or suspicious and another says clean.
- Disagreement is informative, not an error. Example: for a major public DNS resolver, one engine may
  flag the address while AbuseIPDB lists it as whitelisted with zero reports. A single-engine detection
  on well-known infrastructure is a common false positive.

## CVE severity
- CVSS v3.1 is preferred, then v3.0, then v2. Severity labels come from NVD.
- Score bands: low 0.1-3.9, medium 4.0-6.9, high 7.0-8.9, critical 9.0-10.0.
- `unknown` means NVD has not scored the CVE yet; it does not mean harmless.
- `search_cves` uses keyword search: it returns the first matches, not the worst ones, and it does not
  verify version applicability. `total_matches` shows how many were not returned.

## ATT&CK suggestions
- ATT&CK describes behaviors, not indicators, so an IP or hash alone does not imply a technique.
- Suggestions come from hand-written rules and keyword matching and are hints, not attribution.

## Caching
- Time to live: IP 1 hour, domain 6 hours, file hash 24 hours, CVE 24 hours.
- `unknown` results expire after 15 minutes. Errors are never cached.
- `from_cache: true` marks a stored result.

## Limitations
- Free-tier rate limits: VirusTotal 4 requests/minute, AbuseIPDB 1,000/day, NVD 5 requests/30 seconds without a key.
- Results are point-in-time; reputations change.
- All thresholds are design choices and can be tuned.

## Remediation priority (prioritize_cves)
- P1: listed in CISA KEV (exploitation confirmed).
- P2: EPSS >= 10% (probability of exploitation in the next 30 days) or CVSS >= 9.0.
- P3: CVSS >= 7.0 or EPSS >= 1%.
- P4: everything else with data. `unrated` means NVD and EPSS have no data yet.
- Thresholds are design choices. KEV data is a daily-refreshed local copy; check its version date.
