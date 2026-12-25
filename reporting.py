import json
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader
import markdown as md
from xhtml2pdf import pisa

TEMPLATES_DIR = Path(__file__).parent / "reports" / "templates"
_env = Environment(loader=FileSystemLoader(TEMPLATES_DIR), trim_blocks=True, lstrip_blocks=True)


def render_markdown(template_name: str, data: dict) -> str:
    return _env.get_template(template_name).render(**data)


def markdown_to_pdf(markdown_text: str, out_path: Path) -> None:
    html_body = md.markdown(markdown_text, extensions=["tables"])
    html_doc = (
        "<html><head><meta charset='utf-8'><style>"
        "@page { size: A4; margin: 2cm; "
        "@bottom-right { content: 'Page ' counter(page) ' of ' counter(pages); font-size: 9px; } }"
        "body{font-family:Helvetica,Arial,sans-serif;font-size:11px;line-height:1.4;}"
        "h1{font-size:18px;} h2{font-size:14px;margin-top:18px;border-bottom:1px solid #ccc;}"
        "table{border-collapse:collapse;width:100%;margin-bottom:14px;"
        "page-break-inside:avoid;}"
        "tr{page-break-inside:avoid;}"
        "th,td{border:1px solid #999;padding:4px 6px;text-align:left;vertical-align:top;}"
        "th{background:#f0f0f0;}"
        "</style></head><body>" + html_body + "</body></html>"
    )
    with open(out_path, "wb") as f:
        result = pisa.CreatePDF(html_doc, dest=f)
    if result.err:
        raise RuntimeError(f"PDF generation failed with {result.err} error(s)")

VERDICT_RANK = {"malicious": 0, "suspicious": 1, "unknown": 2, "clean": 3, "error": 4}
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4, "error": 4}

BADGE_COLOR = {
    "malicious": "#e53935", "suspicious": "#fb8c00", "clean": "#43a047",
    "unknown": "#9e9e9e", "error": "#616161",
    "critical": "#b71c1c", "high": "#e53935", "medium": "#fb8c00", "low": "#43a047",
    "P1": "#b71c1c", "P2": "#e53935", "P3": "#fb8c00", "P4": "#43a047", "unrated": "#9e9e9e",
}


def badge(value) -> str:
    """A small colored HTML pill for a verdict/severity/priority value. Degrades to
    plain text if the viewer doesn't render HTML (e.g. a plain-text Markdown reader)."""
    if not value:
        return "n/a"
    color = BADGE_COLOR.get(value, "#9e9e9e")
    return (f'<span style="background:{color};color:#fff;padding:1px 7px;'
            f'border-radius:8px;font-size:10px;font-weight:bold;">{value.upper()}</span>')


def sort_ioc_entries(entries: list[dict]) -> list[dict]:
    return sorted(entries, key=lambda e: VERDICT_RANK.get(e.get("overall"), 9))


def sort_cve_entries(entries: list[dict]) -> list[dict]:
    return sorted(entries, key=lambda c: (
        SEVERITY_RANK.get(c.get("severity"), 9),
        -(c.get("cvss_score") or 0),
    ))


def aggregate_attack_links(links: list[dict]) -> list[dict]:
    """Collapse repeated technique rows into one row per technique, listing every
    CVE/indicator that mapped to it, instead of one row per (cve, technique) pair."""
    by_tech: dict[str, dict] = {}
    for link in links:
        tid = link["technique_id"]
        if tid not in by_tech:
            by_tech[tid] = {"technique_id": tid, "technique_name": link["technique_name"],
                           "basis": link.get("basis", ""), "related_to": []}
        related = link.get("cve_id") or link.get("indicator")
        if related and related not in by_tech[tid]["related_to"]:
            by_tech[tid]["related_to"].append(related)
    return sorted(by_tech.values(), key=lambda t: t["technique_id"])


def risk_level(ioc_entries: list[dict], cve_entries: list[dict]) -> tuple[str, str]:
    """(level, reason). HIGH/MEDIUM/LOW is a documented design rule, not a vendor
    standard — same spirit as the verdict thresholds in reference/methodology.md."""
    if any(e.get("overall") == "malicious" for e in ioc_entries):
        return "HIGH", "at least one indicator has a malicious verdict"
    if any(c.get("in_kev") for c in cve_entries):
        return "HIGH", "at least one CVE is in CISA's Known Exploited Vulnerabilities catalog"
    if any(e.get("overall") == "suspicious" for e in ioc_entries):
        return "MEDIUM", "at least one indicator has a suspicious verdict"
    if any(c.get("severity") in ("critical", "high") for c in cve_entries):
        return "MEDIUM", "at least one CVE is critical or high severity"
    return "LOW", "no malicious indicators and no critical/high/KEV-listed CVEs"


def build_activity_report(audit_path: Path, window_hours: int, max_lines: int = 5000) -> dict:
    cutoff = datetime.now(timezone.utc) - timedelta(hours=window_hours)
    try:
        lines = deque(audit_path.open(encoding="utf-8"), maxlen=max_lines)
    except OSError:
        lines = []

    calls, cache_total, cache_hits = [], 0, 0
    for line in lines:
        try:
            rec = json.loads(line)
            ts = datetime.fromisoformat(rec["timestamp"])
        except (ValueError, KeyError):
            continue
        if ts < cutoff:
            continue
        calls.append(rec)
        for s in rec.get("sources", []):
            if s["source"].startswith("mitre"):
                continue
            cache_total += 1
            cache_hits += bool(s.get("from_cache"))

    by_tool = Counter(c["tool"] for c in calls)
    rejected = Counter(c["tool"] for c in calls if c.get("status") == "rejected")
    errored = Counter(c["tool"] for c in calls if c.get("status") == "exception")
    tools = [{"name": t, "calls": n, "rejected": rejected.get(t, 0), "errors": errored.get(t, 0)}
             for t, n in sorted(by_tool.items())]

    recent_indicators, notable = [], []
    for rec in sorted(calls, key=lambda c: c["timestamp"], reverse=True)[:20]:
        ind = rec.get("indicator")
        if ind:
            recent_indicators.append({"indicator": str(ind)[:80], "tool": rec["tool"],
                                      "timestamp": rec["timestamp"]})
        for s in rec.get("sources", []):
            if s.get("outcome") in ("malicious", "suspicious", "critical", "high"):
                notable.append({"indicator": s.get("indicator"),
                               "detail": f"{s['source']}: {s['outcome']}"})

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "window_hours": window_hours,
        "total_calls": len(calls),
        "tools": tools,
        "cache_total": cache_total,
        "cache_hits": cache_hits,
        "cache_rate": round(100 * cache_hits / cache_total) if cache_total else 0,
        "recent_indicators": recent_indicators,
        "notable": notable[:15],
    }
