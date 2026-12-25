import json
import re
from collections import deque
from pathlib import Path
from typing import Annotated

from pydantic import Field

from mcp.server.mcpserver import Message, UserMessage
from mcp.types import EmbeddedResource, TextResourceContents

TECHNIQUE_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")
IOC_TOOLS = {"lookup_ip", "lookup_domain", "lookup_hash", "lookup_iocs", "lookup_cve"}
RECENT_LIMIT = 20

def register(mcp, cache, attack, base_dir: Path, audit_path: Path):
    """Attach the resources and prompts to an existing MCPServer instance."""
    audit_path = base_dir / "logs" / "audit.jsonl"
    methodology_path = base_dir / "reference" / "methodology.md"

    def methodology_text() -> str:
        try:
            return methodology_path.read_text(encoding="utf-8")
        except OSError:
            return "Methodology document not found."

    def with_guide(request: str) -> list[Message]:
        guide = TextResourceContents(
            uri="docs://methodology", mime_type="text/markdown", text=methodology_text()
        )
        return [UserMessage(EmbeddedResource(resource=guide)), UserMessage(request)]

    # ---------------- Resources ----------------

    @mcp.resource("threat-intel://recent-lookups", mime_type="application/json")
    def recent_lookups() -> dict:
        """The most recent indicator lookups made through this server, newest first,
        with each source's outcome. Built from the audit log."""
        try:
            with audit_path.open(encoding="utf-8") as f:
                lines = deque(f, maxlen=200)
        except OSError:
            return {"count": 0, "lookups": [], "note": "no audit log yet"}

        entries = []
        for line in reversed(lines):
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("tool") not in IOC_TOOLS or rec.get("status") != "ok":
                continue
            entries.append({
                "timestamp": rec.get("timestamp"),
                "tool": rec.get("tool"),
                "indicator": rec.get("indicator"),
                "outcomes": [
                    {"source": s.get("source"), "indicator": s.get("indicator"),
                     "outcome": s.get("outcome"), "from_cache": s.get("from_cache")}
                    for s in rec.get("sources", [])
                ],
            })
            if len(entries) >= RECENT_LIMIT:
                break
        return {"count": len(entries), "lookups": entries}

    @mcp.resource("threat-intel://stats", mime_type="application/json")
    def server_stats() -> dict:
        """Cache statistics for this server session (hits, misses, hit rate), the number
        of cached entries per source, and how many ATT&CK techniques are loaded."""
        stats = cache.stats()
        total = stats["session_hits"] + stats["session_misses"]
        stats["session_hit_rate"] = round(stats["session_hits"] / total, 2) if total else None
        stats["attack_techniques_loaded"] = len(attack.techniques)
        return stats

    @mcp.resource("docs://methodology", mime_type="text/markdown")
    def methodology() -> str:
        """How verdicts, thresholds, source combination, caching and ATT&CK suggestions
        work in this server, and its known limitations."""
        return methodology_text()

    @mcp.resource("attack://technique/{technique_id}", mime_type="application/json")
    def attack_technique(technique_id: str) -> dict:
        """A MITRE ATT&CK technique or sub-technique by ID (for example T1110 or
        T1059.001), from the local dataset."""
        tid = technique_id.strip().upper()
        if not TECHNIQUE_PATTERN.match(tid):
            return {"error": f"'{technique_id}' is not a valid ATT&CK ID"}
        technique = attack.get(tid)
        return technique if technique else {"error": f"{tid} not found in the local dataset"}

    # ---------------- Prompts ----------------

    @mcp.prompt(title="Triage an indicator")
    def triage_ioc(
        indicator: Annotated[str, Field(description="An IP address, domain name or file hash (MD5, SHA-1, SHA-256).")],
    ) -> list[Message]:
        """Investigate one indicator of compromise and produce a short triage assessment."""
        return with_guide(
            f"Triage this indicator using the threat-intel tools: {indicator}\n\n"
            "1. Decide whether it is an IP address, a domain or a file hash, and call the matching "
            "tool (lookup_ip, lookup_domain or lookup_hash). Do not answer from your own knowledge.\n"
            "2. Report each source's verdict separately. If the sources disagree, say so and explain "
            "the likely reason using the methodology document above.\n"
            "3. Give a final assessment: malicious, suspicious, likely benign or inconclusive, with a "
            "one-sentence justification that cites the figures returned (engine counts, abuse "
            "confidence score, report counts).\n"
            "4. List up to three concrete next steps for an analyst.\n"
            "5. State any limitation: a source that errored, a not-found result, or rate limiting."
        )

    @mcp.prompt(title="Investigate an incident")
    def investigate_incident(
        indicators: Annotated[str, Field(description="Indicators from an alert or log (IPs, domains, hashes) separated by spaces, commas or new lines. Up to 10.")],
        context: Annotated[str, Field(description="Optional: what was observed, e.g. 'repeated failed SSH logins'.")] = "",
    ) -> list[Message]:
        """Investigate several indicators together and write an incident summary."""
        observed = f"\nObserved behavior: {context}\n" if context.strip() else "\n"
        return with_guide(
            "Investigate this set of indicators with the threat-intel tools:\n"
            f"{indicators}\n{observed}\n"
            "1. Call lookup_iocs once with all indicators (maximum 10 per call; split into several "
            "calls if there are more). Do not answer from your own knowledge.\n"
            "2. Review the correlation field and mention shared countries or networks.\n"
            "3. If any CVE IDs appear, call lookup_cve for each.\n"
            "4. Call map_finding_to_attack with the observed behavior and with relevant CVE "
            "descriptions. Present the techniques as suggestions, noting how each was matched.\n"
            "5. Write the result with these sections: Summary (2-3 sentences); Findings (a table: "
            "indicator, type, overall verdict, notes); Correlation; Possible ATT&CK techniques; "
            "Recommended actions; Limitations."
        )

    @mcp.prompt(title="Vulnerability brief")
    def vulnerability_brief(
        product: Annotated[str, Field(description="A product or software name, optionally with a version, e.g. 'apache http server 2.4.49'.")],
    ) -> list[Message]:
        """Summarize and prioritize known vulnerabilities for a product."""
        return with_guide(
            f"Prepare a vulnerability brief for: {product}\n\n"
            "1. Call search_cves with this product (max_results 10). Do not answer from your own knowledge.\n"
            "2. State total_matches versus how many were returned, and note that the search returns "
            "the first matches, not necessarily the most severe.\n"
            "3. Rank the returned CVEs by CVSS score and give a table: CVE ID, severity, score, "
            "one-line description, affected version ranges where available.\n"
            "4. For the two most severe, call map_finding_to_attack with their descriptions and list "
            "the suggested ATT&CK techniques as hints.\n"
            "5. Recommend patching priorities, and say that keyword search does not verify that a "
            "specific version is actually affected, so applicability must be confirmed."
        )
