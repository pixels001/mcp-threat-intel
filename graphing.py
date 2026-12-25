"""Builds an investigation graph as a single HTML file, using Cytoscape.js.

The graph has three kinds of nodes:
  - IOC nodes (IPs, domains, hashes) — colored by their overall verdict
  - CVE nodes — colored by severity
  - ATT&CK technique nodes — shown as diamonds

Edges connect IOCs that share a network/country, and connect CVEs to the
ATT&CK techniques their description maps to.
"""
import json
import time
from datetime import datetime, timezone
from pathlib import Path

VERDICT_COLOR = {
    "malicious": "#e53935", "suspicious": "#fb8c00",
    "clean": "#43a047", "unknown": "#9e9e9e", "error": "#616161",
}
SEVERITY_COLOR = {
    "critical": "#b71c1c", "high": "#e53935", "medium": "#fb8c00",
    "low": "#43a047", "unknown": "#9e9e9e", "error": "#616161",
}
ATTACK_COLOR = "#5e35b1"

HTML_TEMPLATE = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Investigation Graph</title>
<script src="https://unpkg.com/cytoscape@3.28.1/dist/cytoscape.min.js"></script>
<style>
  body {{ margin: 0; background: #1e1e1e; font-family: Arial, sans-serif; }}
  #graph {{ width: 100vw; height: 100vh; }}
  #legend {{ position: absolute; top: 10px; left: 10px; color: #eee; font-size: 12px;
             background: rgba(0,0,0,0.5); padding: 8px 12px; border-radius: 6px; }}
  #legend span {{ display: inline-block; width: 10px; height: 10px; border-radius: 50%;
                   margin-right: 4px; }}
</style>
</head>
<body>
<div id="legend">
  <span style="background:#e53935"></span> malicious / critical
  <span style="background:#fb8c00"></span> suspicious / high
  <span style="background:#43a047"></span> clean / low
  <span style="background:#9e9e9e"></span> unknown &nbsp;|&nbsp;
  ⬦ ATT&amp;CK technique &nbsp; ▭ CVE &nbsp; ● indicator
</div>
<div id="graph"></div>
<script>
  const elements = {elements_json};
  cytoscape({{
    container: document.getElementById('graph'),
    elements: elements,
    style: [
      {{ selector: 'node', style: {{
        'label': 'data(label)', 'color': '#eee', 'font-size': 10,
        'background-color': 'data(color)', 'text-valign': 'bottom', 'text-margin-y': 4
      }} }},
      {{ selector: 'node[shape="diamond"]', style: {{ 'shape': 'diamond' }} }},
      {{ selector: 'node[shape="rectangle"]', style: {{ 'shape': 'round-rectangle', 'width': 40 }} }},
      {{ selector: 'edge', style: {{
        'width': 2, 'line-color': '#888', 'curve-style': 'bezier',
        'label': 'data(reason)', 'font-size': 8, 'color': '#aaa'
      }} }},
      {{ selector: 'edge[dashed]', style: {{ 'line-style': 'dashed', 'line-color': '#5e35b1' }} }}
    ],
    layout: {{ name: 'cose', animate: false }}
  }});
</script>
</body>
</html>
"""


def correlate_pairs(entries):
    """Pairs of IP entries that share a country or a network, for drawing edges.
    Returns a list of (indicator_a, indicator_b, reason) tuples."""
    ips = [e for e in entries if e.get("ioc_type") == "ip"]
    pairs = []
    for i, a in enumerate(ips):
        a_country, a_network = _country_and_network(a)
        for b in ips[i + 1:]:
            b_country, b_network = _country_and_network(b)
            if a_network and a_network == b_network:
                pairs.append((a["indicator"], b["indicator"], f"same network: {a_network}"))
            elif a_country and a_country == b_country:
                pairs.append((a["indicator"], b["indicator"], f"same country: {a_country}"))
    return pairs


def _country_and_network(entry):
    """Pull the country and network/ISP out of whichever source returned them."""
    country = network = None
    for r in entry["results"]:
        details = r.get("details") or {}
        country = country or details.get("country") or details.get("country_code")
        network = network or details.get("as_owner") or details.get("isp")
    return country, network


def _ioc_node(entry):
    color = VERDICT_COLOR.get(entry.get("overall", "unknown"), "#9e9e9e")
    tooltip = ", ".join(f"{r.get('source')}: {r.get('verdict')}" for r in entry["results"])
    return {"data": {"id": entry["indicator"], "label": entry["indicator"], "color": color,
                     "shape": "ellipse", "tooltip": f"{entry['ioc_type']} — {tooltip}"}}


def _cve_node(cve):
    color = SEVERITY_COLOR.get(cve.get("severity", "unknown"), "#9e9e9e")
    return {"data": {"id": f"cve:{cve['cve_id']}", "label": cve["cve_id"], "color": color,
                     "shape": "rectangle", "tooltip": cve.get("severity", "")}}


def _technique_node(technique_id, technique_name):
    return {"data": {"id": f"attack:{technique_id}", "label": technique_id, "color": ATTACK_COLOR,
                     "shape": "diamond", "tooltip": technique_name}}


def build_investigation_graph(ioc_entries, cve_entries, attack_links, out_dir: Path) -> dict:
    """ioc_entries: list of lookup_iocs-shaped entries.
    cve_entries: list of {cve_id, severity, cvss_score}.
    attack_links: list of {cve_id, technique_id, technique_name, basis}.
    Writes one self-contained HTML file and returns {path, node_count, edge_count}."""
    elements = []
    node_ids = set()

    for entry in ioc_entries:
        elements.append(_ioc_node(entry))
        node_ids.add(entry["indicator"])

    for a, b, reason in correlate_pairs(ioc_entries):
        elements.append({"data": {"source": a, "target": b, "reason": reason}})

    for cve in cve_entries:
        elements.append(_cve_node(cve))
        node_ids.add(f"cve:{cve['cve_id']}")

    seen_techniques = set()
    for link in attack_links:
        tech_id = f"attack:{link['technique_id']}"
        if tech_id not in seen_techniques:
            seen_techniques.add(tech_id)
            elements.append(_technique_node(link["technique_id"], link.get("technique_name", "")))
            node_ids.add(tech_id)
        cve_node = f"cve:{link['cve_id']}"
        if cve_node in node_ids:
            elements.append({"data": {"source": cve_node, "target": tech_id,
                                      "reason": link.get("basis", ""), "dashed": True}})

    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = out_dir / f"investigation_{stamp}_{int(time.time() * 1000) % 1000}.html"
    html = HTML_TEMPLATE.format(elements_json=json.dumps(elements))
    path.write_text(html, encoding="utf-8")

    node_count = sum(1 for e in elements if "id" in e["data"])
    edge_count = len(elements) - node_count
    return {"path": str(path), "node_count": node_count, "edge_count": edge_count}
