import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw" / "enterprise-attack.json"
OUT = ROOT / "data" / "attack_techniques.json"


def attack_ref(obj):
    """Return (ATT&CK ID, url) from the 'mitre-attack' external reference."""
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack":
            return ref.get("external_id"), ref.get("url")
    return None, None


def inactive(obj):
    return obj.get("revoked") or obj.get("x_mitre_deprecated")


def clean(text, limit=500):
    text = text.split("\n")[0]                          # first paragraph only
    text = re.sub(r"\(Citation: [^)]*\)", "", text)     # drop citation markers
    text = re.sub(r"<code>|</code>", "", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def main():
    objects = json.loads(RAW.read_text(encoding="utf-8"))["objects"]

    tactics = {}
    for o in objects:
        if o.get("type") == "x-mitre-tactic" and not inactive(o):
            tid, _ = attack_ref(o)
            tactics[o["x_mitre_shortname"]] = {"id": tid, "name": o["name"]}

    techniques = []
    for o in objects:
        if o.get("type") != "attack-pattern" or inactive(o):
            continue
        tid, url = attack_ref(o)
        if not tid:
            continue
        phases = [p["phase_name"] for p in o.get("kill_chain_phases", [])
                  if p.get("kill_chain_name") == "mitre-attack"]
        techniques.append({
            "id": tid,
            "name": o["name"],
            "is_subtechnique": bool(o.get("x_mitre_is_subtechnique")),
            "tactics": [tactics.get(p, {"id": None, "name": p}) for p in phases],
            "platforms": o.get("x_mitre_platforms", []),
            "description": clean(o.get("description", "")),
            "url": url,
        })

    techniques.sort(key=lambda t: t["id"])
    OUT.write_text(json.dumps({"tactics": list(tactics.values()),
                               "techniques": techniques}, ensure_ascii=False),
                   encoding="utf-8")

    subs = sum(t["is_subtechnique"] for t in techniques)
    print(f"tactics: {len(tactics)}")
    print(f"techniques: {len(techniques) - subs}, sub-techniques: {subs}")
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} KB)")


if __name__ == "__main__":
    main()
