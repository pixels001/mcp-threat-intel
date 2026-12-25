import json
import sys
from pathlib import Path


class KEVCatalog:
    def __init__(self, path):
        self.available = False
        self.entries: dict[str, dict] = {}
        self.catalog_version = None
        self.date_released = None
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            self.entries = {v["cveID"]: v for v in data["vulnerabilities"]}
            self.catalog_version = data.get("catalogVersion")
            self.date_released = data.get("dateReleased")
            self.available = True
        except (OSError, ValueError, KeyError) as e:
            print(f"[kev] could not load {path}: {e}", file=sys.stderr)

    def get(self, cve_id: str):
        entry = self.entries.get(cve_id.upper())
        if not entry:
            return None
        return {
            "date_added": entry.get("dateAdded"),
            "due_date": entry.get("dueDate"),
            "ransomware_use": entry.get("knownRansomwareCampaignUse"),
            "required_action": entry.get("requiredAction"),
        }
