import httpx
from models import EPSSResult

EPSS_URL = "https://api.first.org/data/v1/epss"


class EPSSAdapter:
    name = "first-epss"

    async def get_score(self, cve_id: str) -> EPSSResult:
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                r = await client.get(EPSS_URL, params={"cve": cve_id})
            r.raise_for_status()
            rows = r.json().get("data", [])
        except (httpx.HTTPError, ValueError) as e:
            return EPSSResult(cve_id, self.name, error=f"source unavailable: {e}")
        if not rows:
            return EPSSResult(cve_id, self.name)   # no score yet (e.g. a very new CVE)
        row = rows[0]
        return EPSSResult(cve_id, self.name, epss=float(row["epss"]),
                          percentile=float(row["percentile"]), score_date=row.get("date"))
