import os
import httpx
from models import CVEResult

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NVDAdapter:
    name = "nvd"

    def __init__(self):
        self.api_key = os.getenv("NVD_API_KEY")

    async def _request(self, params: dict) -> tuple[dict | None, str | None]:
        """Returns (json, None) on success or (None, error_message) on failure."""
        headers = {"apiKey": self.api_key} if self.api_key else {}
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                r = await client.get(NVD_URL, params=params, headers=headers)
            if r.status_code in (403, 429):
                return None, "rate limited by NVD (5 req/30s without a key, 50 with one)"
            r.raise_for_status()
            return r.json(), None
        except httpx.HTTPError as e:
            return None, f"source unavailable: {e}"

    def _best_cvss(self, metrics: dict):
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key)
            if entries:
                m = next((e for e in entries if e.get("type") == "Primary"), entries[0])
                d = m.get("cvssData", {})
                severity = d.get("baseSeverity") or m.get("baseSeverity") or "unknown"
                return d.get("baseScore"), d.get("version"), severity.lower()
        return None, None, "unknown"

    def _parse(self, cve: dict) -> CVEResult:
        score, version, severity = self._best_cvss(cve.get("metrics", {}))
        description = next(
            (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
            None,
        )
        products = []
        for cfg in cve.get("configurations", []):
            for node in cfg.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if match.get("vulnerable"):
                        products.append(match["criteria"])

        return CVEResult(
            cve_id=cve["id"],
            source=self.name,
            severity=severity,
            cvss_score=score,
            cvss_version=version,
            description=description,
            published=cve.get("published"),
            last_modified=cve.get("lastModified"),
            affected_products=products[:10],
            affected_products_total=len(products),
        )

    def _error(self, cve_id: str, msg: str) -> CVEResult:
        return CVEResult(cve_id, self.name, "error", error=msg)

    async def get_cve(self, cve_id: str) -> CVEResult:
        data, err = await self._request({"cveId": cve_id})
        if err:
            return self._error(cve_id, err)
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return CVEResult(cve_id, self.name, "unknown", description="not found in NVD")
        return self._parse(vulns[0]["cve"])

    async def search_cves(self, query: str, limit: int = 5) -> tuple[list[CVEResult], int]:
        data, err = await self._request({"keywordSearch": query, "resultsPerPage": limit})
        if err:
            return [self._error(query, err)], 0
        results = [self._parse(v["cve"]) for v in data.get("vulnerabilities", [])]
        return results, data.get("totalResults", len(results))
