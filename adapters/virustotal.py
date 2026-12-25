import os
import httpx
from models import IOCResult
from adapters.base import BaseAdapter

VT_BASE = "https://www.virustotal.com/api/v3"

class VirusTotalAdapter(BaseAdapter):
    name = "virustotal"
    supported_types = {"ip", "domain", "hash"}

    def __init__(self):
        self.api_key = os.getenv("VIRUSTOTAL_API_KEY")

    async def _fetch(self, path: str, indicator: str, ioc_type: str) -> IOCResult:
        if not self.api_key:
            return self._error(indicator, ioc_type, "API key not configured")
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                r = await client.get(f"{VT_BASE}/{path}",
                                     headers={"x-apikey": self.api_key})
            if r.status_code == 404:
                return IOCResult(indicator, ioc_type, self.name, "unknown",
                                 details={"note": "not found in VirusTotal"})
            if r.status_code == 429:
                return self._error(indicator, ioc_type, "rate limit reached (4/min on free tier)")
            r.raise_for_status()
        except httpx.HTTPError as e:
            return self._error(indicator, ioc_type, f"source unavailable: {e}")

        attrs = r.json()["data"]["attributes"]
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        if malicious >= 3:
            verdict = "malicious"
        elif malicious > 0 or suspicious > 0:
            verdict = "suspicious"
        elif stats.get("harmless", 0) > 0:
            verdict = "clean"
        else:
            verdict = "unknown"

        details = {
            "analysis_stats": stats,
            "reputation": attrs.get("reputation"),
        }
        if ioc_type == "ip":
            details["country"] = attrs.get("country")
            details["as_owner"] = attrs.get("as_owner")
        elif ioc_type == "domain":
            details["categories"] = attrs.get("categories")
        elif ioc_type == "hash":
            details["meaningful_name"] = attrs.get("meaningful_name")
            details["type_description"] = attrs.get("type_description")

        return IOCResult(indicator, ioc_type, self.name, verdict, score=malicious, details=details)

    def _error(self, indicator, ioc_type, msg):
        return IOCResult(indicator, ioc_type, self.name, "error", error=msg)

    async def lookup_ip(self, ip: str) -> IOCResult:
        return await self._fetch(f"ip_addresses/{ip}", ip, "ip")

    async def lookup_domain(self, domain: str) -> IOCResult:
        return await self._fetch(f"domains/{domain}", domain, "domain")

    async def lookup_hash(self, file_hash: str) -> IOCResult:
        return await self._fetch(f"files/{file_hash}", file_hash, "hash")
