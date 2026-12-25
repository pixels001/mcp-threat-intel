import os
import httpx
from models import IOCResult
from adapters.base import BaseAdapter

ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"

class AbuseIPDBAdapter(BaseAdapter):
    name = "abuseipdb"
    supported_types = {"ip"}

    def __init__(self):
        self.api_key = os.getenv("ABUSEIPDB_API_KEY")

    async def lookup_ip(self, ip: str) -> IOCResult:
        if not self.api_key:
            return self._error(ip, "API key not configured")

        try:
            async with httpx.AsyncClient(timeout=15) as client:
                r = await client.get(
                    f"{ABUSEIPDB_BASE}/check",
                    headers={"Key": self.api_key, "Accept": "application/json"},
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                )
            if r.status_code == 429:
                return self._error(ip, "rate limit reached (1000/day on free tier)")
            r.raise_for_status()
        except httpx.HTTPError as e:
            return self._error(ip, f"source unavailable: {e}")

        data = r.json()["data"]
        score = data.get("abuseConfidenceScore", 0)

        if score >= 75:
            verdict = "malicious"
        elif score >= 25:
            verdict = "suspicious"
        elif score == 0:
            verdict = "clean"
        else:
            verdict = "unknown"

        return IOCResult(
            ip, "ip", self.name, verdict, score=score,
            details={
                "total_reports": data.get("totalReports"),
                "country_code": data.get("countryCode"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "usage_type": data.get("usageType"),
                "is_whitelisted": data.get("isWhitelisted"),
            },
        )

    def _error(self, ip, msg):
        return IOCResult(ip, "ip", self.name, "error", error=msg)
