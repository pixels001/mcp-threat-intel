import httpx
import pytest

from adapters.virustotal import VT_BASE, VirusTotalAdapter

URL = f"{VT_BASE}/ip_addresses/1.2.3.4"


@pytest.fixture
def vt(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    return VirusTotalAdapter()


def body(malicious=0, suspicious=0, harmless=0):
    stats = {"malicious": malicious, "suspicious": suspicious,
             "harmless": harmless, "undetected": 0}
    return {"data": {"attributes": {"last_analysis_stats": stats, "reputation": 0}}}


@pytest.mark.parametrize("m,s,h,expected", [
    (0, 0, 50, "clean"),
    (1, 0, 50, "suspicious"),
    (0, 1, 50, "suspicious"),
    (3, 0, 50, "malicious"),
    (0, 0, 0, "unknown"),
])
async def test_verdict_thresholds(vt, respx_mock, m, s, h, expected):
    respx_mock.get(URL).mock(return_value=httpx.Response(200, json=body(m, s, h)))
    assert (await vt.lookup_ip("1.2.3.4")).verdict == expected


async def test_not_found_is_unknown_not_error(vt, respx_mock):
    respx_mock.get(URL).mock(return_value=httpx.Response(404))
    result = await vt.lookup_ip("1.2.3.4")
    assert result.verdict == "unknown" and result.error is None


async def test_rate_limit_becomes_error_result(vt, respx_mock):
    respx_mock.get(URL).mock(return_value=httpx.Response(429))
    result = await vt.lookup_ip("1.2.3.4")
    assert result.verdict == "error" and "rate limit" in result.error


async def test_timeout_does_not_raise(vt, respx_mock):
    respx_mock.get(URL).mock(side_effect=httpx.ConnectTimeout("slow"))
    assert (await vt.lookup_ip("1.2.3.4")).verdict == "error"


async def test_missing_key_makes_no_request(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    result = await VirusTotalAdapter().lookup_ip("1.2.3.4")
    assert result.verdict == "error" and "key" in result.error
