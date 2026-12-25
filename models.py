from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any

@dataclass
class IOCResult:
    indicator: str
    ioc_type:str
    source: str
    verdict: str
    score: int | None = None
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    queried_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class CVEResult:
    cve_id: str
    source: str
    severity: str                       # "critical" | "high" | "medium" | "low" | "none" | "unknown" | "error"
    cvss_score: float | None = None
    cvss_version: str | None = None
    description: str | None = None
    published: str | None = None
    last_modified: str | None = None
    affected_products: list[str] = field(default_factory=list)
    affected_products_total: int = 0
    error: str | None = None
    queried_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict:
        return asdict(self)

@dataclass
class EPSSResult:
    cve_id: str
    source: str
    epss: float | None = None          # probability of exploitation in the next 30 days (0-1)
    percentile: float | None = None
    score_date: str | None = None
    error: str | None = None
    queried_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict:
        return asdict(self)
