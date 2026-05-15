from typing import Any

from pydantic import BaseModel, Field


class NormalizedIOC(BaseModel):
    source: str
    ioc_type: str
    ioc_value: str
    first_seen: str | None = None
    last_seen: str | None = None
    confidence: int = Field(default=50, ge=0, le=100)
    risk_score: int = Field(default=0, ge=0, le=100)
    tags: list[str] = []
    cve: str | None = None
    kev_match: bool = False
    malware_family: str | None = None
    threat_type: str | None = None
    raw: dict[str, Any] = {}