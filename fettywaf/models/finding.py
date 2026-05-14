"""Finding and report models."""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, Field

from fettywaf.models.enums import DetectionCategory, Severity
from fettywaf.models.http import RequestProfile, ResponseSnapshot
from fettywaf.models.signature import SignatureMatch


class ProviderFingerprint(BaseModel):
    """Aggregated provider-level fingerprint."""

    provider: str
    confidence: int = Field(ge=0, le=100)
    categories: list[DetectionCategory] = Field(default_factory=list)
    matched_indicators: list[SignatureMatch] = Field(default_factory=list)
    rationale: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    """A correlated detection finding."""

    title: str
    provider: str | None = None
    category: DetectionCategory
    severity: Severity = Severity.INFO
    confidence: int = Field(ge=0, le=100)
    indicators: list[str] = Field(default_factory=list)
    rationale: str


class ScanReport(BaseModel):
    """Final intelligence report returned by the engine."""

    target: str
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    profile: RequestProfile
    snapshots: list[ResponseSnapshot] = Field(default_factory=list)
    providers: list[ProviderFingerprint] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    anomalies: list[str] = Field(default_factory=list)
    tls: dict[str, str] = Field(default_factory=dict)

    @property
    def top_provider(self) -> ProviderFingerprint | None:
        """Return the highest-confidence provider fingerprint."""

        if not self.providers:
            return None
        return max(self.providers, key=lambda item: item.confidence)

