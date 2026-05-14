"""Pydantic models describing fingerprint signatures."""

from __future__ import annotations

from pydantic import BaseModel, Field

from fettywaf.models.enums import DetectionCategory, EvidenceSource, Severity


class Signature(BaseModel):
    """A single fingerprint indicator that may identify a protection provider."""

    provider: str
    name: str
    source: EvidenceSource
    category: DetectionCategory
    pattern: str
    weight: int = Field(ge=1, le=100)
    rationale: str
    severity: Severity = Severity.INFO
    tags: list[str] = Field(default_factory=list)
    case_sensitive: bool = False


class SignatureMatch(BaseModel):
    """Concrete evidence produced when a signature matches target telemetry."""

    provider: str
    name: str
    source: EvidenceSource
    category: DetectionCategory
    matched: str
    weight: int
    rationale: str
    severity: Severity = Severity.INFO
    tags: list[str] = Field(default_factory=list)

