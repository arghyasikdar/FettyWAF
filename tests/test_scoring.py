"""Confidence scoring tests."""

from __future__ import annotations

from fettywaf.fingerprint import ConfidenceScorer
from fettywaf.models.enums import DetectionCategory, EvidenceSource, Severity
from fettywaf.models.signature import SignatureMatch


def test_provider_confidence_uses_correlated_evidence() -> None:
    """Multiple categories should produce high provider confidence."""

    matches = [
        SignatureMatch(
            provider="Cloudflare",
            name="cf-ray",
            source=EvidenceSource.HEADER,
            category=DetectionCategory.CDN,
            matched="cf-ray",
            weight=35,
            rationale="edge marker",
        ),
        SignatureMatch(
            provider="Cloudflare",
            name="__cf_bm",
            source=EvidenceSource.COOKIE,
            category=DetectionCategory.ANTI_BOT,
            matched="__cf_bm",
            weight=35,
            rationale="bot marker",
            severity=Severity.MEDIUM,
        ),
        SignatureMatch(
            provider="Cloudflare",
            name="challenge",
            source=EvidenceSource.BODY,
            category=DetectionCategory.CHALLENGE,
            matched="/cdn-cgi/challenge-platform",
            weight=40,
            rationale="challenge marker",
            severity=Severity.HIGH,
        ),
    ]

    fingerprints = ConfidenceScorer().score(matches)

    assert fingerprints[0].provider == "Cloudflare"
    assert fingerprints[0].confidence == 100
    assert len(fingerprints[0].categories) == 3

