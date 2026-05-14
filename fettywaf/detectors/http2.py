"""HTTP/2 behavior detector."""

from __future__ import annotations

from fettywaf.detectors.base import Detector
from fettywaf.models.enums import DetectionCategory, EvidenceSource, Severity
from fettywaf.models.http import ResponseSnapshot
from fettywaf.models.signature import SignatureMatch


class HTTP2Detector(Detector):
    """Detect protocol-level clues that strengthen edge/CDN attribution."""

    name = "http2"

    async def detect(self, snapshots: list[ResponseSnapshot]) -> list[SignatureMatch]:
        """Return HTTP/2 edge behavior matches."""

        matches: list[SignatureMatch] = []
        for snapshot in snapshots:
            version = snapshot.http_version.upper()
            headers = {key.lower(): value.lower() for key, value in snapshot.headers.items()}
            if "2" in version and "cf-ray" in headers:
                matches.append(
                    SignatureMatch(
                        provider="Cloudflare",
                        name="HTTP/2 Cloudflare Edge Behavior",
                        source=EvidenceSource.HTTP2,
                        category=DetectionCategory.HTTP2,
                        matched=snapshot.http_version,
                        weight=16,
                        rationale="HTTP/2 response with Cloudflare edge telemetry.",
                        severity=Severity.INFO,
                        tags=["http2", "edge"],
                    )
                )
            if "2" in version and "x-served-by" in headers:
                matches.append(
                    SignatureMatch(
                        provider="Fastly",
                        name="HTTP/2 Fastly Edge Behavior",
                        source=EvidenceSource.HTTP2,
                        category=DetectionCategory.HTTP2,
                        matched=snapshot.http_version,
                        weight=12,
                        rationale="HTTP/2 response with Fastly edge telemetry.",
                        severity=Severity.INFO,
                        tags=["http2", "edge"],
                    )
                )
        return matches

