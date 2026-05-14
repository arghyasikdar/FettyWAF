"""Challenge and CAPTCHA classification heuristics."""

from __future__ import annotations

from fettywaf.models.enums import DetectionCategory, EvidenceSource, Severity
from fettywaf.models.http import ResponseSnapshot
from fettywaf.models.signature import SignatureMatch


CHALLENGE_PATTERNS: tuple[tuple[str, str, int, str], ...] = (
    ("Generic", "captcha", 18, "CAPTCHA marker present in response body."),
    ("Generic", "g-recaptcha", 22, "Google reCAPTCHA challenge markup detected."),
    ("Generic", "hcaptcha", 22, "hCaptcha challenge markup detected."),
    ("Generic", "turnstile", 26, "Cloudflare Turnstile challenge marker detected."),
    ("Generic", "enable javascript", 18, "Response requires JavaScript execution."),
    ("Generic", "browser verification", 20, "Browser verification wording detected."),
)


class ChallengeDetector:
    """Detect generic challenge mechanisms independent of provider attribution."""

    name = "challenge"

    async def detect(self, snapshots: list[ResponseSnapshot]) -> list[SignatureMatch]:
        """Return challenge evidence matches."""

        matches: list[SignatureMatch] = []
        seen: set[str] = set()
        for snapshot in snapshots:
            body = snapshot.body.lower()
            for provider, marker, weight, rationale in CHALLENGE_PATTERNS:
                if marker not in body or marker in seen:
                    continue
                seen.add(marker)
                matches.append(
                    SignatureMatch(
                        provider=provider,
                        name=f"Challenge marker: {marker}",
                        source=EvidenceSource.BODY,
                        category=DetectionCategory.CHALLENGE,
                        matched=marker,
                        weight=weight,
                        rationale=rationale,
                        severity=Severity.MEDIUM,
                        tags=["challenge"],
                    )
                )
        return matches

