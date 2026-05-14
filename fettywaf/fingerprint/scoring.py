"""Confidence scoring and provider correlation."""

from __future__ import annotations

from collections import defaultdict

from fettywaf.models.enums import DetectionCategory, Severity
from fettywaf.models.finding import Finding, ProviderFingerprint
from fettywaf.models.signature import SignatureMatch


class ConfidenceScorer:
    """Score provider fingerprints from correlated evidence."""

    severity_rank = {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
    }

    def score(self, matches: list[SignatureMatch]) -> list[ProviderFingerprint]:
        """Build provider fingerprints sorted by confidence."""

        grouped: dict[str, list[SignatureMatch]] = defaultdict(list)
        for match in matches:
            if match.provider == "Generic":
                continue
            grouped[match.provider].append(match)

        fingerprints: list[ProviderFingerprint] = []
        for provider, provider_matches in grouped.items():
            categories = sorted({match.category for match in provider_matches}, key=str)
            raw_score = sum(match.weight for match in provider_matches)
            category_bonus = max(0, len(categories) - 1) * 8
            strong_signal_bonus = 10 if any(match.weight >= 40 for match in provider_matches) else 0
            confidence = min(100, raw_score + category_bonus + strong_signal_bonus)
            rationale = [match.rationale for match in provider_matches]
            fingerprints.append(
                ProviderFingerprint(
                    provider=provider,
                    confidence=confidence,
                    categories=categories,
                    matched_indicators=provider_matches,
                    rationale=rationale,
                )
            )
        return sorted(fingerprints, key=lambda item: item.confidence, reverse=True)

    def findings_from_matches(
        self,
        matches: list[SignatureMatch],
        fingerprints: list[ProviderFingerprint],
    ) -> list[Finding]:
        """Convert raw evidence into report findings."""

        findings: list[Finding] = []
        for fingerprint in fingerprints:
            findings.append(
                Finding(
                    title=f"{fingerprint.provider} protection fingerprinted",
                    provider=fingerprint.provider,
                    category=DetectionCategory.WAF,
                    severity=self._highest_severity(fingerprint.matched_indicators),
                    confidence=fingerprint.confidence,
                    indicators=[match.matched for match in fingerprint.matched_indicators],
                    rationale=(
                        f"Correlated {len(fingerprint.matched_indicators)} indicators across "
                        f"{len(fingerprint.categories)} evidence categories."
                    ),
                )
            )

        generic_challenges = [match for match in matches if match.provider == "Generic"]
        for match in generic_challenges:
            findings.append(
                Finding(
                    title=match.name,
                    category=match.category,
                    severity=match.severity,
                    confidence=min(100, match.weight + 30),
                    indicators=[match.matched],
                    rationale=match.rationale,
                )
            )
        return findings

    def _highest_severity(self, matches: list[SignatureMatch]) -> Severity:
        """Return the highest ranked severity among matches."""

        if not matches:
            return Severity.INFO
        return max(matches, key=lambda match: self.severity_rank[match.severity]).severity
