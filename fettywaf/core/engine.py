"""FettyWAF scan orchestration engine."""

from __future__ import annotations

from fettywaf.analyzers import BehavioralAnalyzer, TLSAnalyzer
from fettywaf.detectors import ChallengeDetector, HTTP2Detector, SignatureDetector
from fettywaf.fingerprint import ConfidenceScorer
from fettywaf.models.finding import ScanReport
from fettywaf.models.http import RequestProfile
from fettywaf.signatures import BUILTIN_SIGNATURES
from fettywaf.transport import AsyncHTTPCollector


class FettyWAFEngine:
    """Async-first WAF, CDN, and anti-bot fingerprinting engine."""

    def __init__(self, profile: RequestProfile) -> None:
        self.profile = profile
        self.collector = AsyncHTTPCollector(profile)
        self.detectors = [
            SignatureDetector(BUILTIN_SIGNATURES),
            ChallengeDetector(),
            HTTP2Detector(),
        ]
        self.behavior = BehavioralAnalyzer()
        self.tls = TLSAnalyzer()
        self.scorer = ConfidenceScorer()

    async def scan(self) -> ScanReport:
        """Run the full detection workflow and return a report."""

        snapshots = await self.collector.collect()
        matches = []
        for detector in self.detectors:
            matches.extend(await detector.detect(snapshots))

        fingerprints = self.scorer.score(matches)
        findings = self.scorer.findings_from_matches(matches, fingerprints)
        anomalies = self.behavior.analyze(snapshots)
        tls_data = await self.tls.analyze(str(self.profile.url), self.profile.timeout) if self.profile.tls else {}

        return ScanReport(
            target=str(self.profile.url),
            profile=self.profile,
            snapshots=snapshots,
            providers=fingerprints,
            findings=findings,
            anomalies=anomalies,
            tls=tls_data,
        )

