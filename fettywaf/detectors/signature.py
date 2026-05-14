"""Generic signature detector."""

from __future__ import annotations

import re
from collections.abc import Iterable

from fettywaf.detectors.base import Detector
from fettywaf.models.enums import EvidenceSource
from fettywaf.models.http import ResponseSnapshot
from fettywaf.models.signature import Signature, SignatureMatch


class SignatureDetector(Detector):
    """Match configured signatures against response snapshots."""

    name = "signature"

    def __init__(self, signatures: Iterable[Signature]) -> None:
        self.signatures = list(signatures)

    async def detect(self, snapshots: list[ResponseSnapshot]) -> list[SignatureMatch]:
        """Evaluate signatures across all snapshots."""

        matches: list[SignatureMatch] = []
        seen: set[tuple[str, str, str]] = set()
        for snapshot in snapshots:
            for signature in self.signatures:
                candidate = self._candidate_text(signature.source, snapshot)
                matched = self._match(signature, candidate)
                if matched is None:
                    continue
                key = (signature.provider, signature.name, matched.lower())
                if key in seen:
                    continue
                seen.add(key)
                matches.append(
                    SignatureMatch(
                        provider=signature.provider,
                        name=signature.name,
                        source=signature.source,
                        category=signature.category,
                        matched=matched,
                        weight=signature.weight,
                        rationale=signature.rationale,
                        severity=signature.severity,
                        tags=signature.tags,
                    )
                )
        return matches

    def _candidate_text(self, source: EvidenceSource, snapshot: ResponseSnapshot) -> str:
        if source == EvidenceSource.HEADER:
            return "\n".join(f"{key}: {value}" for key, value in snapshot.headers.items())
        if source == EvidenceSource.COOKIE:
            return "\n".join(f"{key}={value}" for key, value in snapshot.cookies.items())
        if source == EvidenceSource.BODY:
            return snapshot.body
        if source == EvidenceSource.STATUS:
            return str(snapshot.status_code)
        if source == EvidenceSource.REDIRECT:
            return "\n".join(snapshot.redirect_chain)
        if source == EvidenceSource.HTTP2:
            return snapshot.http_version
        return ""

    def _match(self, signature: Signature, candidate: str) -> str | None:
        flags = 0 if signature.case_sensitive else re.IGNORECASE
        if re.search(re.escape(signature.pattern), candidate, flags=flags):
            return signature.pattern
        return None

