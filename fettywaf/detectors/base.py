"""Detector abstractions."""

from __future__ import annotations

from abc import ABC, abstractmethod

from fettywaf.models.http import ResponseSnapshot
from fettywaf.models.signature import SignatureMatch


class Detector(ABC):
    """Base class for all telemetry detectors."""

    name: str

    @abstractmethod
    async def detect(self, snapshots: list[ResponseSnapshot]) -> list[SignatureMatch]:
        """Analyze response snapshots and return evidence matches."""

