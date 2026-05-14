"""Detector exports."""

from fettywaf.detectors.challenge import ChallengeDetector
from fettywaf.detectors.http2 import HTTP2Detector
from fettywaf.detectors.signature import SignatureDetector

__all__ = ["ChallengeDetector", "HTTP2Detector", "SignatureDetector"]

