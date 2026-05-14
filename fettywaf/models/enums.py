"""Shared enumerations used across FettyWAF."""

from enum import StrEnum


class DetectionCategory(StrEnum):
    """High-level category assigned to a fingerprint finding."""

    WAF = "waf"
    CDN = "cdn"
    ANTI_BOT = "anti_bot"
    CHALLENGE = "challenge"
    BEHAVIORAL = "behavioral"
    HTTP2 = "http2"
    TLS = "tls"
    ANOMALY = "anomaly"


class EvidenceSource(StrEnum):
    """Origin of an observed fingerprint indicator."""

    HEADER = "header"
    COOKIE = "cookie"
    BODY = "body"
    STATUS = "status"
    REDIRECT = "redirect"
    TIMING = "timing"
    HTTP2 = "http2"
    TLS = "tls"
    TRANSPORT = "transport"


class Severity(StrEnum):
    """Risk-oriented severity for presentation grouping."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

