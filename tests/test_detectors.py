"""Detector tests."""

from __future__ import annotations

import pytest

from fettywaf.detectors import ChallengeDetector, HTTP2Detector, SignatureDetector
from fettywaf.models.http import ResponseSnapshot
from fettywaf.signatures import BUILTIN_SIGNATURES


@pytest.mark.asyncio
async def test_header_detection_cloudflare() -> None:
    """Cloudflare header telemetry should produce a provider match."""

    snapshot = ResponseSnapshot(
        url="https://example.test",
        status_code=403,
        headers={"cf-ray": "abc-IAD", "server": "cloudflare"},
        http_version="HTTP/2",
    )
    matches = await SignatureDetector(BUILTIN_SIGNATURES).detect([snapshot])

    assert any(match.provider == "Cloudflare" and match.matched == "cf-ray" for match in matches)


@pytest.mark.asyncio
async def test_cookie_detection_datadome() -> None:
    """DataDome cookie evidence should be strongly detected."""

    snapshot = ResponseSnapshot(
        url="https://example.test",
        status_code=403,
        cookies={"datadome": "token"},
    )
    matches = await SignatureDetector(BUILTIN_SIGNATURES).detect([snapshot])

    assert any(match.provider == "DataDome" and match.weight >= 40 for match in matches)


@pytest.mark.asyncio
async def test_challenge_detection_recaptcha() -> None:
    """Generic challenge detection should classify CAPTCHA markup."""

    snapshot = ResponseSnapshot(
        url="https://example.test",
        status_code=403,
        body="<script src='https://www.google.com/recaptcha/api.js'></script><div>g-recaptcha</div>",
    )
    matches = await ChallengeDetector().detect([snapshot])

    assert any(match.matched == "g-recaptcha" for match in matches)


@pytest.mark.asyncio
async def test_http2_edge_behavior_detection() -> None:
    """HTTP/2 detector should strengthen edge attribution."""

    snapshot = ResponseSnapshot(
        url="https://example.test",
        status_code=200,
        headers={"cf-ray": "abc"},
        http_version="HTTP/2",
    )
    matches = await HTTP2Detector().detect([snapshot])

    assert matches[0].provider == "Cloudflare"

