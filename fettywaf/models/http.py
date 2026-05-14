"""HTTP collection data models."""

from __future__ import annotations

from pydantic import BaseModel, Field, HttpUrl


class ResponseSnapshot(BaseModel):
    """Normalized HTTP response captured during a scan."""

    url: str
    status_code: int
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    elapsed_ms: float = 0.0
    http_version: str = "HTTP/1.1"
    redirect_chain: list[str] = Field(default_factory=list)
    error: str | None = None


class RequestProfile(BaseModel):
    """Request options used by a scan."""

    url: HttpUrl
    timeout: float = 10.0
    follow_redirects: bool = False
    http2: bool = True
    proxy: str | None = None
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )
    headers: dict[str, str] = Field(default_factory=dict)
    cookies: dict[str, str] = Field(default_factory=dict)
    tls: bool = False
    samples: int = 3
    concurrency: int = 5

