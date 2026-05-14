"""Async HTTP transport for FettyWAF."""

from __future__ import annotations

import asyncio
import importlib.util
import time

import httpx

from fettywaf.models.http import RequestProfile, ResponseSnapshot


class AsyncHTTPCollector:
    """Collect HTTP response telemetry using httpx."""

    def __init__(self, profile: RequestProfile) -> None:
        self.profile = profile

    async def collect(self) -> list[ResponseSnapshot]:
        """Collect baseline and differential response snapshots."""

        limits = httpx.Limits(max_connections=self.profile.concurrency)
        headers = {"user-agent": self.profile.user_agent, **self.profile.headers}
        http2_enabled = self.profile.http2 and importlib.util.find_spec("h2") is not None
        transport_kwargs: dict[str, str] = {}
        if self.profile.proxy:
            transport_kwargs["proxy"] = self.profile.proxy

        async with httpx.AsyncClient(
            http2=http2_enabled,
            follow_redirects=self.profile.follow_redirects,
            timeout=self.profile.timeout,
            limits=limits,
            headers=headers,
            cookies=self.profile.cookies,
            **transport_kwargs,
        ) as client:
            semaphore = asyncio.Semaphore(self.profile.concurrency)
            tasks = [self._fetch_sample(client, semaphore, index) for index in range(self.profile.samples)]
            return await asyncio.gather(*tasks)

    async def _fetch_sample(
        self,
        client: httpx.AsyncClient,
        semaphore: asyncio.Semaphore,
        index: int,
    ) -> ResponseSnapshot:
        async with semaphore:
            url = str(self.profile.url)
            headers = {}
            if index == 1:
                headers["x-fettywaf-probe"] = "differential"
            if index == 2:
                headers["accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"

            started = time.perf_counter()
            try:
                response = await client.get(url, headers=headers)
                elapsed_ms = (time.perf_counter() - started) * 1000
                redirect_chain = [str(item.url) for item in response.history] + [str(response.url)]
                return ResponseSnapshot(
                    url=str(response.url),
                    status_code=response.status_code,
                    headers={key.lower(): value for key, value in response.headers.items()},
                    cookies={key: value for key, value in response.cookies.items()},
                    body=response.text[:250_000],
                    elapsed_ms=elapsed_ms,
                    http_version=response.http_version,
                    redirect_chain=redirect_chain,
                )
            except httpx.HTTPError as exc:
                elapsed_ms = (time.perf_counter() - started) * 1000
                return ResponseSnapshot(
                    url=url,
                    status_code=0,
                    elapsed_ms=elapsed_ms,
                    error=str(exc),
                )
