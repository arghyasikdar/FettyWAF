"""TLS and ALPN inspection helpers."""

from __future__ import annotations

import asyncio
import socket
import ssl
from urllib.parse import urlparse


class TLSAnalyzer:
    """Collect lightweight TLS negotiation metadata.

    Full JA3 computation requires access to ClientHello/ServerHello internals that
    Python's ssl module does not expose directly. FettyWAF reports negotiable TLS
    attributes and marks JA3 as a planned external-capture field.
    """

    async def analyze(self, url: str, timeout: float = 8.0) -> dict[str, str]:
        """Return TLS version, cipher, ALPN, certificate issuer, and JA3 status."""

        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname:
            return {}
        return await asyncio.to_thread(self._inspect, parsed.hostname, parsed.port or 443, timeout)

    def _inspect(self, hostname: str, port: int, timeout: float) -> dict[str, str]:
        context = ssl.create_default_context()
        context.set_alpn_protocols(["h2", "http/1.1"])
        result: dict[str, str] = {"ja3": "external-capture-required"}
        try:
            with socket.create_connection((hostname, port), timeout=timeout) as raw_sock:
                with context.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                    cipher = tls_sock.cipher()
                    cert = tls_sock.getpeercert() or {}
                    issuer = cert.get("issuer", ())
                    issuer_text = " / ".join(
                        "=".join(item) for group in issuer for item in group if len(item) == 2
                    )
                    result.update(
                        {
                            "tls_version": tls_sock.version() or "unknown",
                            "cipher": cipher[0] if cipher else "unknown",
                            "alpn": tls_sock.selected_alpn_protocol() or "none",
                            "issuer": issuer_text or "unknown",
                        }
                    )
        except OSError as exc:
            result["error"] = str(exc)
        except ssl.SSLError as exc:
            result["error"] = str(exc)
        return result

