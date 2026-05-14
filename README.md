# FettyWAF

**FettyWAF** is a production-quality WAF, CDN, and anti-bot fingerprinting framework for offensive security research, reconnaissance, and attack surface intelligence.

It is built as an async Python 3.12 intelligence pipeline, not a simple header matcher. FettyWAF correlates HTTP headers, cookies, challenge pages, protocol behavior, redirect patterns, response timing, and TLS metadata into confidence-scored provider fingerprints.

```text
┌─────────────────────────┐
│ FettyWAF Intelligence   │
└─────────────────────────┘

Provider: Cloudflare
Confidence: 96%

Detected Protections
├── JS Challenge
├── Bot Mitigation
├── Rate Limiting
└── Browser Verification
```

## Why FettyWAF

- Async-first reconnaissance engine powered by `httpx`
- Rich terminal UI with confidence meters, evidence trees, and grouped findings
- Signature-driven provider detection with weighted indicators
- Behavioral response analysis across multiple samples
- HTTP/2 edge behavior analysis
- Optional TLS and ALPN negotiation inspection
- JSON export for pipelines and reporting
- Modular detectors and analyzers for research extension

## Architecture

```mermaid
flowchart TD
    A["Target URL"] --> B["Async HTTP Collection"]
    B --> C["Header Analysis"]
    B --> D["Cookie Analysis"]
    B --> E["Challenge Analysis"]
    B --> F["Behavioral Analysis"]
    B --> G["HTTP/2 Analysis"]
    A --> H["TLS / ALPN Analysis"]
    C --> I["Fingerprint Correlation"]
    D --> I
    E --> I
    F --> I
    G --> I
    H --> I
    I --> J["Confidence Scoring"]
    J --> K["Rich / JSON Intelligence Report"]
```

## Installation

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Run with Docker:

```bash
docker compose up
```

## Usage

```bash
fettywaf https://target.com
fettywaf https://target.com --http2 --follow-redirects --tls --verbose
fettywaf https://target.com --json --output findings.json
fettywaf https://target.com --proxy http://127.0.0.1:8080
fettywaf https://target.com -H "X-Research: true" -C "session=abc"
```

CLI flags:

```text
--json
--output findings.json
--verbose
--http2 / --no-http2
--follow-redirects
--proxy
--headers / -H
--cookies / -C
--tls
--threads
--timeout
```

## Detection Methodology

FettyWAF fingerprints protections using correlated evidence:

- **Header fingerprinting:** `cf-ray`, `akamai-origin-hop`, `x-sucuri-id`, `x-sp-cache`, edge cache headers, proxy markers
- **Cookie fingerprinting:** `__cf_bm`, `datadome`, `incap_ses`, `ak_bmsc`, `AWSALB`, `aws-waf-token`, `BIGipServer`, `rbzid`
- **Challenge detection:** managed JavaScript challenges, CAPTCHA markup, Turnstile, browser verification pages, block-page language
- **Behavioral analysis:** status-code drift, timing variance, redirect-chain changes, block-oriented status codes
- **HTTP/2 analysis:** protocol negotiation and provider edge clues
- **TLS support:** TLS version, cipher suite, ALPN, certificate issuer, and a JA3 placeholder for external packet capture integration

See [docs/methodology.md](docs/methodology.md) for a deeper breakdown.

## Provider Support Matrix

| Provider | WAF | CDN | Anti-Bot | Challenge | Signals |
|---|---:|---:|---:|---:|---|
| Cloudflare | Yes | Yes | Yes | Yes | headers, cookies, body, HTTP/2 |
| Akamai | Yes | Yes | Yes | Yes | headers, cookies, body |
| Imperva | Yes | Partial | Yes | Yes | cookies, body |
| AWS WAF | Yes | Partial | Partial | Yes | cookies, status, body |
| Fastly | Partial | Yes | Partial | Partial | headers, HTTP/2 |
| DataDome | Partial | No | Yes | Yes | cookies, CAPTCHA infrastructure |
| F5 BIG-IP | Yes | No | Partial | Yes | cookies, ASM block pages |
| Barracuda | Yes | No | Partial | Partial | headers, cookies |
| Sucuri | Yes | Yes | Partial | Yes | headers, block pages |
| Radware | Yes | Partial | Yes | Yes | cookies, body |
| StackPath | Partial | Yes | Partial | Partial | headers, cache telemetry |

## Example Output

```text
Provider Confidence
  Cloudflare    100%  ██████████████████████  header, cookie, body, http2

Detected Protections
└── Cloudflare [100%]
    ├── anti bot
    │   └── Cloudflare Bot Cookie (cookie)
    ├── cdn
    │   └── Cloudflare Ray ID (header)
    ├── challenge
    │   └── Cloudflare Challenge Platform (body)
    └── http2
        └── HTTP/2 Cloudflare Edge Behavior (http2)
```

## Project Layout

```text
fettywaf/
├── fettywaf/
│   ├── core/          # scan orchestration
│   ├── fingerprint/   # confidence scoring
│   ├── detectors/     # signature, challenge, HTTP/2 detectors
│   ├── signatures/    # built-in provider signatures
│   ├── analyzers/     # behavioral and TLS analysis
│   ├── transport/     # async HTTP collection
│   ├── output/        # Rich and JSON renderers
│   ├── cli/           # Typer CLI
│   ├── models/        # Pydantic data contracts
│   └── utils/
├── tests/
├── docs/
├── examples/
└── screenshots/
```

## Extending Signatures

Add new signatures in `fettywaf/signatures/providers.py`:

```python
Signature(
    provider="ExampleWAF",
    name="Example challenge cookie",
    source=EvidenceSource.COOKIE,
    category=DetectionCategory.ANTI_BOT,
    pattern="example_bot_token",
    weight=40,
    rationale="Provider-specific anti-bot state cookie.",
)
```

The scorer automatically correlates provider evidence and increases confidence when multiple evidence categories agree.

## Testing

```bash
pytest
```

Coverage includes header detection, cookie detection, challenge classification, HTTP/2 correlation, confidence scoring, parsing, and CLI help.

## Roadmap

- External JA3/JA4 capture adapter
- Playwright-assisted JavaScript challenge tracing
- Provider relationship graph export
- Passive DNS and ASN enrichment hooks
- YAML signature packs
- HTML report renderer
- Baseline comparison mode for repeated assessments

## Ethical Usage

FettyWAF is intended for authorized security research, reconnaissance, and defensive attack surface intelligence. Use it only against systems you own, administer, or have explicit permission to assess. The framework reports protection fingerprints; it does not bypass access controls or solve challenges.

