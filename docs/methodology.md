# FettyWAF Detection Methodology

FettyWAF uses correlated fingerprinting rather than one-off header matching.

1. HTTP collection captures multiple async samples from the same target.
2. Signature detectors inspect headers, cookies, body content, redirects, status codes, and HTTP versions.
3. Challenge detectors classify CAPTCHA, JavaScript, browser verification, and managed challenge flows.
4. Behavioral analysis compares samples for differential status codes, timing variance, redirect changes, and protection-oriented responses.
5. TLS analysis optionally captures negotiated TLS version, cipher, ALPN protocol, and certificate issuer metadata.
6. The confidence engine weights evidence, adds bonuses for cross-category correlation, and reports matched rationale.

The model favors defensible confidence over maximal claims. Weak CDN headers are treated as low-value indicators unless corroborated by cookies, challenge pages, block pages, protocol behavior, or timing anomalies.

