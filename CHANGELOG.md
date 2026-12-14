# Changelog

## 2.1.0 — 2026-12-14

- Added privacy-preserving `/24` (IPv4) & `/48` (IPv6) edge regional & AU VPN subnet caching with thread-safe LRU cache and real peer IP anti-spoofing across ASGI and WSGI middlewares.
- Added HMAC-SHA256 authenticated integration probe support (`X-23Pass-Probe` on `GET /__23pass/callback`) for zero-fingerprint cryptographic verification from the 23Pass Dashboard Status tab.
- Added `X-23Pass-SDK` client header on `GET /api/v1/policy` syncs for live Dashboard Status telemetry.

## 2.0.0 — 2026-12-14

- Initial open-source release of `pass23` (MIT License).
- Zero-dependency ASGI (`Pass23ASGIMiddleware`) and WSGI (`Pass23WSGIMiddleware`) Route Guard middleware plus `verify_token()` Action Widget verifier.
- Live ETag policy sync, pathname canonicalization, CIDR IP allowlist, cross-CDN geo spoofing defense (`trusted_geo_provider`), safe `X-Forwarded-Host` validation (`trust_forwarded_host`), AU VPN ASN revocation, geo-jump cookie revocation, and monotonic identity strength enforcement across SMS, AU Bank, and AU Photo ID lanes.
