# Changelog

## 2.0.0 — 2026-12-14

- Initial open-source release of `pass23` (MIT License).
- Zero-dependency ASGI (`Pass23ASGIMiddleware`) and WSGI (`Pass23WSGIMiddleware`) Route Guard middleware plus `verify_token()` Action Widget verifier.
- Live ETag policy sync, pathname canonicalization, CIDR IP allowlist, cross-CDN geo spoofing defense (`trusted_geo_provider`), safe `X-Forwarded-Host` validation (`trust_forwarded_host`), AU VPN ASN revocation, geo-jump cookie revocation, and monotonic identity strength enforcement across SMS, AU Bank, and AU Photo ID lanes.
