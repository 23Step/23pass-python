# Changelog

## 2.5.0 — 2026-12-26

- Added **23Pass Identity** `expected_pairwise_sub` subject lock, `expected_email`, `on_behalf_of` (Connected Customer Orgs), and `options.allow_returning_passkey` support.
- Added privacy-preserving batched route/action metrics reporting (`POST /api/v1/sdk/metrics`) and defaulted fail-open during Monitor Mode onboarding until Enforce.
- Added opt-in **Hardened ID + Face Only** mode (`allow_id_only_hardened`) and aligned Site Guard (Route Guard & Action Guard) terminology and `/admin/*` URLs.
- Fixed `missing_callback_state` on mobile handoffs and strict cross-site POST browsers, and applied white-box security audit remediations (MED-07 JSON callback origin check, MED-08 uncollapsed matrix/encoded-dot route matching, MED-09 auto-mode fail-closed geo error handling).
- Synchronized `pass23.identity` User-Agent header dynamically with `SDK_VERSION`.

## 2.4.0 — 2026-12-21

- Added `require_hardware_key` enforcement to 23Pass Login helpers (`build_login_url`, `create_login_request`, `verify_login_id_token`, `exchange_login_code`) plus `hardware_key_verified`, `email`, `email_verified`, and `records_match_status` (Confirmation of Payee) claims.
- Added edge `X-23Pass-CF-AU-VPN` header detection, opt-in `fail_closed_on_geo_lookup_error` enforcement, and ASGI/WSGI security hardening.
- Removed deprecated planned AU Government DVS option fields (`dvs_check` / `dvs_mode`).

## 2.3.0 — 2026-12-18

- Added **23Pass Identity** Verification Sessions & Signed Webhooks module (`pass23.identity`: `create_identity_session`, `get_identity_session`, `list_identity_sessions`, `cancel_identity_session`, `redact_identity_session`, `verify_webhook_signature`) with planned optional AU Government DVS check options (`dvs_check`).
- Added composable **Physical Security Key (FIDO2 / AAL3)** and **4FA** route enforcement parity (`require_hardware_key`, `hwk` session claim, `X-23Pass-Hardware-Key` context header).
- Added offline `RS256` JWKS signature verification for 23Pass Login `id_token`s, ASGI WebSocket gating, `asyncio.to_thread` offloading for blocking HTTP syncs, 64 KiB callback body caps, negative geo caching, and linear-time NFA route glob matching.

## 2.2.0 — 2026-12-17

- Added zero-dependency **23Pass Login** (`"Continue with 23Pass"` OIDC + PKCE `S256`) helpers: `generate_pkce_pair()`, `build_login_url()`, `create_login_request()`, `exchange_login_code()`, and `fetch_login_userinfo()`.
- Migrated default `DEFAULT_AUTH_ORIGIN` to `https://auth.23pass.com`.
- Hardened callbacks & sessions: cookie login CSRF defense, dev-cookie gating, audience isolation, 120 s handoff TTL, geo-bound session cookies, scoped session revocation on full profile clear, and `0`-day action-only session TTL support.
- Added configurable age checking (`16+` / `18+` / `21+` / custom + `+ID` verification), 1-time admin break-glass access links, and `X-23Pass-Token` / `Authorization: Bearer` header token support.

## 2.1.0 — 2026-12-14

- Added privacy-preserving `/24` (IPv4) & `/48` (IPv6) edge regional & AU VPN subnet caching with thread-safe LRU cache and real peer IP anti-spoofing across ASGI and WSGI middlewares.
- Added HMAC-SHA256 authenticated integration probe support (`X-23Pass-Probe` on `GET /__23pass/callback`) for zero-fingerprint cryptographic verification from the 23Pass Dashboard Status tab.
- Added `X-23Pass-SDK` client header on `GET /api/v1/policy` syncs for live Dashboard Status telemetry.

## 2.0.0 — 2026-12-14

- Initial open-source release of `pass23` (MIT License).
- Zero-dependency ASGI (`Pass23ASGIMiddleware`) and WSGI (`Pass23WSGIMiddleware`) Route Guard middleware plus `verify_token()` Action Widget verifier.
- Live ETag policy sync, pathname canonicalization, CIDR IP allowlist, cross-CDN geo spoofing defense (`trusted_geo_provider`), safe `X-Forwarded-Host` validation (`trust_forwarded_host`), AU VPN ASN revocation, geo-jump cookie revocation, and monotonic identity strength enforcement across SMS, AU Bank, and AU Photo ID lanes.
