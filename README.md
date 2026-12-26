# pass23 — Official 23Pass™ Python SDK

Zero-dependency **23Pass Identity** Verification Sessions & Webhooks client, **Site Guard** (**Route Guard** ASGI & WSGI middleware + **Action Guard** verifier), and **23Pass™ Login** (`"Continue with 23Pass™"` OIDC + PKCE) client for **[23Pass™](https://23pass.com.au)** — verified Australian human identity and drop-in 3FA/4FA with zero DNS changes.

Uses only the Python standard library (`urllib`, `hmac`, `hashlib`, `ipaddress`) so it drops cleanly into **FastAPI**, **Starlette**, **Quart**, **Litestar**, **Flask**, and **Django**.

## Installation

```bash
pip install pass23
# or: uv add pass23
# or: poetry add pass23
```

## Quick Start

Set your keys from the [23Pass Dashboard](https://app.23pass.com.au/admin?tab=quickstart) as environment variables:

```bash
export PASS23_SITE_KEY="pk_live_..."
export PASS23_SECRET_KEY="sk_live_..."
```

### Route Guard: FastAPI / Starlette (ASGI)

```python
import os
from fastapi import FastAPI, Request
from pass23 import Pass23ASGIMiddleware, Pass23Config

app = FastAPI()
app.add_middleware(
    Pass23ASGIMiddleware,
    config=Pass23Config(
        site_key=os.environ["PASS23_SITE_KEY"],
        secret_key=os.environ["PASS23_SECRET_KEY"],
        trusted_geo_provider="cloudflare",  # or "edge", "vercel", "cloudfront", "gcp", "auto", "none"
    ),
)

@app.get("/admin/dashboard")
async def admin_dashboard(request: Request):
    return {"ok": True, "pass23": request.scope.get("pass23")}
```

### Route Guard: Flask / Django (WSGI)

```python
import os
from flask import Flask
from pass23 import Pass23Config, Pass23WSGIMiddleware

app = Flask(__name__)
app.wsgi_app = Pass23WSGIMiddleware(
    app.wsgi_app,
    config=Pass23Config(
        site_key=os.environ["PASS23_SITE_KEY"],
        secret_key=os.environ["PASS23_SECRET_KEY"],
    ),
)
```

### Action Guard: Verify a Form / API Token

```python
import os
from pass23 import verify_token

res = verify_token(
    token=form_token,
    secret_key=os.environ["PASS23_SECRET_KEY"],
    expected_hostname="your-site.com.au",
    required_strength="standard",
)
if not res.valid:
    raise PermissionError(res.error or "23Pass verification required")
```

### 23Pass Identity (Verification Sessions & Signed Webhooks)

Create hosted or modal Australian identity verification sessions (zero stored IDs under APP 9, unlimited sessions on paid plans) and verify signed `X-23Pass-Signature` webhooks:

```python
import json
import os
from pass23 import (
    create_identity_session,
    get_identity_session,
    verify_webhook_signature,
)

# 1. Create a Verification Session from your backend (defaults to https://app.23pass.com.au)
session = create_identity_session(
    secret_key=os.environ["PASS23_SECRET_KEY"],
    type="document_selfie",  # "document_selfie" | "age_check" | "bank_and_id" | "australian_human"
    min_age=18,
    return_url="https://your-app.com.au/onboarding/complete",
    webhook_url="https://your-app.com.au/api/webhooks/23pass-identity",
    client_reference_id="user_123",
)
# Redirect user to session["url"], or pass session["id"] + session["client_secret"] to @23pass/js

# 2. Verify signed webhook payloads (pass raw unparsed bytes/str body)
ok, reason = verify_webhook_signature(
    raw_body,
    request.headers.get("X-23Pass-Signature"),
    os.environ["PASS23_IDENTITY_WEBHOOK_SECRET"],
)
if ok:
    event = json.loads(raw_body)
    if event.get("type") == "identity.session.verified":
        full = get_identity_session(
            secret_key=os.environ["PASS23_SECRET_KEY"],
            session_id=event["data"]["object"]["id"],
        )
```

### 23Pass™ Login ("Continue with 23Pass™" — OIDC + PKCE)

Let verified Australians sign in passwordlessly with a 1-Tap Passkey and receive a privacy-preserving pairwise `sub`, verified `kyc_strength` (`lite`, `standard`, or `strong`), optional FIDO2 `hardware_key_verified`, `records_match_status`, and optional verified `email`:

```python
import os
from pass23 import create_login_request, exchange_login_code

# 1. Start route: generate PKCE S256 + CSRF state + OIDC nonce
login = create_login_request(
    client_id=os.environ["PASS23_CLIENT_ID"],  # p23oidc_...
    redirect_uri="https://your-app.com.au/api/auth/callback/23pass",
    scope="openid profile email pass23:assurance",  # include `email` only if your app needs verified email
    min_strength="standard",  # "lite" | "standard" | "strong"
    require_hardware_key=False,  # set True for FIDO2 USB/NFC security key (AAL3 / 4FA)
)
# Save login.code_verifier, login.state, login.nonce in the session, then redirect to login.authorize_url

# 2. Callback route: verify state matches, then exchange authorization code
result = exchange_login_code(
    client_id=os.environ["PASS23_CLIENT_ID"],
    client_secret=os.environ.get("PASS23_CLIENT_SECRET"),  # omit for public PKCE clients
    code=request.query_params["code"],
    redirect_uri="https://your-app.com.au/api/auth/callback/23pass",
    code_verifier=saved_code_verifier,
    expected_nonce=saved_nonce,
    min_strength="standard",
    require_hardware_key=False,
)
# result.claims -> Pass23LoginClaims(sub=..., kyc_verified=True, kyc_strength="standard", hardware_key_verified=..., email=..., country="AU", ...)
```

## Security Notes

- **Works on any host or CDN (privacy-preserving regional & VPN detection):** ASGI and WSGI middlewares automatically evaluate truncated IPv4 `/24` and IPv6 `/48` prefixes with a 15-minute local thread-safe LRU cache (raw visitor IPs are never transmitted for regional lookups, and unmatched public routes trigger zero lookups).
- **Configure `trusted_geo_provider`** (`"auto"`, `"edge"`, `"cloudflare"`, `"vercel"`, `"cloudfront"`, `"gcp"`, or `"none"`) to match your hosting stack.
- **Session cookies (`v2py.`) & header tokens:** Signed with `HMAC-SHA256` using `cookie_secret` (defaults to `secret_key`), bound to `aud` (tenant hostname) and verified geo, verified locally in `< 0.1 ms`, and automatically revoked on overseas geo-jump, commercial AU VPN ASN detection, or full profile clear. Supports `0`-day action-only step-up cookies, configurable age checks (`18+` / custom + `+ID`), `X-23Pass-Token` header auth, and 1-time admin break-glass links.
- **Callback redemption:** `/__23pass/callback` enforces strict CSRF + 120 s handoff TTL, redeems handoff tokens atomically via `POST https://auth.23pass.com/api/v1/verify`, and rejects non-interactive `domestic_fastpath`, `monitor_pass`, and `sdk_action` tokens.
- **Live Integration Status & Signed Probes:** `pass23` sends `X-23Pass-SDK: pass23-python/2.4.0` during `/api/v1/policy` syncs and answers HMAC-SHA256 authenticated `X-23Pass-Probe` challenges on `GET /__23pass/callback` for the 23Pass Dashboard **Status** tab and live verification checks (silently ignoring unauthenticated probes).
- See [SECURITY.md](./SECURITY.md) for responsible disclosure.

## Documentation & License

- Full documentation: [https://23pass.com.au/docs](https://23pass.com.au/docs)
- License: [MIT](./LICENSE)
