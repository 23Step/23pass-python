# pass23 — Official 23Pass Python SDK

Zero-dependency Route Guard middleware (ASGI & WSGI) and Action Widget token verifier for **[23Pass](https://23pass.com.au)** — verified Australian human identity with zero DNS changes.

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

### Action Widget: Verify a Form / API Token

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

## Security Notes

- **Works on any host or CDN (privacy-preserving regional & VPN detection):** ASGI and WSGI middlewares automatically evaluate truncated IPv4 `/24` and IPv6 `/48` prefixes with a 15-minute local thread-safe LRU cache (raw visitor IPs are never transmitted for regional lookups, and unmatched public routes trigger zero lookups).
- **Configure `trusted_geo_provider`** (`"auto"`, `"edge"`, `"cloudflare"`, `"vercel"`, `"cloudfront"`, `"gcp"`, or `"none"`) to match your hosting stack.
- **Session cookies (`v2py.`):** Signed with `HMAC-SHA256` using `cookie_secret` (defaults to `secret_key`), bound to `aud` (tenant hostname), verified locally in `< 0.1 ms`, and automatically revoked on overseas geo-jump or commercial AU VPN ASN detection.
- **Callback redemption:** `/__23pass/callback` redeems handoff tokens atomically via `POST /api/v1/verify` with `required_strength="lite"` and rejects non-interactive `domestic_fastpath`, `monitor_pass`, and `sdk_action` tokens.
- **Live Integration Status & Signed Probes:** `pass23` sends `X-23Pass-SDK: pass23-python/2.1.0` during `/api/v1/policy` syncs and answers HMAC-SHA256 authenticated `X-23Pass-Probe` challenges on `GET /__23pass/callback` for the 23Pass Dashboard **Status** tab and live verification checks (silently ignoring unauthenticated probes).
- See [SECURITY.md](./SECURITY.md) for responsible disclosure.

## Documentation & License

- Full documentation: [https://23pass.com.au/docs](https://23pass.com.au/docs)
- License: [MIT](./LICENSE)
