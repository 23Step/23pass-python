# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `pass23`, please **do not** open a public GitHub issue.

Instead, report it privately via:
- **Email:** [security@23pass.com.au](mailto:security@23pass.com.au)
- **GitHub Private Vulnerability Reporting:** Use the **Security → Advisories → Report a vulnerability** button on this repository.

We aim to acknowledge reports within 24 hours and provide a remediation timeline within 72 hours.

## Security Boundaries

- Keep `PASS23_SECRET_KEY` strictly in server-side environment variables or secret stores.
- Configure `trusted_geo_provider` explicitly when running behind a known CDN/edge provider so client-forged geo headers cannot influence routing decisions.
- `trust_forwarded_host` defaults to `False`: `X-Forwarded-Host` is only honored when it matches your policy's configured hostname unless explicitly enabled.
