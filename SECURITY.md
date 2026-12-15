# Security Policy

## Supported Versions

| Version / Branch | Supported |
| --- | --- |
| `main` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in **LoRaMesh** (such as an authentication, RBAC, CSRF, session-handling, or file-upload issue):

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on `Swarup625/LoRaMesh`.
3. Include steps to reproduce, affected files/endpoints, and any suggested mitigation.

## Deployment Security Best Practices

- Always set a strong `LORA_SECRET_KEY` and set `LORA_COOKIE_SECURE=true` behind HTTPS.
- Never use default or weak passwords for `LORA_ADMIN_PASSWORD`, `LORA_SOURCE_PASSWORD`, or `LORA_RECEIVER_PASSWORD`.
- Keep PostgreSQL credentials in environment variables or an untracked `.env` file.
- Verify regional ISM band and duty-cycle regulations before operating E22 LoRa hardware.
