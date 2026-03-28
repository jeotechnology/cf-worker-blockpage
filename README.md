# JEO Security Block Page

Enterprise-grade Cloudflare Worker for custom blocking and security coaching. Designed with **JEO Design DNA** for a premium, high-integrity user experience.

## Features

- **Zero Trust Identity**: Implements local JWT verification (RS256) for Cloudflare Access sessions.
- **Enterprise Security**: Enforces strict CSP, HSTS, and XSS sanitization.
- **Contextual UX**: Displays blocking reason and user identity details without forcing unnecessary login gates.
- **Design DNA**: Sleek dark-luxury aesthetic with glassmorphism and radiant gradients.

## Development

```bash
# 1. Generate types for your environment variables
npm run types

# 2. Run locally
npm run dev

# 3. Deploy to Cloudflare
npm run deploy
```

## Configuration

Requires the following environment variables in `wrangler.json`:

- `ORGANIZATION_NAME`: Your Cloudflare account team name.
- `ACCESS_AUD`: The Audience ID for your Cloudflare Access Application.
- `ADMIN_IP`: Optional IP address authorized to view the diagnostics (`/info`) endpoint.

## Security Architecture

1.  **Request intercepts** unauthenticated and malicious traffic.
2.  **Middleware** verifies the `CF_Authorization` token locally using Web Crypto (SHA-256 caching).
3.  **Sanitized Responses** are themed using the JEO CSS framework to ensure brand continuity during security events.
