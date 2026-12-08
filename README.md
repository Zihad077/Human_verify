# HumanGuard

Open-source, self-hosted, database-free human-verification API.

## Features
- One shared public key: `hg_public_v1`
- No project creation or account system
- No database, Redis, third-party CAPTCHA, external API, CDN or runtime dependency
- Stateless signed challenges and short-lived verification tokens
- Single-page website with integration documentation
- AI-readable `/llms.txt`

## Requirements
- Node.js 20+

## Run locally
```bash
HG_SIGNING_SECRET="use-a-private-random-secret-at-least-32-characters-long" npm start
```
Open `http://localhost:8787`.

Optional:
```bash
PORT=8787
HG_PUBLIC_KEY=hg_public_v1
HG_SIGNING_SECRET=your-private-secret
```

## API
- `GET /api/v1/health`
- `POST /api/v1/challenge`
- `POST /api/v1/verify`
- `POST /api/v1/validate`

See the website documentation and `public/llms.txt`.

## Architecture notes
The shared site key is public. It is a project identifier, not a secret. The signing secret is server-only and must never be exposed to browsers, mobile apps, source repositories or AI prompts.

No database means verification is stateless. A valid signed token can be replayed until its expiry. Strict one-time-use validation requires storing used-token state; this project intentionally does not do that.

The included challenge examples are a starter implementation and are not a production-grade guarantee against automated systems. Add application-specific rate limits, monitoring, accessibility testing and stronger challenge diversity before relying on it for sensitive workflows.

## License
MIT. See `LICENSE`.
