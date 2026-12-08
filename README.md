# HumanGuard

Open-source, database-free human-verification API for websites and Android apps.

## Public API
- Base URL: `https://stop-bots.vercel.app`
- Shared public key: `hg_public_v1`
- Health: `GET /api/v1/health`
- Challenge: `POST /api/v1/challenge`
- Verify: `POST /api/v1/verify`
- Validate: `POST /api/v1/validate`

## Deploy to Vercel
1. Import this repository.
2. Set `HG_SIGNING_SECRET` in Vercel Project Settings → Environment Variables. Use a random secret with at least 32 characters.
3. Redeploy.
4. Open `/api/v1/health`; expected JSON includes `"ok":true`.

## Local run
Node.js 20+:
```bash
HG_SIGNING_SECRET="use-a-random-secret-with-32-or-more-characters" npm start
```
Open `http://localhost:8787`.

## No database
Challenges and tokens are HMAC-signed and stateless. This avoids a database, but tokens remain reusable until expiry. Strict one-time-use validation requires storage.

## License
MIT.
