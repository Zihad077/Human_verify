# HumanGuard

Open-source, database-free human-verification API for websites and Android apps.

## Public API
- Base URL: `https://stop-bots.vercel.app`
- Shared public key: `hg_public_v1`
- Health: `GET /api/v1/health`
- Challenge types: `GET /api/v1/challenge-types`
- Challenge: `POST /api/v1/challenge`
- Verify: `POST /api/v1/verify`
- Validate: `POST /api/v1/validate`

## Challenge engine
20 server-validated challenges across `visual`, `logic`, `memory`, `attention`, `language`, `spatial`, and `number`.
Request a random challenge with `{}` or choose a category/difficulty:
```json
{ "category": "visual", "difficulty": "medium" }
```
Use `random` or omit either field to let the API choose. Supported difficulties: `easy`, `medium`, `hard`, `random`.

## Verify
Send `challengeToken`, the selected option index as `answer`, and a SHA-256 `workNonce` calculated from `proofOfWork.seed` until the hash has the required leading zero bits.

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
Challenges and tokens are HMAC-signed and stateless. Tokens remain reusable until expiry; strict one-time-use validation requires storage.

## Current scope and limitations
The current engine uses text/symbol-based visual patterns, logic, memory, attention, language, spatial and number puzzles. It does not yet implement drag-and-drop, image recognition, audio challenges, or behavioral biometrics. Risk signals are limited to correct answer and proof-of-work success; this is not a guarantee against automated bots.

## License
MIT.
