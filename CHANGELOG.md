# Changelog

## 3.0.0
- Replaced the six generic object-identification prompts with 20 server-validated puzzle challenges.
- Added visual patterns, logic, memory, attention, language, spatial and number-sequence categories.
- Added random/category/difficulty selection to `POST /api/v1/challenge`.
- Added `GET /api/v1/challenge-types`.
- Updated live demo with category and difficulty selectors.
- Expanded README and AI-readable API documentation.
- Kept the stateless HMAC token model and no-database deployment.
- Explicitly documented challenge types that are not yet implemented.
