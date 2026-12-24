# Privacy Policy & Telemetry Disclosure

## Data Minimization Principle
Sentinel AI is designed to collect **security metadata only**. It must never collect or transmit:
- Passwords, JWTs, session cookies, API keys, or private cryptographic keys.
- Keystrokes, screenshots, clipboard contents, or browser histories.
- Private file contents, raw packet payloads, raw HTTP request bodies, or raw container environment variable values.

## Local Mode vs Hosted Beta Mode
- **Local Mode (`development` / loopback default):** All application telemetry, endpoint snapshots, PostgreSQL storage, and Ollama AI inference remain on your machine. No endpoint data leaves localhost unless you explicitly run an optional external lookup (e.g., OSV API).
- **Hosted Beta Mode (`hosted_beta`):** Strictly capped at 10 accounts with `invite_only` registration. Metadata-only telemetry sent to the authorized HTTPS backend is stored in an isolated PostgreSQL 17 database (`FORCE ROW LEVEL SECURITY`). Production monitoring and autonomous host response execution are disabled.

## Pseudonymous Actor Identifiers
General-purpose application integrations derive actor IDs locally using an application-scoped HMAC secret (`SENTINEL_ACTOR_HMAC_KEY`), emitting pseudonymous `usr_<hmac>` identifiers rather than raw email addresses.

## Retention, Export & Erasure
Workspace owners can configure telemetry and report retention days, download structured PDF/JSON archives (owner + step-up MFA), and erase scoped project or workspace data under **Reports & Retention**.
