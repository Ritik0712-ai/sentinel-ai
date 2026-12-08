# Sentinel AI — Cloud Beta Deployment & Voxora Integration Guide (₹0 Spend)

This runbook documents the verified zero-cost hosted beta architecture, free-tier quota boundaries, credential setup, Voxora telemetry integration, and rollback procedures.

---

## 1. Hosted Architecture & Free-Tier Eligibility Matrix

| Layer | Cloud Provider (Hosted Beta) | Local Profile (Preserved) | Free-Tier Quota & Zero-Spend Safety Guard |
|---|---|---|---|
| **Frontend** | Vercel Hobby (`apps/web`) | Next.js `127.0.0.1:3000` | Personal non-commercial portfolio use; same-origin `/api/*` rewrite to Render |
| **Backend + Worker** | Render Free Web Service (`sentinel-ai-api`) | Fastify `127.0.0.1:4000` + `@sentinel/worker` | **750 shared workspace instance-hours/month** (coexists with `voxora-api` via 15m idle spin-down; **0 keep-alive pings**) |
| **Database + Vector** | Neon Free PostgreSQL 17 + `pgvector` | Docker `pgvector:pg17` (`54329`) | Separate `sentinel-ai-beta` project; **100 CU-hours/mo**, **0.5–1 GB** storage; app hard-stops ingest at `450 MB` (`507`) |
| **Background Outbox** | Embedded Adaptive Worker (`EMBEDDED_WORKER_ENABLED=true`) | Standalone `@sentinel/worker` + `@sentinel/response-worker` | Event-driven 0ms wake on ingest/investigation; goes **dormant (0 SQL queries)** after 2 idle checks so Neon scales to zero in 5m |
| **LLM + Embeddings** | Cloudflare Workers AI (`@cf/meta/llama-3.1-8b-instruct-fast` + 384d `@cf/baai/bge-small-en-v1.5`) | Local Ollama (`qwen2.5:1.5b` + `all-minilm`) | **10,000 Neurons/day** free without credit card; app hard-caps at `AI_DAILY_REQUEST_LIMIT=120` (<15% of daily allowance; no paid fallback) |
| **Transactional Email** | Gmail REST API over HTTPS (`gmail.send` OAuth 2.0) | Gmail SMTP over TLS 465 (`Mailpit` in CI/tests) | No Cloud Billing linked; app hard-caps at `EMAIL_DAILY_QUOTA=50`/day & `8`/recipient/hour |

### Render Free Coexistence with Voxora (`voxora-api`)
- Inspection of `https://github.com/Ritik0712-ai/Voxora` (`render.yaml` and `client/src/api.js`) confirmed `voxora-api` runs on Render Free (`region: singapore`, `https://voxora-api-y050.onrender.com`) and sleeps after 15 minutes of inactivity.
- Render's 750 free instance-hours/month are shared across all free web services in your workspace. Because both `voxora-api` and `sentinel-ai-api` spin down after 15 minutes of inactivity and **never** use artificial uptime pingers, combined portfolio/beta traffic stays comfortably below 750 hours/month without disrupting Voxora.

---

## 2. Step-by-Step Provisioning & Credentials

### Step A — Provision Isolated Neon Free Database (`sentinel-ai-beta`)
Do **not** reuse Voxora's Neon database. Choose either automated API-key provisioning or Console UI:

1. **Automated (Recommended):**
   Put your **personal** Neon API key in the git-ignored `.env.neon.local` (`NEON_API_KEY=napi_...`, mode 0600), then run the read-only check first:
   ```bash
   node --env-file=.env.neon.local scripts/provision-neon.mjs --dry-run   # changes nothing
   node --env-file=.env.neon.local scripts/provision-neon.mjs             # provision
   ```
   Safety guarantees (enforced in code and unit-tested in `scripts/lib/neon-safety.test.mjs`):
   - Aborts unless the selected Neon organisation is verifiably on a **Free** plan (set `NEON_ORG_ID` if you have several).
   - Neon API access is **read-only except one `POST /projects`** creating the new `sentinel-ai-beta` project; no PATCH/PUT/DELETE exists, so Voxora's project, database and roles can never be touched.
   - `sentinel_app` / `sentinel_response` are created with **plain SQL** (not the Neon API, which grants `neon_superuser`), with strong random passwords generated before migrations, then verified from the catalog: no admin attributes, no role memberships, own no objects, cannot `CREATE ROLE`/`CREATE DATABASE`.
   - Refuses to migrate a non-empty, non-Sentinel database.
   - **No secret is printed.** Runtime URLs go to `.secrets/neon-runtime.env` and the migration-owner URL to `.secrets/neon-owner-migration.env` (both mode 0600 in a 0700, git-ignored directory; never overwritten).
   - Set only `APP_DATABASE_URL` (from `.secrets/neon-runtime.env`) on Render. The hosted API **rejects** `DATABASE_URL`, so owner credentials are never present at runtime.
2. **Resume:** if a step fails after the project is created, re-run the same command; it reuses the saved owner file and makes no further Neon API writes.

### Step B — Cloudflare Workers AI Credentials (₹0, No Card Required)
1. Sign in at https://dash.cloudflare.com -> **AI** -> **Workers AI** (copy your **Account ID** -> `CF_ACCOUNT_ID`).
2. Go to https://dash.cloudflare.com/profile/api-tokens -> **Create Token** -> **Create Custom Token**:
   - Permission: **Account** -> **Workers AI** -> **Read** (grants inference execution ONLY; zero DNS/R2/Workers edit permissions).
   - Account Resources: **Include** -> your account.
3. Save `CF_ACCOUNT_ID=...` and `CF_AI_API_TOKEN=...` in `.secrets/cloudflare-ai.env` (`chmod 600`, git-ignored) and verify live 384d embeddings, SSE streaming, and JSON report generation:
   ```bash
   node --env-file=.secrets/cloudflare-ai.env scripts/verify-cloudflare-ai.mjs
   ```
4. Copy `CF_ACCOUNT_ID` and `CF_AI_API_TOKEN` from `.secrets/cloudflare-ai.env` into Render's secret environment variables.

### Step C — Gmail REST API over HTTPS (`gmail.send` Only, ₹0, No Billing)
Render Free blocks outbound SMTP ports (`25`/`465`/`587`), so hosted Sentinel AI uses the Gmail REST API over HTTPS (`443`).
1. Open https://console.cloud.google.com/projectcreate and create a project (e.g. `sentinel-ai-mail`) — **do NOT link a billing account**.
2. Enable **Gmail API** at https://console.cloud.google.com/apis/library/gmail.googleapis.com.
3. Configure **Google Auth Platform**:
   - **Branding / Overview**: App name `Sentinel AI`, user support email `sentinelai.notification@gmail.com`, user type **External**.
   - **Data Access / Scopes**: Add `https://www.googleapis.com/auth/gmail.send` (do NOT add `gmail.readonly` or `mail.google.com`).
   - **Audience**: Click **Publish App** to switch Publishing status from *Testing* to **In production**.
     - *Why:* In *Testing* mode, Google forces `gmail.send` refresh tokens to expire every **7 days**. In *In production* mode, your personal single-sender authorization for `sentinelai.notification@gmail.com` yields a persistent refresh token without requiring public OAuth app verification (click *Advanced -> Go to Sentinel AI* once during your own sender consent).
4. Go to **Clients / Credentials** (https://console.cloud.google.com/apis/credentials) -> **Create Credentials** -> **OAuth client ID** -> Application type: **Desktop app**.
5. Run the local loopback helper on your Mac to authorise `sentinelai.notification@gmail.com` and obtain `GMAIL_OAUTH_REFRESH_TOKEN`:
   ```bash
   GMAIL_OAUTH_CLIENT_ID="your-client-id.apps.googleusercontent.com" \
   GMAIL_OAUTH_CLIENT_SECRET="your-client-secret" \
   node scripts/gmail-oauth-setup.mjs
   ```

### Step D — Deploy Backend on Render Free (`sentinel-ai-api`)
1. At https://dashboard.render.com -> **New** -> **Web Service** (or **Blueprint** using root `render.yaml`), connect `Ritik0712-ai/sentinel-ai`:
   - **Name:** `sentinel-ai-api`
   - **Region:** `Singapore (Southeast Asia)`
   - **Plan:** `Free`
   - **Build Command:** `corepack enable && pnpm install --frozen-lockfile && pnpm --filter @sentinel/config build && pnpm --filter @sentinel/database build && pnpm --filter @sentinel/ai build && pnpm --filter @sentinel/worker build && pnpm --filter @sentinel/api build`
   - **Start Command:** `node apps/api/dist/server.js`
   - **Health Check Path:** `/healthz`
2. Set the secret environment variables listed in Section 3 below.

### Step E — Deploy Frontend on Vercel Hobby (`apps/web`)
1. At https://vercel.com/new (Hobby account), import `Ritik0712-ai/sentinel-ai`:
   - **Root Directory:** `apps/web`
   - **Framework Preset:** `Next.js`
   - **Environment Variable:**
     `API_ORIGIN=https://<your-sentinel-ai-api>.onrender.com` *(no trailing slash)*
2. Deploy to obtain your HTTPS subdomain (`https://<project>.vercel.app`), then set `PUBLIC_BASE_URL=https://<project>.vercel.app` on Render and trigger one Render redeploy.

---

## 3. Complete Hosted Environment Checklist

### Render (`sentinel-ai-api`)
| Variable | Hosted Value / Source |
|---|---|
| `NODE_VERSION` | `22` |
| `NODE_ENV` | `production` |
| `APP_ENV` | `hosted_beta` |
| `PUBLIC_BASE_URL` | `https://<your-vercel-app>.vercel.app` |
| `TRUSTED_PROXY` | `true` |
| `AUTH_SECRET` | Fresh `openssl rand -hex 32` (never reuse local dev secret) |
| `APP_DATABASE_URL` | Neon `sentinel_app` **pooled** (`-pooler`) URL from `.secrets/neon-runtime.env` (`?sslmode=require`). **Do not set `DATABASE_URL`** (rejected in hosted_beta). |
| `DB_POOL_MAX` | `5` |
| `DB_STORAGE_WARN_MB` | `250` |
| `DB_STORAGE_HARD_LIMIT_MB` | `450` |
| `REGISTRATION_MODE` | `invite_only` |
| `REGISTRATION_ALLOWED_EMAILS` | Your verified admin Gmail address (initial bootstrap owner) |
| `HOSTED_MAX_ACCOUNTS` | `10` |
| `RESPONSE_EXECUTION_ENABLED` | `false` |
| `EMBEDDED_WORKER_ENABLED` | `true` |
| `WORKER_CONCURRENCY` | `1` |
| `AI_PROVIDER` | `cloudflare` |
| `CF_ACCOUNT_ID` | Cloudflare Account ID |
| `CF_AI_API_TOKEN` | Cloudflare `Workers AI: Read` API token |
| `CF_AI_MODEL` | `@cf/meta/llama-3.1-8b-instruct-fast` |
| `CF_AI_EMBED_MODEL` | `@cf/baai/bge-small-en-v1.5` |
| `AI_DAILY_REQUEST_LIMIT` | `120` |
| `AI_USER_HOURLY_LIMIT` | `25` |
| `AI_MAX_CONCURRENCY` | `1` |
| `MAIL_PROVIDER` | `gmail_api` |
| `GMAIL_OAUTH_CLIENT_ID` | Google Desktop OAuth Client ID |
| `GMAIL_OAUTH_CLIENT_SECRET` | Google Desktop OAuth Client Secret |
| `GMAIL_OAUTH_REFRESH_TOKEN` | Token from `node scripts/gmail-oauth-setup.mjs` |
| `GMAIL_SENDER_EMAIL` | `sentinelai.notification@gmail.com` |
| `MAIL_FROM` | `Sentinel AI <sentinelai.notification@gmail.com>` |
| `EMAIL_DAILY_QUOTA` | `50` |
| `EMAIL_RECIPIENT_HOURLY_LIMIT` | `8` |

### Vercel (`apps/web`)
| Variable | Hosted Value |
|---|---|
| `API_ORIGIN` | `https://<your-sentinel-ai-api>.onrender.com` |

---

## 4. Voxora Integration Readiness (`https://github.com/Ritik0712-ai/Voxora`)

### Repository Audit Finding
- Read-only inspection of `Ritik0712-ai/Voxora` (`server/` Express 4.22 API + `client/` Vite SPA) confirmed **zero pre-existing Sentinel AI telemetry hooks**.
- Per safety directive, Voxora's production repository and Render service (`voxora-api-y050.onrender.com`) have **not** been modified or redeployed.

### Automated Provisioning & Verification
Once your hosted Sentinel AI beta account is verified and TOTP is enabled, run:
```bash
HOSTED_BASE_URL="https://<your-vercel-app>.vercel.app" \
BETA_OWNER_EMAIL="your@gmail.com" \
BETA_OWNER_PASSWORD="..." \
BETA_OWNER_TOTP_SECRET="..." \
node scripts/provision-voxora-integration.mjs
```
This registers **Voxora** (`development` environment), issues a scoped `snt_live_...` credential (`ingest:events` only), and verifies the complete pipeline:
`Voxora synthetic auth events -> HTTPS /api/v1/ingest/events -> 202 durable receipt -> Neon PostgreSQL -> embedded worker -> RULE-01/02 detection -> incident correlation -> Cloudflare Workers AI investigation -> Copilot`.

### Drop-In Express Helper for Voxora (`server/` — Optional When Authorised)
Send only structured security events (never send TTS text, audio files, passwords, JWTs, or raw request bodies):
```js
// Minimal fire-and-forget HTTPS telemetry emitter for Voxora (Node 20+ native fetch)
import crypto from "node:crypto";

export function emitSentinelSecurityEvent({ type, outcome, actorId, resourceId, ip }) {
  const url = process.env.SENTINEL_INGEST_URL; // https://<sentinel-app>.vercel.app/api/v1/ingest/events
  const key = process.env.SENTINEL_INGEST_KEY; // snt_live_...
  if (!url || !key) return;

  fetch(url, {
    method: "POST",
    headers: { authorization: `Bearer ${key}`, "content-type": "application/json" },
    body: JSON.stringify({
      events: [{
        schema_version: "1.0",
        event_id: crypto.randomUUID(),
        occurred_at: new Date().toISOString(),
        type,
        outcome,
        ...(actorId ? { actor: { id: String(actorId), type: "user" } } : {}),
        ...(resourceId ? { resource: { type: "endpoint", id: String(resourceId) } } : {}),
        attributes: ip ? { ip } : {},
      }],
    }),
    signal: AbortSignal.timeout(4000),
  }).catch(() => { /* non-blocking: never disrupt Voxora TTS requests */ });
}
```

---

## 5. Rollback & Redeployment Runbook
- **Stateless Application Rollback:** Revert to the last verified deployment commit in Render (**Deploys -> Rollback**) and Vercel (**Deployments -> Instant Rollback**).
- **Database Schema Changes:** Additive migrations (`0001`..`0017`) are backward-compatible and tracked in `public._migrations`; use forward-only compensating migrations rather than destructive drops.
- **Emergency Kill Switches:**
  - Set `REGISTRATION_MODE=closed` on Render to halt all new signups immediately.
  - Activate an **Automation Freeze** in `/app/[orgId]/responses` or keep `RESPONSE_EXECUTION_ENABLED=false`.
  - Revoke any compromised SDK ingest key immediately in `/app/[orgId]` (`Credentials -> Revoke`).
