import Link from "next/link";
import { LandingNavbar } from "../../components/landing/LandingNavbar";

export const metadata = {
  title: "Sentinel AI Documentation — SDK, Architecture, Security & Privacy",
};

export default function DocsPage() {
  return (
    <div className="lp-root">
      <LandingNavbar />
      <main className="lp-container" style={{ padding: "48px 24px 80px", maxWidth: 960 }}>
        <div className="lp-eyebrow">Developer &amp; Security Reference</div>
        <h1 className="lp-h1" style={{ fontSize: 38 }}>Sentinel AI Documentation</h1>
        <p className="lp-lead">
          Authoritative quickstart, TypeScript SDK reference, deterministic detection catalogue, privacy boundary, and acceptable-use terms for the R1 Local Flagship release.
        </p>

        <section className="lp-panel" id="quickstart" style={{ marginBottom: 20 }}>
          <h2 style={{ marginTop: 0 }}>1. Local Flagship Quickstart</h2>
          <p style={{ color: "var(--mut)", margin: 0 }}>
            Requirements: Node.js 22+, pnpm 12+, Docker Compose (PostgreSQL 17 + pgvector; Mailpit optional for automated test suites), authenticated Gmail SMTP (TLS 465 App Password in `.env`), and local Ollama (`qwen2.5:1.5b` and `all-minilm`).
          </p>
          <div className="md-code">
            <pre style={{ margin: 0 }}>{`./scripts/install-local.sh
./scripts/sentinel-local.sh start   # API :4000 & Web :3000
OLLAMA_HOST=127.0.0.1:11434 ollama serve
ollama pull qwen2.5:1.5b && ollama pull all-minilm`}</pre>
          </div>
        </section>

        <section className="lp-panel" id="endpoint" style={{ marginBottom: 20 }}>
          <h2 style={{ marginTop: 0 }}>1b. Local-First Endpoint Agent (v3.0)</h2>
          <p style={{ color: "var(--mut)", margin: 0 }}>
            Run the non-root native Python agent (<code>agents/sentinel-agent/sentinel_agent.py</code>) directly on your host to collect hardware inventory, listening ports, active ESTABLISHED TCP connections, periodic process snapshots, OS security checks, Homebrew software inventory, and authorized-path SHA-256 FIM.
          </p>
          <div className="md-code">
            <pre style={{ margin: 0 }}>{`python3 agents/sentinel-agent/sentinel_agent.py enroll \\
  --api-url http://127.0.0.1:3000/api/v1/endpoint/ingest \\
  --device-id <DEVICE_ID> --token <SNT_DEV_TOKEN>
python3 agents/sentinel-agent/sentinel_agent.py once`}</pre>
          </div>
        </section>

        <section className="lp-panel" id="sdk" style={{ marginBottom: 20 }}>
          <h2 style={{ marginTop: 0 }}>2. TypeScript SDK (`@sentinel/sdk`)</h2>
          <p style={{ color: "var(--mut)", margin: 0 }}>
            Exports <code>SentinelClient</code> (<code>send</code>, <code>sendBatch</code>, <code>enqueue</code>, <code>flush</code>, <code>heartbeat</code>, <code>getReceipt</code>), <code>expressSecurityMiddleware</code>, and <code>withSentinelNext</code>. Ingest keys (<code>snt_live_*</code>) are server-only bearer credentials verified by SHA-256 digest.
          </p>
          <div className="md-code">
            <pre style={{ margin: 0 }}>{`POST /api/v1/ingest/events
{
  "events": [{
    "schema_version": "1.0",
    "event_id": "stable-source-uuid",
    "occurred_at": "2026-12-06T10:30:00Z",
    "type": "authentication.failure",
    "outcome": "failure",
    "actor": { "id": "user-1", "type": "user" },
    "resource": { "id": "/login", "type": "endpoint" },
    "attributes": { "ip": "203.0.113.42" }
  }]
}`}</pre>
          </div>
        </section>

        <section className="lp-panel" id="rules" style={{ marginBottom: 20 }}>
          <h2 style={{ marginTop: 0 }}>3. Deterministic Rule Catalogue (`RULE-01`–`RULE-15`)</h2>
          <p style={{ color: "var(--mut)", margin: 0 }}>
            Evaluated in `@sentinel/worker` using SQL window queries and versioned context snapshots: repeated auth failures (`RULE-01`), login after failures (`RULE-02`), unapproved context IP (`RULE-03`), unexpected privileged role (`RULE-04`), permission change (`RULE-05`), repeated denials (`RULE-06`), request bursts (`RULE-07`), rate-limit exceeded (`RULE-08`), sensitive resource conflict (`RULE-09`), bulk export (`RULE-10`), unapproved admin change (`RULE-11`), policy weakening (`RULE-12`), correlated auth + sensitive change (`RULE-13`), correlated privilege + access (`RULE-14`), and missing integration heartbeat (`RULE-15`).
          </p>
        </section>

        <section className="lp-panel" id="security" style={{ marginBottom: 20 }}>
          <h2 style={{ marginTop: 0 }}>4. Security Posture &amp; Release Scope</h2>
          <p style={{ color: "var(--mut)", margin: 0 }}>
            Enforces Better Auth verified sessions, mandatory TOTP for Owner/Admin/Security Manager roles, 5-minute step-up re-authentication, 7-role RBAC + per-application grants, 45 PostgreSQL <code>FORCE ROW LEVEL SECURITY</code> tables under non-owner runtime roles (<code>sentinel_app</code>, <code>sentinel_response</code>), SHA-256 hash-chained append-only audit logs, and AES-256-CBC encrypted backups. Independent external penetration testing and commercial compliance certifications (SOC 2 / ISO 27001) are not claimed.
          </p>
        </section>

        <section className="lp-panel" id="privacy" style={{ marginBottom: 20 }}>
          <h2 style={{ marginTop: 0 }}>5. Privacy &amp; Local Data Boundary</h2>
          <p style={{ color: "var(--mut)", margin: 0 }}>
            In the local R1 profile, all authentication records, ingested security events, vector embeddings, and AI Copilot conversations remain in your local PostgreSQL container and loopback Ollama process. Ingress schemas automatically redact fields matching <code>password</code>, <code>secret</code>, <code>token</code>, <code>api_key</code>, <code>authorization</code>, and <code>cookie</code>. Do not submit real regulated customer personal data until legal, KMS, and compliance gates are completed.
          </p>
        </section>

        <section className="lp-panel" id="acceptable-use">
          <h2 style={{ marginTop: 0 }}>6. Acceptable Use &amp; Terms</h2>
          <p style={{ color: "var(--mut)", margin: 0 }}>
            Sentinel AI may only be used to monitor and protect applications you own or are explicitly authorised to operate. Offensive testing against third parties, bypassing security controls, or executing unapproved external actions is prohibited. R1 response execution is restricted to allowlisted session revocation on authorised target adapters.
          </p>
          <div style={{ marginTop: 14, display: "flex", gap: 10 }}>
            <Link href="/" className="lp-btn-secondary">← Back to Landing Page</Link>
            <Link href="/signup" className="lp-btn-primary">Create Local Account</Link>
          </div>
        </section>
      </main>
    </div>
  );
}
