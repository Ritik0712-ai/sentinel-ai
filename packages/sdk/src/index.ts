import { createHmac, randomUUID } from "node:crypto";

export type MonitoringMode = "TEST" | "STAGING" | "PRODUCTION";

export interface SecurityEventInput {
  schema_version?: "1.0";
  event_id?: string;
  occurred_at?: string;
  type: string;
  outcome: "success" | "failure" | "unknown";
  source_severity?: "low" | "medium" | "high" | "critical";
  actor?: { id: string; type?: string };
  /** Optional raw identifier (e.g. email or internal user ID) — pseudonymised via keyed HMAC before leaving the app. */
  rawActorIdentifier?: string;
  resource?: { id: string; type?: string };
  attributes?: Record<string, unknown>;
}

export interface Receipt { id: string; event_id: string; status: string; duplicate: boolean }
export interface IngestResponse { request_id: string; accepted: number; duplicates: number; receipts: Receipt[] }

export interface SdkOptions {
  endpoint: string;
  apiKey: string;
  /** Explicit monitoring mode. TEST allows optional testAllowlist; STAGING & PRODUCTION monitor all users automatically. */
  mode?: MonitoringMode;
  /** Application namespace for stable, app-scoped pseudonymous actor IDs (e.g. "voxora", "storeit"). */
  appNamespace?: string;
  /** Secret key for HMAC-SHA256 actor pseudonymisation (never sent to Sentinel). */
  actorHmacSecret?: string;
  /** Optional allowlist of raw identifiers (e.g. synthetic test emails) honoured ONLY in TEST mode. */
  testAllowlist?: string[];
  /** Sampling rate (0.0–1.0) for high-volume low-risk events such as resource.accessed / integration.heartbeat. */
  lowRiskSampleRate?: number;
  /** Client-side rate limit (events/sec) to isolate telemetry from host app load. */
  maxEventsPerSecond?: number;
  maxBuffer?: number;
  maxRetries?: number;
  baseDelayMs?: number;
  requestTimeoutMs?: number;
  fetchFn?: typeof fetch;
}

export class SentinelIngestError extends Error {
  constructor(public status: number, message: string, public permanent: boolean) { super(message); }
}

const LOW_RISK_EVENT_TYPES = new Set(["resource.accessed", "integration.heartbeat"]);
const SENSITIVE_KEY_RE = /^(password|passwd|secret|token|access_?token|refresh_?token|api_?key|authorization|bearer|jwt|cookie|session_?cookie|private_?key|credential|file_?content|file_?body|raw_?body|email|user_?email|actor_?email)$/i;
const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;

/**
 * Generates a stable, application-scoped pseudonymous actor ID using keyed HMAC-SHA256.
 * Raw emails or PII are never transmitted to Sentinel AI.
 */
export function pseudonymizeActor(
  rawIdentifier: string,
  opts: { hmacSecret: string; appNamespace?: string; prefix?: string },
): string {
  const normalized = rawIdentifier.trim().toLowerCase();
  const ns = (opts.appNamespace ?? "default").trim().toLowerCase();
  const digest = createHmac("sha256", opts.hmacSecret)
    .update(`${ns}:${normalized}`)
    .digest("hex")
    .slice(0, 24);
  return `${opts.prefix ?? "usr"}_${digest}`;
}

/** Recursively scrubs sensitive keys and raw email addresses from event attributes before transmission. */
export function scrubAttributes(input: Record<string, unknown> | undefined, depth = 0): Record<string, unknown> | undefined {
  if (!input || depth > 5) return undefined;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(input)) {
    if (SENSITIVE_KEY_RE.test(k)) {
      out[k] = "[REDACTED]";
      continue;
    }
    if (typeof v === "string") {
      out[k] = v.replace(EMAIL_RE, "[REDACTED_EMAIL]").slice(0, 1024);
    } else if (v && typeof v === "object" && !Array.isArray(v)) {
      out[k] = scrubAttributes(v as Record<string, unknown>, depth + 1);
    } else {
      out[k] = v;
    }
  }
  return out;
}

type NormalizedEvent = Omit<SecurityEventInput, "rawActorIdentifier"> & {
  schema_version: "1.0";
  event_id: string;
  occurred_at: string;
};

export class SentinelClient {
  private buf: NormalizedEvent[] = [];
  private maxBuf: number;
  private maxRetries: number;
  private baseDelay: number;
  private timeoutMs: number;
  private fetchFn: typeof fetch;
  private base: string;
  private mode: MonitoringMode;
  private appNamespace: string;
  private actorHmacSecret?: string;
  private testAllowlist: Set<string> | null;
  private lowRiskSampleRate: number;
  private maxEventsPerSecond: number;
  private windowStart = Date.now();
  private windowCount = 0;
  private flushing = false;
  public droppedCount = 0;

  constructor(private opts: SdkOptions) {
    this.maxBuf = opts.maxBuffer ?? 200;
    this.maxRetries = opts.maxRetries ?? 3;
    this.baseDelay = opts.baseDelayMs ?? 100;
    this.timeoutMs = opts.requestTimeoutMs ?? 4000;
    this.fetchFn = opts.fetchFn ?? fetch;
    this.base = opts.endpoint.replace(/\/+$/, "");
    this.mode = opts.mode ?? "TEST";
    this.appNamespace = opts.appNamespace ?? "default";
    this.actorHmacSecret = opts.actorHmacSecret;
    this.lowRiskSampleRate = Math.max(0, Math.min(1, opts.lowRiskSampleRate ?? 1.0));
    this.maxEventsPerSecond = Math.max(1, opts.maxEventsPerSecond ?? 50);
    // Optional testAllowlist is ONLY enforced in TEST mode; STAGING & PRODUCTION monitor all users.
    this.testAllowlist =
      this.mode === "TEST" && opts.testAllowlist && opts.testAllowlist.length > 0
        ? new Set(opts.testAllowlist.map((s) => s.trim().toLowerCase()).filter(Boolean))
        : null;
  }

  /** Helper to derive a stable, app-scoped pseudonymous actor ID using this client's configured HMAC key. */
  pseudonymize(rawIdentifier: string): string {
    if (!this.actorHmacSecret) {
      throw new Error("actorHmacSecret is required to pseudonymize raw identifiers");
    }
    return pseudonymizeActor(rawIdentifier, { hmacSecret: this.actorHmacSecret, appNamespace: this.appNamespace });
  }

  private allowRate(): boolean {
    const now = Date.now();
    if (now - this.windowStart >= 1000) {
      this.windowStart = now;
      this.windowCount = 0;
    }
    if (this.windowCount >= this.maxEventsPerSecond) return false;
    this.windowCount++;
    return true;
  }

  private shouldCapture(ev: SecurityEventInput): boolean {
    if (this.testAllowlist) {
      const candidate = (ev.rawActorIdentifier ?? ev.actor?.id ?? "").trim().toLowerCase();
      if (!candidate || !this.testAllowlist.has(candidate)) return false;
    }
    if (LOW_RISK_EVENT_TYPES.has(ev.type) && this.lowRiskSampleRate < 1.0) {
      if (Math.random() > this.lowRiskSampleRate) return false;
    }
    return true;
  }

  private normalize(ev: SecurityEventInput): NormalizedEvent {
    const { rawActorIdentifier, attributes, actor, ...rest } = ev;
    let resolvedActor = actor;
    if (rawActorIdentifier) {
      if (this.actorHmacSecret) {
        resolvedActor = { id: this.pseudonymize(rawActorIdentifier), type: actor?.type ?? "user" };
      } else if (EMAIL_RE.test(rawActorIdentifier)) {
        EMAIL_RE.lastIndex = 0;
        throw new Error("Refusing to transmit raw email without actorHmacSecret configured");
      } else {
        resolvedActor = { id: rawActorIdentifier, type: actor?.type ?? "user" };
      }
    } else if (resolvedActor?.id && EMAIL_RE.test(resolvedActor.id)) {
      EMAIL_RE.lastIndex = 0;
      if (!this.actorHmacSecret) {
        throw new Error("Refusing to transmit raw email in actor.id without actorHmacSecret configured");
      }
      resolvedActor = { id: this.pseudonymize(resolvedActor.id), type: resolvedActor.type ?? "user" };
    }

    const cleanedAttrs = scrubAttributes(attributes);
    return {
      ...rest,
      ...(resolvedActor ? { actor: resolvedActor } : {}),
      attributes: { ...(cleanedAttrs ?? {}), monitoring_mode: this.mode },
      schema_version: "1.0" as const,
      event_id: ev.event_id ?? randomUUID(),
      occurred_at: ev.occurred_at ?? new Date().toISOString(),
    };
  }

  /**
   * Non-blocking, bounded, rate-limited background tracking.
   * Never throws into host application request handlers.
   */
  track(ev: SecurityEventInput): boolean {
    try {
      if (!this.shouldCapture(ev)) return false;
      if (!this.allowRate()) { this.droppedCount++; return false; }
      const n = this.normalize(ev);
      if (this.buf.length >= this.maxBuf) {
        this.buf.shift(); // bounded memory under backpressure
        this.droppedCount++;
      }
      this.buf.push(n);
      void this.flushAsync();
      return true;
    } catch {
      this.droppedCount++;
      return false;
    }
  }

  private async flushAsync(): Promise<void> {
    if (this.flushing || this.buf.length === 0) return;
    this.flushing = true;
    try {
      while (this.buf.length > 0) {
        const batch = this.buf.splice(0, 50);
        await this.sendNormalizedBatch(batch);
      }
    } catch {
      /* isolated from host app */
    } finally {
      this.flushing = false;
    }
  }

  /** Enqueue event into bounded buffer. Fails closed when buffer full so callers know. */
  enqueue(ev: SecurityEventInput): string {
    if (this.buf.length >= this.maxBuf) throw new Error("Sentinel SDK buffer full");
    const n = this.normalize(ev);
    this.buf.push(n);
    return n.event_id;
  }

  async send(ev: SecurityEventInput): Promise<IngestResponse> {
    return this.sendBatch([ev]);
  }

  async heartbeat(attributes?: Record<string, unknown>): Promise<IngestResponse> {
    return this.send({ type: "integration.heartbeat", outcome: "success", attributes });
  }

  async flush(): Promise<IngestResponse | null> {
    if (this.buf.length === 0) return null;
    const batch = this.buf.splice(0, 100);
    return this.sendNormalizedBatch(batch);
  }

  async sendBatch(events: SecurityEventInput[]): Promise<IngestResponse> {
    const normalized = events.map((e) => this.normalize(e));
    return this.sendNormalizedBatch(normalized);
  }

  private async sendNormalizedBatch(normalized: NormalizedEvent[]): Promise<IngestResponse> {
    let attempt = 0;
    while (true) {
      attempt++;
      try {
        const res = await this.fetchFn(`${this.base}/api/v1/ingest/events`, {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${this.opts.apiKey}` },
          body: JSON.stringify({ events: normalized }),
          signal: AbortSignal.timeout(this.timeoutMs),
        });
        if (res.ok) return (await res.json()) as IngestResponse;
        const transient = res.status === 429 || res.status >= 500;
        if (!transient || attempt > this.maxRetries) {
          throw new SentinelIngestError(res.status, `Ingest failed (${res.status})`, !transient);
        }
      } catch (e) {
        if (e instanceof SentinelIngestError && e.permanent) throw e;
        if (attempt > this.maxRetries) throw e;
      }
      const jitter = Math.floor(Math.random() * 25);
      await new Promise((r) => setTimeout(r, this.baseDelay * 2 ** (attempt - 1) + jitter));
    }
  }

  async getReceipt(receiptId: string) {
    const res = await this.fetchFn(`${this.base}/api/v1/ingest/receipts/${encodeURIComponent(receiptId)}`, {
      headers: { authorization: `Bearer ${this.opts.apiKey}` },
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (!res.ok) throw new SentinelIngestError(res.status, `Receipt lookup failed (${res.status})`, res.status < 500);
    return res.json();
  }
}

export interface MiddlewareOptions {
  /** Extract an internal user ID or email from the request; automatically pseudonymised via client.actorHmacSecret. */
  getActor?: (req: any) => string | undefined;
  /** Path prefixes treated as administrative/restricted endpoints (default: ["/admin", "/api/admin"]). */
  adminPrefixes?: string[];
}

/**
 * Express-compatible security telemetry middleware.
 * Automatically captures 401/403/429/5xx and restricted admin-route denials asynchronously
 * without reading raw request bodies, cookies, or tokens.
 */
export function expressSecurityMiddleware(client: SentinelClient, opts: MiddlewareOptions = {}) {
  const adminPrefixes = opts.adminPrefixes ?? ["/admin", "/api/admin", "/internal"];
  return (
    req: { method: string; path?: string; url?: string; user?: { id?: string; email?: string } },
    res: { statusCode: number; on: (ev: string, fn: () => void) => void },
    next: () => void,
  ) => {
    res.on("finish", () => {
      const code = res.statusCode;
      const path = (req.path ?? req.url ?? "/").split("?")[0] ?? "/";
      const isAdminPath = adminPrefixes.some((p) => path.startsWith(p));
      if (code === 401 || code === 403 || code === 429 || code >= 500) {
        const type =
          code === 429 ? "api.rate_limit_exceeded"
          : code >= 500 ? "api.error_spike"
          : code === 403 ? "authorization.denied"
          : "authentication.failure";
        const rawActor = opts.getActor ? opts.getActor(req) : (req.user?.id ?? req.user?.email);
        client.track({
          type,
          outcome: "failure",
          rawActorIdentifier: rawActor,
          resource: { id: path, type: "http_endpoint" },
          attributes: { method: req.method, status_code: code, admin_route: isAdminPath },
        });
      }
    });
    next();
  };
}

/** Next.js Route Handler wrapper: emits non-blocking security telemetry on 401/403/429/5xx. */
export function withSentinelNext<T extends Request>(
  client: SentinelClient,
  handler: (req: T) => Promise<Response>,
  opts: MiddlewareOptions = {},
) {
  const adminPrefixes = opts.adminPrefixes ?? ["/admin", "/api/admin"];
  return async (req: T): Promise<Response> => {
    const res = await handler(req);
    const code = res.status;
    if (code === 401 || code === 403 || code === 429 || code >= 500) {
      const path = new URL(req.url).pathname;
      const isAdminPath = adminPrefixes.some((p) => path.startsWith(p));
      const type =
        code === 429 ? "api.rate_limit_exceeded"
        : code >= 500 ? "api.error_spike"
        : code === 403 ? "authorization.denied"
        : "authentication.failure";
      client.track({
        type,
        outcome: "failure",
        rawActorIdentifier: opts.getActor ? opts.getActor(req) : undefined,
        resource: { id: path, type: "http_endpoint" },
        attributes: { method: req.method, status_code: code, admin_route: isAdminPath },
      });
    }
    return res;
  };
}
