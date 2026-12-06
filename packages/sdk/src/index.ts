import { randomUUID } from "node:crypto";

export interface SecurityEventInput {
  schema_version?: "1.0";
  event_id?: string;
  occurred_at?: string;
  type: string;
  outcome: "success" | "failure" | "unknown";
  source_severity?: "low" | "medium" | "high" | "critical";
  actor?: { id: string; type?: string };
  resource?: { id: string; type?: string };
  attributes?: Record<string, unknown>;
}

export interface Receipt { id: string; event_id: string; status: string; duplicate: boolean }
export interface IngestResponse { request_id: string; accepted: number; duplicates: number; receipts: Receipt[] }
export interface SdkOptions {
  endpoint: string;
  apiKey: string;
  maxBuffer?: number;
  maxRetries?: number;
  baseDelayMs?: number;
  fetchFn?: typeof fetch;
}

export class SentinelIngestError extends Error {
  constructor(public status: number, message: string, public permanent: boolean) { super(message); }
}

export class SentinelClient {
  private buf: Required<Pick<SecurityEventInput, "schema_version" | "event_id" | "occurred_at">> & SecurityEventInput extends never ? never : Array<SecurityEventInput & { schema_version: "1.0"; event_id: string; occurred_at: string }> = [];
  private maxBuf: number;
  private maxRetries: number;
  private baseDelay: number;
  private fetchFn: typeof fetch;
  private base: string;

  constructor(private opts: SdkOptions) {
    this.maxBuf = opts.maxBuffer ?? 200;
    this.maxRetries = opts.maxRetries ?? 3;
    this.baseDelay = opts.baseDelayMs ?? 100;
    this.fetchFn = opts.fetchFn ?? fetch;
    this.base = opts.endpoint.replace(/\/+$/, "");
  }

  private normalize(ev: SecurityEventInput) {
    return {
      ...ev,
      schema_version: "1.0" as const,
      event_id: ev.event_id ?? randomUUID(),
      occurred_at: ev.occurred_at ?? new Date().toISOString(),
    };
  }

  /** Enqueue event into bounded buffer. Drops oldest? No: fails closed when buffer full so callers know. */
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
    return this.sendBatch(batch);
  }

  async sendBatch(events: SecurityEventInput[]): Promise<IngestResponse> {
    const normalized = events.map((e) => this.normalize(e));
    let attempt = 0;
    while (true) {
      attempt++;
      try {
        const res = await this.fetchFn(`${this.base}/api/v1/ingest/events`, {
          method: "POST",
          headers: { "content-type": "application/json", authorization: `Bearer ${this.opts.apiKey}` },
          body: JSON.stringify({ events: normalized }),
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
    });
    if (!res.ok) throw new SentinelIngestError(res.status, `Receipt lookup failed (${res.status})`, res.status < 500);
    return res.json();
  }
}

/** Express-compatible middleware: emits safe access/auth-denial telemetry without reading raw request bodies. */
export function expressSecurityMiddleware(client: SentinelClient) {
  return (req: { method: string; path?: string; url?: string; user?: { id?: string } }, res: { statusCode: number; on: (ev: string, fn: () => void) => void }, next: () => void) => {
    res.on("finish", () => {
      if (res.statusCode === 401 || res.statusCode === 403 || res.statusCode === 429) {
        const type = res.statusCode === 429 ? "api.rate_limit_exceeded" : res.statusCode === 403 ? "authorization.denied" : "authentication.failure";
        void client.send({
          type,
          outcome: "failure",
          actor: req.user?.id ? { id: req.user.id, type: "user" } : undefined,
          resource: { id: (req.path ?? req.url ?? "/").split("?")[0]!, type: "http_endpoint" },
          attributes: { method: req.method, status_code: res.statusCode },
        }).catch(() => {});
      }
    });
    next();
  };
}

/** Next.js Route Handler wrapper: emits telemetry on auth/rate-limit failures. */
export function withSentinelNext<T extends Request>(client: SentinelClient, handler: (req: T) => Promise<Response>) {
  return async (req: T): Promise<Response> => {
    const res = await handler(req);
    if (res.status === 401 || res.status === 403 || res.status === 429) {
      const type = res.status === 429 ? "api.rate_limit_exceeded" : res.status === 403 ? "authorization.denied" : "authentication.failure";
      void client.send({
        type,
        outcome: "failure",
        resource: { id: new URL(req.url).pathname, type: "http_endpoint" },
        attributes: { method: req.method, status_code: res.status },
      }).catch(() => {});
    }
    return res;
  };
}
