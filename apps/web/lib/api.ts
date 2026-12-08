export interface ApiResult<T = any> {
  ok: boolean;
  status: number;
  data: T;
  networkError?: boolean;
  coldStart?: boolean;
}

export async function api<T = any>(method: string, url: string, body?: unknown): Promise<ApiResult<T>> {
  const isIdempotent = method.toUpperCase() === "GET";
  const maxAttempts = isIdempotent ? 2 : 1;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const r = await fetch(url, {
        method,
        credentials: "same-origin",
        headers: body !== undefined ? { "content-type": "application/json" } : undefined,
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });
      let data: any = null;
      try {
        data = await r.json();
      } catch {
        /* 204 or gateway HTML during cold start */
      }

      const isGatewayColdStart =
        (r.status === 502 || r.status === 504 || (r.status === 503 && data === null)) &&
        !data?.error?.code;

      if (isGatewayColdStart) {
        if (attempt < maxAttempts) {
          await new Promise((res) => setTimeout(res, 2500));
          continue;
        }
        return {
          ok: false,
          status: r.status,
          coldStart: true,
          data: {
            error: {
              code: "backend_cold_start",
              message:
                "Cloud backend is waking from free-tier idle sleep (~30–45s on Render Free). Wait a few seconds and retry.",
            },
          } as T,
        };
      }

      return { ok: r.ok, status: r.status, data };
    } catch {
      if (attempt < maxAttempts) {
        await new Promise((res) => setTimeout(res, 2000));
        continue;
      }
      return {
        ok: false,
        status: 0,
        networkError: true,
        data: {
          error: {
            code: "network_error",
            message: "Network error — unable to reach Sentinel AI server. If the free cloud backend is waking from idle sleep, retry in 15–30 seconds.",
          },
        } as T,
      };
    }
  }

  return {
    ok: false,
    status: 0,
    networkError: true,
    data: { error: { code: "network_error", message: "Request failed." } } as T,
  };
}

export const errCode = (r: ApiResult): string =>
  String(r.data?.error?.code ?? r.data?.code ?? (r.coldStart ? "backend_cold_start" : r.networkError ? "network_error" : ""));

export const errMsg = (r: ApiResult): string =>
  r.data?.error?.message ?? r.data?.message ?? `Request failed (${r.status})`;
