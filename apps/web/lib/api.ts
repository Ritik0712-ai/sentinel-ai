export interface ApiResult<T = any> {
  ok: boolean;
  status: number;
  data: T;
  networkError?: boolean;
}

export async function api<T = any>(method: string, url: string, body?: unknown): Promise<ApiResult<T>> {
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
      /* 204 or empty */
    }
    return { ok: r.ok, status: r.status, data };
  } catch {
    return {
      ok: false,
      status: 0,
      networkError: true,
      data: {
        error: {
          code: "network_error",
          message: "Network error — unable to reach Sentinel AI server. Check your connection and try again.",
        },
      } as T,
    };
  }
}

export const errCode = (r: ApiResult): string =>
  String(r.data?.error?.code ?? r.data?.code ?? (r.networkError ? "network_error" : ""));

export const errMsg = (r: ApiResult): string =>
  r.data?.error?.message ?? r.data?.message ?? `Request failed (${r.status})`;
