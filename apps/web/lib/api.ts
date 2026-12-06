export interface ApiResult<T = any> { ok: boolean; status: number; data: T }
export async function api<T = any>(method: string, url: string, body?: unknown): Promise<ApiResult<T>> {
  const r = await fetch(url, {
    method, credentials: "same-origin",
    headers: body !== undefined ? { "content-type": "application/json" } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data: any = null;
  try { data = await r.json(); } catch { /* 204 or empty */ }
  return { ok: r.ok, status: r.status, data };
}
export const errMsg = (r: ApiResult) => r.data?.error?.message ?? r.data?.message ?? `Request failed (${r.status})`;
