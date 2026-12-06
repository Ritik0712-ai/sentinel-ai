import pg from "pg";
export function createPool(url: string): pg.Pool {
  return new pg.Pool({ connectionString: url, max: 10 });
}
export async function pingDb(pool: pg.Pool): Promise<boolean> {
  try { await pool.query("select 1"); return true; } catch { return false; }
}
