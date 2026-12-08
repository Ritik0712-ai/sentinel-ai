import pg from "pg";

export interface PoolOptions {
  max?: number;
  idleTimeoutMillis?: number;
  connectionTimeoutMillis?: number;
}

/**
 * Serverless-safe PostgreSQL connection pool (compatible with local Docker Postgres and Neon scale-to-zero / PgBouncer).
 * Attaches an idle-client error listener so Neon scale-to-zero socket terminations recover automatically without crashing Node.
 */
export function createPool(url: string, opts: PoolOptions = {}): pg.Pool {
  const pool = new pg.Pool({
    connectionString: url,
    max: opts.max ?? 10,
    idleTimeoutMillis: opts.idleTimeoutMillis ?? 20_000,
    connectionTimeoutMillis: opts.connectionTimeoutMillis ?? 15_000,
    keepAlive: true,
  });
  pool.on("error", () => {
    // Neon serverless scale-to-zero closes idle TCP sockets; pg.Pool automatically evicts and reconnects on next query.
  });
  return pool;
}

export async function pingDb(pool: pg.Pool): Promise<boolean> {
  try {
    await pool.query("select 1");
    return true;
  } catch {
    return false;
  }
}

export async function getDatabaseSizeMb(pool: pg.Pool): Promise<number | null> {
  try {
    const r = await pool.query<{ mb: number }>(
      "select round((pg_database_size(current_database())::numeric / (1024 * 1024)), 2)::float as mb",
    );
    return r.rows[0]?.mb ?? null;
  } catch {
    return null;
  }
}
