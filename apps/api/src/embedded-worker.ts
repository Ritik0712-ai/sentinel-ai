import type pg from "pg";
import { processNextJob } from "@sentinel/worker";
import type { Mailer } from "./auth/mailer.js";

export interface EmbeddedWorkerHandle {
  nudge(): void;
  stop(): Promise<void>;
  status(): { enabled: boolean; state: "running" | "backoff" | "dormant" | "stopped"; processedTotal: number };
}

/**
 * Bounded in-process outbox & notification worker for single-service free cloud hosting (Render Free + Neon Free).
 *
 * Design guarantees:
 * 1. Event-driven wake (`nudge()`) processes accepted SDK events, AI investigations, and queued emails immediately (0ms delay).
 * 2. Cold-start / restart recovery runs one sweep on boot to recover durable queued jobs and expired leases (`lease_until < now()`).
 * 3. Adaptive idle backoff transitions to `dormant` (0 background SQL queries, 0 active timers) after 2 empty post-drain checks,
 *    allowing Neon PostgreSQL to scale to zero after 5m idle and Render Free to spin down after 15m idle without wasting shared quotas.
 */
export function startEmbeddedWorker(
  pool: pg.Pool,
  mailer: Mailer,
  opts: { concurrency?: number; maxBackoffMs?: number } = {},
): EmbeddedWorkerHandle {
  const concurrency = Math.max(1, Math.min(4, opts.concurrency ?? 1));
  const maxBackoffMs = opts.maxBackoffMs ?? 120_000;

  let stopping = false;
  let activeRunners = 0;
  let pendingNudge = false;
  let emptyChecks = 0;
  let processedTotal = 0;
  let state: "running" | "backoff" | "dormant" | "stopped" = "dormant";
  let backoffTimer: NodeJS.Timeout | null = null;
  const inflight = new Set<Promise<void>>();

  function clearTimer() {
    if (backoffTimer) {
      clearTimeout(backoffTimer);
      backoffTimer = null;
    }
  }

  function scheduleFollowUpCheck() {
    clearTimer();
    if (stopping) return;
    // Two post-drain follow-up checks (3s, then 15s capped by maxBackoffMs), then full dormancy (0 DB polling).
    if (emptyChecks >= 2) {
      state = "dormant";
      return;
    }
    state = "backoff";
    const delayMs = Math.min(maxBackoffMs, emptyChecks === 0 ? 3_000 : 15_000);
    backoffTimer = setTimeout(() => {
      backoffTimer = null;
      spawnIfAvailable();
    }, delayMs);
    backoffTimer.unref();
  }

  async function drainLoop() {
    state = "running";
    try {
      while (!stopping) {
        pendingNudge = false;
        let didWork = false;

        try {
          const jobWorked = await processNextJob(pool);
          if (jobWorked) {
            didWork = true;
            processedTotal++;
          }
          const mailFlushed = await mailer.flushQueued(10);
          if (mailFlushed > 0) {
            didWork = true;
            processedTotal += mailFlushed;
          }
        } catch (err) {
          console.error("[embedded-worker] transient sweep error:", err instanceof Error ? err.message : "unknown");
        }

        if (didWork) {
          emptyChecks = 0;
          await new Promise((r) => setTimeout(r, 40));
          continue;
        }

        if (pendingNudge) {
          continue;
        }

        emptyChecks++;
        break;
      }
    } finally {
      activeRunners = Math.max(0, activeRunners - 1);
      if (!stopping && activeRunners === 0) {
        if (pendingNudge) {
          spawnIfAvailable();
        } else {
          scheduleFollowUpCheck();
        }
      }
    }
  }

  function spawnIfAvailable() {
    if (stopping || activeRunners >= concurrency) {
      pendingNudge = true;
      return;
    }
    clearTimer();
    activeRunners++;
    const p = drainLoop().finally(() => {
      inflight.delete(p);
    });
    inflight.add(p);
  }

  // Startup sweep: recover any durable jobs accepted before a previous sleep/restart.
  spawnIfAvailable();

  return {
    nudge() {
      if (stopping) return;
      emptyChecks = 0;
      spawnIfAvailable();
    },
    async stop() {
      stopping = true;
      clearTimer();
      state = "stopped";
      if (inflight.size > 0) {
        await Promise.allSettled([...inflight]);
      }
    },
    status() {
      return { enabled: true, state, processedTotal };
    },
  };
}
