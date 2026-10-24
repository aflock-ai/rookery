/**
 * Bounds on the cilock.dev analytics store (judge#12624): a per-address write
 * limit on /cl/e, a retention window on every table, and an indexed rid lookup
 * for the journey view. No relative imports: the node --test runner loads this
 * file directly.
 *
 * Pages Functions have neither the Workers rate-limit binding Pushgate uses
 * (jade/factory/edge/git/ratelimit.js) nor cron triggers, so both bounds live in
 * the D1 database the site already writes.
 */

/** Raw rows older than this are deleted. The dashboard's longest range is 90d. */
export const RETENTION_MS = 90 * 86400e3;

/** /cl/e writes accepted per client address per window. */
export const BEACON_LIMIT = 120;
export const BEACON_WINDOW_MS = 60_000;

/** Rows deleted per statement, statements per table per run, and run spacing. */
export const PRUNE_BATCH = 500;
export const PRUNE_MAX_BATCHES = 20;
export const PRUNE_EVERY_MS = 3600e3;
/**
 * Spacing after a run that stopped at its cap with expired rows left (#13036).
 * At the hourly spacing a run deletes at most PRUNE_BATCH * PRUNE_MAX_BATCHES
 * rows per table an hour, which a flood of writes outgrows; a backlog run comes
 * back this soon instead, so deletion keeps up while traffic does.
 */
export const PRUNE_BACKLOG_MS = 60e3;

/**
 * Tables this module owns. schema.sql carries the same statements
 * (store.test.mjs holds them equal); they are also created on first use, because
 * no deploy step applies schema.sql to the production database.
 */
export const STORE_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS beacon_rate (k TEXT NOT NULL, win INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (k, win))`,
  `CREATE INDEX IF NOT EXISTS idx_beacon_rate_win ON beacon_rate(win)`,
  `CREATE TABLE IF NOT EXISTS readers (rid TEXT PRIMARY KEY, visitor_id TEXT NOT NULL, seen_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_readers_seen ON readers(seen_at)`,
  `CREATE TABLE IF NOT EXISTS maintenance (job TEXT PRIMARY KEY, next_at INTEGER NOT NULL)`,
];

async function withStore<T>(db: D1Database, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    if (!/no such table/i.test(String(e))) throw e;
    await db.batch(STORE_SCHEMA.map((s) => db.prepare(s)));
    return fn();
  }
}

/**
 * Counts one /cl/e write against the caller's address and says whether it is
 * within BEACON_LIMIT for the current window. The address is CF-Connecting-IP,
 * which Cloudflare's edge sets; no client-settable header is read. It is stored
 * only as a digest. A database error refuses the write.
 */
export async function beaconAllowed(db: D1Database | undefined, req: Request, now: number): Promise<boolean> {
  if (!db) return false;
  const ip = req.headers.get('cf-connecting-ip') || 'unknown';
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(ip)));
  const k = [...digest.slice(0, 16)].map((b) => b.toString(16).padStart(2, '0')).join('');
  const win = Math.floor(now / BEACON_WINDOW_MS);
  try {
    const row = await withStore(db, () => db.prepare(
      `INSERT INTO beacon_rate (k, win, n) VALUES (?, ?, 1)
       ON CONFLICT (k, win) DO UPDATE SET n = n + 1 RETURNING n`,
    ).bind(k, win).first<{ n: number }>());
    return Number(row?.n) >= 1 && Number(row?.n) <= BEACON_LIMIT;
  } catch (e) {
    console.log(`BEACON_RATE_ERR ${String(e)}`);
    return false;
  }
}

/** Records rid -> cl_vid for each visitor the dashboard is about to link to. */
export async function rememberReaders(db: D1Database, pairs: [string, string][], now: number): Promise<void> {
  const fresh = pairs.filter(([rid, vid]) => rid && vid);
  if (fresh.length === 0) return;
  await withStore(db, () => db.batch(fresh.map(([rid, vid]) => db.prepare(
    `INSERT INTO readers (rid, visitor_id, seen_at) VALUES (?, ?, ?)
     ON CONFLICT (rid) DO UPDATE SET visitor_id = excluded.visitor_id, seen_at = excluded.seen_at`,
  ).bind(rid, vid, now))));
}

/** The cl_vid behind a rid the dashboard handed out, by primary key, or ''. */
export async function resolveReader(db: D1Database, rid: string): Promise<string> {
  const row = await withStore(db, () =>
    db.prepare(`SELECT visitor_id FROM readers WHERE rid = ?`).bind(rid).first<{ visitor_id: string }>());
  return row ? String(row.visitor_id) : '';
}

/**
 * Rows of each table the journey view reads for one visitor, newest first.
 * The per-address write limit bounds one address, not one cl_vid: a client can
 * replay the same cookie from many addresses, so the timeline is capped and the
 * profile's counts come from aggregates, never from the length of a capped list.
 */
export const JOURNEY_ROWS = 2000;

type Row = Record<string, unknown>;

export interface Journey {
  /** At most `cap` rows each, oldest first. */
  visits: Row[];
  events: Row[];
  /** Exact, over every row the visitor has. */
  loads: number;
  eventCount: number;
  sessions: number;
  firstSeen: number;
  internal: boolean;
}

/**
 * One visitor's timeline for /dash/journey. `internalPathSql` is the predicate
 * on visits.path that marks staff traffic (beacon.ts INTERNAL_PATH_SQL; passed
 * in because this file takes no relative imports). Throws on a database error.
 */
export async function loadJourney(db: D1Database, vid: string, internalPathSql: string, cap = JOURNEY_ROWS): Promise<Journey> {
  const all = (sql: string, ...p: unknown[]) => db.prepare(sql).bind(...p).all().then((r) => (r.results as Row[]).reverse());
  const [visits, events, agg] = await Promise.all([
    all(`SELECT ts, session_id, path, referer, ip, asn, network_class, bot_class, country, region, city, as_org, user_agent
           FROM visits WHERE visitor_id=? ORDER BY ts DESC, id DESC LIMIT ?`, vid, cap),
    all(`SELECT ts, session_id, type, path, query, dwell_ms, scroll, vw, vh
           FROM events WHERE visitor_id=? ORDER BY ts DESC, id DESC LIMIT ?`, vid, cap),
    db.prepare(`SELECT
        (SELECT COUNT(*) FROM visits WHERE visitor_id=?1) AS loads,
        (SELECT COUNT(*) FROM events WHERE visitor_id=?1) AS events,
        (SELECT COUNT(DISTINCT session_id) FROM visits WHERE visitor_id=?1) AS sessions,
        MIN(COALESCE((SELECT MIN(ts) FROM visits WHERE visitor_id=?1), 9e15),
            COALESCE((SELECT MIN(ts) FROM events WHERE visitor_id=?1), 9e15)) AS first_seen,
        EXISTS (SELECT 1 FROM visits WHERE visitor_id=?1 AND ${internalPathSql}) AS internal`).bind(vid).first<Row>(),
  ]);
  if (!agg) throw new Error('journey aggregate returned no row');
  const first = Number(agg.first_seen);
  return {
    visits, events,
    loads: Number(agg.loads), eventCount: Number(agg.events), sessions: Number(agg.sessions),
    firstSeen: first >= 9e15 ? 0 : first,
    internal: Number(agg.internal) === 1,
  };
}

const PRUNE_TARGETS: { table: string; column: string; cutoff: (now: number) => number }[] = [
  { table: 'visits', column: 'ts', cutoff: (now) => now - RETENTION_MS },
  { table: 'events', column: 'ts', cutoff: (now) => now - RETENTION_MS },
  { table: 'readers', column: 'seen_at', cutoff: (now) => now - RETENTION_MS },
  { table: 'beacon_rate', column: 'win', cutoff: (now) => Math.floor(now / BEACON_WINDOW_MS) - 1 },
];

/**
 * The retention job. At most one run per PRUNE_EVERY_MS across every isolate:
 * a run starts only by moving maintenance.next_at forward, and only one caller
 * can move it. Each table is deleted in batches of `batch` rows by indexed
 * column, at most `maxBatches` per table, so a backlog drains over several runs.
 * A run that stops at the cap on any table hands the slot back after
 * PRUNE_BACKLOG_MS rather than PRUNE_EVERY_MS.
 * Returns the rows deleted, or -1 when another run holds the slot.
 */
export async function pruneExpired(
  db: D1Database, now: number,
  { batch = PRUNE_BATCH, maxBatches = PRUNE_MAX_BATCHES } = {},
): Promise<number> {
  const claim = await withStore(db, () => db.prepare(
    `INSERT INTO maintenance (job, next_at) VALUES ('retention', ?)
     ON CONFLICT (job) DO UPDATE SET next_at = excluded.next_at WHERE maintenance.next_at <= ?`,
  ).bind(now + PRUNE_EVERY_MS, now).run());
  if (claim.meta.changes !== 1) return -1;
  let deleted = 0;
  let backlog = false;
  for (const { table, column, cutoff } of PRUNE_TARGETS) {
    for (let i = 0; i < maxBatches; i++) {
      const r = await db.prepare(
        `DELETE FROM ${table} WHERE rowid IN (SELECT rowid FROM ${table} WHERE ${column} < ? LIMIT ?)`,
      ).bind(cutoff(now), batch).run();
      deleted += r.meta.changes;
      if (r.meta.changes < batch) break;
      if (i === maxBatches - 1) backlog = true;
    }
  }
  if (backlog) {
    await db.prepare(`UPDATE maintenance SET next_at = ? WHERE job = 'retention'`).bind(now + PRUNE_BACKLOG_MS).run();
    nextPruneCheck = Math.min(nextPruneCheck, now + PRUNE_BACKLOG_MS);
  }
  return deleted;
}

let nextPruneCheck = 0;

/** Starts the retention job from a request, at most once an hour per isolate. Never throws. */
export function maybePrune(db: D1Database | undefined, now: number): Promise<void> | null {
  if (!db || now < nextPruneCheck) return null;
  nextPruneCheck = now + PRUNE_EVERY_MS;
  return pruneExpired(db, now).then(
    (n) => { if (n > 0) console.log(`RETENTION_PRUNED ${n}`); },
    (e) => console.log(`RETENTION_ERR ${String(e)}`),
  );
}
