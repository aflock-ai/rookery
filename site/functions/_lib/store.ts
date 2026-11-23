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

export const DAY_MS = 86400e3;
/**
 * Raw rows (IP, visitor id, user agent) are kept this long, and aggregated per
 * UTC day before they go (#13036; docs/design/planned/cilock-analytics-retention.md).
 * A row is deleted only once its whole day is aggregated, so it can outlive this
 * by up to a day.
 */
export const RAW_RETENTION_MS = 30 * DAY_MS;
/** Daily aggregate rows are kept 13 months. */
export const AGG_RETENTION_MS = 396 * DAY_MS;
/** UTC days aggregated per retention run; a backfill drains over several runs. */
export const AGG_MAX_DAYS = 10;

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
  `CREATE TABLE IF NOT EXISTS visits_daily (day INTEGER NOT NULL, path TEXT NOT NULL, country TEXT NOT NULL, network_class TEXT NOT NULL, bot_class TEXT NOT NULL, internal INTEGER NOT NULL, referer_host TEXT NOT NULL, loads INTEGER NOT NULL, returning_loads INTEGER NOT NULL, PRIMARY KEY (day, path, country, network_class, bot_class, internal, referer_host))`,
  `CREATE TABLE IF NOT EXISTS visitors_daily (day INTEGER NOT NULL, segment TEXT NOT NULL, network_class TEXT NOT NULL, country TEXT NOT NULL, visitors INTEGER NOT NULL, returning_visitors INTEGER NOT NULL, PRIMARY KEY (day, segment, network_class, country))`,
  `CREATE TABLE IF NOT EXISTS events_daily (day INTEGER NOT NULL, type TEXT NOT NULL, path TEXT NOT NULL, query TEXT NOT NULL, country TEXT NOT NULL, network_class TEXT NOT NULL, bot_class TEXT NOT NULL, internal INTEGER NOT NULL, n INTEGER NOT NULL, dwell_sum INTEGER NOT NULL, dwell_n INTEGER NOT NULL, scroll_sum INTEGER NOT NULL, scroll_n INTEGER NOT NULL, PRIMARY KEY (day, type, path, query, country, network_class, bot_class, internal))`,
  `CREATE TABLE IF NOT EXISTS staff_visitors (visitor_id TEXT PRIMARY KEY, seen_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS idx_staff_visitors_seen ON staff_visitors(seen_at)`,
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
    // withStore: staff_visitors may not exist yet on a database from before #13036.
    withStore(db, () => db.prepare(`SELECT
        (SELECT COUNT(*) FROM visits WHERE visitor_id=?1) AS loads,
        (SELECT COUNT(*) FROM events WHERE visitor_id=?1) AS events,
        (SELECT COUNT(DISTINCT session_id) FROM visits WHERE visitor_id=?1) AS sessions,
        MIN(COALESCE((SELECT MIN(ts) FROM visits WHERE visitor_id=?1), 9e15),
            COALESCE((SELECT MIN(ts) FROM events WHERE visitor_id=?1), 9e15)) AS first_seen,
        ?1 IN ${internalVisitorsSql(internalPathSql)} AS internal`).bind(vid).first<Row>()),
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

/**
 * Visitor ids the dashboard counts as staff: any that opened /dash, from the raw
 * rows, plus staff_visitors, which keeps the flag once those rows are deleted.
 * staff_visitors never expires: it only ever holds ids that reached /dash behind
 * Cloudflare Access, and an expiry would turn a returning staff member external.
 * `internalPathSql` is beacon.ts INTERNAL_PATH_SQL, passed in because this file
 * takes no relative imports.
 */
export function internalVisitorsSql(internalPathSql: string): string {
  return `(SELECT visitor_id FROM visits WHERE ${internalPathSql} AND visitor_id<>'' UNION SELECT visitor_id FROM staff_visitors)`;
}

/** The dashboard's staff flag for a `visits` or `events` row: a /dash path, or a staff visitor id. */
export function internalSql(internalPathSql: string): string {
  return `(CASE WHEN ${internalPathSql} OR COALESCE(visitor_id,'') IN ${internalVisitorsSql(internalPathSql)} THEN 1 ELSE 0 END)`;
}

/** The dashboard's segments, as predicates on bot_class and the internal flag. */
export const SEGMENT_SQL: Record<string, string> = {
  all: '1',
  humans: `bot_class='human'`,
  bots: `bot_class<>'human'`,
  internal: `internal=1`,
  external: `bot_class='human' AND internal=0`,
};

/**
 * `inner` (a table or a parenthesised SELECT with a referer column) plus a
 * referer_host column: the host URL parsing gives (lowercase, no user info, no
 * port, brackets kept on an IPv6 literal, leading "www." dropped), '(direct)'
 * for no referer, and '(other)' for anything else: no scheme://host, a
 * non-numeric port, or a host outside [a-z0-9.-] (refused, not modelled). One step per
 * derived table keeps each expression small. The day aggregates store only this
 * host, never the referer's path, query or user info.
 */
export function withRefererHost(inner: string): string {
  const pos = (c: string) => `CASE instr(rh1,'${c}') WHEN 0 THEN length(rh1) + 1 ELSE instr(rh1,'${c}') END`;
  return `(SELECT *, CASE WHEN COALESCE(referer,'') = '' THEN '(direct)'
                          WHEN rh4 IS NULL OR rh4 = '' THEN '(other)'
                          WHEN rh4 NOT LIKE '[%' AND rh4 GLOB '*[^a-z0-9.-]*' THEN '(other)'
                          WHEN rh4 LIKE 'www.%' THEN substr(rh4, 5) ELSE rh4 END AS referer_host
     FROM (SELECT *, CASE WHEN rh3 LIKE '[%' THEN substr(rh3, 1, instr(rh3,']'))
                          WHEN instr(rh3,':') = 0 THEN rh3
                          WHEN substr(rh3, instr(rh3,':') + 1) GLOB '*[^0-9]*' THEN NULL
                          ELSE substr(rh3, 1, instr(rh3,':') - 1) END AS rh4
     FROM (SELECT *, lower(CASE WHEN instr(rh2,'@') > 0 THEN replace(rh2, rtrim(rh2, replace(rh2,'@','')), '') ELSE rh2 END) AS rh3
     FROM (SELECT *, substr(rh1, 1, min(${pos('/')}, ${pos('?')}, ${pos('#')}, ${pos('\\')}) - 1) AS rh2
     FROM (SELECT *, CASE WHEN instr(referer,'://') > 0 THEN substr(referer, instr(referer,'://') + 3) END AS rh1
     FROM ${inner})))))`;
}

/**
 * The statements that (re)build one UTC day's aggregate rows from its raw rows
 * and move the watermark to it. Run as one D1 batch, which is a transaction:
 * the day's rows are replaced, so a retried day gives the same rows.
 *
 * visitors_daily holds distinct visitors for every filter the dashboard offers
 * (segment x network or '*' x country or '*'), so a day's count is exact for
 * any filter; only the sum across days counts a returning visitor once a day.
 */
export function aggregateDay(db: D1Database, day: number, internalPathSql: string): D1PreparedStatement[] {
  const internal = internalSql(internalPathSql);
  const lo = day * DAY_MS;
  const hi = lo + DAY_MS;
  const dims = `COALESCE(country,''), COALESCE(network_class,''), COALESCE(bot_class,''), ${internal}`;
  const clear = (table: string) => db.prepare(`DELETE FROM ${table} WHERE day = ?`).bind(day);
  const segments = Object.keys(SEGMENT_SQL).map((k) => `SELECT '${k}' AS segment`).join(' UNION ALL ');
  const inSegment = `CASE s.segment ${Object.entries(SEGMENT_SQL).map(([k, p]) => `WHEN '${k}' THEN ${p}`).join(' ')} END`;
  return [
    clear('visits_daily'), clear('visitors_daily'), clear('events_daily'),
    db.prepare(`INSERT INTO staff_visitors (visitor_id, seen_at)
      SELECT visitor_id, MAX(ts) FROM visits
       WHERE ts >= ? AND ts < ? AND visitor_id IN ${internalVisitorsSql(internalPathSql)} GROUP BY visitor_id
      ON CONFLICT (visitor_id) DO UPDATE SET seen_at = MAX(seen_at, excluded.seen_at)`).bind(lo, hi),
    db.prepare(`INSERT INTO visits_daily (day, path, country, network_class, bot_class, internal, referer_host, loads, returning_loads)
      SELECT ?, COALESCE(path,''), ${dims}, referer_host, COUNT(*), SUM(CASE WHEN is_returning=1 THEN 1 ELSE 0 END)
        FROM ${withRefererHost('(SELECT * FROM visits WHERE ts >= ? AND ts < ?)')} GROUP BY 2, 3, 4, 5, 6, 7`).bind(day, lo, hi),
    db.prepare(`INSERT INTO visitors_daily (day, segment, network_class, country, visitors, returning_visitors)
      SELECT ?, s.segment, CASE WHEN w.wn THEN network_class ELSE '*' END, CASE WHEN w.wc THEN country ELSE '*' END,
             COUNT(DISTINCT vid), COUNT(DISTINCT CASE WHEN is_returning=1 THEN vid END)
        FROM (SELECT NULLIF(visitor_id,'') AS vid, is_returning, COALESCE(country,'') AS country,
                     COALESCE(network_class,'') AS network_class, COALESCE(bot_class,'') AS bot_class, ${internal} AS internal
                FROM visits WHERE ts >= ? AND ts < ?)
        JOIN (${segments}) s ON ${inSegment}
        CROSS JOIN (SELECT 0 AS wn, 0 AS wc UNION ALL SELECT 0, 1 UNION ALL SELECT 1, 0 UNION ALL SELECT 1, 1) w
       GROUP BY 2, 3, 4`).bind(day, lo, hi),
    db.prepare(`INSERT INTO events_daily (day, type, path, query, country, network_class, bot_class, internal, n, dwell_sum, dwell_n, scroll_sum, scroll_n)
      SELECT ?, COALESCE(type,''), COALESCE(path,''), COALESCE(query,''), ${dims},
             COUNT(*), COALESCE(SUM(dwell_ms),0), COUNT(dwell_ms), COALESCE(SUM(scroll),0), COUNT(scroll)
        FROM events WHERE ts >= ? AND ts < ? GROUP BY 2, 3, 4, 5, 6, 7, 8`).bind(day, lo, hi),
    db.prepare(`INSERT INTO maintenance (job, next_at) VALUES ('aggregated', ?)
      ON CONFLICT (job) DO UPDATE SET next_at = excluded.next_at`).bind(day),
  ];
}

/**
 * The last UTC day aggregated, or null before the first. The query names every
 * aggregate table, so a database from before #13036 gets them created (withStore)
 * before the dashboard reads them.
 */
async function aggregatedThrough(db: D1Database): Promise<number | null> {
  const row = await withStore(db, () => db.prepare(
    `SELECT (SELECT next_at FROM maintenance WHERE job = 'aggregated') AS next_at,
            EXISTS (SELECT 1 FROM visits_daily) AS v, EXISTS (SELECT 1 FROM visitors_daily) AS p,
            EXISTS (SELECT 1 FROM events_daily) AS e, EXISTS (SELECT 1 FROM staff_visitors) AS s`,
  ).first<{ next_at: number | null }>());
  return row?.next_at == null ? null : Number(row.next_at);
}

/**
 * Where the dashboard switches from aggregates to raw rows: whole UTC days
 * before this (ms) are aggregated, rows at or after it are raw. 0 before
 * anything is aggregated.
 */
export async function aggregateSplit(db: D1Database): Promise<number> {
  const done = await aggregatedThrough(db);
  return done === null ? 0 : (done + 1) * DAY_MS;
}

/**
 * The split as SQL, read inside each dashboard statement: a statement sees one
 * snapshot, so a retention run between two statements cannot make one of them
 * skip or double a day.
 */
export const SPLIT_DAY_SQL = `COALESCE((SELECT next_at + 1 FROM maintenance WHERE job = 'aggregated'), 0)`;

type Source = { sql: string; params: unknown[] };

/**
 * The dashboard's row sources for a range starting at `since`: raw rows at or
 * after both `since` and the split, plus aggregate rows for whole UTC days at or
 * after `since` and before the split. Pass a `since` on a day boundary for any
 * range the aggregates can reach, so both sides cover the same instants. A raw
 * row has n = 1; an aggregate row carries its count in n. Columns a day
 * aggregate does not hold (visitor and session ids) are NULL there, raw = 0.
 */
export function rangeSources(since: number, internalPathSql: string): { visits: Source; events: Source } {
  const internal = internalSql(internalPathSql);
  const params = [since, Math.ceil(since / DAY_MS)];
  const raw = `ts >= ? AND ts >= ${SPLIT_DAY_SQL} * ${DAY_MS}`;
  const agg = `day >= ? AND day < ${SPLIT_DAY_SQL}`;
  const c = (col: string) => `COALESCE(${col},'') AS ${col}`;
  return {
    visits: {
      sql: `(SELECT ts, visitor_id, session_id, is_returning, ${c('path')}, ${c('country')}, ${c('network_class')}, ${c('bot_class')},
                    referer_host, ${internal} AS internal, 1 AS n,
                    CASE WHEN is_returning=1 THEN 1 ELSE 0 END AS rn, 1 AS raw
               FROM ${withRefererHost(`(SELECT * FROM visits WHERE ${raw})`)}
             UNION ALL
             SELECT day * ${DAY_MS}, NULL, NULL, NULL, path, country, network_class, bot_class, referer_host,
                    internal, loads, returning_loads, 0
               FROM visits_daily WHERE ${agg})`,
      params,
    },
    events: {
      sql: `(SELECT ts, ${c('type')}, ${c('path')}, ${c('query')}, ${c('country')}, ${c('network_class')}, ${c('bot_class')},
                    ${internal} AS internal, 1 AS n,
                    dwell_ms AS dwell_sum, CASE WHEN dwell_ms IS NULL THEN 0 ELSE 1 END AS dwell_n,
                    scroll AS scroll_sum, CASE WHEN scroll IS NULL THEN 0 ELSE 1 END AS scroll_n
               FROM events WHERE ${raw}
             UNION ALL
             SELECT day * ${DAY_MS}, type, path, query, country, network_class, bot_class, internal, n,
                    dwell_sum, dwell_n, scroll_sum, scroll_n
               FROM events_daily WHERE ${agg})`,
      params,
    },
  };
}

/**
 * Visitors for the aggregated whole days at or after `since`, for one filter:
 * the sum of each day's distinct count (visitor-days).
 */
export function aggregateVisitorsSource(since: number, segment: string, network: string, country: string): Source {
  return {
    sql: `SELECT SUM(visitors) AS visitors, SUM(returning_visitors) AS returning_v FROM visitors_daily
           WHERE day >= ? AND day < ${SPLIT_DAY_SQL} AND segment = ? AND network_class = ? AND country = ?`,
    params: [Math.ceil(since / DAY_MS), segment, network || '*', country || '*'],
  };
}
/**
 * The retention job. At most one run per PRUNE_EVERY_MS across every isolate:
 * a run starts only by moving maintenance.next_at forward, and only one caller
 * can move it.
 *
 * It first aggregates, oldest first, each UTC day that ended before the raw
 * cutoff and is not yet aggregated (at most `maxDays`), then deletes raw visits
 * and events only before the end of the last aggregated day, so no raw row goes
 * before its day's aggregate is written. The first runs after deploy backfill
 * the days already held this way before deleting any of them.
 *
 * Each table is deleted in batches of `batch` rows by indexed column, at most
 * `maxBatches` per table, so a backlog drains over several runs. A run that
 * stops at any cap hands the slot back after PRUNE_BACKLOG_MS rather than
 * PRUNE_EVERY_MS. Returns the rows deleted, or -1 when another run holds the slot.
 */
export async function pruneExpired(
  db: D1Database, now: number, internalPathSql: string,
  { batch = PRUNE_BATCH, maxBatches = PRUNE_MAX_BATCHES, maxDays = AGG_MAX_DAYS } = {},
): Promise<number> {
  const claim = await withStore(db, () => db.prepare(
    `INSERT INTO maintenance (job, next_at) VALUES ('retention', ?)
     ON CONFLICT (job) DO UPDATE SET next_at = excluded.next_at WHERE maintenance.next_at <= ?`,
  ).bind(now + PRUNE_EVERY_MS, now).run());
  if (claim.meta.changes !== 1) return -1;
  let backlog = false;

  const rawCutoffDay = Math.floor((now - RAW_RETENTION_MS) / DAY_MS);
  let done = await aggregatedThrough(db);
  for (let i = 0; ; i++) {
    const from = done === null ? 0 : (done + 1) * DAY_MS;
    const next = await db.prepare(
      `SELECT MIN(m) AS m FROM (SELECT MIN(ts) AS m FROM visits WHERE ts >= ? UNION ALL SELECT MIN(ts) FROM events WHERE ts >= ?)`,
    ).bind(from, from).first<{ m: number | null }>();
    if (next?.m == null) break;
    const day = Math.floor(Number(next.m) / DAY_MS);
    if (day >= rawCutoffDay) break;
    if (i === maxDays) { backlog = true; break; }
    await withStore(db, () => db.batch(aggregateDay(db, day, internalPathSql)));
    done = day;
  }
  const rawUntil = done === null ? 0 : Math.min((done + 1) * DAY_MS, rawCutoffDay * DAY_MS);
  const aggUntil = Math.floor((now - AGG_RETENTION_MS) / DAY_MS);

  const targets: [table: string, column: string, cutoff: number][] = [
    ['visits', 'ts', rawUntil],
    ['events', 'ts', rawUntil],
    ['readers', 'seen_at', now - RAW_RETENTION_MS],
    ['beacon_rate', 'win', Math.floor(now / BEACON_WINDOW_MS) - 1],
    ['visits_daily', 'day', aggUntil],
    ['visitors_daily', 'day', aggUntil],
    ['events_daily', 'day', aggUntil],
  ];
  let deleted = 0;
  for (const [table, column, cutoff] of targets) {
    for (let i = 0; i < maxBatches; i++) {
      const r = await db.prepare(
        `DELETE FROM ${table} WHERE rowid IN (SELECT rowid FROM ${table} WHERE ${column} < ? LIMIT ?)`,
      ).bind(cutoff, batch).run();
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

/**
 * Starts the retention job from a request, at most once an hour per isolate,
 * or once per PRUNE_BACKLOG_MS while a run stops at a cap: pruneExpired lowers
 * nextPruneCheck to that deadline before it resolves (store.test.mjs, "an
 * isolate that started a capped run"). Never throws.
 */
export function maybePrune(db: D1Database | undefined, now: number, internalPathSql: string): Promise<void> | null {
  if (!db || now < nextPruneCheck) return null;
  nextPruneCheck = now + PRUNE_EVERY_MS;
  return pruneExpired(db, now, internalPathSql).then(
    (n) => { if (n > 0) console.log(`RETENTION_PRUNED ${n}`); },
    (e) => console.log(`RETENTION_ERR ${String(e)}`),
  );
}
