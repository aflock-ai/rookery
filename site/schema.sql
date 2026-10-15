-- D1 schema for the edge capture sidecar (functions/_middleware.ts) and the
-- behavioral beacon (functions/cl/e.ts). D1 is OPTIONAL — both functions also
-- write to Workers Analytics Engine (binding ANALYTICS) and always log; D1 is the
-- exact store, kept 90 days (see the retention note at the end of this file).
-- Apply:  wrangler d1 execute cilock-analytics --remote --file=schema.sql

-- Full page loads (entry points), captured server-side by the middleware.
CREATE TABLE IF NOT EXISTS visits (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  ts            INTEGER NOT NULL,        -- epoch ms
  visitor_id    TEXT,                    -- first-party persistent id (cl_vid) -> repeat visitors
  session_id    TEXT,
  is_returning  INTEGER,                 -- 1 if cl_vid already existed on this request ("returning" is a SQLite reserved word)
  ip            TEXT,
  asn           INTEGER,
  as_org        TEXT,                    -- Cloudflare asOrganization
  country       TEXT,
  region        TEXT,
  city          TEXT,
  network_class TEXT,                    -- residential|datacenter|apple_relay|cgnat|corporate|mobile|tor|unknown
  bot_class     TEXT,                    -- human|verified_crawler|crawler|suspected_bot
  tls_fp        TEXT,                    -- self-computed JA4-style TLS fingerprint
  bot_score     INTEGER,                 -- Cloudflare bot score (Enterprise only; null otherwise)
  path          TEXT,
  referer       TEXT,
  user_agent    TEXT
);
CREATE INDEX IF NOT EXISTS idx_visits_ts      ON visits(ts);
CREATE INDEX IF NOT EXISTS idx_visits_visitor ON visits(visitor_id);
CREATE INDEX IF NOT EXISTS idx_visits_session ON visits(session_id);
CREATE INDEX IF NOT EXISTS idx_visits_asorg   ON visits(as_org);

-- Behavioral events from the first-party client beacon: in-SPA route changes
-- (pv), engagement on tab-hide (eng, with dwell + scroll), and search queries.
CREATE TABLE IF NOT EXISTS events (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  ts            INTEGER NOT NULL,
  visitor_id    TEXT,
  session_id    TEXT,
  type          TEXT,                    -- pv|eng|search
  path          TEXT,
  query         TEXT,                    -- search query (type=search only)
  dwell_ms      INTEGER,                 -- time on page (eng)
  scroll        INTEGER,                 -- max scroll depth 0..100 (eng)
  vw            INTEGER,                 -- viewport width  (device-class hint)
  vh            INTEGER,                 -- viewport height
  country       TEXT,
  network_class TEXT,
  bot_class     TEXT,
  referer       TEXT,
  ua            TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts      ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_visitor ON events(visitor_id);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id);
CREATE INDEX IF NOT EXISTS idx_events_type    ON events(type);
CREATE INDEX IF NOT EXISTS idx_events_path    ON events(path);

-- Bounds on the store (functions/_lib/store.ts, judge#12624). store.ts also
-- creates these on first use; store.test.mjs holds the two spellings equal.
-- Retention: rows in visits, events and readers older than 90 days (the
-- dashboard's longest range) are deleted in batches, at most once an hour.
-- Per-address /cl/e write counts, one row per hashed CF-Connecting-IP per minute.
CREATE TABLE IF NOT EXISTS beacon_rate (k TEXT NOT NULL, win INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (k, win));
CREATE INDEX IF NOT EXISTS idx_beacon_rate_win ON beacon_rate(win);
-- rid -> cl_vid for every reader the dashboard links to, so /dash/journey
-- resolves a rid by key instead of hashing every visitor.
CREATE TABLE IF NOT EXISTS readers (rid TEXT PRIMARY KEY, visitor_id TEXT NOT NULL, seen_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_readers_seen ON readers(seen_at);
-- The retention job's slot: a run starts only by moving next_at forward.
CREATE TABLE IF NOT EXISTS maintenance (job TEXT PRIMARY KEY, next_at INTEGER NOT NULL);
