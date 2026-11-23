-- D1 schema for the edge capture sidecar (functions/_middleware.ts) and the
-- behavioral beacon (functions/cl/e.ts). D1 is OPTIONAL — both functions also
-- write to Workers Analytics Engine (binding ANALYTICS) and always log; D1 is the
-- exact store: raw rows 30 days, then daily aggregates 13 months (see the
-- retention note at the end of this file).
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
-- Retention (#13036, docs/design/planned/cilock-analytics-retention.md): each
-- UTC day of visits and events is aggregated into the *_daily tables below once
-- it is older than 30 days, and only then are its raw rows deleted. readers rows
-- go at 30 days, aggregate rows at 13 months. Deletes run in batches, at most
-- once an hour unless a run left a backlog.
-- Per-address /cl/e write counts, one row per hashed CF-Connecting-IP per minute.
CREATE TABLE IF NOT EXISTS beacon_rate (k TEXT NOT NULL, win INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (k, win));
CREATE INDEX IF NOT EXISTS idx_beacon_rate_win ON beacon_rate(win);
-- rid -> cl_vid for every reader the dashboard links to, so /dash/journey
-- resolves a rid by key instead of hashing every visitor.
CREATE TABLE IF NOT EXISTS readers (rid TEXT PRIMARY KEY, visitor_id TEXT NOT NULL, seen_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_readers_seen ON readers(seen_at);
-- The retention job's slot: a run starts only by moving next_at forward. The
-- row job='aggregated' holds the last UTC day aggregated (the watermark).
CREATE TABLE IF NOT EXISTS maintenance (job TEXT PRIMARY KEY, next_at INTEGER NOT NULL);
-- Daily aggregates (day = ts / 86400000). No IP, visitor or session id, region,
-- city, ASN, organization or user agent. internal is the dashboard's staff flag,
-- frozen when the day is aggregated; referer_host is the referer's host only.
CREATE TABLE IF NOT EXISTS visits_daily (day INTEGER NOT NULL, path TEXT NOT NULL, country TEXT NOT NULL, network_class TEXT NOT NULL, bot_class TEXT NOT NULL, internal INTEGER NOT NULL, referer_host TEXT NOT NULL, loads INTEGER NOT NULL, returning_loads INTEGER NOT NULL, PRIMARY KEY (day, path, country, network_class, bot_class, internal, referer_host));
-- Distinct visitors per day for every dashboard filter: segment (all, humans,
-- bots, internal, external) x network_class or '*' x country or '*'.
CREATE TABLE IF NOT EXISTS visitors_daily (day INTEGER NOT NULL, segment TEXT NOT NULL, network_class TEXT NOT NULL, country TEXT NOT NULL, visitors INTEGER NOT NULL, returning_visitors INTEGER NOT NULL, PRIMARY KEY (day, segment, network_class, country));
CREATE TABLE IF NOT EXISTS events_daily (day INTEGER NOT NULL, type TEXT NOT NULL, path TEXT NOT NULL, query TEXT NOT NULL, country TEXT NOT NULL, network_class TEXT NOT NULL, bot_class TEXT NOT NULL, internal INTEGER NOT NULL, n INTEGER NOT NULL, dwell_sum INTEGER NOT NULL, dwell_n INTEGER NOT NULL, scroll_sum INTEGER NOT NULL, scroll_n INTEGER NOT NULL, PRIMARY KEY (day, type, path, query, country, network_class, bot_class, internal));
-- Staff visitor ids (opened /dash, which is behind Cloudflare Access), never
-- expired, so the staff flag outlives the raw rows that set it. seen_at is the
-- last aggregated day's visit, for the dashboard's staff count only.
CREATE TABLE IF NOT EXISTS staff_visitors (visitor_id TEXT PRIMARY KEY, seen_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_staff_visitors_seen ON staff_visitors(seen_at);
