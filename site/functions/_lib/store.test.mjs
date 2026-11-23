// jade:ring local
// node --test: the cilock.dev analytics store's bounds (judge#12624). Before
// this, /cl/e took any number of writes from one address, no row was ever
// deleted, and /dash/journey hashed every distinct visitor on each request.
// A fake D1 runs the real statements on node:sqlite.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

import {
  AGG_MAX_DAYS, AGG_RETENTION_MS, BEACON_LIMIT, BEACON_WINDOW_MS, DAY_MS, PRUNE_BACKLOG_MS, PRUNE_EVERY_MS, RAW_RETENTION_MS, STORE_SCHEMA,
  JOURNEY_ROWS, aggregateDay, aggregateSplit, beaconAllowed, loadJourney, maybePrune, pruneExpired, rangeSources,
  rememberReaders, resolveReader,
} from './store.ts';
import { INTERNAL_PATH_SQL } from './beacon.ts';
import { readerId } from './pseudonym.ts';

const SCHEMA = readFileSync(new URL('../../schema.sql', import.meta.url), 'utf8');

// D1's statement surface over node:sqlite. `log` records every statement and
// how many rows it handed back.
function d1(sqlite = new DatabaseSync(':memory:')) {
  const log = [];
  const stmt = (sql, args = []) => ({
    bind: (...a) => stmt(sql, a),
    async all() { const results = sqlite.prepare(sql).all(...args); log.push({ sql, rows: results.length }); return { results }; },
    async first() { const row = sqlite.prepare(sql).get(...args); log.push({ sql, rows: row ? 1 : 0 }); return row ?? null; },
    async run() { const r = sqlite.prepare(sql).run(...args); log.push({ sql, rows: 0 }); return { meta: { changes: Number(r.changes) } }; },
  });
  return { sqlite, log, prepare: (sql) => stmt(sql), async batch(list) { const out = []; for (const s of list) out.push(await s.run()); return out; } };
}

function seeded() {
  const db = d1();
  db.sqlite.exec(SCHEMA);
  return db;
}

const post = (ip, headers = {}) => new Request('https://cilock.dev/cl/e', {
  method: 'POST', headers: { origin: 'https://cilock.dev', ...(ip ? { 'cf-connecting-ip': ip } : {}), ...headers },
});

test('schema.sql declares every table the store creates on first use', () => {
  for (const s of STORE_SCHEMA) assert.ok(SCHEMA.includes(s + ';'), s);
});

test(`write ${BEACON_LIMIT + 1} from one address in one window is refused`, async () => {
  const db = seeded();
  const t = 1_700_000_000_000;
  for (let i = 0; i < BEACON_LIMIT; i++) {
    assert.equal(await beaconAllowed(db, post('203.0.113.9', { 'x-forwarded-for': `198.51.100.${i % 250}` }), t + i), true, `write ${i + 1}`);
  }
  assert.equal(await beaconAllowed(db, post('203.0.113.9', { 'x-forwarded-for': '198.51.100.250' }), t + BEACON_LIMIT), false);
  // Another address has its own count; the next window starts over.
  assert.equal(await beaconAllowed(db, post('203.0.113.10'), t + BEACON_LIMIT), true);
  assert.equal(await beaconAllowed(db, post('203.0.113.9'), t + BEACON_WINDOW_MS), true);
});

test('the raw address is not stored', async () => {
  const db = seeded();
  await beaconAllowed(db, post('203.0.113.9'), 0);
  const [row] = db.sqlite.prepare('SELECT k FROM beacon_rate').all();
  assert.ok(!String(row.k).includes('203.0.113.9'));
});

test('a request Cloudflare could not attribute shares one bucket', async () => {
  const db = seeded();
  for (let i = 0; i < BEACON_LIMIT; i++) await beaconAllowed(db, post(undefined, { 'x-forwarded-for': `10.0.0.${i % 250}` }), 0);
  assert.equal(await beaconAllowed(db, post(undefined, { 'x-forwarded-for': '10.9.9.9' }), 0), false);
});

test('the limiter creates its table on an existing database, and refuses on error or no database', async () => {
  assert.equal(await beaconAllowed(d1(), post('203.0.113.9'), 0), true);
  const broken = { prepare: () => { throw new Error('D1_ERROR: database unavailable'); } };
  assert.equal(await beaconAllowed(broken, post('203.0.113.9'), 0), false);
  assert.equal(await beaconAllowed(undefined, post('203.0.113.9'), 0), false);
});

test('retention deletes only rows past the window, in bounded batches, once per interval', async () => {
  const db = seeded();
  const now = 1_800_000_000_000;
  const old = now - RAW_RETENTION_MS - DAY_MS;
  // Inside the window even for the run an interval later.
  const young = now - RAW_RETENTION_MS + PRUNE_EVERY_MS + 1;
  const ins = db.sqlite.prepare('INSERT INTO visits (ts, visitor_id, path) VALUES (?, ?, ?)');
  const ev = db.sqlite.prepare('INSERT INTO events (ts, visitor_id, path) VALUES (?, ?, ?)');
  for (let i = 0; i < 37; i++) { ins.run(old - i, `v${i}`, '/'); ev.run(old - i, `v${i}`, '/'); }
  for (let i = 0; i < 5; i++) { ins.run(young + i, `y${i}`, '/'); ev.run(young + i, `y${i}`, '/'); }
  const count = (t) => Number(db.sqlite.prepare(`SELECT COUNT(*) c FROM ${t}`).get().c);

  // Two batches of ten per table per run: a backlog takes several runs.
  assert.equal(await pruneExpired(db, now, INTERNAL_PATH_SQL, { batch: 10, maxBatches: 2 }), 40);
  assert.equal(count('visits'), 42 - 20);
  assert.equal(await pruneExpired(db, now + 1, INTERNAL_PATH_SQL, { batch: 10, maxBatches: 2 }), -1, 'a second run inside the interval does nothing');

  assert.ok(await pruneExpired(db, now + PRUNE_EVERY_MS, INTERNAL_PATH_SQL, { batch: 10, maxBatches: 100 }) > 0);
  assert.equal(count('visits'), 5);
  assert.equal(count('events'), 5);
  // Retention deletes are batched; the only other delete replaces one day's aggregate rows by key.
  for (const { sql } of db.log.filter((l) => l.sql.startsWith('DELETE'))) assert.match(sql, /< \? LIMIT \?\)$|WHERE day = \?$/);
});

// #13036: a run that stops at its cap with expired rows left hands the slot
// back after PRUNE_BACKLOG_MS instead of an hour, so a backlog a flood built
// drains at the rate it grows. A run that finished keeps the hourly spacing.
test('retention re-runs soon while a backlog remains, hourly once drained', async () => {
  const db = seeded();
  const now = 1_800_000_000_000;
  const old = now - RAW_RETENTION_MS - DAY_MS;
  const ins = db.sqlite.prepare('INSERT INTO visits (ts, visitor_id, path) VALUES (?, ?, ?)');
  for (let i = 0; i < 45; i++) ins.run(old - i, `v${i}`, '/');
  const count = () => Number(db.sqlite.prepare('SELECT COUNT(*) c FROM visits').get().c);
  const opts = { batch: 10, maxBatches: 2 };

  const b = PRUNE_BACKLOG_MS;
  assert.ok(b < PRUNE_EVERY_MS);
  assert.equal(await pruneExpired(db, now, INTERNAL_PATH_SQL, opts), 20, 'capped: 25 left');
  assert.equal(await pruneExpired(db, now + b - 1, INTERNAL_PATH_SQL, opts), -1, 'not before the backlog interval');
  assert.equal(await pruneExpired(db, now + b, INTERNAL_PATH_SQL, opts), 20, 'capped again: 5 left');
  assert.equal(await pruneExpired(db, now + 2 * b, INTERNAL_PATH_SQL, opts), 5, 'drained');
  assert.equal(count(), 0);
  assert.equal(await pruneExpired(db, now + 3 * b, INTERNAL_PATH_SQL, opts), -1, 'a drained run keeps the hourly spacing');
  assert.equal(await pruneExpired(db, now + 2 * b + PRUNE_EVERY_MS, INTERNAL_PATH_SQL, opts), 0);
});

test('retention clears spent rate windows and stale reader links', async () => {
  const db = seeded();
  const now = 1_800_000_000_000;
  await beaconAllowed(db, post('203.0.113.9'), now - 5 * BEACON_WINDOW_MS);
  await beaconAllowed(db, post('203.0.113.9'), now);
  await rememberReaders(db, [['aaaaaaaaaaaaaaaa', 'old']], now - RAW_RETENTION_MS - 1);
  await rememberReaders(db, [['bbbbbbbbbbbbbbbb', 'new']], now);
  await pruneExpired(db, now, INTERNAL_PATH_SQL);
  assert.equal(Number(db.sqlite.prepare('SELECT COUNT(*) c FROM beacon_rate').get().c), 1);
  assert.equal(await resolveReader(db, 'aaaaaaaaaaaaaaaa'), '');
  assert.equal(await resolveReader(db, 'bbbbbbbbbbbbbbbb'), 'new');
});

test('the journey resolves a rid by key, not by scanning every visitor', async () => {
  const db = seeded();
  const ins = db.sqlite.prepare('INSERT INTO visits (ts, visitor_id, path) VALUES (?, ?, ?)');
  const vids = Array.from({ length: 3000 }, (_, i) => `00000000-0000-4000-8000-${String(i).padStart(12, '0')}`);
  for (const v of vids) ins.run(1, v, '/');
  // The dashboard links to at most 55 readers a response; it records those.
  const listed = vids.slice(2900);
  await rememberReaders(db, listed.map((v) => [readerId(v), v]), 2);
  db.log.length = 0;
  for (const v of listed) assert.equal(await resolveReader(db, readerId(v)), v);
  assert.ok(db.log.every((l) => l.rows <= 1), 'no statement returned more than one row');
  // A visitor the dashboard never linked to is not found, rather than searched for.
  assert.equal(await resolveReader(db, readerId(vids[0])), '');
});

test('the journey reads at most JOURNEY_ROWS of each table for one visitor, and still counts every row', async () => {
  const db = seeded();
  const vid = '0b7f8a52-1c1e-4c43-9a40-5a8f9b2f6c11';
  const n = JOURNEY_ROWS + 500;
  const visit = db.sqlite.prepare('INSERT INTO visits (ts, visitor_id, session_id, path) VALUES (?, ?, ?, ?)');
  const event = db.sqlite.prepare("INSERT INTO events (ts, visitor_id, session_id, type, path) VALUES (?, ?, ?, 'pv', '/')");
  for (let i = 0; i < n; i++) {
    visit.run(1000 + i, vid, `s${i % 7}`, i === 3 ? '/dash/' : '/docs/');
    event.run(500 + i, vid, `s${i % 7}`);
  }
  visit.run(1, 'another-visitor', 's', '/');
  db.log.length = 0;
  const j = await loadJourney(db, vid, INTERNAL_PATH_SQL);
  assert.ok(db.log.every((l) => l.rows <= JOURNEY_ROWS), 'no statement handed back more than the cap');
  assert.equal(j.visits.length, JOURNEY_ROWS);
  assert.equal(j.events.length, JOURNEY_ROWS);
  // The newest rows, oldest first, so the view's "last visit" is the newest one.
  assert.equal(Number(j.visits.at(-1).ts), 1000 + n - 1);
  assert.equal(Number(j.visits[0].ts), 1000 + n - JOURNEY_ROWS);
  assert.equal(j.loads, n);
  assert.equal(j.eventCount, n);
  assert.equal(j.sessions, 7);
  assert.equal(j.firstSeen, 500);
  // The one /dash/ load is outside the capped window and still marks the visitor internal.
  assert.equal(j.internal, true);
});

test('the journey of a visitor with no rows is empty, not internal, and a database error throws', async () => {
  const j = await loadJourney(seeded(), 'nobody', INTERNAL_PATH_SQL);
  assert.deepEqual([j.visits, j.events, j.loads, j.eventCount, j.firstSeen, j.internal], [[], [], 0, 0, 0, false]);
  const db = seeded();
  db.sqlite.prepare("INSERT INTO visits (ts, visitor_id, path) VALUES (1, 'v', '/dashx')").run();
  assert.equal((await loadJourney(db, 'v', INTERNAL_PATH_SQL)).internal, false);
  const broken = { prepare: () => ({ bind: () => ({ all: async () => { throw new Error('D1_ERROR'); }, first: async () => { throw new Error('D1_ERROR'); } }) }) };
  await assert.rejects(loadJourney(broken, 'v', INTERNAL_PATH_SQL));
});

// #13036: raw rows 30 days, then daily aggregates 13 months.
const NOW = 1_800_000_000_000;
const CUTOFF_DAY = Math.floor((NOW - RAW_RETENTION_MS) / DAY_MS);
const count = (db, t, where = '1') => Number(db.sqlite.prepare(`SELECT COUNT(*) c FROM ${t} WHERE ${where}`).get().c);
const visit = (db, ts, vid, path, extra = {}) => {
  const row = { ts, visitor_id: vid, path, ip: '203.0.113.9', country: 'US', network_class: 'residential', bot_class: 'human', is_returning: 0, referer: '', user_agent: 'UA', ...extra };
  const cols = Object.keys(row);
  db.sqlite.prepare(`INSERT INTO visits (${cols}) VALUES (${cols.map(() => '?')})`).run(...Object.values(row));
};
const event = (db, ts, vid, type, path, extra = {}) => {
  const row = { ts, visitor_id: vid, type, path, query: '', country: 'US', network_class: 'residential', bot_class: 'human', ...extra };
  const cols = Object.keys(row);
  db.sqlite.prepare(`INSERT INTO events (${cols}) VALUES (${cols.map(() => '?')})`).run(...Object.values(row));
};

test('a day past 30 days is aggregated, with no address or visitor id, before its raw rows go', async () => {
  const db = seeded();
  const d = (CUTOFF_DAY - 3) * DAY_MS;
  visit(db, d + 1, 'a', '/docs', { referer: 'https://www.github.com/aflock-ai/rookery?tab=1' });
  visit(db, d + 2, 'a', '/docs', { referer: 'https://www.github.com/other', is_returning: 1 });
  visit(db, d + 3, 'b', '/docs', { referer: 'not a url' });
  visit(db, d + 4, 'staff', '/install');
  visit(db, d + 5, 'staff', '/dash/');
  event(db, d + 1, 'a', 'eng', '/docs', { dwell_ms: 3000, scroll: 50 });
  event(db, d + 2, 'b', 'eng', '/docs', { dwell_ms: 5000 });
  event(db, d + 3, 'b', 'search', '/docs', { query: 'sbom' });
  visit(db, NOW - 1000, 'c', '/recent');

  assert.ok(await pruneExpired(db, NOW, INTERNAL_PATH_SQL) > 0);
  assert.equal(count(db, 'visits'), 1, 'only the row inside 30 days is still raw');
  assert.equal(count(db, 'events'), 0);
  assert.equal(await aggregateSplit(db), (CUTOFF_DAY - 2) * DAY_MS);

  const rows = db.sqlite.prepare('SELECT path, referer_host, internal, loads, returning_loads FROM visits_daily ORDER BY path, referer_host').all()
    .map((r) => ({ ...r }));
  assert.deepEqual(rows, [
    { path: '/dash/', referer_host: '(direct)', internal: 1, loads: 1, returning_loads: 0 },
    { path: '/docs', referer_host: '(other)', internal: 0, loads: 1, returning_loads: 0 },
    { path: '/docs', referer_host: 'github.com', internal: 0, loads: 2, returning_loads: 1 },
    { path: '/install', referer_host: '(direct)', internal: 1, loads: 1, returning_loads: 0 },
  ]);
  const people = (seg) => ({ ...db.sqlite.prepare("SELECT visitors, returning_visitors FROM visitors_daily WHERE segment=? AND network_class='*' AND country='*'").get(seg) });
  assert.deepEqual(people('external'), { visitors: 2, returning_visitors: 1 });
  assert.deepEqual(people('internal'), { visitors: 1, returning_visitors: 0 });
  assert.deepEqual(people('all'), { visitors: 3, returning_visitors: 1 });
  const eng = db.sqlite.prepare("SELECT n, dwell_sum, dwell_n, scroll_sum, scroll_n FROM events_daily WHERE type='eng'").get();
  assert.deepEqual({ ...eng }, { n: 2, dwell_sum: 8000, dwell_n: 2, scroll_sum: 50, scroll_n: 1 });
  assert.equal(count(db, 'events_daily', "type='search' AND query='sbom'"), 1);

  for (const t of ['visits_daily', 'visitors_daily', 'events_daily']) {
    const cols = db.sqlite.prepare(`PRAGMA table_info(${t})`).all().map((c) => c.name);
    for (const banned of ['ip', 'visitor_id', 'session_id', 'user_agent', 'ua', 'city', 'region', 'asn', 'as_org']) {
      assert.ok(!cols.includes(banned), `${t} has no ${banned}`);
    }
    const dump = JSON.stringify(db.sqlite.prepare(`SELECT * FROM ${t}`).all());
    assert.ok(!dump.includes('203.0.113.9') && !dump.includes('staff') && !dump.includes('"UA"'), `${t} holds no identity`);
  }
});

test('the first runs after deploy backfill 90 days of raw rows before deleting any of them', async () => {
  const db = seeded();
  const first = CUTOFF_DAY - 60;
  for (let day = first; day < CUTOFF_DAY + 31; day++) visit(db, day * DAY_MS + 7, `v${day}`, '/');
  const total = count(db, 'visits');
  const raw = (day) => count(db, 'visits', `ts >= ${day * DAY_MS} AND ts < ${(day + 1) * DAY_MS}`);
  const aggregated = (day) => count(db, 'visits_daily', `day = ${day}`) === 1;

  let t = NOW;
  for (let run = 1; ; run++) {
    const r = await pruneExpired(db, t, INTERNAL_PATH_SQL);
    if (r === -1) break;
    // After every run, every day not yet aggregated still has its raw row.
    for (let day = first; day < CUTOFF_DAY + 31; day++) assert.ok(aggregated(day) || raw(day) === 1, `run ${run} day ${day}`);
    assert.ok(run <= Math.ceil(60 / AGG_MAX_DAYS) + 1);
    t += PRUNE_BACKLOG_MS;
  }
  assert.equal(count(db, 'visits_daily'), 60, 'every day past the cutoff, and no newer one');
  assert.equal(count(db, 'visits'), total - 60);
  const loads = Number(db.sqlite.prepare('SELECT SUM(loads) s FROM visits_daily').get().s);
  assert.equal(loads + count(db, 'visits'), total, 'no row lost or counted twice');
});

test('re-aggregating a day gives the same rows; a failed aggregation deletes nothing', async () => {
  const db = seeded();
  const day = CUTOFF_DAY - 1;
  visit(db, day * DAY_MS + 1, 'a', '/x');
  visit(db, day * DAY_MS + 2, 'b', '/x');
  await db.batch(aggregateDay(db, day, INTERNAL_PATH_SQL));
  const snap = () => JSON.stringify(['visits_daily', 'visitors_daily', 'events_daily'].map((t) => db.sqlite.prepare(`SELECT * FROM ${t}`).all()));
  const once = snap();
  await db.batch(aggregateDay(db, day, INTERNAL_PATH_SQL));
  assert.equal(snap(), once);

  const fresh = seeded();
  visit(fresh, day * DAY_MS + 1, 'a', '/x');
  const failing = { ...fresh, batch: async () => { throw new Error('D1_ERROR: aggregate failed'); } };
  await assert.rejects(pruneExpired(failing, NOW, INTERNAL_PATH_SQL));
  assert.equal(count(fresh, 'visits'), 1, 'the raw row survives a failed aggregation');
});

test('a database from before the aggregates gets their tables before the dashboard reads them', async () => {
  const db = d1();
  db.sqlite.exec(SCHEMA.split('\n').filter((l) => !/_daily/.test(l)).join('\n'));
  assert.equal(count(db, 'sqlite_master', "name LIKE '%\\_daily' ESCAPE '\\'"), 0);
  assert.equal(await aggregateSplit(db), 0);
  assert.equal(count(db, 'sqlite_master', "type='table' AND name LIKE '%\\_daily' ESCAPE '\\'"), 3);
  const { visits } = rangeSources(0, INTERNAL_PATH_SQL);
  assert.equal(db.sqlite.prepare(`SELECT COUNT(*) c FROM ${visits.sql}`).get(...visits.params).c, 0);
});

test('aggregate rows go after 13 months', async () => {
  const db = seeded();
  const aggCutoff = Math.floor((NOW - AGG_RETENTION_MS) / DAY_MS);
  const ins = db.sqlite.prepare("INSERT INTO visits_daily VALUES (?, '/', 'US', 'residential', 'human', 0, '', 1, 0)");
  ins.run(aggCutoff - 1);
  ins.run(aggCutoff);
  await pruneExpired(db, NOW, INTERNAL_PATH_SQL);
  assert.deepEqual(db.sqlite.prepare('SELECT day FROM visits_daily').all().map((r) => r.day), [aggCutoff]);
});

test('the dashboard sources count every row once across the split', async () => {
  const db = seeded();
  const since = Math.floor((NOW - 90 * DAY_MS) / DAY_MS) * DAY_MS;
  for (let day = CUTOFF_DAY - 59; day <= CUTOFF_DAY + 29; day++) {
    visit(db, day * DAY_MS + 5, `v${day}`, '/docs', { is_returning: day % 2 });
    event(db, day * DAY_MS + 5, `v${day}`, 'eng', '/docs', { dwell_ms: 1000 });
  }
  visit(db, NOW - 1000, 'staff', '/dash');
  const totals = async () => {
    await aggregateSplit(db);
    const { visits, events } = rangeSources(since, INTERNAL_PATH_SQL);
    const v = db.sqlite.prepare(`SELECT SUM(n) loads, SUM(rn) rn, SUM(internal * n) i FROM ${visits.sql}`).get(...visits.params);
    const e = db.sqlite.prepare(`SELECT SUM(n) events, SUM(dwell_sum) d FROM ${events.sql}`).get(...events.params);
    return { ...v, ...e };
  };
  const before = await totals();
  assert.deepEqual(before, { loads: 90, rn: 44, i: 1, events: 89, d: 89000 }, 'raw only, before anything is aggregated');
  for (let t = NOW; await pruneExpired(db, t, INTERNAL_PATH_SQL) !== -1; t += PRUNE_BACKLOG_MS);
  assert.ok(count(db, 'visits_daily') > 0 && count(db, 'visits') < 90, 'aggregated and pruned');
  assert.deepEqual(await totals(), before);
});

test('a staff visitor stays internal after the raw rows that showed it are deleted', async () => {
  const db = seeded();
  visit(db, (CUTOFF_DAY - 10) * DAY_MS + 1, 'staff', '/dash/');
  visit(db, NOW - 1000, 'staff', '/docs');
  for (let t = NOW; await pruneExpired(db, t, INTERNAL_PATH_SQL) !== -1; t += PRUNE_BACKLOG_MS);
  assert.equal(count(db, 'visits', "path LIKE '/dash%'"), 0, 'the /dash row is gone');
  const { visits } = rangeSources(0, INTERNAL_PATH_SQL);
  const row = db.sqlite.prepare(`SELECT internal FROM ${visits.sql} WHERE raw=1`).get(...visits.params);
  assert.equal(row.internal, 1);
  assert.equal((await loadJourney(db, 'staff', INTERNAL_PATH_SQL)).internal, true, 'the journey view agrees');
  // A staff member who comes back after the aggregates expired is still staff.
  const later = NOW + AGG_RETENTION_MS + 40 * DAY_MS;
  visit(db, later - 1000, 'staff', '/docs');
  await pruneExpired(db, later, INTERNAL_PATH_SQL);
  const { visits: v2 } = rangeSources(later - DAY_MS, INTERNAL_PATH_SQL);
  assert.equal(db.sqlite.prepare(`SELECT internal FROM ${v2.sql} WHERE raw=1`).get(...v2.params).internal, 1);
});

test('a day counts a visitor once for every filter, whatever networks and countries it used', async () => {
  const db = seeded();
  const d = (CUTOFF_DAY - 2) * DAY_MS;
  visit(db, d + 1, 'a', '/', { network_class: 'residential', country: 'US' });
  visit(db, d + 2, 'a', '/', { network_class: 'mobile', country: 'DE' });
  visit(db, d + 3, 'b', '/', { network_class: 'mobile', country: 'DE', bot_class: 'crawler' });
  await pruneExpired(db, NOW, INTERNAL_PATH_SQL);
  const n = (seg, net, ctry) => db.sqlite.prepare('SELECT visitors FROM visitors_daily WHERE segment=? AND network_class=? AND country=?').get(seg, net, ctry)?.visitors ?? 0;
  assert.equal(n('all', '*', '*'), 2);
  assert.equal(n('humans', '*', '*'), 1);
  assert.equal(n('bots', '*', '*'), 1);
  assert.equal(n('all', 'mobile', '*'), 2);
  assert.equal(n('all', 'mobile', 'DE'), 2);
  assert.equal(n('external', 'residential', 'US'), 1);
  assert.equal(n('external', 'residential', 'DE'), 0);
});

test('referrers rank by the host URL parsing gives, the same from raw rows and from day aggregates', async () => {
  // URL parsing, with hosts outside [a-z0-9.-] refused as the SQL refuses them.
  const host = (r) => {
    if (!r) return '(direct)';
    try {
      const h = new URL(r).hostname.replace(/^www\./, '');
      return h && (h.startsWith('[') || /^[a-z0-9.-]+$/.test(h)) ? h : '(other)';
    } catch { return '(other)'; }
  };
  const refs = ['', 'https://www.GitHub.com/a?b', 'http://github.com:8080/x', 'https://user:p@ss@news.ycombinator.com/item#c',
    'https://google.com?q=1', 'https://www.google.com#x', 'not a url', 'android-app://com.slack/', 'https://sub.www.example.org/',
    'https://[2001:db8::1]/docs', 'https://[2001:db8::2]:8443/', 'https://example.net\\evil', 'https://example.org:bad/',
    'https://exa mple.com/', 'https://a_b.example.com/'];
  const want = {};
  for (const r of refs) want[host(r)] = (want[host(r)] || 0) + 1;
  const db = seeded();
  const day = CUTOFF_DAY - 1;
  refs.forEach((r, i) => visit(db, day * DAY_MS + i, `v${i}`, '/', { referer: r }));
  const ranked = async () => {
    await aggregateSplit(db);
    const { visits } = rangeSources(0, INTERNAL_PATH_SQL);
    return Object.fromEntries(db.sqlite.prepare(`SELECT referer_host k, SUM(n) n FROM ${visits.sql} GROUP BY k`).all(...visits.params).map((x) => [x.k, x.n]));
  };
  assert.deepEqual(await ranked(), want, 'raw');
  await pruneExpired(db, NOW, INTERNAL_PATH_SQL);
  assert.equal(count(db, 'visits'), 0);
  assert.deepEqual(await ranked(), want, 'aggregated');
  const stored = JSON.stringify(db.sqlite.prepare('SELECT referer_host FROM visits_daily').all());
  for (const secret of ['user', 'p@ss', 'ss@', '/item', 'q=1', '8080']) assert.ok(!stored.includes(secret), `no ${secret} stored`);
});

test('a load with no visitor id counts the same before and after its day is aggregated', async () => {
  const db = seeded();
  const since = (CUTOFF_DAY - 3) * DAY_MS;
  visit(db, (CUTOFF_DAY - 2) * DAY_MS + 1, '', '/');
  visit(db, (CUTOFF_DAY - 2) * DAY_MS + 2, 'a', '/');
  const visitors = async () => {
    await aggregateSplit(db);
    const { visits } = rangeSources(since, INTERNAL_PATH_SQL);
    const raw = db.sqlite.prepare(`SELECT COUNT(DISTINCT NULLIF(visitor_id,'')) v FROM ${visits.sql}`).get(...visits.params).v;
    const agg = db.sqlite.prepare(`SELECT COALESCE(SUM(visitors),0) v FROM visitors_daily WHERE segment='all' AND network_class='*' AND country='*'`).get().v;
    return raw + agg;
  };
  assert.equal(await visitors(), 1);
  await pruneExpired(db, NOW, INTERNAL_PATH_SQL);
  assert.equal(await visitors(), 1);
});

test('an isolate that started a capped run comes back after the backlog interval, not an hour', async () => {
  const db = seeded();
  for (let day = CUTOFF_DAY - 3 * AGG_MAX_DAYS; day < CUTOFF_DAY; day++) visit(db, day * DAY_MS + 1, 'v', '/');
  const t = NOW;
  await maybePrune(db, t, INTERNAL_PATH_SQL);
  assert.ok(count(db, 'visits_daily') > 0, 'the first run aggregated');
  assert.equal(maybePrune(db, t + PRUNE_BACKLOG_MS - 1, INTERNAL_PATH_SQL), null, 'not before the backlog interval');
  const again = maybePrune(db, t + PRUNE_BACKLOG_MS, INTERNAL_PATH_SQL);
  assert.ok(again, 'the same isolate runs again after PRUNE_BACKLOG_MS');
  await again;
});
