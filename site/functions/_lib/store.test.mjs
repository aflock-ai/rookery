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
  BEACON_LIMIT, BEACON_WINDOW_MS, PRUNE_BACKLOG_MS, PRUNE_EVERY_MS, RETENTION_MS, STORE_SCHEMA,
  JOURNEY_ROWS, beaconAllowed, loadJourney, pruneExpired, rememberReaders, resolveReader,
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
  const old = now - RETENTION_MS - 1;
  // Inside the window even for the run an interval later.
  const young = now - RETENTION_MS + PRUNE_EVERY_MS + 1;
  const ins = db.sqlite.prepare('INSERT INTO visits (ts, visitor_id, path) VALUES (?, ?, ?)');
  const ev = db.sqlite.prepare('INSERT INTO events (ts, visitor_id, path) VALUES (?, ?, ?)');
  for (let i = 0; i < 37; i++) { ins.run(old - i, `v${i}`, '/'); ev.run(old - i, `v${i}`, '/'); }
  for (let i = 0; i < 5; i++) { ins.run(young + i, `y${i}`, '/'); ev.run(young + i, `y${i}`, '/'); }
  const count = (t) => Number(db.sqlite.prepare(`SELECT COUNT(*) c FROM ${t}`).get().c);

  // Two batches of ten per table per run: a backlog takes several runs.
  assert.equal(await pruneExpired(db, now, { batch: 10, maxBatches: 2 }), 40);
  assert.equal(count('visits'), 42 - 20);
  assert.equal(await pruneExpired(db, now + 1, { batch: 10, maxBatches: 2 }), -1, 'a second run inside the interval does nothing');

  assert.ok(await pruneExpired(db, now + PRUNE_EVERY_MS, { batch: 10, maxBatches: 100 }) > 0);
  assert.equal(count('visits'), 5);
  assert.equal(count('events'), 5);
  for (const { sql } of db.log.filter((l) => l.sql.startsWith('DELETE'))) assert.match(sql, /< \? LIMIT \?\)$/);
});

// #13036: a run that stops at its cap with expired rows left hands the slot
// back after PRUNE_BACKLOG_MS instead of an hour, so a backlog a flood built
// drains at the rate it grows. A run that finished keeps the hourly spacing.
test('retention re-runs soon while a backlog remains, hourly once drained', async () => {
  const db = seeded();
  const now = 1_800_000_000_000;
  const old = now - RETENTION_MS - 1;
  const ins = db.sqlite.prepare('INSERT INTO visits (ts, visitor_id, path) VALUES (?, ?, ?)');
  for (let i = 0; i < 45; i++) ins.run(old - i, `v${i}`, '/');
  const count = () => Number(db.sqlite.prepare('SELECT COUNT(*) c FROM visits').get().c);
  const opts = { batch: 10, maxBatches: 2 };

  const b = PRUNE_BACKLOG_MS;
  assert.ok(b < PRUNE_EVERY_MS);
  assert.equal(await pruneExpired(db, now, opts), 20, 'capped: 25 left');
  assert.equal(await pruneExpired(db, now + b - 1, opts), -1, 'not before the backlog interval');
  assert.equal(await pruneExpired(db, now + b, opts), 20, 'capped again: 5 left');
  assert.equal(await pruneExpired(db, now + 2 * b, opts), 5, 'drained');
  assert.equal(count(), 0);
  assert.equal(await pruneExpired(db, now + 3 * b, opts), -1, 'a drained run keeps the hourly spacing');
  assert.equal(await pruneExpired(db, now + 2 * b + PRUNE_EVERY_MS, opts), 0);
});

test('retention clears spent rate windows and stale reader links', async () => {
  const db = seeded();
  const now = 1_800_000_000_000;
  await beaconAllowed(db, post('203.0.113.9'), now - 5 * BEACON_WINDOW_MS);
  await beaconAllowed(db, post('203.0.113.9'), now);
  await rememberReaders(db, [['aaaaaaaaaaaaaaaa', 'old']], now - RETENTION_MS - 1);
  await rememberReaders(db, [['bbbbbbbbbbbbbbbb', 'new']], now);
  await pruneExpired(db, now);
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
