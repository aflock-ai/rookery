// jade:ring local
// node --test: cilock.dev's edge applies the shared consent rule
// (_lib/consent.mjs): in the opt-in region, or with no country, it sets no
// measurement cookie and records nothing until the visitor grants measurement
// (ts_measurement, written by static/marketing/runtime.mjs); elsewhere it
// measures unless the visitor declined or is a US visitor sending GPC. The
// install path is never touched by any of it.
//
// The edge modules import their siblings without an extension (the Pages
// bundler resolves them), so a loader hook resolves those to .ts and serves the
// one JSON import as a module. Everything below runs the real route code.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { register } from 'node:module';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const HOOKS = `
import { readFileSync } from 'node:fs';
export async function resolve(specifier, context, next) {
  const last = specifier.split('/').pop();
  if (/^\\.\\.?\\//.test(specifier) && !last.includes('.')) return next(specifier + '.ts', context);
  return next(specifier, context);
}
export async function load(url, context, next) {
  if (url.startsWith('file:') && url.endsWith('.json')) {
    return { format: 'module', shortCircuit: true, source: 'export default ' + readFileSync(new URL(url), 'utf8') };
  }
  return next(url, context);
}`;
register('data:text/javascript,' + encodeURIComponent(HOOKS));

const { onRequest: middleware } = await import('../_middleware.ts');
const { onRequestPost: beacon } = await import('../cl/e.ts');
const { onRequest: installRoute } = await import('../install.sh.ts');
const { onRequest: manifestRoute } = await import('../manifest.json.ts');
const { onRequest: dlRoute } = await import('../dl/[[path]].ts');

const VID = '0b7f8a52-1c1e-4c43-9a40-5a8f9b2f6c11';
const SID = '6f3d1e0a-7b2c-4d8e-9f10-2a3b4c5d6e7f';

function request(path, { cookie, country = 'US', headers = {}, method = 'GET', body } = {}) {
  const h = new Headers(headers);
  if (cookie) h.set('cookie', cookie);
  const req = new Request(`https://cilock.dev${path}`, { method, headers: h, body });
  Object.defineProperty(req, 'cf', { value: country ? { country } : {} });
  return req;
}

function recorder() {
  const writes = [];
  return {
    writes,
    env: {
      ANALYTICS: { writeDataPoint: (p) => writes.push(p) },
      DB: { prepare: () => ({ bind: () => ({ run: async () => { writes.push('db'); }, first: async () => ({ n: 1 }) }) }) },
    },
  };
}

async function page(opts = {}) {
  const rec = recorder();
  const res = await middleware({
    request: request(opts.path || '/download/', opts),
    env: rec.env,
    waitUntil() {},
    next: async () => new Response('<!doctype html><html><head><title>x</title></head></html>', { headers: { 'content-type': 'text/html; charset=utf-8' } }),
  });
  const html = await res.text();
  return { res, cookies: res.headers.getSetCookie(), writes: rec.writes, country: (html.match(/<meta name="ts-country" content="([^"]*)">/) || [])[1] };
}

const named = (cookies, name) => cookies.filter((c) => c.startsWith(name + '='));

// The edge's country rides in the page's HTML (a ts-country meta), never a cookie (#13256).

for (const country of ['DE', 'GB', 'CH', 'XX', '']) {
  test(`a first visit from ${country || 'an unknown country'} (opt-in) with no choice sets no cookie, names the country in the page and records nothing`, async () => {
    const { cookies, writes, country: inPage } = await page({ country });
    assert.equal(inPage, /^[A-Z]{2}$/.test(country) ? country : '');
    assert.deepEqual(cookies, []);
    assert.deepEqual(writes, []);
  });
}

test('a bodyless html answer (304, 204, HEAD) passes through, and a rewritten page drops its validators', async () => {
  for (const [status, method] of [[304, 'GET'], [204, 'GET'], [200, 'HEAD']]) {
    const res = await middleware({
      request: request('/download/', { country: 'US', method }),
      env: recorder().env,
      waitUntil() {},
      next: async () => new Response(null, { status, headers: { 'content-type': 'text/html; charset=utf-8', etag: '"a"' } }),
    });
    assert.equal(res.status, status, `${status} ${method}`);
  }
  // A page this rewrote carries no validator, so a later conditional request
  // cannot revalidate it into an earlier country's HTML.
  const res = await middleware({
    request: request('/download/', { country: 'US' }),
    env: recorder().env,
    waitUntil() {},
    next: async () => new Response('<html><head></head></html>', { headers: { 'content-type': 'text/html', etag: '"a"', 'last-modified': 'Thu, 15 Oct 2026 00:00:00 GMT' } }),
  });
  assert.equal(res.headers.get('etag'), null);
  assert.equal(res.headers.get('last-modified'), null);
});

test('a first visit from outside the opt-in region is measured with no choice', async () => {
  const { cookies, writes } = await page({ country: 'US' });
  assert.ok(!cookies.some((c) => c.startsWith('cf_country=')), 'no country cookie');
  assert.equal(named(cookies, 'cl_vid').length, 1);
  assert.equal(named(cookies, 'cl_sid').length, 1);
  assert.ok(writes.length > 0);
});

test('the old geo auto-grant (cl_consent=granted with no ts_measurement) is not consent', async () => {
  const { cookies, writes } = await page({ cookie: 'cl_consent=granted', country: 'DE' });
  assert.deepEqual(named(cookies, 'cl_vid'), []);
  assert.deepEqual(named(cookies, 'cl_sid'), []);
  assert.deepEqual(writes, []);
});

test('a granted visit gets cl_vid (2 years) and cl_sid (30 minutes) and is recorded', async () => {
  const { cookies, writes } = await page({ cookie: 'ts_measurement=granted', country: 'DE' });
  const [vid] = named(cookies, 'cl_vid');
  const [sid] = named(cookies, 'cl_sid');
  assert.match(vid ?? '', /^cl_vid=[0-9a-f-]{36}; Path=\/; Max-Age=63072000; SameSite=Lax; Secure; HttpOnly$/);
  assert.match(sid ?? '', /^cl_sid=[0-9a-f-]{36}; Path=\/; Max-Age=1800; SameSite=Lax; Secure; HttpOnly$/);
  assert.ok(writes.length > 0, 'a granted page view is recorded');
});

test('a granted returning visitor keeps the ids it already has', async () => {
  const { cookies } = await page({ cookie: `ts_measurement=granted; cl_vid=${VID}; cl_sid=${SID}` });
  assert.deepEqual(named(cookies, 'cl_vid'), [`cl_vid=${VID}; Path=/; Max-Age=63072000; SameSite=Lax; Secure; HttpOnly`]);
  assert.deepEqual(named(cookies, 'cl_sid'), []);
});

test('Sec-GPC from a US visitor overrides a stored grant (cilock.dev sells or shares)', async () => {
  for (const cookie of [undefined, 'ts_measurement=granted']) {
    const { cookies, writes } = await page({ cookie, headers: { 'sec-gpc': '1' } });
    assert.deepEqual(cookies, [], String(cookie));
    assert.deepEqual(writes, [], String(cookie));
  }
});

test('Sec-GPC outside the US, and DNT anywhere, change nothing', async () => {
  for (const [country, headers] of [['DE', { 'sec-gpc': '1' }], ['US', { dnt: '1' }]]) {
    const { cookies, writes } = await page({ cookie: 'ts_measurement=granted', country, headers });
    assert.equal(named(cookies, 'cl_vid').length, 1, country);
    assert.ok(writes.length > 0, country);
  }
});

test('a decline is remembered by the choice cookie alone and expires ids set before it, in every region', async () => {
  for (const country of ['US', 'DE']) {
    const { cookies, writes } = await page({ cookie: `ts_measurement=denied; cl_vid=${VID}; cl_sid=${SID}`, country });
    assert.deepEqual(cookies.sort(), [
      'cl_sid=; Path=/; Max-Age=0; SameSite=Lax; Secure; HttpOnly',
      'cl_vid=; Path=/; Max-Age=0; SameSite=Lax; Secure; HttpOnly',
    ].sort());
    assert.deepEqual(writes, []);
  }
});

// A browser that refuses cookies carries "Necessary only" through the runtime's
// reload as ?ts_choice=denied (static/marketing/runtime.mjs). The edge reads the
// same address, so the reloaded page records no visit. Only a decline rides
// there: an address cannot grant.
test('a decline carried in the address (cookies refused) records no visit, in every region', async () => {
  for (const country of ['US', 'DE', '']) {
    const { cookies, writes } = await page({ path: '/download/?ts_choice=denied', country });
    assert.deepEqual(cookies, [], country);
    assert.deepEqual(writes, [], country);
  }
});

test('a decline carried in the address wins over a stored grant: no ids, nothing recorded', async () => {
  const { cookies, writes } = await page({ path: '/download/?ts_choice=denied', cookie: `ts_measurement=granted; cl_vid=${VID}`, country: 'US' });
  assert.deepEqual(named(cookies, 'cl_sid'), []);
  assert.deepEqual(named(cookies, 'cl_vid'), ['cl_vid=; Path=/; Max-Age=0; SameSite=Lax; Secure; HttpOnly']);
  assert.deepEqual(writes, []);
});

test('the address never grants: ts_choice=granted is ignored', async () => {
  const { writes } = await page({ path: '/download/?ts_choice=granted', country: 'DE' });
  assert.deepEqual(writes, []);
});

test('the page beacon records nothing without a grant in the opt-in region, nor after a decline anywhere', async () => {
  for (const [cookie, country] of [[undefined, 'DE'], ['cl_consent=granted', 'DE'], ['ts_measurement=denied', 'DE'], [`cl_vid=${VID}`, ''], ['ts_measurement=denied', 'US']]) {
    const rec = recorder();
    const res = await beacon({
      request: request('/cl/e', { cookie, country, method: 'POST', headers: { origin: 'https://cilock.dev' }, body: '{"t":"pv","p":"/"}' }),
      env: rec.env,
      waitUntil() {},
    });
    assert.equal(res.status, 204, String(cookie));
    assert.deepEqual(rec.writes, [], String(cookie));
  }
  const rec = recorder();
  await beacon({
    request: request('/cl/e', { cookie: 'ts_measurement=granted', method: 'POST', headers: { origin: 'https://cilock.dev' }, body: '{"t":"pv","p":"/"}' }),
    env: rec.env,
    waitUntil() {},
  });
  assert.ok(rec.writes.length > 0, 'a granted beacon is recorded');
});

test('the page beacon refuses the write past the per-address limit (#12624)', async () => {
  const { BEACON_LIMIT } = await import('./store.ts');
  const { DatabaseSync } = await import('node:sqlite');
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(readFileSync(new URL('../../schema.sql', import.meta.url), 'utf8'));
  const stmt = (sql, args = []) => ({
    bind: (...a) => stmt(sql, a),
    first: async () => sqlite.prepare(sql).get(...args) ?? null,
    run: async () => ({ meta: { changes: Number(sqlite.prepare(sql).run(...args).changes) } }),
  });
  const env = { DB: { prepare: (sql) => stmt(sql) } };
  const pending = [];
  const post = (i) => beacon({
    request: request('/cl/e', {
      cookie: 'ts_measurement=granted', method: 'POST', body: '{"t":"pv","p":"/"}',
      headers: { origin: 'https://cilock.dev', 'cf-connecting-ip': '203.0.113.9', 'x-forwarded-for': `198.51.100.${i % 250}` },
    }),
    env,
    waitUntil(p) { pending.push(p); },
  });
  // One frozen instant, so the writes cannot straddle a window boundary.
  const realNow = Date.now;
  const frozen = realNow();
  Date.now = () => frozen;
  try {
    for (let i = 0; i < BEACON_LIMIT; i++) assert.equal((await post(i)).status, 204, `write ${i + 1}`);
    assert.equal((await post(BEACON_LIMIT)).status, 429);
  } finally {
    Date.now = realNow;
  }
  await Promise.all(pending);
  assert.equal(Number(sqlite.prepare('SELECT COUNT(*) c FROM events').get().c), BEACON_LIMIT);
});

test('the page beacon stores nothing for a body that is not our event: unknown kind, no kind, or over the cap (#12624)', async () => {
  const { BEACON_MAX_BYTES } = await import('./beacon.ts');
  const bodies = [
    '{"t":"pageload","p":"/"}', '{"p":"/"}', '["pv"]', 'not json',
    JSON.stringify({ t: 'pv', p: '/', pad: 'x'.repeat(BEACON_MAX_BYTES) }),
  ];
  for (const body of bodies) {
    const rec = recorder();
    const res = await beacon({
      request: request('/cl/e', { cookie: 'ts_measurement=granted', method: 'POST', headers: { origin: 'https://cilock.dev' }, body }),
      env: rec.env,
      waitUntil() {},
    });
    assert.equal(res.status, 204, body.slice(0, 40));
    assert.deepEqual(rec.writes, [], body.slice(0, 40));
  }
});

// The install path: curl https://cilock.dev/install.sh | sh, /dl/* and the
// manifest must answer the same bytes whatever consent cookie rides along.
const manifest = {
  schema: 1,
  latest: 'v1.2.0',
  versions: [{ version: 'v1.2.0', files: [{ name: 'cilock-1.2.0-linux-amd64.tar.gz', sha256: 'a'.repeat(64) }] }],
};
const objects = {
  'manifest.json': JSON.stringify(manifest),
  'install.sh': '#!/bin/sh\necho install\n',
  'v1.2.0/cilock-1.2.0-linux-amd64.tar.gz': 'tarball-bytes',
};
function bucket() {
  const lookup = async (key) => (key in objects ? {
    key, size: objects[key].length, httpEtag: `"etag-${key}"`, body: objects[key],
    writeHttpMetadata() {}, async json() { return JSON.parse(objects[key]); },
  } : null);
  return { get: lookup, head: lookup };
}

async function snapshot(res) {
  const headers = [...res.headers.entries()].sort();
  return { status: res.status, headers, body: Buffer.from(await res.arrayBuffer()).toString('base64') };
}

const INSTALL_PATHS = [
  ['/install.sh', installRoute],
  ['/manifest.json', manifestRoute],
  ['/dl/manifest.json', dlRoute],
  ['/dl/latest/cilock-1.2.0-linux-amd64.tar.gz', dlRoute],
  ['/dl/v1.2.0/cilock-1.2.0-linux-amd64.tar.gz', dlRoute],
];
const COOKIES = [undefined, 'ts_measurement=granted', 'ts_measurement=denied', `ts_measurement=granted; cl_vid=${VID}; cl_sid=${SID}`, `ts_measurement=denied; cl_vid=${VID}`];

for (const [path, route] of INSTALL_PATHS) {
  for (const method of ['GET', 'HEAD']) {
    test(`${method} ${path} is byte-identical with and without any consent cookie`, async () => {
      const env = { DIST: bucket() };
      const direct = await snapshot(await route({ request: request(path, { method }), env, waitUntil() {} }));
      assert.equal(direct.status, 200, path);
      for (const cookie of COOKIES) {
        const ctx = { request: request(path, { method, cookie }), env, waitUntil() {} };
        const res = await middleware({ ...ctx, next: () => route(ctx) });
        assert.deepEqual(await snapshot(res), direct, `${path} with ${cookie}`);
      }
    });
  }
}

// The page side of the same choice: the consent script docusaurus.config.js
// injects, run under node:vm over a fake DOM that records every script it
// loads. It must load no tag or tracker before a grant, and a withdrawal after
// a grant must revoke Google consent and reload so nothing keeps running.
const config = readFileSync(new URL('../../docusaurus.config.js', import.meta.url), 'utf8');
const consentScript = [...config.matchAll(/innerHTML: `([\s\S]*?)`,/g)][1][1]
  .replace(/\$\{FACTORS_TOKEN\}/g, 'token').replace(/\$\{AW_ID\}/g, 'AW-1').replace(/\\\\/g, '\\');

function pageScript({ cookie = '', gpc = false } = {}) {
  const loaded = [], listeners = {}, gtag = [], cookies = [];
  let reloads = 0;
  const node = () => ({ appendChild() {}, set src(v) { loaded.push(v); } });
  const ctx = {
    document: {
      get cookie() { return cookie; }, set cookie(v) { cookies.push(v); },
      createElement: node, head: { appendChild() {} }, body: { appendChild() {}, scrollHeight: 1 },
      addEventListener() {}, visibilityState: 'visible', referrer: '',
    },
    navigator: { globalPrivacyControl: gpc, sendBeacon: () => true },
    location: { pathname: '/', search: '', reload: () => { reloads++; } },
    history: { pushState() {}, replaceState() {} },
    URLSearchParams, CustomEvent: function () {}, performance: { now: () => 0 },
    innerWidth: 1, innerHeight: 1, scrollY: 0,
    gtag: (...a) => gtag.push(a),
  };
  ctx.window = ctx;
  ctx.addEventListener = (name, fn) => { (listeners[name] ||= []).push(fn); };
  ctx.dispatchEvent = () => {};
  vm.createContext(ctx);
  vm.runInContext(consentScript, ctx);
  const choose = (granted) => (listeners['testify:measurement-choice'] || []).forEach((fn) => fn({ detail: { granted } }));
  return { loaded, gtag, cookies, choose, reloads: () => reloads };
}
const consentUpdates = (p) => p.gtag.filter((a) => a[0] === 'consent' && a[1] === 'update').map((a) => a[2].ad_storage);

for (const [label, opts] of [
  ['no choice', {}],
  ['a decline', { cookie: 'ts_measurement=denied' }],
  ['the old auto-grant cookie', { cookie: 'cl_consent=granted' }],
  ['a stored grant', { cookie: 'ts_measurement=granted' }],
]) {
  test(`with ${label} and no decision from runtime.mjs, the page loads no tag or tracker`, () => {
    const p = pageScript(opts);
    assert.deepEqual(p.loaded, []);
    assert.deepEqual(consentUpdates(p), []);
  });
}

test('a grant on the page loads the tags once', () => {
  const p = pageScript();
  p.choose(true);
  p.choose(true);
  assert.deepEqual(p.loaded, ['https://www.googletagmanager.com/gtag/js?id=AW-1', '/js/measurement-events.js', '/t/f.js']);
  assert.deepEqual(consentUpdates(p), ['granted']);
});

test('withdrawing a grant revokes Google consent and leaves the navigation to runtime.mjs, cookies stored or not', () => {
  // runtime.mjs replaces the page: it stores the decline, or carries it in the
  // address (ts_choice) when cookies are refused (journeyconsent.chrome.test.mjs).
  // A second navigation from here would race it.
  for (const cookie of ['ts_measurement=denied', '']) {
    const p = pageScript({ cookie });
    p.choose(true);
    assert.equal(p.loaded.length, 3);
    p.choose(false);
    assert.deepEqual(consentUpdates(p), ['granted', 'denied']);
    assert.equal(p.reloads(), 0, JSON.stringify(cookie));
    assert.ok(p.cookies.includes('cl_camp=; Path=/; Max-Age=0; SameSite=Lax'));
  }
});

test('a decline before anything started needs no reload', () => {
  const p = pageScript();
  p.choose(false);
  assert.equal(p.reloads(), 0);
  assert.deepEqual(p.loaded, []);
});
