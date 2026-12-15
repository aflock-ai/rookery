// jade:ring local
// node --test: the cilock.dev distribution helpers.
//
// judge#6005: the release manifest is readable cross-origin. The platform's
// "Download cilock" page fetches /dl/manifest.json from another origin. Without Access-Control-Allow-Origin the browser blocks the read and
// the page always reported the manifest unreachable.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Node 22.18+ strips TypeScript types on import; dist.ts has no relative imports.
import { contentTypeFor, isDownloadPagePath, logDownload, logDownloadPageView, logPageView, pageViewCounter, manifestResponse, repoKey, serveDownload, serveRepoObject, serveRootObject, signHubEvent } from './dist.ts';

const manifest = { schema: 1, latest: 'v1.2.0', versions: [{ version: 'v1.2.0', files: [] }] };

test('the manifest response is cross-origin readable', async () => {
  const res = manifestResponse(manifest, 'GET');
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('access-control-allow-origin'), '*');
  assert.equal(res.headers.get('content-type'), 'application/json');
  assert.equal(res.headers.get('cache-control'), 'public, max-age=60');
  assert.deepEqual(await res.json(), manifest);
});

test('HEAD carries the same headers and no body', async () => {
  const res = manifestResponse(manifest, 'HEAD');
  assert.equal(res.headers.get('access-control-allow-origin'), '*');
  assert.equal(await res.text(), '');
});

// Both manifest routes must build their response through manifestResponse, so
// a route that re-spells the headers by hand cannot drop the CORS header again.
// The routes import '../_lib/dist' without an extension (the Pages bundler
// resolves it), so they are checked by source rather than imported.
// /dl/manifest.json is served by serveDownload, which the tests below drive
// directly; here the dl route is only held to delegating to it.
test('both manifest routes serve through manifestResponse', () => {
  const src = readFileSync(new URL('../manifest.json.ts', import.meta.url), 'utf8');
  assert.match(src, /return manifestResponse\(manifest, request\.method\);/, 'manifest.json.ts does not serve the manifest through manifestResponse');
  assert.doesNotMatch(src, /JSON\.stringify\(manifest\)/, 'manifest.json.ts renders the manifest by hand');
  const dl = readFileSync(new URL('../dl/[[path]].ts', import.meta.url), 'utf8');
  assert.match(dl, /=> serveDownload\(context\);/, 'dl/[[path]].ts does not delegate to serveDownload');
});

// What /dl/* and the root objects serve, and how long they may be cached.
//
// judge#12621: /dl/* handed any key under the prefix to R2, so an object that was
// never published through the manifest (a stray upload, a half-finished re-drive)
// was served with a one-year immutable cache. Only <version>/<name> pairs the
// manifest lists are served now.
//
// judge#12620: /policy/* was cached immutable for a year although the root policy
// is overwritten every release, so a CI cache kept verifying against a rotated
// policy. Root objects now revalidate after five minutes.

function r2Object(key, body) {
  return {
    key,
    size: body.length,
    httpEtag: `"etag-${key}"`,
    body,
    writeHttpMetadata() {},
    async json() {
      return JSON.parse(body);
    },
  };
}

function bucket(objects) {
  const lookup = async (key) => (key in objects ? r2Object(key, objects[key]) : null);
  return { get: lookup, head: lookup };
}

const listed = {
  schema: 1,
  latest: 'v1.2.0',
  versions: [
    { version: 'v1.2.0', files: [{ name: 'cilock-1.2.0-linux-amd64.tar.gz', sha256: 'a'.repeat(64) }] },
    { version: 'v1.1.0-rc.1', files: [{ name: 'cilock-1.1.0-rc.1-windows-amd64.zip', sha256: 'b'.repeat(64) }] },
  ],
};

const published = {
  'manifest.json': JSON.stringify(listed),
  'v1.2.0/cilock-1.2.0-linux-amd64.tar.gz': 'tarball',
  'v1.1.0-rc.1/cilock-1.1.0-rc.1-windows-amd64.zip': 'zip',
  // Present in R2, absent from the manifest.
  'v1.2.0/stray.tar.gz': 'never published',
  'v1.1.0-rc.1/cilock-1.2.0-linux-amd64.tar.gz': 'listed under another version only',
  'v1.2.0/nested/cilock-1.2.0-linux-amd64.tar.gz': 'nested',
};

// Each case gets its own bucket so the in-isolate manifest cache cannot leak a
// manifest from one case into another.
function get(path, { method = 'GET', objects = published } = {}) {
  return serveDownload({
    request: new Request(`https://cilock.dev${path}`, { method }),
    env: { DIST: bucket(objects) },
    waitUntil() {},
  });
}

for (const method of ['GET', 'HEAD']) {
  test(`${method}: an object in R2 that the manifest does not list is a 404`, async () => {
    for (const path of [
      '/dl/v1.2.0/stray.tar.gz',
      '/dl/latest/stray.tar.gz',
      '/dl/v1.1.0-rc.1/cilock-1.2.0-linux-amd64.tar.gz',
      '/dl/v1.2.0/nested/cilock-1.2.0-linux-amd64.tar.gz',
      '/dl/v9.9.9/cilock-1.2.0-linux-amd64.tar.gz',
    ]) {
      const res = await get(path, { method });
      assert.equal(res.status, 404, path);
    }
  });

  test(`${method}: a listed file is served immutable under its version`, async () => {
    for (const path of ['/dl/v1.2.0/cilock-1.2.0-linux-amd64.tar.gz', '/dl/v1.1.0-rc.1/cilock-1.1.0-rc.1-windows-amd64.zip']) {
      const res = await get(path, { method });
      assert.equal(res.status, 200, path);
      assert.equal(res.headers.get('cache-control'), 'public, max-age=31536000, immutable', path);
      assert.ok(res.headers.get('etag'), path);
    }
  });

  test(`${method}: latest/ resolves through the manifest and is not immutable`, async () => {
    const res = await get('/dl/latest/cilock-1.2.0-linux-amd64.tar.gz', { method });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('cache-control'), 'public, max-age=300');
  });
}

test('a listed file whose object is missing from R2 is a 404', async () => {
  const { 'v1.2.0/cilock-1.2.0-linux-amd64.tar.gz': _gone, ...rest } = published;
  const res = await get('/dl/v1.2.0/cilock-1.2.0-linux-amd64.tar.gz', { objects: rest });
  assert.equal(res.status, 404);
});

test('an unreadable manifest refuses the download instead of serving R2 directly', async () => {
  const { 'manifest.json': _gone, ...rest } = published;
  for (const path of ['/dl/v1.2.0/cilock-1.2.0-linux-amd64.tar.gz', '/dl/v1.2.0/stray.tar.gz']) {
    const res = await get(path, { objects: rest });
    assert.equal(res.status, 503, path);
  }
  const unparseable = await get('/dl/v1.2.0/cilock-1.2.0-linux-amd64.tar.gz', {
    objects: { ...published, 'manifest.json': '{not json' },
  });
  assert.equal(unparseable.status, 503);
});

test('the manifest itself is still served from /dl/manifest.json', async () => {
  const res = await get('/dl/manifest.json');
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('access-control-allow-origin'), '*');
  assert.deepEqual(await res.json(), listed);
});

test('root objects (policy, installer) revalidate within five minutes and carry an ETag', async () => {
  const env = { DIST: bucket({ 'policy/release-policy.json': '{}', 'install.sh': '#!/bin/sh', 'install.ps1': '& {}' }) };
  for (const key of ['policy/release-policy.json', 'install.sh', 'install.ps1']) {
    for (const method of ['GET', 'HEAD']) {
      const res = await serveRootObject(env, method, key);
      assert.equal(res.status, 200, key);
      assert.equal(res.headers.get('cache-control'), 'public, max-age=300, must-revalidate', key);
      assert.equal(res.headers.get('etag'), `"etag-${key}"`, key);
    }
  }
});

// judge#12625: rclone stores application/octet-stream on any object whose
// extension it has no type for, and the stored type won over contentTypeFor, so
// /install.sh went out as a binary download. A generic stored type now yields to
// the one the file name names; a specific stored type still wins.
test('every route serves the type the file name names over a generic stored type', async () => {
  const stored = (type) => (key, body) => ({
    ...r2Object(key, body),
    writeHttpMetadata(h) { if (type) h.set('content-type', type); h.set('content-encoding', 'identity'); },
  });
  const names = ['install.sh', 'install.ps1', 'install.sh.sig', 'install.sh.cert', 'release-policy.json', 'cilock.tar.gz', 'cilock.zip', 'checksums.txt'];
  for (const name of names) assert.notEqual(contentTypeFor(name), 'application/octet-stream', `${name} has no specific type; pick another name`);
  const routes = [];
  for (const method of ['GET', 'HEAD']) {
    for (const name of names) {
      routes.push([`root ${method} ${name}`, name, (mk) =>
        serveRootObject({ DIST: { get: async (k) => mk(k, 'x'), head: async (k) => mk(k, 'x') } }, method, name)]);
      const m = { schema: 1, latest: 'v1.2.0', versions: [{ version: 'v1.2.0', files: [{ name, sha256: 'a'.repeat(64) }] }] };
      const objs = (mk) => ({ get: async (k) => (k === 'manifest.json' ? r2Object(k, JSON.stringify(m)) : mk(k, 'x')), head: async (k) => mk(k, 'x') });
      for (const path of [`/dl/v1.2.0/${name}`, `/dl/latest/${name}`]) {
        routes.push([`dl ${method} ${path}`, name, (mk) => serveDownload({ request: new Request(`https://cilock.dev${path}`, { method }), env: { DIST: objs(mk) }, waitUntil() {} })]);
      }
    }
  }
  for (const [label, name, serve] of routes) {
    for (const generic of [undefined, 'application/octet-stream', 'Application/Octet-Stream; charset=binary']) {
      const res = await serve(stored(generic));
      assert.equal(res.status, 200, label);
      assert.equal(res.headers.get('content-type'), contentTypeFor(name), `${label} stored=${generic}`);
      assert.equal(res.headers.get('content-encoding'), 'identity', `${label}: other stored metadata is kept`);
    }
    const res = await serve(stored('text/plain; charset=utf-8'));
    assert.equal(res.headers.get('content-type'), 'text/plain; charset=utf-8', `${label}: a specific stored type wins`);
  }
});

// The immutable header is only correct for a versioned key, which only
// r2Response (behind the manifest gate) emits. A route that spells it itself is
// how /policy/* got a one-year cache.
test('no route outside _lib/dist.ts spells an immutable cache', () => {
  const root = fileURLToPath(new URL('..', import.meta.url));
  const walk = (dir) =>
    readdirSync(dir).flatMap((n) => {
      const p = join(dir, n);
      return statSync(p).isDirectory() ? walk(p) : p.endsWith('.ts') ? [p] : [];
    });
  for (const file of walk(root)) {
    if (file.endsWith(join('_lib', 'dist.ts'))) continue;
    assert.doesNotMatch(readFileSync(file, 'utf8'), /cacheControl|max-age=31536000|immutable'/, file);
  }
});

// The APT and DNF repositories: /apt/<path> and /rpm/<path> serve apt/ and
// rpm/ from the distribution bucket; /cilock.asc is their signing key.
test('repository paths map to their prefix and refuse anything that is not a plain file path', () => {
  assert.equal(repoKey('apt', '/apt/dists/stable/InRelease'), 'apt/dists/stable/InRelease');
  assert.equal(repoKey('apt', '/apt/pool/main/c/cilock/cilock_4.9.1_amd64.deb'), 'apt/pool/main/c/cilock/cilock_4.9.1_amd64.deb');
  assert.equal(repoKey('rpm', '/rpm/repodata/repomd.xml.asc'), 'rpm/repodata/repomd.xml.asc');
  assert.equal(repoKey('rpm', '/rpm/cilock.repo'), 'rpm/cilock.repo');
  for (const bad of ['/apt/', '/apt', '/apt/dists/', '/apt//dists', '/apt/../install.sh', '/apt/dists/./Release', '/apt/a%2F..%2Fb', '/apt/a\\b']) {
    assert.equal(repoKey('apt', bad), null, bad);
  }
  // A path under one prefix never reaches the other.
  assert.equal(repoKey('rpm', '/apt/dists/stable/Release'), null);
});

// Re-running a release for the same version signs the .rpm files again and
// overwrites their URLs, so no repository object may be cached immutably:
// every key (package, metadata, key, client file) revalidates within five
// minutes, and a rewritten object is served at its new bytes.
test('no repository object is served immutable: every key revalidates within five minutes', async () => {
  const env = {
    DIST: bucket({
      'apt/dists/stable/InRelease': 'Origin: cilock',
      'apt/pool/main/c/cilock/cilock_4.9.1_amd64.deb': 'deb',
      'rpm/repodata/repomd.xml': '<repomd/>',
      'rpm/cilock-4.9.1.x86_64.rpm': 'rpm',
      'cilock.asc': '-----BEGIN PGP PUBLIC KEY BLOCK-----',
    }),
  };
  const expect = {
    'apt/dists/stable/InRelease': ['public, max-age=300, must-revalidate', 'application/octet-stream'],
    'apt/pool/main/c/cilock/cilock_4.9.1_amd64.deb': ['public, max-age=300, must-revalidate', 'application/vnd.debian.binary-package'],
    'rpm/repodata/repomd.xml': ['public, max-age=300, must-revalidate', 'application/xml'],
    'rpm/cilock-4.9.1.x86_64.rpm': ['public, max-age=300, must-revalidate', 'application/x-rpm'],
    'cilock.asc': ['public, max-age=300, must-revalidate', 'application/pgp-keys'],
  };
  for (const [key, [cache, type]] of Object.entries(expect)) {
    for (const method of ['GET', 'HEAD']) {
      const res = await serveRepoObject(env, method, key);
      assert.equal(res.status, 200, key);
      assert.equal(res.headers.get('cache-control'), cache, `${method} ${key}`);
      assert.doesNotMatch(res.headers.get('cache-control'), /immutable/, `${method} ${key}`);
      assert.equal(res.headers.get('content-type'), type, `${method} ${key}`);
      assert.equal(res.headers.get('etag'), `"etag-${key}"`, key);
      if (method === 'HEAD') assert.equal(res.body, null, key);
    }
  }
  const missing = await serveRepoObject(env, 'GET', 'apt/dists/stable/Release.gpg');
  assert.equal(missing.status, 404);
  assert.equal((await serveRepoObject(env, 'POST', 'cilock.asc')).status, 405);
});

test('repository file names carry specific content types', () => {
  for (const [name, type] of Object.entries({
    'Release.gpg': 'application/pgp-signature',
    'repomd.xml.asc': 'application/pgp-signature',
    'cilock.asc': 'application/pgp-keys',
    'Packages.gz': 'application/gzip',
    'Packages.bz2': 'application/x-bzip2',
    'primary.xml.gz': 'application/gzip',
    'cilock.sources': 'text/plain; charset=utf-8',
    'cilock.repo': 'text/plain; charset=utf-8',
  })) {
    assert.equal(contentTypeFor(name), type, name);
  }
});

// cilock.dev /download page visits reach salespot as a signed, identity-free
// counter event (kind=event, type=pv_download), next to the binary downloads
// logDownload already relays. Nothing about the visitor rides along.
function hubContext(env) {
  const pending = [];
  return { ctx: { env, waitUntil: (p) => pending.push(p) }, pending };
}

test('isDownloadPagePath matches the download page only', () => {
  for (const p of ['/download', '/download/']) assert.equal(isDownloadPagePath(p), true, p);
  for (const p of ['', '/', '/downloads', '/download/x', '/docs/download', '/dl/latest/cilock', '/DOWNLOAD']) {
    assert.equal(isDownloadPagePath(p), false, p);
  }
});

test('logDownloadPageView posts one signed identity-free event', async () => {
  const calls = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => { calls.push({ url, init }); return new Response(null, { status: 202 }); };
  try {
    const { ctx, pending } = hubContext({ CILOCK_ANALYTICS_HUB_KEY: 'k', CILOCK_ANALYTICS_HUB: 'https://hub.example/ingest/web' });
    logDownloadPageView(ctx);
    await Promise.all(pending);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, 'https://hub.example/ingest/web');
    const body = calls[0].init.body;
    assert.deepEqual(JSON.parse(body), { source: 'cilock.dev', kind: 'event', type: 'pv_download', path: '/download' });
    const sig = calls[0].init.headers['X-Ingest-Signature'];
    const ts = Number(/^t=(\d+),v1=[0-9a-f]{64}$/.exec(sig)?.[1]);
    assert.equal(sig, await signHubEvent('k', body, ts), 'the signature must cover these exact bytes');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('logDownloadPageView sends nothing without the hub key and swallows hub failures', async () => {
  const realFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => { calls++; throw new Error('hub down'); };
  try {
    const off = hubContext({});
    logDownloadPageView(off.ctx);
    assert.equal(off.pending.length, 0);
    const down = hubContext({ CILOCK_ANALYTICS_HUB_KEY: 'k' });
    logDownloadPageView(down.ctx);
    await Promise.all(down.pending);
    assert.equal(calls, 1);
  } finally {
    globalThis.fetch = realFetch;
  }
});

// /cl/e imports '../_lib/dist' without an extension, so its wiring is checked
// by source: only a human page view of the download page is relayed.
test('/cl/e relays human page views of the counted pages only, with their audience', () => {
  const src = readFileSync(new URL('../cl/e.ts', import.meta.url), 'utf8');
  assert.match(src, /const counter = rec\.type === 'pv' && botClass === 'human' \? pageViewCounter\(rec\.path\) : null;/);
  assert.match(src, /if \(counter\) logPageView\(context, counter, await isInternalVisitor\(context\.env\.DB, rec\.visitor_id\)\);/);
});

// The counted pages are a fixed set, matched exactly: the path comes from the
// beacon body, so a looser match would let a caller mint counts for any page.
test('pageViewCounter maps exactly the counted pages', () => {
  const want = {
    '/download': 'pv_download', '/download/': 'pv_download',
    '/': 'pv_home',
    '/getting-started/installation': 'pv_install_docs', '/getting-started/installation/': 'pv_install_docs',
  };
  for (const [p, type] of Object.entries(want)) assert.equal(pageViewCounter(p), type, p);
  for (const p of ['', '//', '/index.html', '/getting-started', '/getting-started/installation/x', '/DOWNLOAD', '/download?x', '/blog']) {
    assert.equal(pageViewCounter(p), null, p);
  }
});

// A view by a visitor the site already classifies as internal (one who has
// opened /dash) carries audience=internal; any other view is the same body
// as before, so salespot counts it as external.
test('logPageView marks internal views and leaves external bodies unchanged', async () => {
  const calls = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => { calls.push(JSON.parse(init.body)); return new Response(null, { status: 202 }); };
  try {
    const { ctx, pending } = hubContext({ CILOCK_ANALYTICS_HUB_KEY: 'k' });
    logPageView(ctx, 'pv_home', false);
    logPageView(ctx, 'pv_install_docs', true);
    await Promise.all(pending);
    // Each relay signs (async HMAC) before it fetches, so the two fetches land
    // in either order; the test is about the bodies, not their arrival order.
    calls.sort((a, b) => a.type.localeCompare(b.type));
    assert.deepEqual(calls, [
      { source: 'cilock.dev', kind: 'event', type: 'pv_home', path: '/' },
      { source: 'cilock.dev', kind: 'event', type: 'pv_install_docs', path: '/getting-started/installation', audience: 'internal' },
    ]);
  } finally {
    globalThis.fetch = realFetch;
  }
});

// The SALESPOT service binding (CilockProducer, salespot/deploy/src/producer.ts; wrangler.toml [[services]]). Bound,
// every hub event goes through it unsigned and the hub key is never read: salespot signs for its own container.
test('hub events go through the SALESPOT binding with no signature and no key read', async () => {
  const viaBinding = [];
  const realFetch = globalThis.fetch;
  let direct = 0;
  globalThis.fetch = async () => { direct++; return new Response(null, { status: 202 }); };
  try {
    const env = new Proxy({ SALESPOT: { fetch: async (url, init) => { viaBinding.push({ url, init }); return new Response(null, { status: 202 }); } } }, {
      get(t, p) { if (p === 'CILOCK_ANALYTICS_HUB_KEY') throw new Error('the hub key was read while the binding is present'); return t[p]; },
    });
    const { ctx, pending } = hubContext(env);
    logDownloadPageView(ctx);
    logDownload({ ...ctx, request: new Request('https://cilock.dev/dl/x') }, { path: '/dl/x', asset: 'cilock-1.0.0-linux-amd64.tar.gz', version: '1.0.0' });
    await Promise.all(pending);
    assert.equal(direct, 0, 'nothing goes to the public hub URL');
    assert.equal(viaBinding.length, 2);
    for (const c of viaBinding) {
      assert.equal(new URL(c.url).pathname, '/ingest/web');
      assert.equal(c.init.headers['X-Ingest-Signature'], undefined);
      assert.equal(JSON.parse(c.init.body).source, 'cilock.dev');
    }
  } finally {
    globalThis.fetch = realFetch;
  }
});
