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
import { manifestResponse, serveDownload, serveRootObject } from './dist.ts';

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
  const env = { DIST: bucket({ 'policy/release-policy.json': '{}', 'install.sh': '#!/bin/sh' }) };
  for (const key of ['policy/release-policy.json', 'install.sh']) {
    for (const method of ['GET', 'HEAD']) {
      const res = await serveRootObject(env, method, key);
      assert.equal(res.status, 200, key);
      assert.equal(res.headers.get('cache-control'), 'public, max-age=300, must-revalidate', key);
      assert.equal(res.headers.get('etag'), `"etag-${key}"`, key);
    }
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
