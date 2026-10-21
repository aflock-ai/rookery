// jade:ring local
// node --test: the cilock.dev analytics beacon's input guards (judge#12624).
//
// /cl/e is an anonymous write endpoint. Before this, any origin could post to
// it, the cookie ids and user agent went into D1 at whatever length the caller
// chose, and a request the classifier flagged as a suspected bot was stored as
// human.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  BEACON_MAX_BYTES,
  beaconFromAllowedOrigin,
  boundedId,
  boundedText,
  coarseIP,
  trackingCookie,
  isInternalPath,
  readBoundedBody,
} from './beacon.ts';

const req = (headers) => new Request('https://cilock.dev/cl/e', { method: 'POST', headers });

test('a beacon from the site itself is accepted', () => {
  assert.equal(beaconFromAllowedOrigin(req({ origin: 'https://cilock.dev' })), true);
});

test('a beacon from any other origin is refused', () => {
  for (const origin of ['https://evil.example', 'http://cilock.dev', 'https://cilock.dev.evil.example', 'null', '']) {
    assert.equal(beaconFromAllowedOrigin(req({ origin })), false, origin);
  }
});

test('without an Origin header only a same-origin fetch is accepted', () => {
  assert.equal(beaconFromAllowedOrigin(req({ 'sec-fetch-site': 'same-origin' })), true);
  assert.equal(beaconFromAllowedOrigin(req({ 'sec-fetch-site': 'cross-site' })), false);
  assert.equal(beaconFromAllowedOrigin(req({})), false);
});

test('cookie ids are stored only when they have the shape the middleware mints', () => {
  const id = crypto.randomUUID();
  assert.equal(boundedId(id), id);
  assert.equal(boundedId(undefined), '');
  assert.equal(boundedId('x'.repeat(10_000)), '');
  assert.equal(boundedId(`${id}<script>`), '');
});

test('free text is cut to its cap', () => {
  assert.equal(boundedText('a'.repeat(5000), 512).length, 512);
  assert.equal(boundedText(null, 512), '');
  assert.equal(boundedText('short', 512), 'short');
});

test('the body cap is small and fixed', () => {
  assert.ok(BEACON_MAX_BYTES > 0 && BEACON_MAX_BYTES <= 8192);
});

// A body with no Content-Length: a stream that would yield `chunks` chunks of
// `size` bytes, recording how many it was asked for and whether it was cancelled.
function streamed(chunks, size, fill = 0x61) {
  const seen = { pulled: 0, cancelled: false };
  const body = new ReadableStream({
    pull(c) {
      if (seen.pulled >= chunks) { c.close(); return; }
      seen.pulled++;
      c.enqueue(new Uint8Array(size).fill(fill));
    },
    cancel() { seen.cancelled = true; },
  });
  const req = new Request('https://cilock.dev/cl/e', { method: 'POST', body, duplex: 'half' });
  return { req, seen };
}

test('a body without Content-Length is cut off at the cap, not buffered whole', async () => {
  const { req, seen } = streamed(1_000_000, 1024); // ~1 GB if read to the end
  assert.equal(req.headers.get('content-length'), null);
  assert.equal(await readBoundedBody(req, BEACON_MAX_BYTES), null);
  assert.ok(seen.pulled <= BEACON_MAX_BYTES / 1024 + 2, `pulled ${seen.pulled} chunks`);
  assert.equal(seen.cancelled, true);
});

test('a Content-Length that understates the body does not lift the cap', async () => {
  const { req } = streamed(10, 1024);
  const lying = new Request(req, { headers: { 'content-length': '10' }, duplex: 'half' });
  assert.equal(await readBoundedBody(lying, BEACON_MAX_BYTES), null);
});

test('the cap counts bytes, not UTF-16 code units', async () => {
  // 2000 euro signs: 2000 code units, 6000 UTF-8 bytes.
  const text = '€'.repeat(2000);
  assert.ok(text.length <= BEACON_MAX_BYTES && new TextEncoder().encode(text).length > BEACON_MAX_BYTES);
  const over = new Request('https://cilock.dev/cl/e', { method: 'POST', body: text });
  assert.equal(await readBoundedBody(over, BEACON_MAX_BYTES), null);
  const under = new Request('https://cilock.dev/cl/e', { method: 'POST', body: '€'.repeat(100) });
  assert.equal(await readBoundedBody(under, BEACON_MAX_BYTES), '€'.repeat(100));
});

test('a body at the cap is read in full', async () => {
  const { req } = streamed(4, BEACON_MAX_BYTES / 4);
  const got = await readBoundedBody(req, BEACON_MAX_BYTES);
  assert.equal(got?.length, BEACON_MAX_BYTES);
});

test('tracking cookies are Secure and HttpOnly', () => {
  const c = trackingCookie('cl_vid', 'v', 60);
  assert.match(c, /^cl_vid=v; /);
  assert.match(c, /; Secure(;|$)/);
  assert.match(c, /; HttpOnly(;|$)/);
  assert.match(c, /; SameSite=Lax(;|$)/);
  assert.match(c, /; Max-Age=60(;|$)/);
});

test('only /dash and its subpaths mark a visitor internal', () => {
  assert.equal(isInternalPath('/dash'), true);
  assert.equal(isInternalPath('/dash/'), true);
  assert.equal(isInternalPath('/dash/journey'), true);
  assert.equal(isInternalPath('/dashx'), false);
  assert.equal(isInternalPath('/dashboard'), false);
  assert.equal(isInternalPath('/docs/dash'), false);
});

// The staff journey view shows a network, never a visitor's address (judge#12624).
test('the dashboard IP is the /24 or /48 network, never the address', () => {
  const cases = [
    ['203.0.113.77', '203.0.113.0/24'],
    [' 198.51.100.1 ', '198.51.100.0/24'],
    ['::ffff:192.0.2.9', '192.0.2.0/24'],
    ['::ffff:c000:209', '192.0.2.0/24'],
    ['0:0:0:0:0:ffff:192.0.2.9', '192.0.2.0/24'],
    ['0000:0000:0000:0000:0000:FFFF:C000:0209', '192.0.2.0/24'],
    ['64:ff9b::192.0.2.9', '64:ff9b:0::/48'],
    ['2001:db8:85a3::8a2e:370:7334', '2001:db8:85a3::/48'],
    ['2001:0DB8:0000:0000:0000:ff00:0042:8329', '2001:db8:0::/48'],
    ['::1', '0:0:0::/48'],
    ['fe80::', 'fe80:0:0::/48'],
  ];
  for (const [ip, want] of cases) assert.equal(coarseIP(ip), want, ip);
});

test('anything that is not an address shows nothing rather than the raw value', () => {
  for (const ip of ['', null, undefined, 'unknown', '256.1.1.1', '01.2.3.4', '1.2.3', '1.2.3.4.5',
    '2001:db8::1::2', '2001:db8:1:2:3:4:5:6:7', '2001:db8:1:2:3:4:5', 'gggg::1', '12345::1', '1.2.3.4:80',
    '<script>', '::ffff:999.1.1.1', '1.2.3.4::', '::1.2.3', '0:0:0:0:0:0:ffff:192.0.2.9']) {
    assert.equal(coarseIP(ip), '', String(ip));
  }
});
