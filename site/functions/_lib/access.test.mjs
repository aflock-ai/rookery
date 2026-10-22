// jade:ring local
// node --test: the /dash Access JWT check refuses a token with no expiry.
//
// verifyAccessEmail checked `exp` only when the claim was a number, so a
// signed token without one was valid forever. Cloudflare Access always sets
// exp; a token without it did not come from Access's normal login, and the
// check must refuse it before it spends a JWKS fetch on it.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { verifyAccessEmail } from './access.ts';

const ISS = 'https://testifysec.cloudflareaccess.com';
const AUD = '34a55b01efb1a9dc3b67c17bbbe10e13c0f5ca93417a0af0e0b42440b1702408';
const b64url = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const token = (claims) => `${b64url({ alg: 'RS256', kid: 'k1' })}.${b64url(claims)}.c2ln`;

// Counts JWKS fetches and serves no keys, so every token ends at null; the
// fetch count tells which check refused it.
function stubFetch(t) {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url) => {
    calls.push(String(url));
    return new Response(JSON.stringify({ keys: [] }), { headers: { 'content-type': 'application/json' } });
  });
  return calls;
}

for (const [name, exp] of [
  ['absent', undefined],
  ['a string', '9999999999'],
  ['null', null],
  ['in the past', Math.floor(Date.now() / 1000) - 60],
]) {
  test(`a token whose exp is ${name} is refused before any key lookup`, async (t) => {
    const calls = stubFetch(t);
    const claims = { iss: ISS, aud: [AUD], email: 'a@testifysec.com' };
    if (exp !== undefined) claims.exp = exp;
    assert.equal(await verifyAccessEmail(token(claims)), null);
    assert.equal(calls.length, 0, 'the expiry check let it through to the JWKS fetch');
  });
}

// Positive control: a token with a future exp passes the claim checks and
// reaches the key lookup, so the test above is not refusing everything.
test('a token with a future exp reaches the key lookup', async (t) => {
  const calls = stubFetch(t);
  const claims = { iss: ISS, aud: [AUD], email: 'a@testifysec.com', exp: Math.floor(Date.now() / 1000) + 600 };
  assert.equal(await verifyAccessEmail(token(claims)), null);
  assert.equal(calls.length, 1);
});
