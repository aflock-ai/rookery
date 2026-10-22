// jade:ring local
// node --test: what the cilock.dev Factors.ai proxy (/t/api/*) sends upstream.
//
// The proxy copied every request header to api.factors.ai, Cookie included.
// The browser sends cilock.dev's Cloudflare Access cookie (CF_Authorization, a
// signed Access JWT that /dash accepts) on every same-site request, so a staff
// member who had opened /dash handed a live dashboard credential to a third
// party on each analytics call. The same went for any Cf-Access-* header.

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { factorsUpstreamHeaders } from './factors-proxy.ts';

const accessJWT = 'eyJhbGciOiJSUzI1NiJ9.eyJlbWFpbCI6ImFAdGVzdGlmeXNlYy5jb20ifQ.c2ln';

test('no Cloudflare Access cookie reaches Factors, whatever its case or position', () => {
  for (const cookie of [
    `CF_Authorization=${accessJWT}`,
    `_fuid=abc; CF_Authorization=${accessJWT}; theme=dark`,
    `cf_authorization=${accessJWT}`,
    ` CF_AppSession=s1 ;CF_Binding=b1;_fuid=abc`,
  ]) {
    const out = factorsUpstreamHeaders(new Headers({ cookie }));
    const sent = out.get('cookie') || '';
    assert.doesNotMatch(sent, /cf_(authorization|appsession|binding)/i, `leaked from: ${cookie}`);
    assert.ok(!sent.includes(accessJWT), `token leaked from: ${cookie}`);
  }
});

test('other first-party cookies still reach Factors', () => {
  const out = factorsUpstreamHeaders(new Headers({ cookie: `_fuid=abc; CF_Authorization=${accessJWT}; theme=dark` }));
  assert.equal(out.get('cookie'), '_fuid=abc; theme=dark');
});

test('a Cookie header holding only Access cookies is dropped, not sent empty', () => {
  const out = factorsUpstreamHeaders(new Headers({ cookie: `CF_Authorization=${accessJWT}` }));
  assert.equal(out.has('cookie'), false);
});

test('no Cf-Access-* or Cloudflare edge header reaches Factors', () => {
  const out = factorsUpstreamHeaders(
    new Headers({
      'cf-access-jwt-assertion': accessJWT,
      'cf-access-authenticated-user-email': 'a@testifysec.com',
      'cf-access-client-id': 'id',
      'cf-access-client-secret': 'secret',
      'cf-ray': 'r',
      'cf-visitor': '{"scheme":"https"}',
      'cf-ipcountry': 'US',
      'cf-connecting-ip': '203.0.113.7',
    }),
  );
  for (const name of out.keys()) assert.doesNotMatch(name, /^cf-/, `${name} was forwarded`);
});

test('Factors still gets its Host, its project Authorization and the client IP', () => {
  const out = factorsUpstreamHeaders(
    new Headers({ host: 'cilock.dev', authorization: 'project-token', 'cf-connecting-ip': '203.0.113.7' }),
  );
  assert.equal(out.get('host'), 'api.factors.ai');
  assert.equal(out.get('authorization'), 'project-token');
  assert.equal(out.get('x-forwarded-for'), '203.0.113.7');
  assert.equal(out.get('x-real-ip'), '203.0.113.7');
});
