// jade:ring local
// The Download page's trust copy stays bounded to the trust model (#11965).
//
// Signing shows who signed and when; digests show what was recorded; the
// release policy shows those records passed before publish. None of that shows
// the build host was honest or the code is good, so the page may not claim
// absolute immunity ("there is no key to steal", "a tampered build can't
// produce a matching one", "nothing unverified ever reaches cilock.dev"), and
// every defense it lists must say where it stops. The receipts that let a
// reader check the claims must stay on the page.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = (rel) => readFileSync(new URL(rel, import.meta.url), 'utf8');
const trust = read('../src/components/TrustCenter/index.tsx');
const download = read('../src/pages/download.tsx');

// Absolute claims the trust model does not support, as they were worded and
// close variants.
const OVERCLAIMS = [
  /no (long-lived )?key to steal/i,
  /tampered build can.t produce/i,
  /nothing unverified (ever )?reaches/i,
  /every byte of/i,
  /verified, not asserted/i,
  /failing closed on any tamper/i,
  /<strong>production<\/strong> keys/i,
];

test('the trust copy makes no absolute claim the trust model does not support', () => {
	const found = [];
	for (const [name, src] of [['TrustCenter', trust], ['download page', download]]) {
		for (const re of OVERCLAIMS) if (re.test(src)) found.push(`${name}: ${re}`);
	}
	assert.deepEqual(found, []);
});

test('every listed defense says where it stops, and the page shows it', () => {
	const block = trust.slice(trust.indexOf('const DEFENDS = ['), trust.indexOf('];', trust.indexOf('const DEFENDS = [')));
	const hows = [...block.matchAll(/\bhow: '([^']*)'/g)];
	const limits = [...block.matchAll(/\blimit: '([^']+)'/g)];
	assert.ok(hows.length >= 1, 'DEFENDS lists no defense');
	assert.equal(limits.length, hows.length, 'a defense has no limit');
	for (const [, text] of limits) assert.ok(text.trim().length > 20, `limit too thin to bound anything: "${text}"`);
	assert.match(trust, /\{d\.limit\}/, 'the limit is not rendered');
});

test('the receipts that back the claims stay on the page', () => {
	assert.match(trust, /signed release policy<\/a>/);
	assert.match(trust, /attestation\s*<\/a>/);
	assert.match(trust, /TSA chain<\/a>/);
	assert.match(download, /verify-the-cilock-binary/);
	assert.match(download, /What it doesn.t prove/);
});
