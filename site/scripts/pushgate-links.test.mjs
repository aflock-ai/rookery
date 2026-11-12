// jade:ring local
// cilock.dev to pushgate.dev was one click in five weeks against ~970 download
// visitors (2026-11-12 conversion report), and no link said where it came from.
// Every pushgate.dev link cilock.dev renders goes through pushgateHref, so the
// visit lands in pushgate.dev's campaign counter as utm_source=cilock.
import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';
import test from 'node:test';
import {pushgateHref} from '../src/data/pushgate-links.js';

const site = new URL('../', import.meta.url);
const read = (path) => readFileSync(new URL(path, site), 'utf8');

test('pushgateHref tags the link with the cilock handoff campaign', () => {
  const url = new URL(pushgateHref('/try', 'download'));
  assert.equal(url.origin + url.pathname, 'https://pushgate.dev/try');
  assert.equal(url.searchParams.get('utm_source'), 'cilock');
  assert.equal(url.searchParams.get('utm_medium'), 'download');
  assert.equal(url.searchParams.get('utm_campaign'), 'handoff');
  assert.equal(new URL(pushgateHref('https://pushgate.dev/', 'home')).pathname, '/');
});

test('no cilock.dev page or the footer links pushgate.dev untagged', () => {
  const files = ['docusaurus.config.js', ...readdirSync(new URL('src/pages/', site))
    .filter((f) => /\.(tsx|jsx|js|md|mdx)$/.test(f)).map((f) => `src/pages/${f}`)];
  // A literal pushgate.dev URL in a link target (to=, href=, href:) is the
  // shape that skipped the tags before; prose mentions are not links.
  const literal = /(?:\bto=|\bhref=|\bhref:)\s*\{?\s*["'`]https:\/\/pushgate\.dev/;
  for (const file of files) {
    const text = read(file);
    assert.doesNotMatch(text, literal, `${file} links pushgate.dev without pushgateHref`);
  }
});

test('the download page offers the no-account demo', () => {
  assert.match(read('src/pages/download.tsx'), /pushgateHref\('\/try', 'download'\)/);
});
