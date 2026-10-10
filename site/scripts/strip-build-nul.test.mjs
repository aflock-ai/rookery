// jade:ring local
// strip-build-nul.test.mjs: what the build may remove (#12125), and that the
// build runs it. Node builtins only; the react-dom reproduction that proves
// the removal lossless is ssr-nul-repro.mjs, run by the docs-site check.

import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {stripViewTail} from './strip-build-nul.mjs';

const bytes = (...xs) => Buffer.from(xs);

test('removes a run of one to three NULs right before a multi-byte character, and nothing else', () => {
  // "type \0\0" + U+2014 (e2 80 94): react-dom 18.3.1's tail at view offset 2046.
  const dash = [0xe2, 0x80, 0x94];
  for (const run of [1, 2, 3]) {
    const r = stripViewTail(bytes(0x61, ...Array(run).fill(0), ...dash, 0x62));
    assert.deepEqual([...r.out], [0x61, ...dash, 0x62]);
    assert.equal(r.removed, run);
    assert.deepEqual(r.stray, []);
  }
  // A 4-byte character (f0 9f 93 84) and a 2-byte one (c3 a9).
  assert.deepEqual([...stripViewTail(bytes(0, 0, 0, 0xf0, 0x9f, 0x93, 0x84)).out], [0xf0, 0x9f, 0x93, 0x84]);
  assert.deepEqual([...stripViewTail(bytes(0x20, 0, 0xc3, 0xa9)).out], [0x20, 0xc3, 0xa9]);
});

test('keeps and reports a NUL that is not React\'s view tail', () => {
  for (const [input, at] of [
    [bytes(0x61, 0, 0x62), [1]], // before ASCII
    [bytes(0x61, 0), [1]], // at the end
    [bytes(0, 0, 0, 0, 0xe2, 0x80, 0x94), [0, 1, 2, 3]], // longer than any tail
    [bytes(0x61, 0, 0x80), [1]], // before a continuation byte
    [bytes(0x61, 0, 0xc1, 0x80), [1]], // before an invalid lead byte
  ]) {
    const r = stripViewTail(input);
    assert.deepEqual(r.stray, at, input.toString('hex'));
    assert.equal(r.removed, 0);
    assert.deepEqual([...r.out], [...input]);
  }
});

test('the build command runs the strip itself, not as a hook pnpm or a direct docusaurus run would skip', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const steps = pkg.scripts.build.split('&&').map((s) => s.trim());
  assert.equal(steps[0], 'docusaurus build');
  assert.ok(steps.includes('node scripts/strip-build-nul.mjs'), `build is ${JSON.stringify(pkg.scripts.build)}`);
  assert.ok(steps.indexOf('node scripts/strip-build-nul.mjs') < steps.indexOf('node scripts/gen-llms-full.mjs'),
    'llms-full.txt is built from the stripped HTML');
  assert.equal(pkg.scripts.postbuild, undefined, 'a postbuild hook would run the strip twice under npm and not at all under pnpm');
});
