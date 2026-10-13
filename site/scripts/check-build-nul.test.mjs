// jade:ring local
// check-build-nul.test.mjs: the build refuses any NUL in its HTML (#12125),
// and the build command runs that check. Node builtins only; the react-dom
// reproduction that proves the writer emits none is ssr-nul-repro.mjs, run by
// the docs-site check.

import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {dirname, join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {nulOffsets} from './check-build-nul.mjs';

const bytes = (...xs) => Buffer.from(xs);

test('reports every NUL, including the run react-dom 18 wrote before a multi-byte character', () => {
  const dash = [0xe2, 0x80, 0x94];
  assert.deepEqual(nulOffsets(bytes(0x61, 0, 0, ...dash)), [1, 2]);
  assert.deepEqual(nulOffsets(bytes(0, 0x61, 0)), [0, 2]);
  assert.deepEqual(nulOffsets(bytes(0x20, 0, 0xc3, 0xa9)), [1]);
});

test('a page with no NUL passes', () => {
  assert.deepEqual(nulOffsets(Buffer.from(`<p>type ${String.fromCodePoint(0x2014)} build</p>`)), []);
  assert.deepEqual(nulOffsets(Buffer.alloc(0)), []);
});

// runCheck runs the checker on a build dir holding the given pages, and
// returns its exit status and each page's bytes afterwards.
function runCheck(pages) {
  const dir = mkdtempSync(join(tmpdir(), 'check-build-nul-'));
  try {
    for (const [name, buf] of Object.entries(pages)) {
      mkdirSync(dirname(join(dir, name)), {recursive: true});
      writeFileSync(join(dir, name), buf);
    }
    const script = fileURLToPath(new URL('./check-build-nul.mjs', import.meta.url));
    const r = spawnSync(process.execPath, [script, dir], {encoding: 'utf8'});
    const after = Object.fromEntries(Object.keys(pages).map((n) => [n, readFileSync(join(dir, n))]));
    return {status: r.status, stderr: r.stderr, after};
  } finally {
    rmSync(dir, {recursive: true, force: true});
  }
}

test('the checker exits non-zero on a page with a NUL and leaves its bytes alone', () => {
  const dirty = bytes(0x3c, 0x70, 0x3e, 0, 0, 0xe2, 0x80, 0x94);
  const clean = Buffer.from('<p>ok</p>');
  const r = runCheck({'index.html': clean, 'docs/x/index.html': dirty});
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /docs\/x\/index\.html at byte 3 \(2 NUL\)/);
  assert.deepEqual(r.after['docs/x/index.html'], dirty);
  assert.deepEqual(r.after['index.html'], clean);
});

test('the checker exits zero on a clean build and refuses an empty one', () => {
  assert.equal(runCheck({'index.html': Buffer.from('<p>ok</p>')}).status, 0);
  assert.notEqual(runCheck({'asset.css': Buffer.from('a{}')}).status, 0);
});

test('the build command runs the check itself, not as a hook pnpm or a direct docusaurus run would skip', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const steps = pkg.scripts.build.split('&&').map((s) => s.trim());
  assert.equal(steps[0], 'docusaurus build');
  assert.equal(steps[1], 'node scripts/check-build-nul.mjs', `build is ${JSON.stringify(pkg.scripts.build)}`);
  assert.ok(!pkg.scripts.build.includes('strip-build-nul'), 'the NUL strip is gone; a NUL now fails the build');
  assert.equal(pkg.scripts.postbuild, undefined, 'a postbuild hook does not run under pnpm');
});
