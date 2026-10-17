// jade:ring local
// node --test: cilock.dev opens dark. A first visit with no stored choice gets
// the dark theme whatever the OS prefers, and a choice made with the navbar
// toggle still wins. Docusaurus's inline theme script reads exactly these two
// colorMode fields before first paint, so holding them holds the behaviour.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

// Read as text from the site root and declared as this suite's input in
// jade/internal/testrings/scope.go.
const SITE = join(dirname(fileURLToPath(import.meta.url)), '..');
const config = readFileSync(join(SITE, 'docusaurus.config.js'), 'utf8');

function colorMode() {
  const blocks = [...config.matchAll(/^\s*colorMode:\s*(\{[\s\S]*?\}),/gm)];
  assert.equal(blocks.length, 1, 'exactly one themeConfig.colorMode block in docusaurus.config.js');
  return vm.runInNewContext(`(${blocks[0][1]})`);
}

test('a first visit with no stored theme opens dark, whatever the OS prefers', () => {
  const mode = colorMode();
  assert.equal(mode.defaultMode, 'dark');
  // With respectPrefersColorScheme on, a light OS would override the default.
  assert.notEqual(mode.respectPrefersColorScheme, true);
});

test('the navbar toggle stays, so a stored choice still wins', () => {
  assert.notEqual(colorMode().disableSwitch, true);
});
