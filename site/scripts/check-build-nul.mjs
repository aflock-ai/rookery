#!/usr/bin/env node
// check-build-nul.mjs: fails the build if any built HTML page carries a NUL
// byte. It changes nothing; a page with a NUL is not publishable.
//
// HISTORY (#12125). react-dom 18.3.1's streaming server writer, which
// Docusaurus's static render uses, encoded text into a zero-filled 2048-byte
// view and flushed the WHOLE view when TextEncoder.encodeInto stopped short of
// a multi-byte character, so 1 to 3 NUL bytes went out right before it. This
// script used to strip those runs after the fact. The site now runs React 19,
// whose writer flushes view.subarray(0, written), so the cause is gone and any
// NUL in the build is a new bug to fix where it starts, not to strip.
// scripts/ssr-nul-repro.mjs holds the installed react-dom to that.
//
// It runs as a step of the build command itself (package.json "build"), not
// as an npm postbuild hook: pnpm and a direct `docusaurus build` skip those.
//
// Usage:  node scripts/check-build-nul.mjs [build-dir]   (run by `npm run build`;
//         build-dir defaults to the site's build/)

import {readdirSync, readFileSync, statSync, existsSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {dirname, join, relative} from 'node:path';

// nulOffsets returns the byte offset of every NUL in buf.
export function nulOffsets(buf) {
  const at = [];
  for (let i = buf.indexOf(0); i !== -1; i = buf.indexOf(0, i + 1)) at.push(i);
  return at;
}

function walkHtml(dir, out) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) walkHtml(full, out);
    else if (name.endsWith('.html')) out.push(full);
  }
}

function main() {
  const siteDir = join(dirname(fileURLToPath(import.meta.url)), '..');
  const buildDir = process.argv[2] ?? join(siteDir, 'build');
  if (!existsSync(buildDir)) {
    console.error(`[check-build-nul] no build dir at ${buildDir}; run after \`docusaurus build\``);
    process.exit(1);
  }
  const files = [];
  walkHtml(buildDir, files);
  if (files.length === 0) {
    console.error(`[check-build-nul] no HTML under ${buildDir}; the build wrote nothing to check`);
    process.exit(1);
  }
  const bad = [];
  for (const f of files) {
    const at = nulOffsets(readFileSync(f));
    if (at.length) bad.push(`${relative(siteDir, f)} at byte ${at[0]} (${at.length} NUL)`);
  }
  if (bad.length) {
    console.error(`[check-build-nul] ${bad.length} of ${files.length} built HTML file(s) carry NUL bytes; the build is not publishable:\n  ${bad.join('\n  ')}`);
    process.exit(1);
  }
  console.log(`[check-build-nul] ${files.length} built HTML file(s), no NUL byte.`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
