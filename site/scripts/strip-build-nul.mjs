#!/usr/bin/env node
// strip-build-nul.mjs: removes React 18's stray NUL bytes from the built HTML,
// and fails the build if a NUL it cannot explain survives.
//
// ROOT CAUSE (#12125). react-dom 18.3.1's streaming server writer, which
// Docusaurus's static render uses, encodes text into a zero-filled 2048-byte
// view. When TextEncoder.encodeInto stops because the next character needs
// more bytes than the view has left, React flushes the WHOLE view rather than
// view.subarray(0, written), so the unused tail (1 to 3 zero bytes) goes out
// right before that character. React 19 flushes the subarray. renderToString
// does not take this path.
//
// So every NUL React adds is a run of 1 to 3 zero bytes immediately followed
// by the lead byte of a multi-byte UTF-8 character, and the bytes around it are
// exactly what a correct writer emits: removing the run is lossless.
// scripts/ssr-nul-repro.mjs proves that against this site's own react-dom
// (stream output with the runs removed equals renderToString, byte for byte).
// A NUL anywhere else is not React's, and fails the build.
//
// It runs as a step of the build command itself (package.json "build"), not
// as an npm postbuild hook: pnpm and a direct `docusaurus build` skip those,
// and a build that skipped it wrote NULs into the imported docs (#12125).
//
// Usage:  node scripts/strip-build-nul.mjs   (run by `npm run build`)

import {readdirSync, readFileSync, writeFileSync, statSync, existsSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {dirname, join, relative} from 'node:path';

// stripViewTail removes each run of 1 to 3 NUL bytes that sits immediately
// before the lead byte of a multi-byte UTF-8 character (0xC2-0xF4). It
// returns the cleaned bytes, how many it removed, and the offsets of every
// NUL it left (a NUL that is not React's view tail).
export function stripViewTail(buf) {
  const out = [];
  const stray = [];
  let removed = 0;
  for (let i = 0; i < buf.length; ) {
    if (buf[i] !== 0) {
      out.push(buf[i]);
      i++;
      continue;
    }
    let j = i;
    while (j < buf.length && buf[j] === 0) j++;
    const run = j - i;
    if (run <= 3 && j < buf.length && buf[j] >= 0xc2 && buf[j] <= 0xf4) {
      removed += run;
    } else {
      for (let k = i; k < j; k++) {
        out.push(0);
        stray.push(k);
      }
    }
    i = j;
  }
  return {out: Buffer.from(out), removed, stray};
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
  const buildDir = join(siteDir, 'build');
  if (!existsSync(buildDir)) {
    console.error(`[strip-build-nul] no build dir at ${buildDir}; run after \`docusaurus build\``);
    process.exit(1);
  }
  const files = [];
  walkHtml(buildDir, files);
  let cleaned = 0;
  let removed = 0;
  const bad = [];
  for (const f of files) {
    const buf = readFileSync(f);
    if (buf.indexOf(0) === -1) continue;
    const r = stripViewTail(buf);
    if (r.removed) {
      writeFileSync(f, r.out);
      cleaned++;
      removed += r.removed;
    }
    if (r.stray.length) bad.push(`${relative(siteDir, f)} at byte ${r.stray[0]} (${r.stray.length} NUL)`);
  }
  console.log(`[strip-build-nul] removed ${removed} NUL byte(s) of React's view tail from ${cleaned} of ${files.length} built HTML file(s).`);
  if (bad.length) {
    console.error(`[strip-build-nul] NUL bytes that are not React's view tail survive in ${bad.length} file(s); the build is not publishable:\n  ${bad.join('\n  ')}`);
    process.exit(1);
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
