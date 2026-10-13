#!/usr/bin/env node
// ssr-nul-repro.mjs: the #12125 reproduction, against this site's own react
// and react-dom. It renders a page with a multi-byte character slid across
// React's 2048-byte view edge, streams it the way Docusaurus's static render
// does (renderToPipeableStream), and requires the stream to carry no NUL and
// to equal renderToString's bytes exactly.
//
// react-dom 18.3.1's streaming writer encodes into a zero-filled 2048-byte
// view; when TextEncoder.encodeInto stops because the next character does not
// fit, it flushes the whole view instead of view.subarray(0, written), so 1 to
// 3 NUL bytes go out before that character. React 19 flushes the subarray.
// This check fails on any react-dom with that writer, so a lockfile that
// drifts back to 18 is caught before a build ships NULs.
//
// Run by the docs-site check after `npm ci` (jade/cmd/test_ring_homes.go).

import {Writable} from 'node:stream';
import React from 'react';
import {renderToPipeableStream, renderToString} from 'react-dom/server';

// 2-, 3- and 4-byte UTF-8: U+00E9, U+2014, U+1F4C4.
const WIDE = [0xe9, 0x2014, 0x1f4c4].map((cp) => String.fromCodePoint(cp));

function page(pad, wide) {
  const spans = [];
  for (let i = 0; i < 17; i++) spans.push(React.createElement('span', {key: i}, 'x'.repeat(100)));
  return React.createElement('div', null, ...spans, React.createElement('p', null, `${'y'.repeat(pad)} type ${wide} build`));
}

function stream(el) {
  return new Promise((resolve, reject) => {
    const parts = [];
    const sink = new Writable({
      write(chunk, _enc, cb) {
        parts.push(Buffer.from(chunk));
        cb();
      },
    });
    sink.on('finish', () => resolve(Buffer.concat(parts)));
    const s = renderToPipeableStream(el, {onAllReady: () => s.pipe(sink), onError: reject});
  });
}

const bad = [];
let total = 0;
for (const wide of WIDE) {
  const cp = `U+${wide.codePointAt(0).toString(16).toUpperCase()}`;
  for (let pad = 0; pad < 300; pad++) {
    total++;
    const streamed = await stream(page(pad, wide));
    const want = Buffer.from(renderToString(page(pad, wide)));
    const at = streamed.indexOf(0);
    if (at !== -1) bad.push(`${cp} pad ${pad}: NUL at byte ${at}`);
    else if (!streamed.equals(want)) bad.push(`${cp} pad ${pad}: stream differs from renderToString`);
  }
}
console.log(`[ssr-nul-repro] react-dom ${React.version}: ${total - bad.length} of ${total} streamed pages are NUL-free and equal renderToString.`);
if (bad.length) {
  console.error(`[ssr-nul-repro] the streaming SSR writer corrupts output (#12125), ${bad.length} page(s):\n  ${bad.slice(0, 10).join('\n  ')}`);
  process.exit(1);
}
