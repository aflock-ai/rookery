#!/usr/bin/env node
// ssr-nul-repro.mjs: the #12125 reproduction, against this site's own react
// and react-dom. It renders a page with a 3-byte character (U+2014) slid
// across React's 2048-byte view edge, streams it the way Docusaurus's static
// render does (renderToPipeableStream), and checks that removing React's view
// tail (strip-build-nul.mjs) gives exactly the bytes renderToString gives. On
// react-dom 18.3.1 the stream carries NULs at two of the offsets; on a writer
// without the bug it carries none, and the check still holds.
//
// Run by the docs-site check after `npm ci` (jade/cmd/test_ring_homes.go).

import {Writable} from 'node:stream';
import React from 'react';
import {renderToPipeableStream, renderToString} from 'react-dom/server';
import {stripViewTail} from './strip-build-nul.mjs';

const WIDE = String.fromCharCode(0x2014);

function page(pad) {
  const spans = [];
  for (let i = 0; i < 17; i++) spans.push(React.createElement('span', {key: i}, 'x'.repeat(100)));
  return React.createElement('div', null, ...spans, React.createElement('p', null, `${'y'.repeat(pad)} type ${WIDE} build`));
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

const withNul = [];
const wrong = [];
for (let pad = 0; pad < 300; pad++) {
  const streamed = await stream(page(pad));
  const at = streamed.indexOf(0);
  if (at !== -1) withNul.push(`pad ${pad} at ${at}`);
  const r = stripViewTail(streamed);
  const want = Buffer.from(renderToString(page(pad)));
  if (r.stray.length || !r.out.equals(want)) wrong.push(pad);
}
console.log(`[ssr-nul-repro] react-dom ${React.version}: ${withNul.length} of 300 streamed pages carried NUL (${withNul.join(', ') || 'none'}); ` +
  `${300 - wrong.length} of 300 match renderToString after the strip.`);
if (wrong.length) {
  console.error(`[ssr-nul-repro] stripping React's view tail does not reproduce renderToString for pad ${wrong.join(', ')}`);
  process.exit(1);
}
