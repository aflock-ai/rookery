// Normalize relative doc links to file links (.md/.mdx) across the whole docs
// tree, in place. A relative URL link ("../guides/x") is resolved by the
// browser against the page URL, and with trailingSlash: true (#12218) that URL
// ends in a slash, so the link lands one level too deep (#12399). A file link
// ("../guides/x.md") is resolved by Docusaurus at build time to the target's
// real permalink, whatever the URL style. Stale catalog "See also" targets are
// remapped, and links to docs that do not exist are reported and stripped to
// their text (normalizeLinks).
//
// Usage: node scripts/fix-doc-links.mjs   (from subtrees/rookery/site)
import {readdirSync, readFileSync, statSync, writeFileSync} from 'node:fs';
import {join, relative, resolve} from 'node:path';
import {normalizeLinks} from './_links.mjs';

const DOCS = resolve('docs');

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p);
    else if (/\.(md|mdx)$/.test(name)) yield p;
  }
}

let changed = 0;
for (const p of walk(DOCS)) {
  const before = readFileSync(p, 'utf8');
  const after = normalizeLinks(before, join(p, '..'));
  if (after !== before) {
    writeFileSync(p, after);
    changed++;
    console.log(`fixed links: ${relative(DOCS, p)}`);
  }
}
console.log(`\n${changed} files updated`);
