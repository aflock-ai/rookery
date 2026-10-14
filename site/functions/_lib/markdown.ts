// htmlToMarkdown turns one of cilock.dev's own rendered pages into Markdown
// for an agent that asked for it (Accept: text/markdown, or /index.md). It is
// not a general HTML parser: the input is the Docusaurus build of this site,
// so the job is to keep the text a reader sees, in reading order, with its
// headings, lists, links and code, and to drop what only a browser needs
// (scripts, styles, inline SVG, the navbar and footer).
//
// Cloudflare's Markdown for Agents does this conversion at the edge, but only
// on Pro zones and up, and cilock.dev is on the Free plan.

const SKIP = new Set(['script', 'style', 'svg', 'template', 'noscript', 'button', 'head', 'picture', 'select', 'textarea']);
const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);
const BLOCK = new Set(['p', 'div', 'section', 'article', 'header', 'footer', 'aside', 'nav', 'figure', 'figcaption',
	'details', 'dl', 'dt', 'dd', 'blockquote', 'main', 'form', 'fieldset', 'address']);
const NAMED = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', rarr: '→', larr: '←', mdash: '\u2014', ndash: '\u2013',
	hellip: '…', middot: '·', copy: '©', reg: '®', trade: '™', times: '×', check: '✓', bull: '•' };

export function decodeEntities(text) {
	return String(text).replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z]+);/gi, (whole, name) => {
		if (name[0] === '#') {
			const code = name[1] === 'x' || name[1] === 'X' ? parseInt(name.slice(2), 16) : parseInt(name.slice(1), 10);
			return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
		}
		return Object.hasOwn(NAMED, name.toLowerCase()) ? NAMED[name.toLowerCase()] : whole;
	});
}

function attr(attrs, name) {
	const m = attrs.match(new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i'));
	return m ? decodeEntities(m[1] ?? m[2] ?? m[3] ?? '') : null;
}

function absolute(href, base) {
	try { return new URL(href, base).href; } catch { return href; }
}

// The page's <title>, meta description and canonical URL, for the front matter.
export function pageMetadata(html) {
	const title = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
	const desc = html.match(/<meta\s+name="description"\s+content="([^"]*)"/i);
	const canonical = html.match(/<link\s+rel="canonical"\s+href="([^"]*)"/i);
	return {
		title: title ? decodeEntities(title[1]).trim() : '',
		description: desc ? decodeEntities(desc[1]) : '',
		canonical: canonical ? decodeEntities(canonical[1]) : '',
	};
}

// The readable part of a page: Docusaurus puts the hero <header> and <main>
// inside its skip-to-content wrapper, before the <footer>; any other page
// falls back to <main>, then to the whole document.
export function pageContent(html) {
	const start = html.indexOf('id="__docusaurus_skipToContent_fallback"');
	if (start >= 0) {
		const open = html.indexOf('>', start) + 1;
		const end = html.indexOf('<footer', open);
		return html.slice(open, end < 0 ? undefined : end);
	}
	const main = html.match(/<main\b[^>]*>([\s\S]*)<\/main>/i);
	return main ? main[1] : html;
}

// prefersMarkdown decides between the two representations this site offers,
// text/markdown and text/html, by Cloudflare's Markdown for Agents rule:
// Markdown when the client prefers it, HTML when it only says */*.
export function prefersMarkdown(accept) {
	const ranges = [];
	for (const part of String(accept || '').split(',')) {
		const [type, ...params] = part.trim().toLowerCase().split(';').map((s) => s.trim());
		const qParam = params.find((p) => p.startsWith('q='));
		const q = qParam ? Number(qParam.slice(2)) : 1;
		if (type && Number.isFinite(q) && q >= 0 && q <= 1) ranges.push([type, q]);
	}
	// The quality of one offered type is set by the most specific range that
	// matches it: the exact type, then text/*, then */* (RFC 9110 12.5.1). A
	// q=0 there is a refusal a wider range cannot undo, and a type no range
	// matches is not acceptable at all.
	const quality = (offered) => {
		for (const range of [offered, 'text/*', '*/*']) {
			const matching = ranges.filter(([type]) => type === range);
			if (matching.length) return { q: Math.max(...matching.map(([, q]) => q)), any: range === '*/*' };
		}
		return { q: 0, any: true };
	};
	const markdown = quality('text/markdown');
	const html = quality('text/html');
	// A tie goes to Markdown only when the client named it or text/*; a tie
	// reached through */* is a browser, and gets HTML.
	return markdown.q > 0 && (markdown.q > html.q || (markdown.q === html.q && !markdown.any));
}

const TOKEN = /<!--[\s\S]*?-->|<(\/?)([a-zA-Z][\w-]*)((?:"[^"]*"|'[^']*'|[^'">])*)>|([^<]+)|</g;

// htmlToMarkdown converts the readable part of html (pageContent) to
// Markdown. base resolves relative links to absolute ones, since the Markdown
// is read away from the page it came from.
export function htmlToMarkdown(html, base) {
	const source = pageContent(String(html));
	let out = '';
	let skip = null; // [tagName, depth] while inside an element that is dropped
	let hidden = 0; // nesting depth inside aria-hidden / hidden elements
	const hiddenStack = [];
	let pre = 0;
	let heading = 0;
	const lists = [];
	const links = [];
	let rowCells = 0;
	let rowIndex = 0;
	let headerRow = false;
	let cell = false;
	let spaceNext = false;

	// Inside a list item or a table cell a block element is a line of the
	// item, not a new paragraph: a blank line there would end the item.
	const block = () => {
		if (lists.length || cell) { if (!/[\s[]$/.test(out)) out += ' '; return; }
		if (!out.endsWith('\n\n')) out = out.replace(/[ \t]*\n?$/, '\n\n');
	};
	const emit = (text) => { if (!skip && !hidden) out += text; };

	for (const m of source.matchAll(TOKEN)) {
		const [whole, close, rawName, attrs = '', text] = m;
		if (whole.startsWith('<!--')) continue;
		if (text !== undefined || whole === '<') {
			if (skip || hidden) continue;
			let t = decodeEntities(text ?? '<');
			if (!pre) t = t.replace(/\s+/g, ' ');
			if (!pre && /(^|\n| |\[)$/.test(out) && t.startsWith(' ')) t = t.slice(1);
			if (spaceNext && /^[\p{L}\p{N}]/u.test(t) && /[\p{L}\p{N}.*]$/u.test(out)) t = ` ${t}`;
			if (t.trim()) spaceNext = false;
			out += t;
			continue;
		}
		const name = rawName.toLowerCase();
		if (skip) {
			if (name === skip[0]) skip[1] += close ? -1 : (VOID.has(name) || attrs.trim().endsWith('/') ? 0 : 1);
			if (skip[1] === 0) skip = null;
			continue;
		}
		if (!close && SKIP.has(name)) { if (!VOID.has(name) && !attrs.trim().endsWith('/')) skip = [name, 1]; continue; }
		if (!close && !VOID.has(name) && (/\saria-hidden\s*=\s*"true"/i.test(` ${attrs}`) || /(^|\s)hidden(\s|=|$)/i.test(attrs))) {
			hiddenStack.push(name); hidden++; continue;
		}
		if (close && hidden && hiddenStack[hiddenStack.length - 1] === name) { hiddenStack.pop(); hidden--; continue; }
		if (hidden) { if (!close && !VOID.has(name)) { hiddenStack.push(name); hidden++; } continue; }

		if (/^h[1-6]$/.test(name)) {
			if (close) { heading = 0; out = out.replace(/[ \t]+$/, ''); block(); } else { block(); heading = Number(name[1]); emit(`${'#'.repeat(heading)} `); }
		} else if (name === 'br') {
			emit(heading || lists.length ? ' ' : '\n');
		} else if (name === 'hr') {
			block(); emit('---'); block();
		} else if (name === 'pre') {
			if (close) { pre--; out = out.replace(/\n*$/, ''); emit('\n```'); block(); } else { block(); emit('```\n'); pre++; }
		} else if (name === 'code') {
			if (!pre) emit('`');
		} else if (name === 'strong' || name === 'b') {
			if (!heading) emit('**');
			if (close) spaceNext = true;
		} else if (name === 'em' || name === 'i') {
			if (!heading && !close) emit('_'); else if (!heading) emit('_');
		} else if (name === 'a') {
			if (close) {
				const href = links.pop();
				if (href) { out = out.replace(/[ \t]+$/, ''); emit(`](${href})`); }
			} else {
				const href = attr(attrs, 'href');
				// Inside a code block a link is just its text: Markdown syntax there
				// would be read literally.
				const usable = !pre && href && !/^\s*javascript:/i.test(href);
				links.push(usable ? absolute(href, base) : null);
				if (usable) emit(/[)\]]$/.test(out) ? ' [' : '[');
			}
		} else if (name === 'img') {
			const alt = attr(attrs, 'alt');
			const src = attr(attrs, 'src');
			if (alt && src) emit(`![${alt}](${absolute(src, base)})`);
		} else if (name === 'ul' || name === 'ol') {
			if (close) { lists.pop(); if (!lists.length) block(); } else { if (!lists.length) block(); lists.push({ ordered: name === 'ol', n: 0 }); }
		} else if (name === 'li') {
			if (!close) {
				const list = lists[lists.length - 1] || { ordered: false, n: 0 };
				list.n++;
				out = out.replace(/[ \t]+$/, '');
				if (!out.endsWith('\n')) out += '\n';
				emit(`${'  '.repeat(Math.max(0, lists.length - 1))}${list.ordered ? `${list.n}.` : '-'} `);
			}
		} else if (name === 'table') {
			rowIndex = 0; block();
		} else if (name === 'tr') {
			if (close) {
				if (rowIndex === 0 && headerRow) emit(`\n${Array(rowCells).fill('---').join(' | ')}`);
				emit('\n'); headerRow = false; rowIndex++;
			} else { rowCells = 0; out = out.replace(/[ \t]+$/, ''); if (!out.endsWith('\n')) out += '\n'; }
		} else if (name === 'td' || name === 'th') {
			if (close) { cell = false; out = out.replace(/[ \t]+$/, ''); } else { spaceNext = false; if (rowCells) emit(' | '); rowCells++; cell = true; if (name === 'th') headerRow = true; }
		} else if (cell && !close && (name === 'span' || name === 'small' || name === 'div')) {
			spaceNext = true;
		} else if (name === 'summary') {
			if (close) { emit('**'); block(); } else { block(); emit('**'); }
		} else if (BLOCK.has(name)) {
			block();
		}
	}
	return out
		.replace(/\*\*\s*\*\*/g, '')
		.replace(/(^|\s)_{2,}(?=\s|$)/gm, '$1')
		.replace(/\[\s*\]\([^)]*\)/g, '')
		.split('\n').map((line) => line.replace(/[ \t]+$/, '')).join('\n')
		.replace(/\n{3,}/g, '\n\n')
		.trim() + '\n';
}

// The Content-Signal this site declares in robots.txt, sent with every
// Markdown answer too (Cloudflare's Markdown for Agents does the same).
export const CONTENT_SIGNAL = 'search=yes, ai-input=yes, ai-train=yes';

// markdownResponse fetches the static homepage through fetchAsset (the Pages
// ASSETS binding) and answers it as Markdown, or returns null when it did not
// come back as HTML. The request carries no cookie: the copy is the same for
// every agent.
export async function markdownResponse(fetchAsset, requestURL) {
	const url = new URL('/', requestURL);
	const response = await fetchAsset(new Request(url.href, { headers: { Accept: 'text/html' } }));
	if (!response || response.status !== 200 || !/^text\/html\b/i.test(response.headers.get('content-type') || '')) {
		await response?.body?.cancel?.();
		return null;
	}
	const html = await response.text();
	const title = (html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '';
	const description = (html.match(/<meta\s+name="description"\s+content="([^"]*)"/i) || [])[1] || '';
	const front = ['---', `title: ${JSON.stringify(decodeEntities(title).trim())}`,
		`description: ${JSON.stringify(decodeEntities(description))}`, `url: ${JSON.stringify(url.href)}`, '---', ''].join('\n');
	const markdown = `${front}\n${htmlToMarkdown(html, url.href)}`;
	return new Response(markdown, {
		headers: {
			'Content-Type': 'text/markdown; charset=utf-8',
			'Cache-Control': 'public, max-age=300',
			Vary: 'Accept',
			'Content-Signal': CONTENT_SIGNAL,
			'x-markdown-tokens': String(Math.ceil(markdown.length / 4)),
			Link: `<${url.href}>; rel="canonical"`,
		},
	});
}
