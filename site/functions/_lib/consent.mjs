// The one measurement-consent rule every TestifySec property applies.
// site/marketing/sync.cjs copies this file to every site; never edit a copy.
//
// The rule is the legal minimum per region, as an engineering default and not
// legal advice; confirm the list with counsel.
//
// OPT_IN_COUNTRIES are the places where analytics measurement needs opt-in
// consent first (the ePrivacy cookie rule and GDPR in the EU/EEA, PECR and UK
// GDPR in the UK, the FADP in Switzerland). The EU's outermost regions and
// Aland have their own ISO codes in Cloudflare's geolocation, so they are named
// too. The UK Crown Dependencies (GG, JE, IM) and Gibraltar (GI) are not.
export const OPT_IN_COUNTRIES = Object.freeze([
 // EU member states
 'AT','BE','BG','HR','CY','CZ','DK','EE','FI','FR','DE','GR','HU','IE','IT','LV','LT','LU','MT','NL','PL','PT','RO','SK','SI','ES','SE',
 // EU outermost regions and Aland, geolocated under their own codes
 'AX','GF','GP','MQ','RE','YT','MF',
 // EEA outside the EU
 'IS','LI','NO',
 // United Kingdom and Switzerland
 'GB','CH',
]);
const OPT_IN = new Set(OPT_IN_COUNTRIES);

// Cloudflare's codes for "no country": XX is unknown, T1 is Tor.
const NO_COUNTRY = new Set(['XX', 'T1']);

// Each property's sellsOrShares input, by host. A property sells or shares when
// its measurement reaches a third party in a way that could be a CCPA sale or
// share: cilock.dev loads the Google Ads tag and Factors.ai
// (subtrees/rookery/site/docusaurus.config.js, loadGtag and loadFactors), and
// testifysec.com loads Factors.ai and Zaraz destinations (site/website/index.html).
// cdlock.dev (aflock-ai/cdlock site/) is to load cilock.dev's Google Ads tag, so
// it is listed as one that does; unlisted it would count as one anyway.
// pushgate.dev sends only to its own relay and salespot (site/marketing/relay.ts),
// and the platform app loads no analytics. A host missing here counts as one
// that does (fail closed).
export const SELLS_OR_SHARES = Object.freeze({'testifysec.com': true, 'cilock.dev': true, 'cdlock.dev': true, 'pushgate.dev': false, 'platform.testifysec.com': false});
export const sellsOrShares = host => SELLS_OR_SHARES[String(host || '').replace(/^www\./, '')] !== false;

// geoOf is the region class of the edge's country: 'eea', 'uk', 'ch', 'us',
// 'other', or 'unknown' for no usable code (dev, no cf object, a proxy, XX, T1).
// Only the edge's own country is read; a page reads it from the ts-country meta
// the edge writes into that page (withCountryMeta).
export function geoOf(country) {
 const code = typeof country === 'string' ? country.trim().toUpperCase() : '';
 if (!/^[A-Z]{2}$/.test(code) || NO_COUNTRY.has(code)) return 'unknown';
 if (code === 'GB') return 'uk';
 if (code === 'CH') return 'ch';
 if (code === 'US') return 'us';
 return OPT_IN.has(code) ? 'eea' : 'other';
}

// The edge hands a page its country inside the HTML it serves, as
// <meta name="ts-country" content="DE">, and the page reads only that. A page
// the edge did not touch (Pages failing open to static assets) carries none and
// decides as an unknown country, which shows the banner: nothing older, such as
// a cookie from an earlier page, can decide for it.
export function withCountryMeta(html, country) {
 const code = typeof country === 'string' && /^[A-Z0-9]{2}$/.test(country) ? country : '';
 return String(html).replace(/<head(?:\s[^>]*)?>/i, head => `${head}<meta name="ts-country" content="${code}">`);
}
// withCountryHtml is withCountryMeta over an edge's HTML Response. A bodyless
// answer (304, 204, HEAD) passes through: it has no page to write into. A
// rewritten page drops its validators (ETag, Last-Modified) so a later
// conditional request cannot revalidate it into an earlier country's HTML, and
// is marked private, no-store (Expires dropped) so no browser or shared cache
// serves one visitor's country to the next request.
export async function withCountryHtml(response, country) {
 if (!response.body || response.status === 204 || response.status === 304) return response;
 const headers = new Headers(response.headers);
 for (const name of ['content-length', 'etag', 'last-modified', 'expires']) headers.delete(name);
 headers.set('cache-control', 'private, no-store');
 return new Response(withCountryMeta(await response.text(), country), {status: response.status, statusText: response.statusText, headers});
}
// A decline the browser would not keep as a cookie. After "Necessary only",
// runtime.mjs replaces the page with its own URL carrying ts_choice=denied when
// the ts_measurement cookie did not persist, and carries it onto the site's
// links, so the replacement and the next page are served unmeasured: no
// injected Web Analytics beacon, no ids. It can only subtract measurement.
export const DECLINE_PARAM = 'ts_choice';
export function declinedIn(url) {
 try { return new URL(String(url)).searchParams.get(DECLINE_PARAM) === 'denied'; } catch { return false; }
}
// requestChoice is the stored choice a request (or the page itself) carries: the
// ts_measurement cookie, or a decline in the address (declinedIn), so the
// replaced page and the edge that serves it keep "Necessary only". The address
// only ever declines: a grant there is ignored.
export function requestChoice(cookieHeader, url) {
 if (declinedIn(url)) return 'denied';
 return /(?:^|;\s*)ts_measurement=(granted|denied)(?:;|$)/.exec(String(cookieHeader || ''))?.[1] || '';
}
export const pageCountry = doc =>doc?.querySelector?.('meta[name="ts-country"]')?.getAttribute('content') || '';

// decide is the whole decision, and pure: the same inputs always give the same
// answer, with no clock, DOM or request read inside it. It is the rule the Lean
// model formal/site-consent proves, and its vectors test it row by row.
//
// inputs.country       the visitor's ISO 3166-1 alpha-2 code from the edge, or
//                      anything else for "not known"
// inputs.choice        the stored choice: 'granted', 'denied', or anything else
//                      for "none yet"
// inputs.gpc           the browser sends Global Privacy Control
// inputs.sellsOrShares the property's own input (sellsOrShares above)
//
// showBanner      ask for consent: an opt-in region (EU/EEA, UK, Switzerland, or
//                 an unknown country, fail closed) with no stored choice.
// measure         measurement may run now.
// showChoicesLink a persistent way to change the choice where a framework
//                 mandates one: withdrawal in an opt-in region (GDPR Art. 7(3)),
//                 and the opt-out link for a US visitor on a property that sells
//                 or shares (CCPA).
// gpcNotice       show that a GPC opt-out was honored (11 CCR 7025(c)(6)).
//
// A stored choice wins in every region, except that GPC opts a US visitor (or
// one whose country is unknown, who may be in the US) out of a property that
// sells or shares, overriding a grant. GPC is read nowhere else, and Do Not
// Track is not read at all.
export function decide(inputs) {
 const geo = geoOf(inputs?.country);
 const optIn = geo === 'eea' || geo === 'uk' || geo === 'ch' || geo === 'unknown';
 const sells = inputs?.sellsOrShares === true;
 const choice = inputs?.choice === 'granted' || inputs?.choice === 'denied' ? inputs.choice : '';
 const gpcOptOut = inputs?.gpc === true && sells && (geo === 'us' || geo === 'unknown');
 const measure = (choice === 'granted' || (choice === '' && !optIn)) && !gpcOptOut;
 return {showBanner: optIn && choice === '', measure, showChoicesLink: optIn || (geo === 'us' && sells), gpcNotice: gpcOptOut};
}
