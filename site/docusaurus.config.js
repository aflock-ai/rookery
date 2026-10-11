// @ts-check

import {themes as prismThemes} from 'prism-react-renderer';
import path from 'node:path';
import documentationRoutes from './docs-redirects.json';
import {movedRoute} from './functions/_lib/redirect-map.ts';

/** Webpack alias so MDX/TSX can `import data from '@catalog/<name>.json'`. */
function catalogAliasPlugin() {
  return {
    name: 'catalog-alias',
    configureWebpack() {
      return {
        resolve: {
          alias: {'@catalog': path.resolve('./_generated/catalog')},
        },
      };
    },
  };
}

/**
 * Injects the Factors.ai first-party tracker (faitracker bootstrap + `/t/f.js`,
 * both served first-party by the Pages Function in functions/t/) behind a
 * geo-gated consent check:
 *   - Non-regulated regions: silent auto-grant, tracker loads immediately, no banner.
 *   - Regulated regions (EU/EEA/UK/CH/BR/ZA/KR/JP/IN, or unknown geo): show a banner
 *     and load NOTHING until the visitor accepts. Decline = nothing loads.
 * Geo comes from the cf_country cookie set by functions/_middleware.ts.
 * The same gate governs the first-party cl_vid/cl_sid cookies server-side.
 * Token defaults to the shared Factors project; override with FACTORS_TOKEN at build.
 * NOTE: keep REGULATED below in sync with functions/_middleware.ts.
 */
const FACTORS_TOKEN = process.env.FACTORS_TOKEN || 'gsvbg9jxleama3xv2kewqbvjkeqfchqx';
// Google Ads tag id + the consent-regulated country set. REGULATED is the single
// source of truth shared by the Consent Mode v2 head default AND the consent-banner
// IIFE below (and, manually, functions/_lib/signals.ts) — keep all in parity.
const AW_ID = 'AW-16567715897';
const REGULATED = ['AT','BE','BG','HR','CY','CZ','DK','EE','FI','FR','DE','GR','HU','IE','IT','LV','LT','LU','MT','NL','PL','PT','RO','SK','SI','ES','SE','IS','LI','NO','GB','CH','BR','ZA','KR','JP','IN'];
function factorsPlugin() {
  return {
    name: 'factors-ai',
    injectHtmlTags() {
      return {
        // Google Ads via Consent Mode v2 (Advanced). The default state is set in
        // <head> BEFORE gtag.js so it applies to the very first hit: in REGULATED
        // regions everything ad/analytics defaults to DENIED (cookieless modeling
        // pings only, no click-ids via ads_data_redaction); everywhere else it
        // defaults to GRANTED (matches the banner's non-regulated auto-enable). The
        // consent IIFE below flips DENIED→GRANTED on "Accept". send_page_view:false
        // — page_views are sent from route() so SPA navigations count once each.
        headTags: [
          {
            tagName: 'script',
            innerHTML: `
window.dataLayer = window.dataLayer || [];
function gtag(){dataLayer.push(arguments);}
gtag('consent', 'default', {
  ad_storage: 'denied', ad_user_data: 'denied', ad_personalization: 'denied',
  analytics_storage: 'denied', functionality_storage: 'denied',
  personalization_storage: 'denied', security_storage: 'granted',
  wait_for_update: 500, region: ${JSON.stringify(REGULATED)}
});
gtag('consent', 'default', {
  ad_storage: 'granted', ad_user_data: 'granted', ad_personalization: 'granted',
  analytics_storage: 'granted', functionality_storage: 'granted',
  personalization_storage: 'granted', security_storage: 'granted'
});
gtag('set', 'ads_data_redaction', true);
gtag('set', 'url_passthrough', true);
gtag('js', new Date());
gtag('config', '${AW_ID}', { send_page_view: false });`,
          },
          {
            tagName: 'script',
            attributes: {async: true, src: `https://www.googletagmanager.com/gtag/js?id=${AW_ID}`},
          },
        ],
        postBodyTags: [
          {
            tagName: 'style',
            innerHTML: `#cl-consent{position:fixed;left:0;right:0;bottom:0;z-index:1000;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.75rem;padding:.85rem 1.25rem;background:var(--ifm-background-surface-color,#fff);border-top:1px solid var(--ifm-color-emphasis-300,#ddd);box-shadow:0 -2px 12px rgba(0,0,0,.12);font-size:.9rem}
#cl-consent .cl-consent-msg{margin:0;flex:1 1 320px}
#cl-consent .cl-consent-btns{display:flex;gap:.5rem;flex-shrink:0}
#cl-consent .cl-consent-btn{cursor:pointer;border-radius:6px;padding:.45rem .9rem;font-size:.85rem;font-weight:600;border:1px solid var(--ifm-color-emphasis-300,#ccc)}
#cl-consent .cl-consent-decline{background:transparent;color:var(--ifm-font-color-base,#333)}
#cl-consent .cl-consent-accept{background:var(--ifm-color-primary,#2563eb);color:#fff;border-color:transparent}`,
          },
          {
            tagName: 'script',
            // EVERYTHING BELOW UNTIL THE CLOSING BACKTICK IS ONE TEMPLATE LITERAL, so a
            // backtick inside it — including inside a // comment, which is script text
            // here and not a JS comment — ENDS THE STRING EARLY. That truncates the
            // injected script at that point and then fails the docusaurus build with
            // "ParseError: Unexpected token, expected ','". Quote identifiers in these
            // comments with ' or nothing at all. Same for ${...}, which interpolates.
            innerHTML: `(function () {
  var TOKEN = '${FACTORS_TOKEN}';
  var REGULATED = ${JSON.stringify(REGULATED)};
  function getCookie(n) { var p = ('; ' + document.cookie).split('; ' + n + '='); return p.length === 2 ? p.pop().split(';')[0] : ''; }
  function setConsent(v) { document.cookie = 'cl_consent=' + v + '; Path=/; Max-Age=15552000; SameSite=Lax'; }
  // Consent Mode v2: promote ad/analytics signals to granted (fired only on the
  // consent-granted path — Accept, returning granted visitor, or non-regulated).
  function gtagUpdateGranted() {
    if (typeof gtag !== 'function') return;
    gtag('consent', 'update', { ad_storage: 'granted', ad_user_data: 'granted', ad_personalization: 'granted', analytics_storage: 'granted', functionality_storage: 'granted', personalization_storage: 'granted' });
  }
  // One Google Ads page_view per (initial + SPA) navigation, for remarketing reach.
  function gtagPageView() {
    if (typeof gtag !== 'function') return;
    gtag('event', 'page_view', { page_path: location.pathname + location.search, send_to: '${AW_ID}' });
  }
  function loadFactors() {
    window.faitracker = window.faitracker || (function () {
      this.q = [];
      var t = new CustomEvent('FAITRACKER_QUEUED_EVENT');
      return ((this.init = function (t, e, a) { (this.TOKEN = t), (this.INIT_PARAMS = e), (this.INIT_CALLBACK = a), window.dispatchEvent(new CustomEvent('FAITRACKER_INIT_EVENT')); }),
        (this.call = function () { var e = { k: '', a: [] }; if (arguments && arguments.length >= 1) { for (var a = 1; a < arguments.length; a++) e.a.push(arguments[a]); e.k = arguments[0]; } this.q.push(e), window.dispatchEvent(t); }),
        (this.message = function () { window.addEventListener('message', function (t) { 'faitracker' === t.data.origin && this.call('message', t.data.type, t.data.message); }); }),
        this.message(), this);
    })();
    window.faitracker.init(TOKEN, { host: '/t/api' });
    var s = document.createElement('script'); s.src = '/t/f.js'; s.async = true; document.body.appendChild(s);
  }
  function startBeacon() {
    var ep = '/cl/e', now = function () { return (window.performance && performance.now) ? performance.now() : Date.now(); };
    var path = location.pathname, t0 = now(), maxScroll = 0, sent = false;
    // Campaign first-touch: cl_cid (our slug) or utm_campaign from the URL, persisted 90d.
    // Called for its COOKIE SIDE EFFECT below. Its return value used to ride the salespot
    // hub mirror, which was removed with the public write key (judge#8086); persisting
    // cl_camp is separate from that and still wanted, so the call stays.
    //
    // fuid() lived here too — it decoded the Factors _fuid cookie for the hub payload's
    // hard join. Nothing reads it now that the mirror is gone, so it went with it rather
    // than sitting as a dead reader of an identity cookie.
    function camp() { try { var q = new URLSearchParams(location.search); var cur = (q.get('cl_cid') || q.get('utm_campaign') || '').slice(0, 64); var ex = getCookie('cl_camp'); if (cur && !ex) { document.cookie = 'cl_camp=' + encodeURIComponent(cur) + '; Path=/; Max-Age=7776000; SameSite=Lax'; return cur; } return ex ? decodeURIComponent(ex) : cur; } catch (e) { return ''; } }
    camp();
    function send(type, extra) {
      try {
        var b = { t: type, p: path, r: document.referrer || '', ms: Math.round(now() - t0), sd: maxScroll, vw: window.innerWidth, vh: window.innerHeight };
        if (extra) { for (var k in extra) b[k] = extra[k]; }
        if (navigator.sendBeacon) navigator.sendBeacon(ep, JSON.stringify(b));
        // THE salespot HUB MIRROR WAS REMOVED HERE (judge#8086).
        //
        // This used to also POST every event to salespot.testifysec.com/ingest/web with
        // the field key: 'clk-web-ingest-pub-2026' — a token published in this open-source repo and
        // in page source, described in the code as "a public anti-noise token". It was not
        // anti-noise: it was the endpoint's whole authentication, so anyone could write CRM
        // rows with it, and the "edge rate limiting" it deferred to did not exist on the
        // zone.
        //
        // The mirror is deleted rather than re-credentialed because a browser cannot hold a
        // secret, and because it never worked: salespot's sink only acts on kind='pv' (a
        // signal) or kind='event'+type='dl' (a counter), and this block sends kind='event'
        // with type pv/eng/search/click/copy, or kind='visit'. Every one of those was
        // ignored on arrival — the only thing it contributed was a forgery vector. cilock.dev's
        // own first-party beacon (ep, above) is untouched.
        //
        // Downloads DO still reach salespot, from functions/_lib/dist.ts logDownload, which
        // runs server-side and signs with CILOCK_ANALYTICS_HUB_KEY. If cross-property page
        // views are wanted here, they need the same shape: a same-origin Pages Function that
        // holds the secret and signs, like testifysec.com's /api/beacon.
      } catch (e) {}
    }
    window.addEventListener('scroll', function () {
      var h = document.body.scrollHeight || 1, d = Math.round((window.scrollY + window.innerHeight) / h * 100);
      if (d > maxScroll) maxScroll = d > 100 ? 100 : d;
    }, { passive: true });
    function route() { send('eng'); path = location.pathname; t0 = now(); maxScroll = 0; sent = false; send('pv'); gtagPageView(); }
    ['pushState', 'replaceState'].forEach(function (m) { var o = history[m]; history[m] = function () { var r = o.apply(this, arguments); route(); return r; }; });
    window.addEventListener('popstate', route);
    document.addEventListener('input', function (ev) {
      var t = ev.target;
      if (t && ((t.className && String(t.className).indexOf('DocSearch-Input') >= 0) || (t.getAttribute && t.getAttribute('type') === 'search'))) {
        clearTimeout(window.__clq); window.__clq = setTimeout(function () { if (t.value && t.value.length >= 3) send('search', { q: t.value.slice(0, 80) }); }, 1200);
      }
    }, true);
    // On-site interaction capture: link clicks (internal nav, outbound, downloads) and
    // copies (code-copy buttons + manual selection). Detail rides in the d field.
    // NB: this whole script is a template literal, so backslashes must be doubled.
    document.addEventListener('click', function (ev) {
      try {
        var tg = ev.target;
        var a = tg && tg.closest && tg.closest('a[href]');
        if (a) { var href = a.getAttribute('href') || ''; if (href && href.charAt(0) !== '#') send('click', { d: href.slice(0, 200) }); return; }
        var btn = tg && tg.closest && tg.closest('[class*="copyButton"], button[aria-label*="opy"]');
        if (btn) {
          var blk = btn.closest('div[class*="codeBlock"], .theme-code-block, pre');
          var code = blk && blk.querySelector ? blk.querySelector('code') : null;
          if (code) send('copy', { d: (code.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 160) });
        }
      } catch (e) {}
    }, true);
    document.addEventListener('copy', function () {
      try { var sel = (window.getSelection && String(window.getSelection())) || ''; if (sel.length >= 2) send('copy', { d: sel.replace(/\\s+/g, ' ').trim().slice(0, 160) }); } catch (e) {}
    }, true);
    document.addEventListener('visibilitychange', function () { if (document.visibilityState === 'hidden' && !sent) { sent = true; send('eng'); } });
    send('pv');
  }
  function enable() { loadFactors(); startBeacon(); }
  function dismiss() { var b = document.getElementById('cl-consent'); if (b && b.parentNode) b.parentNode.removeChild(b); }
  function accept() { setConsent('granted'); dismiss(); enable(); gtagUpdateGranted(); gtagPageView(); }
  function decline() { setConsent('denied'); dismiss(); }
  function banner() {
    if (document.getElementById('cl-consent')) return;
    var bar = document.createElement('div'); bar.id = 'cl-consent';
    var msg = document.createElement('p'); msg.className = 'cl-consent-msg';
    msg.appendChild(document.createTextNode('We use cookies to understand site traffic and improve the docs. '));
    var a = document.createElement('a'); a.href = '/privacy'; a.target = '_blank'; a.rel = 'noopener'; a.textContent = 'Privacy Policy';
    msg.appendChild(a);
    var grp = document.createElement('div'); grp.className = 'cl-consent-btns';
    var no = document.createElement('button'); no.type = 'button'; no.textContent = 'Necessary only'; no.className = 'cl-consent-btn cl-consent-decline'; no.onclick = decline;
    var yes = document.createElement('button'); yes.type = 'button'; yes.textContent = 'Accept'; yes.className = 'cl-consent-btn cl-consent-accept'; yes.onclick = accept;
    grp.appendChild(no); grp.appendChild(yes); bar.appendChild(msg); bar.appendChild(grp);
    document.body.appendChild(bar);
  }
  var consent = getCookie('cl_consent');
  var params = new URLSearchParams(location.search);
  var zone = (params.get('consent_zone') || '').toUpperCase();
  var country = zone || getCookie('cf_country');
  var regulated = !country || REGULATED.indexOf(country) >= 0;
  if (consent === 'granted') { enable(); gtagUpdateGranted(); gtagPageView(); }
  else if (consent === 'denied') { /* respect denial; the denied Consent Mode default stands (cookieless modeling only) */ }
  else if (!regulated) { setConsent('granted'); enable(); gtagUpdateGranted(); gtagPageView(); }
  else { banner(); }
})();`,
          },
        ],
      };
    },
  };
}

/** @type {import('@docusaurus/types').Config} */
const config = {
  title: 'CI/lock',
  tagline:
    'Enterprise attestation tooling built on the in-toto specification. Record the work. Prove what ran.',
  favicon: '/img/favicon.ico',

  url: 'https://cilock.dev',
  baseUrl: '/',
  // Cloudflare Pages serves each page at /route/ and 308s /route, so canonical
  // and sitemap URLs carry the slash to name the page that actually answers.
  trailingSlash: true,

  headTags: [
    {
      tagName: 'meta',
      attributes: {
        name: 'description',
        content:
          "Cilock is an evidence collector for the software development lifecycle. SLSA-aligned in-toto attestations across CI, pre-production scans, and continuous compliance. Witness-compatible, built on the rookery attestor factory.",
      },
    },
    {
      tagName: 'meta',
      attributes: {
        name: 'keywords',
        content:
          'cilock, build provenance, in-toto, SLSA, DSSE, supply chain security, software supply chain, signed scan evidence, SBOM attestation, SARIF, continuous compliance, audit evidence, witness, rookery, attestor factory, GitHub Actions security, GitLab CI security',
      },
    },
  ],

  organizationName: 'aflock-ai',
  projectName: 'cilock',

  onBrokenLinks: 'warn',

  markdown: {
    mermaid: true,
    hooks: {
      onBrokenMarkdownLinks: 'warn',
    },
  },

  themes: [
    '@docusaurus/theme-mermaid',
    [
      require.resolve('@easyops-cn/docusaurus-search-local'),
      {
        hashed: true,
        indexBlog: false,
        docsRouteBasePath: '/',
      },
    ],
  ],

  i18n: {
    defaultLocale: 'en',
    locales: ['en'],
  },

  plugins: [catalogAliasPlugin, factorsPlugin],
  clientModules: [require.resolve('./src/docs-redirect-client.ts')],

  presets: [
    [
      'classic',
      /** @type {import('@docusaurus/preset-classic').Options} */
      ({
        docs: {
          path: 'docs',
          sidebarPath: './sidebars.js',
          routeBasePath: '/',
        },
        // The blog lives at testifysec.com/blog; functions/_lib/redirect-map.ts
        // sends every old /blog permalink to its central copy (judge#11965).
        blog: false,
        // Docs pages redirect to testifysec.com too. List only what this site
        // still serves, at the trailing-slash form Pages answers with a 200.
        sitemap: {
          createSitemapItems: async ({defaultCreateSitemapItems, ...params}) =>
            (await defaultCreateSitemapItems(params)).filter(
              (item) => movedRoute(documentationRoutes, new URL(item.url).pathname) === null,
            ),
        },
        theme: {
          customCss: './src/css/custom.css',
        },
      }),
    ],
  ],

  themeConfig:
    /** @type {import('@docusaurus/preset-classic').ThemeConfig} */
    ({
      image: 'img/cilock-og.png',
      metadata: [
        {
          name: 'og:type',
          content: 'website',
        },
        {
          name: 'twitter:card',
          content: 'summary_large_image',
        },
      ],
      navbar: {
        title: 'CI/lock',
        logo: {
          alt: 'CI/lock logo',
          src: 'img/logo.svg',
          srcDark: 'img/logo-dark.svg',
        },
        items: [
          {href: 'https://www.testifysec.com/docs/cilock/', position: 'left', label: 'Docs'},
          {
            href: 'https://www.testifysec.com/docs/cilock/tools/',
            position: 'left',
            label: 'Supported Tools',
          },
          {href: 'https://www.testifysec.com/blog/', position: 'left', label: 'Blog'},
          {
            href: 'https://www.testifysec.com/docs/cilock/reference/cli/',
            position: 'left',
            label: 'Reference',
          },
          {
            to: '/download',
            position: 'right',
            label: 'Download',
            className: 'navbar-download-cta',
          },
          {
            href: 'https://www.testifysec.com/product/',
            position: 'right',
            label: 'Platform',
          },
          {
            href: 'https://github.com/aflock-ai/rookery',
            position: 'right',
            className: 'header-github-link',
            'aria-label': 'GitHub repository',
          },
        ],
      },
      footer: {
        style: 'dark',
        links: [
          {
            title: 'Docs',
            items: [
              {label: 'Intro', href: 'https://www.testifysec.com/docs/cilock/intro/'},
              {label: 'Get Started', href: 'https://www.testifysec.com/docs/cilock/getting-started/installation/'},
              {label: 'Supported Tools', href: 'https://www.testifysec.com/docs/cilock/tools/'},
              {label: 'CLI Reference', href: 'https://www.testifysec.com/docs/cilock/reference/cli/'},
              {label: 'FAQ', href: 'https://www.testifysec.com/docs/cilock/faq/'},
            ],
          },
          {
            title: 'Ecosystem',
            items: [
              {label: 'TestifySec Platform', href: 'https://www.testifysec.com/product/'},
              {label: 'Pushgate', href: 'https://pushgate.dev/'},
              {label: 'All documentation', href: 'https://www.testifysec.com/docs/'},
              {label: 'aflock', href: 'https://aflock.ai'},
              {label: 'Rookery', href: 'https://github.com/aflock-ai/rookery'},
              {label: 'Witness', href: 'https://witness.dev'},
              {label: 'Archivista', href: 'https://github.com/in-toto/archivista'},
            ],
          },
          {
            title: 'Community',
            items: [
              {label: 'GitHub', href: 'https://github.com/aflock-ai/rookery'},
              {
                label: 'Discussions',
                href: 'https://github.com/orgs/aflock-ai/discussions',
              },
              {label: 'TestifySec', href: 'https://www.testifysec.com/'},
            ],
          },
        ],
        copyright: `Copyright © ${new Date().getFullYear()} TestifySec, Inc. Built with Docusaurus.`,
      },
      prism: {
        theme: prismThemes.github,
        darkTheme: prismThemes.dracula,
        additionalLanguages: ['json', 'bash', 'go', 'yaml', 'rego'],
      },
      mermaid: {
        theme: {light: 'neutral', dark: 'dark'},
      },
    }),
};

export default config;
