// @ts-check

import {themes as prismThemes} from 'prism-react-renderer';
import path from 'node:path';
import documentationRoutes from './docs-redirects.json';
import {pushgateHref} from './src/data/pushgate-links.js';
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
 * both served first-party by the Pages Function in functions/t/), the Google Ads
 * tag and the first-party beacon, all behind the measurement choice testifysec.com
 * uses. static/marketing/runtime.mjs (generated from site/marketing/ by
 * site/marketing/sync.cjs) applies the shared consent rule (consent.mjs): in
 * the EU/EEA, UK and Switzerland, or with no known country, NOTHING below loads,
 * and the edge sets no cl_vid/cl_sid (functions/_lib/signals.mayMeasure), until
 * the visitor picks "Allow measurement". Elsewhere it starts unless the visitor
 * declined, or is a US visitor sending Global Privacy Control.
 * Token defaults to the shared Factors project; override with FACTORS_TOKEN at build.
 */
const FACTORS_TOKEN = process.env.FACTORS_TOKEN || 'gsvbg9jxleama3xv2kewqbvjkeqfchqx';
const AW_ID = 'AW-16567715897';
function factorsPlugin() {
  return {
    name: 'factors-ai',
    injectHtmlTags() {
      return {
        // Google Ads via Consent Mode v2. Everything defaults to DENIED and gtag.js
        // itself is fetched only after a grant (loadGtag below), so a visitor who
        // never chooses sends Google nothing. send_page_view:false: page_views are
        // sent from route() so SPA navigations count once each.
        headTags: [
          {
            tagName: 'script',
            innerHTML: `
window.dataLayer = window.dataLayer || [];
function gtag(){dataLayer.push(arguments);}
gtag('consent', 'default', {
  ad_storage: 'denied', ad_user_data: 'denied', ad_personalization: 'denied',
  analytics_storage: 'denied', functionality_storage: 'denied',
  personalization_storage: 'denied', security_storage: 'granted'
});
gtag('set', 'ads_data_redaction', true);
gtag('set', 'url_passthrough', true);
gtag('js', new Date());
gtag('config', '${AW_ID}', { send_page_view: false });`,
          },
          {
            tagName: 'script',
            attributes: {type: 'module', src: '/marketing/runtime.mjs'},
          },
        ],
        postBodyTags: [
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
  function getCookie(n) { var p = ('; ' + document.cookie).split('; ' + n + '='); return p.length === 2 ? p.pop().split(';')[0] : ''; }
  // Consent Mode v2: promote ad/analytics signals to granted, on the granted path only.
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
        // runs server-side and reaches salespot through the SALESPOT service binding. If
        // cross-property page views are wanted here, they need the same shape: a same-origin
        // Pages Function that calls the binding, like testifysec.com's /api/beacon.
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
  function loadGtag() {
    var s = document.createElement('script'); s.async = true; s.src = 'https://www.googletagmanager.com/gtag/js?id=${AW_ID}'; document.head.appendChild(s);
  }
  // The shared dataLayer event taxonomy (static/js/measurement-events.js).
  function loadEvents() {
    var s = document.createElement('script'); s.async = true; s.src = '/js/measurement-events.js'; document.head.appendChild(s);
  }
  var started = false;
  function enable() {
    if (started) return;
    started = true;
    gtagUpdateGranted(); loadGtag(); loadEvents(); loadFactors(); startBeacon(); gtagPageView();
  }
  // This script decides nothing itself. runtime.mjs applies the shared consent
  // rule (static/marketing/consent.mjs: region, stored choice, GPC) and fires
  // testify:measurement-choice once when it boots and again when the visitor
  // picks. Without the runtime nothing here starts.
  function forget() { document.cookie = 'cl_camp=; Path=/; Max-Age=0; SameSite=Lax'; }
  // A withdrawal after measurement started: tell Google at once. runtime.mjs
  // then replaces the page, so Factors and the beacon stop with it and the edge
  // expires cl_vid and cl_sid on the fresh load (they are HttpOnly; this script
  // cannot). It owns that navigation: a reload here would race it and, with
  // the decline cookie refused, load the page measured again.
  function withdraw() {
    forget();
    if (!started) return;
    if (typeof gtag === 'function') gtag('consent', 'update', { ad_storage: 'denied', ad_user_data: 'denied', ad_personalization: 'denied', analytics_storage: 'denied', functionality_storage: 'denied', personalization_storage: 'denied' });
  }
  window.addEventListener('testify:measurement-choice', function (ev) { if (ev.detail && ev.detail.granted) enable(); else withdraw(); });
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
          "CI/lock is an evidence collector for the software development lifecycle. SLSA-aligned in-toto attestations across CI, pre-production scans, and continuous compliance. Witness-compatible, built on the rookery attestor factory.",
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
      // Dark for a first visit whatever the OS prefers; the navbar toggle's
      // stored choice still wins. Held by scripts/color-mode.test.mjs.
      colorMode: {
        defaultMode: 'dark',
        respectPrefersColorScheme: false,
      },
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
              {label: 'Pushgate', href: pushgateHref('/', 'footer')},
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
