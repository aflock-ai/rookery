// Every cilock.dev link to pushgate.dev carries the same campaign tags, so
// pushgate.dev's campaign counter (jade/factory/edge/git/campaign.js:
// campaign_visits, and campaign_signins when the visit signs in) can tell the
// cilock.dev handoff apart from everything else. `medium` names the place on
// cilock.dev the link sits: download, home, free, footer, from-witness.
// scripts/pushgate-links.test.mjs refuses an untagged pushgate.dev link.
export function pushgateHref(path, medium) {
  const url = new URL(path, 'https://pushgate.dev');
  url.searchParams.set('utm_source', 'cilock');
  url.searchParams.set('utm_medium', medium);
  url.searchParams.set('utm_campaign', 'handoff');
  return url.toString();
}
