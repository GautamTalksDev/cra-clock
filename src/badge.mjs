// The opt-in README badge: a small SVG and a shields.io endpoint JSON, built from counts and a date only (never a
// component, product or advisory name). The rule the rest of CRA Clock follows holds here: a failed or incomplete check
// never reads as clean, and no badge says "safe".
import { httpsUrl, str } from './safe.mjs';

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
export const LABEL = 'CRA Clock';
/**
 * badge-branch must look like this: it starts with cra-clock, is a valid git branch name, and (checked again when
 * publishing) the branch may hold nothing but badge.svg and badge.json, so it can never be main or a branch with code.
 */
export const BADGE_BRANCH = /^cra-clock(?!.*\.\.)(?!.*\.lock$)(?!.*\.$)[A-Za-z0-9._-]{0,60}$/;
/** owner/name of a repository: owners may contain an underscore (Enterprise Managed Users) */
export const REPO = /^[A-Za-z0-9_-]{1,39}\/[A-Za-z0-9._-]{1,100}$/;

/** "12 Oct 2026", in UTC */
export function day(now = Date.now()) {
  const d = new Date(now);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
const count = (n) => (Number.isInteger(n) && n >= 0 ? n : null);

export const KEV_MAX_AGE_DAYS = 14;
/**
 * The CISA KEV catalog cannot vouch for a result: its version (it reads like 2026.10.09) is more than 14 days old, or
 * is not a date at all. The page's share card uses the same rule (site/public/sharecard.mjs cardVerdict).
 */
export function kevStale(catalogVersion, now = Date.now()) {
  const m = /^(\d{4})\.(\d{2})\.(\d{2})$/.exec(String(catalogVersion || ''));
  if (!m) return true;
  const t = Date.UTC(+m[1], +m[2] - 1, +m[3]), back = new Date(t);
  // not a real calendar day (2026.13.45 would roll over), or a day that has not happened yet: not a current catalog
  if (!Number.isFinite(t) || back.getUTCFullYear() !== +m[1] || back.getUTCMonth() !== +m[2] - 1 || back.getUTCDate() !== +m[3]) return true;
  return t > now + 86400000 || now - t > KEV_MAX_AGE_DAYS * 86400000;
}

/**
 * What the badge says. Anything that is not a complete, successful check on current data is grey or amber and says
 * what happened: a failed run, an unreadable or stale KEV catalog, lockfiles that could not be read (partial), no
 * lockfiles or components, or advisories that need manual review. A found exploited vulnerability is red whatever else
 * is true: a stale catalog or a partial read cannot prove absence, but a hit is a hit. `exploited` counts distinct
 * vulnerabilities, not (component, vulnerability) pairs.
 */
export function badgeState({ failed = false, kevUnknown = false, kevStale: stale = false, partial = 0, lockfiles, components, exploited, incomplete, now = Date.now() } = {}) {
  const d = day(now);
  const grey = (state, message) => ({ state, message, color: 'lightgrey', hex: '#6e7681' });
  if (failed) return grey('failed', `check failed, ${d}`);
  if (kevUnknown) return grey('unknown', `exploitation status unknown, ${d}`);
  const files = count(lockfiles), comps = count(components), ex = count(exploited), inc = count(incomplete), part = count(partial);
  if (files === null || comps === null || ex === null || inc === null || part === null) return grey('failed', `check failed, ${d}`);
  if (ex) return { state: 'exploited', message: `${plural(ex, 'actively exploited vulnerability', 'actively exploited vulnerabilities')}, checked ${d}`, color: 'red', hex: '#cf222e' };
  if (stale) return grey('stale', `check stale, ${d}`);
  if (part) return grey('partial', `check incomplete, ${d}`);
  if (!files) return grey('no-lockfiles', `no lockfiles found, ${d}`);
  if (!comps) return grey('no-components', `no components found, ${d}`);
  if (inc) return { state: 'review', message: `${plural(inc, 'advisory needs', 'advisories need')} manual review, checked ${d}`, color: 'orange', hex: '#9a6700' };
  return { state: 'clear', message: `no actively exploited components, checked ${d}`, color: 'brightgreen', hex: '#1a7f37' };
}

const esc = (s) => String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffe\uffff]/g, '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const width = (text) => Math.ceil(text.length * 6.2) + 12; // Verdana 11px average advance, as shields-style badges use

/**
 * A flat badge. The <desc> can carry provenance (the KEV catalog version is the only piece the Action passes; when,
 * which commit and which run are in the commit message of the badge branch), from validated values only.
 */
export function badgeSvg(s, { checkedAt, sha, runUrl, catalogVersion } = {}) {
  const lw = width(LABEL), mw = width(s.message), w = lw + mw;
  const prov = [
    checkedAt && /^\d{4}-\d{2}-\d{2}T[\d:.]+Z$/.test(checkedAt) ? `Checked ${checkedAt}` : '',
    sha && /^[0-9a-f]{40}$/.test(sha) ? `commit ${sha}` : '',
    runUrl && httpsUrl(runUrl) ? `run ${runUrl}` : '',
    catalogVersion ? `CISA KEV catalog ${str(catalogVersion, 32)}` : '',
  ].filter(Boolean).join('; ');
  const label = esc(`${LABEL}: ${s.message}`);
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="20" role="img" aria-label="${label}">
<title>${label}</title>${prov ? `\n<desc>${esc(prov)}</desc>` : ''}
<clipPath id="r"><rect width="${w}" height="20" rx="3" fill="#fff"/></clipPath>
<g clip-path="url(#r)"><rect width="${lw}" height="20" fill="#24292f"/><rect x="${lw}" width="${mw}" height="20" fill="${s.hex}"/></g>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
<text x="${lw / 2}" y="14">${esc(LABEL)}</text><text x="${lw + mw / 2}" y="14">${esc(s.message)}</text>
</g></svg>
`;
}

/** shields.io's endpoint format, and nothing else in it (shields rejects unknown keys) */
export function badgeJson(s) {
  return JSON.stringify({ schemaVersion: 1, label: LABEL, message: s.message, color: s.color, cacheSeconds: 3600 }, null, 2) + '\n';
}

/** the README Markdown for a badge on that branch of that (public) repository; it links to the branch's commits, each made by a run */
export function readmeSnippet(repo, branch) {
  if (!REPO.test(String(repo)) || !BADGE_BRANCH.test(String(branch))) return null;
  return `[![CRA Clock](https://raw.githubusercontent.com/${repo}/${branch}/badge.svg)](https://github.com/${repo}/commits/${branch})`;
}
