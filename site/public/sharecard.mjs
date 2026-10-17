// The share card for an in-browser lockfile check: drawn on a canvas in the browser, never uploaded. Kept apart from
// the DOM so the rules can be tested. Rule: a card exists only for a complete check, so an incomplete one can never
// be shared as clean. No package names are on the card unless the person ticks the box.
export const CARD_W = 1200, CARD_H = 630;
export const MAX_AGE_DAYS = 14; // a KEV catalog copy older than this is not current enough to vouch for "0"
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const SITE = 'craclock.gautamkhosla.com';

/** "12 Oct 2026", in the viewer's own calendar day */
export function dayOf(now = new Date()) {
  const d = new Date(now);
  return `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
}

/**
 * the CISA catalog version as a date (it reads like 2026.10.09), or null when it is not a real calendar day (2026.13.45
 * would roll over into 2027) or a day that has not happened yet: such a catalog is not current
 */
export function catalogDate(v, now = Date.now()) {
  const m = /^(\d{4})\.(\d{2})\.(\d{2})$/.exec(String(v || ''));
  if (!m) return null;
  const t = Date.UTC(+m[1], +m[2] - 1, +m[3]), back = new Date(t);
  if (!Number.isFinite(t) || back.getUTCFullYear() !== +m[1] || back.getUTCMonth() !== +m[2] - 1 || back.getUTCDate() !== +m[3] || t > now + 86400000) return null;
  return t;
}

/**
 * Whether this result may become a card. Only a complete check qualifies: the KEV catalog was read, is current and
 * was not a stale fallback copy, every component and advisory was looked up, and none needs manual review.
 */
export function cardVerdict({ kevKnown, kevStale, catalogVersion, truncated, review, exploitedComponents, now = Date.now() }) {
  if (!kevKnown) return { ok: false, reason: 'the KEV catalog could not be read, so exploitation status is not confirmed' };
  const t = catalogDate(catalogVersion, now);
  if (kevStale || t === null || now - t > MAX_AGE_DAYS * 86400000) return { ok: false, reason: 'the copy of the KEV catalog here is not current' };
  if (truncated) return { ok: false, reason: 'not every component or advisory was checked in the browser' };
  if (review) return { ok: false, reason: `${review} ${review === 1 ? 'advisory' : 'advisories'} could not be fully checked` };
  return { ok: true, kind: exploitedComponents ? 'exploited' : 'clear' };
}

/**
 * The OSV querybatch answer for `count` components: one result per component, or it throws (a missing result is a
 * failed lookup, never "no advisories"). paged: some result says there are more advisories than this answer holds.
 */
export function osvAnswer(res, count) {
  if (!res || !Array.isArray(res.results) || res.results.length !== count || res.results.some((r) => !r || typeof r !== 'object')) {
    throw new Error('OSV.dev did not answer for every component');
  }
  return { results: res.results, paged: res.results.some((r) => !!r.next_page_token) };
}

export const OSV_MAX_PAGES = 50;
/**
 * Every advisory id for each purl, following OSV's next_page_token to the end. post(queries) sends one querybatch and
 * returns its JSON (the page passes a fetch; this module makes no request itself). A failed page throws, and so does a
 * server that never stops paging: the result is a failed check, never a clean one.
 */
export async function osvAll(post, purls, maxPages = OSV_MAX_PAGES) {
  const ids = purls.map(() => []);
  let pending = purls.map((purl, i) => ({ i, purl, token: null }));
  for (let page = 0; pending.length; page++) {
    if (page >= maxPages) throw new Error('OSV.dev kept paging');
    const { results } = osvAnswer(await post(pending.map((p) => ({ package: { purl: p.purl }, ...(p.token ? { page_token: p.token } : {}) }))), pending.length);
    const next = [];
    results.forEach((r, k) => {
      for (const v of Array.isArray(r.vulns) ? r.vulns : []) {
        if (!v || typeof v.id !== 'string' || !v.id) throw new Error('OSV.dev listed an advisory without an id');
        if (!ids[pending[k].i].includes(v.id)) ids[pending[k].i].push(v.id);
      }
      if (r.next_page_token !== undefined && r.next_page_token !== null && r.next_page_token !== '') {
        if (typeof r.next_page_token !== 'string' || r.next_page_token.length > 4096) throw new Error('OSV.dev sent a malformed page token');
        next.push({ ...pending[k], token: r.next_page_token });
      }
    });
    pending = next;
  }
  return ids;
}

const clip = (s, n) => { const a = Array.from(String(s)); return a.length <= n ? a.join('') : a.slice(0, n - 1).join('') + '\u2026'; };
// Text from a lockfile or an advisory: no control, bidi or invisible characters on the card.
const clean = (s, n) => clip(String(s ?? '').replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2028\u2029\u2060-\u2069\ufeff]/g, ' ').trim(), n);

/**
 * What the card says. `names` (component name, version and CVE of what is exploited) is filled only when
 * includeNames is true; otherwise the card has counts, dates and the catalog version, nothing from the lockfile.
 */
export function cardModel({ kind, components, advisories, likely, exploited = [], catalogVersion, demo }, { includeNames = false, now = new Date() } = {}) {
  const where = demo ? 'the demo lockfile' : 'my lockfile';
  const n = new Set(exploited.map((x) => `${x.name}@${x.version}`)).size;
  const comp = (k) => `${k} actively exploited component${k === 1 ? '' : 's'}`;
  return {
    kind,
    number: kind === 'exploited' ? String(n) : '0',
    headline: kind === 'exploited' ? `${comp(n)} in ${where}.` : `${comp(0)} in ${where}.`,
    checked: `Checked ${dayOf(now)} against the CISA KEV catalog ${clean(catalogVersion, 12)}, with OSV and FIRST EPSS.`,
    stats: (kind === 'exploited' ? `${new Set(exploited.map((x) => x.cve)).size} vulnerabilit${new Set(exploited.map((x) => x.cve)).size === 1 ? 'y' : 'ies'} in CISA KEV \u00b7 ` : '') +
      `${components} component${components === 1 ? '' : 's'} \u00b7 ${advisories} known advisor${advisories === 1 ? 'y' : 'ies'}` +
      (kind === 'exploited' ? '' : ` \u00b7 ${likely} likely to be exploited soon`),
    warning: kind === 'exploited' ? 'If this ships in a product on the EU market, the CRA 24 hour clock would be running.' : '',
    // every distinct exploited (component, CVE), up to 10; the card draws as many as fit and counts the rest
    names: includeNames && kind === 'exploited'
      ? [...new Map(exploited.map((x) => [`${x.name}@${x.version}|${x.cve}`, `${clean(x.name, 60)} ${clean(x.version, 24)} \u00b7 ${clean(x.cve, 24)}`])).values()]
      : [],
    demo: !!demo,
  };
}

/** the text to paste next to the card */
export function cardText(m) {
  const lines = [`${m.headline.replace(/\.$/, '')}, ${m.checked.charAt(0).toLowerCase()}${m.checked.slice(1)}`];
  if (m.warning) lines.push(m.warning);
  for (const x of m.names.slice(0, 10)) lines.push(x);
  if (m.names.length > 10) lines.push(`and ${m.names.length - 10} more`);
  lines.push(m.demo ? `This is CRA Clock's built-in demo project. Try it on your own lockfile, in your browser: https://${SITE}` : `Checked in the browser with CRA Clock. The lockfile was not uploaded to CRA Clock; package names and versions went to OSV.dev and CVE ids to FIRST for the lookup. https://${SITE}`);
  return lines.join('\n');
}

const FONT = 'Inter, "Segoe UI", system-ui, sans-serif';

function wrapText(ctx, text, maxW) {
  const words = text.split(' '), out = [];
  let cur = '';
  for (const w of words) {
    const next = cur ? cur + ' ' + w : w;
    if (ctx.measureText(next).width <= maxW || !cur) cur = next; else { out.push(cur); cur = w; }
  }
  if (cur) out.push(cur);
  return out;
}

/** a rounded rectangle path; ctx.roundRect is missing from older browsers (before Safari 16 and Chrome 99) */
function rrect(ctx, x, y, w, h, r) {
  if (typeof ctx.roundRect === 'function') return ctx.roundRect(x, y, w, h, r);
  const k = Math.min(r, w / 2, h / 2);
  ctx.moveTo(x + k, y);
  ctx.arcTo(x + w, y, x + w, y + h, k); ctx.arcTo(x + w, y + h, x, y + h, k); ctx.arcTo(x, y + h, x, y, k); ctx.arcTo(x, y, x + w, y, k);
  ctx.closePath();
}

/** the Swiss station clock face, hands at ten past ten */
function clockFace(ctx, cx, cy, r, red) {
  ctx.fillStyle = '#ffffff'; ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.fill();
  ctx.lineWidth = r * 0.05; ctx.strokeStyle = '#0e0f10'; ctx.stroke();
  for (let i = 0; i < 60; i++) {
    const a = (i / 60) * Math.PI * 2, big = i % 5 === 0;
    const r1 = r * (big ? 0.72 : 0.86), r2 = r * 0.93;
    ctx.lineWidth = r * (big ? 0.06 : 0.022); ctx.strokeStyle = '#0e0f10';
    ctx.beginPath(); ctx.moveTo(cx + Math.sin(a) * r1, cy - Math.cos(a) * r1); ctx.lineTo(cx + Math.sin(a) * r2, cy - Math.cos(a) * r2); ctx.stroke();
  }
  const hand = (turn, len, w, colour) => {
    const a = turn * Math.PI * 2;
    ctx.lineWidth = w; ctx.strokeStyle = colour; ctx.lineCap = 'butt';
    ctx.beginPath(); ctx.moveTo(cx - Math.sin(a) * r * 0.18, cy + Math.cos(a) * r * 0.18); ctx.lineTo(cx + Math.sin(a) * len, cy - Math.cos(a) * len); ctx.stroke();
  };
  hand((10 + 10 / 60) / 12, r * 0.55, r * 0.09, '#0e0f10');
  hand(10 / 60, r * 0.82, r * 0.07, '#0e0f10');
  hand(0, r * 0.6, r * 0.022, red);
  ctx.fillStyle = red; ctx.beginPath(); ctx.arc(cx, cy - r * 0.6, r * 0.085, 0, Math.PI * 2); ctx.fill();
  ctx.beginPath(); ctx.arc(cx, cy, r * 0.035, 0, Math.PI * 2); ctx.fill();
}

/** draw the card on a 2D context of CARD_W x CARD_H */
export function drawCard(ctx, m) {
  const red = '#e2231a', ink = '#0e0f10', ink2 = '#36383b', dim = '#6b6d72';
  ctx.fillStyle = '#f3f3f1'; ctx.fillRect(0, 0, CARD_W, CARD_H);
  ctx.fillStyle = '#ffffff';
  ctx.beginPath(); rrect(ctx, 28, 28, CARD_W - 56, CARD_H - 56, 28); ctx.fill();
  ctx.lineWidth = 2; ctx.strokeStyle = 'rgba(14,15,16,.1)'; ctx.stroke();
  clockFace(ctx, 196, 300, 128, red);
  ctx.textBaseline = 'alphabetic'; ctx.textAlign = 'left';
  const x = 380, w = CARD_W - x - 72;
  ctx.fillStyle = red; ctx.beginPath(); ctx.arc(x + 5, 92, 5, 0, Math.PI * 2); ctx.fill();
  ctx.fillStyle = ink2; ctx.font = `600 19px ${FONT}`;
  ctx.fillText(m.demo ? 'CRA CLOCK \u00b7 LOCKFILE CHECK \u00b7 DEMO PROJECT' : 'CRA CLOCK \u00b7 LOCKFILE CHECK', x + 20, 99);
  // a long headline steps down a size so everything below it still fits above the footer
  let size = 54;
  ctx.font = `700 ${size}px ${FONT}`;
  let lines = wrapText(ctx, m.headline, w);
  if (lines.length > 2) { size = 44; ctx.font = `700 ${size}px ${FONT}`; lines = wrapText(ctx, m.headline, w); }
  let y = 112 + size;
  for (const line of lines.slice(0, 3)) {
    ctx.fillStyle = ink;
    if (m.kind === 'exploited' && line.startsWith(m.number + ' ')) {
      ctx.fillStyle = red; ctx.fillText(m.number, x, y);
      const nw = ctx.measureText(m.number + ' ').width;
      ctx.fillStyle = ink; ctx.fillText(line.slice(m.number.length + 1), x + nw, y);
    } else ctx.fillText(line, x, y);
    y += Math.round(size * 1.1);
  }
  ctx.font = `400 21px ${FONT}`; ctx.fillStyle = ink2;
  for (const line of wrapText(ctx, m.checked, w).slice(0, 2)) { ctx.fillText(line, x, y + 4); y += 30; }
  ctx.fillStyle = dim; ctx.font = `500 19px ${FONT}`;
  ctx.fillText(m.stats, x, y + 18, w); y += 50;
  if (m.warning) {
    ctx.fillStyle = red; ctx.font = `600 20px ${FONT}`;
    for (const line of wrapText(ctx, m.warning, w).slice(0, 2)) { ctx.fillText(line, x, y + 10); y += 28; }
    y += 8;
  }
  // names only down to the footer: what does not fit is counted, never drawn over it
  const bottom = CARD_H - 104, step = 27;
  ctx.font = `500 18px ${FONT}`;
  let shown = 0;
  for (const n of m.names) {
    const after = m.names.length - shown - 1; // if any stay undrawn, keep a line for "and N more"
    if (y + 14 + (after ? step : 0) > bottom) break;
    ctx.fillStyle = ink; ctx.fillText(n, x, y + 14, w); y += step; shown++;
  }
  if (shown < m.names.length) { ctx.fillStyle = dim; ctx.fillText(`and ${m.names.length - shown} more`, x, y + 14, w); }
  ctx.fillStyle = dim; ctx.font = `500 17px ${FONT}`;
  ctx.fillText(m.demo ? "CRA Clock's built-in demo project. Not legal advice." : 'Not uploaded to CRA Clock; looked up at OSV.dev and FIRST. Not legal advice.', 72, CARD_H - 62);
  ctx.textAlign = 'right'; ctx.fillStyle = ink; ctx.font = `700 18px ${FONT}`;
  ctx.fillText(SITE, CARD_W - 72, CARD_H - 62);
  ctx.textAlign = 'left';
}
