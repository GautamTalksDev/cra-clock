// Vulnerability intelligence: OSV.dev (which versions are affected), CISA KEV (which CVEs are exploited in the wild),
// FIRST EPSS (how likely exploitation is in the next 30 days). All free, no keys.
// Everything that comes back is untrusted: fields that are printed later are validated here (severity, versions, dates,
// links) and the output layer escapes them again.
import { str, severity, isoDate, version, httpsUrl } from './safe.mjs';

const OSV = 'https://api.osv.dev/v1';
const KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS = 'https://api.first.org/data/v1/epss';
const CVE = /^CVE-\d{4}-\d{4,}$/;

/** The KEV catalog has about 1,400 entries and only grows. A response with fewer than this is an outage, not a clean bill of health. */
export const KEV_MIN_ENTRIES = 1000;

/**
 * GET or POST for JSON with bounded retries: at most `tries` attempts, and it always ends by returning or throwing.
 * 5xx, 429, network errors, unparsable bodies and bodies that fail `validate` are retried; other 4xx are final.
 */
const MAX_BODY = 32 * 1024 * 1024;
async function getJson(fetcher, url, init, { tries = 3, delayMs = 2000, validate } = {}) {
  let last;
  for (let i = 0; i < tries; i++) {
    let final = false;
    try {
      const r = await fetcher(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(60_000) });
      if (r.ok) {
        const len = Number(r.headers?.get?.('content-length') || 0);
        if (len > MAX_BODY) { last = new Error(`${url} -> body too large`); final = true; break; }
        const text = await r.text();
        if (text.length > MAX_BODY) { last = new Error(`${url} -> body too large`); final = true; break; }
        const j = JSON.parse(text);
        if (validate) validate(j); // a 200 that is not the expected document counts as a failure and is retried
        return j;
      }
      last = new Error(`${url} -> HTTP ${r.status}`);
      final = r.status < 500 && r.status !== 429;
    } catch (e) {
      last = e;
    }
    if (final) break;
    if (i < tries - 1 && delayMs) await new Promise((res) => setTimeout(res, delayMs * (i + 1)));
  }
  throw last;
}

export const OSV_MAX_PAGES = 100;
/**
 * OSV querybatch (1000 per call) -> Map(purl -> [vuln ids]). A result that carries next_page_token has more
 * advisories than that answer held: those components are asked again with the token until no token is left. Any page
 * that fails, or an answer without one result per component, throws: the check fails, it is never read as clean.
 */
export async function osvBatch(components, fetcher = fetch) {
  const out = new Map();
  for (let i = 0; i < components.length; i += 1000) {
    let pending = components.slice(i, i + 1000).map((c) => ({ c, token: null }));
    for (let page = 0; pending.length; page++) {
      if (page >= OSV_MAX_PAGES) throw new Error(`OSV.dev was still paging after ${OSV_MAX_PAGES} pages, so the check is incomplete`);
      const queries = pending.map(({ c, token }) => ({ package: { purl: c.purl }, ...(token ? { page_token: token } : {}) }));
      const j = await getJson(fetcher, OSV + '/querybatch', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries }) });
      // an answer without one result per component is a failed lookup, never "no advisories" for the ones it left out
      if (!j || !Array.isArray(j.results) || j.results.length !== pending.length || j.results.some((r) => !r || typeof r !== 'object')) {
        throw new Error('OSV.dev did not answer for every component, so the check is incomplete');
      }
      const next = [];
      j.results.forEach((r, k) => {
        const { c } = pending[k];
        if (Array.isArray(r.vulns) && r.vulns.length) {
          // an advisory without an id cannot be looked up: that is an incomplete answer, never "nothing"
          if (r.vulns.some((v) => !v || typeof v.id !== 'string' || !v.id)) throw new Error('OSV.dev listed an advisory without an id, so the check is incomplete');
          out.set(c.purl, [...new Set([...(out.get(c.purl) || []), ...r.vulns.map((v) => v.id)])]);
        }
        if (r.next_page_token !== undefined && r.next_page_token !== null && r.next_page_token !== '') {
          if (typeof r.next_page_token !== 'string' || r.next_page_token.length > 4096) throw new Error('OSV.dev answered with a page token it should not have, so the check is incomplete');
          next.push({ c, token: r.next_page_token });
        }
      });
      pending = next;
    }
  }
  return out;
}

const list = (x) => (Array.isArray(x) ? x : []);

/** OSV details for ids -> Map(id -> {id, summary, aliases, cves, severity, fixed, published, modified, refs}) */
export async function osvDetails(ids, fetcher = fetch, concurrency = 8) {
  const out = new Map();
  const queue = [...new Set(ids)];
  await Promise.all(Array.from({ length: Math.min(concurrency, queue.length) }, async () => {
    while (queue.length) {
      const id = queue.shift();
      try {
        const v = await getJson(fetcher, `${OSV}/vulns/${encodeURIComponent(id)}`);
        // an answer that is not that advisory (empty, another id, no id) is a failed lookup: it must never read as "known"
        if (!v || typeof v !== 'object' || typeof v.id !== 'string' || !v.id || (v.id !== id && !list(v.aliases).includes(id))) throw new Error('OSV.dev did not return advisory ' + String(id).slice(0, 60));
        // every alias is searched for CVEs (KEV may list the 55th); only what is shown is capped
        const allAliases = list(v.aliases).filter((x) => typeof x === 'string');
        const aliases = allAliases.slice(0, 50);
        const cves = [v.id, ...allAliases].filter((x) => CVE.test(x)).slice(0, 200);
        const fixed = [];
        for (const a of list(v.affected)) for (const r of list(a && a.ranges)) for (const e of list(r && r.events)) { const x = version(e && e.fixed); if (x) fixed.push(x); }
        out.set(id, {
          id, summary: str(v.summary, 300) || str(v.details, 300), aliases: aliases.map((x) => str(x, 60)), cves: [...new Set(cves)],
          severity: severity(v.database_specific && v.database_specific.severity), fixed: [...new Set(fixed)].slice(0, 5),
          published: str(v.published, 40) || null, refs: list(v.references).map((r) => httpsUrl(r && r.url)).filter(Boolean).slice(0, 5),
        });
      } catch {
        // never treat a failed lookup as "nothing to see": assess() marks it intel-incomplete
        out.set(id, { id, summary: '', aliases: [], cves: CVE.test(id) ? [id] : [], severity: null, fixed: [], published: null, refs: [], incomplete: true });
      }
    }
  }));
  return out;
}

/** Throws unless j looks like the real KEV catalog. An empty object, an empty list or a maintenance page is not "nothing is exploited". */
function checkKev(j) {
  const n = j && Array.isArray(j.vulnerabilities) ? j.vulnerabilities.filter((v) => v && CVE.test(v.cveID)).length : 0;
  if (!j || typeof j.catalogVersion !== 'string' || !j.catalogVersion.trim()) throw new Error('the CISA KEV response has no catalogVersion');
  if (n <= KEV_MIN_ENTRIES) throw new Error(`the CISA KEV response lists only ${n} vulnerabilities (the catalog has over ${KEV_MIN_ENTRIES})`);
}

/**
 * CISA KEV -> Map(CVE -> {dateAdded, dueDate, ransomware, vendor, product, name, action}).
 * Throws when the catalog cannot be fetched or is empty: callers must treat that as "exploitation status unknown".
 */
export async function kev(fetcher = fetch, { delayMs } = {}) {
  const j = await getJson(fetcher, KEV, { headers: { accept: 'application/json' } }, { delayMs, validate: checkKev });
  const m = new Map();
  for (const v of j.vulnerabilities) {
    if (!v || !CVE.test(v.cveID)) continue;
    m.set(v.cveID, {
      dateAdded: isoDate(v.dateAdded), dueDate: isoDate(v.dueDate), ransomware: v.knownRansomwareCampaignUse === 'Known',
      vendor: str(v.vendorProject, 100), product: str(v.product, 100), name: str(v.vulnerabilityName, 200), action: str(v.requiredAction, 300),
    });
  }
  return { catalogVersion: str(j.catalogVersion, 32), released: str(j.dateReleased, 40), map: m };
}

/** EPSS for CVEs -> Map(CVE -> {epss, percentile}); m.failed is the Set of CVEs whose EPSS lookup failed */
export async function epss(cves, fetcher = fetch) {
  const m = new Map();
  m.failed = new Set();
  m.unscored = new Set();
  const ids = [...new Set(cves)];
  for (let i = 0; i < ids.length; i += 100) {
    const chunk = ids.slice(i, i + 100);
    try {
      const j = await getJson(fetcher, `${EPSS}?cve=${chunk.join(',')}&limit=${chunk.length}`);
      if (!j || !Array.isArray(j.data)) throw new Error('EPSS answer without a data list');
      // An answer that looks cut short is a failed lookup, never "unscored": empty, fewer rows than its own total, or
      // missing more than half of what was asked.
      const asked = new Set(chunk);
      const present = j.data.filter((d) => d && asked.has(d.cve)).length;
      if (!j.data.length || (Number.isFinite(Number(j.total)) && Number(j.total) > j.data.length) || present * 2 < chunk.length) throw new Error('EPSS answer looks incomplete');
      for (const d of j.data) {
        const raw = d && d.epss;
        const e = (typeof raw === 'number' || (typeof raw === 'string' && raw.trim() !== '')) ? Number(raw) : NaN;
        const p = Number(d && d.percentile);
        // a malformed score is a failed lookup, never a low one
        if (d && /^CVE-\d{4}-\d{4,}$/.test(d.cve) && Number.isFinite(e) && e >= 0 && e <= 1) m.set(d.cve, { epss: e, percentile: Number.isFinite(p) ? p : null });
        else if (d && typeof d.cve === 'string' && chunk.includes(d.cve)) m.failed.add(d.cve);
      }
      // A CVE missing from a complete answer has no EPSS score published yet (new or rejected CVEs): that is not a failed
      // lookup, re-running would not change it, and CISA KEV still decides "exploited" on its own.
      for (const c of chunk) if (!m.has(c) && !m.failed.has(c)) m.unscored.add(c);
    } catch {
      for (const c of chunk) m.failed.add(c); // assess() marks these intel-incomplete instead of "known"
    }
  }
  return m;
}
