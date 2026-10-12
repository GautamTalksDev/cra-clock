// CRA Clock GitHub Action entry point. Zero dependencies (Node 24 runtime).
import { readFileSync, writeFileSync, appendFileSync, readdirSync, lstatSync, mkdirSync } from 'node:fs';
import { join, relative, basename } from 'node:path';
import { isLockfileName, parseFile, dedupe } from './lockfiles.mjs';
import { osvBatch, osvDetails, kev, epss } from './intel.mjs';
import { assess, validAware, vulnKey } from './assess.mjs';
import { sbom, vex, issueBody, readState, summary, plain } from './outputs.mjs';
import { badgeState, badgeSvg, badgeJson, readmeSnippet, BADGE_BRANCH, kevStale, KEV_MAX_AGE_DAYS } from './badge.mjs';
import { createHash } from 'node:crypto';
import { fenced, httpsUrl } from './safe.mjs';

export const VERSION = '1.0.0';
const SKIP = new Set(['node_modules', '.git', 'vendor', 'dist', 'build', 'target', '.venv', 'venv', '__pycache__', '.next', '.terraform']);
export const FAIL_ON = ['exploited', 'likely', 'never'];

/** walk the repo for lockfiles. lstat, not stat: symlinked files and directories are skipped, never followed */
export function findLockfiles(root, max = 400) {
  const out = [];
  const walk = (dir, depth) => {
    if (depth > 8 || out.length >= max) return;
    let names; try { names = readdirSync(dir); } catch { return; }
    for (const n of names) {
      if (SKIP.has(n)) continue;
      const p = join(dir, n);
      let st; try { st = lstatSync(p); } catch { continue; }
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) walk(p, depth + 1);
      else if (st.isFile() && isLockfileName(n) && st.size < 50 * 1024 * 1024) out.push(p);
    }
  };
  walk(root, 0);
  return out;
}

const input = (name, def = '') => (process.env['INPUT_' + name.toUpperCase().replace(/ /g, '_')] || def).trim();
function setOutput(k, v) { if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `${k}=${String(v).replace(/[\r\n]/g, ' ')}\n`); }

/**
 * One workflow-command line. Upstream text (a V8 JSON error quotes the response body, newlines included) must never be
 * able to start a second command such as ::add-mask:: or ::warning::, so line breaks, control characters and "::" go.
 */
export function annotation(level, message, max = 300) {
  const text = String(message ?? '').slice(0, max).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').replace(/:{2,}/g, (m) => m.split('').join(' '));
  return `::${level}::${text}`;
}

/** validated inputs; throws with a clear message on anything invalid */
export function readInputs() {
  const rawT = input('epss-threshold', '0.1');
  const t = Number(rawT);
  if (rawT === '' || !Number.isFinite(t) || t < 0 || t > 1) throw new Error(`epss-threshold must be a number from 0 to 1 (got "${rawT.slice(0, 40)}")`);
  const failOn = input('fail-on', 'exploited').toLowerCase();
  if (!FAIL_ON.includes(failOn)) throw new Error(`fail-on must be one of ${FAIL_ON.join(', ')} (got "${failOn.slice(0, 40)}")`);
  const bool = (name, def) => {
    const v = input(name, def).toLowerCase();
    if (v !== 'true' && v !== 'false') throw new Error(`${name} must be true or false (got "${v.slice(0, 40)}")`);
    return v === 'true';
  };
  const badgeBranch = input('badge-branch', '');
  if (badgeBranch && !BADGE_BRANCH.test(badgeBranch)) throw new Error(`badge-branch must start with cra-clock and use only letters, digits, . _ - (got "${badgeBranch.slice(0, 40)}")`);
  return {
    epssThreshold: t, failOn, openIssues: bool('open-issues', 'true'), allowIncompleteIntel: bool('allow-incomplete-intel', 'false'),
    badge: bool('badge', 'false') || !!badgeBranch, badgeBranch,
  };
}

async function gh(fetcher, token, method, path, body) {
  const r = await fetcher('https://api.github.com' + path, { method, redirect: 'error', headers: { authorization: 'Bearer ' + token, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'user-agent': 'cra-clock', ...(body ? { 'content-type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
  if (!r.ok) { const e = new Error(`GitHub ${method} ${path.split('?')[0]} -> ${r.status}`); e.status = r.status; throw e; }
  return r.status === 204 ? null : r.json();
}

export const issueTitle = (f) => `CRA Art. 14: actively exploited ${plain(vulnKey(f.vuln), 60)} in ${plain(f.component.name, 120)} ${plain(f.component.version, 60)}`.replace(/\s+/g, ' ').trim().slice(0, 240);

const isBot = (i) => !!(i && i.user && i.user.type === 'Bot');

/** the account a personal access token acts as; null for the workflow's own token, which cannot call /user */
async function tokenLogin(fetcher, token) {
  try { const u = await gh(fetcher, token, 'GET', '/user'); return u && typeof u.login === 'string' ? u.login : null; } catch { return null; }
}

/**
 * One issue per (component, vulnerability); the first detection time is kept in the issue so the clock never resets.
 * Only issues opened by a bot (the workflow token) or by the token's own account are believed: anyone who can label or
 * edit an issue could otherwise plant a fake clock, or a closed issue that silences an alert.
 */
export async function syncIssues(token, repo, findings, opts, fetcher = fetch) {
  const ex = findings.filter((f) => f.tier === 'exploited');
  if (!ex.length) return [];
  const now = opts.now ?? Date.now();
  const existing = [];
  for (let page = 1; page <= 10; page++) {
    const batch = await gh(fetcher, token, 'GET', `/repos/${repo}/issues?labels=cra-clock&state=all&per_page=100&page=${page}`);
    existing.push(...batch.filter((i) => !i.pull_request));
    if (batch.length < 100) break;
  }
  const self = existing.some((i) => !isBot(i)) ? await tokenLogin(fetcher, token) : null;
  const byFp = new Map();
  for (const i of existing) {
    if (!isBot(i) && !(self && i.user && i.user.login === self)) continue;
    const s = readState(i.body); if (!s) continue;
    // a stored time that is not ISO UTC or lies in the future is not believed; GitHub's own created_at is the fallback
    const aware = validAware(s.aware, now) || validAware(i.created_at, now);
    if (!aware) continue;
    if (!byFp.has(s.fp)) byFp.set(s.fp, []);
    byFp.get(s.fp).push({ issue: i, aware });
  }
  const out = [];
  for (const f of ex) {
    // the current fingerprint, or one stored by an earlier build; when several issues match, the earliest clock wins
    const matches = [f.fingerprint, ...(f.legacyFingerprints || [])].flatMap((fp) => byFp.get(fp) || [])
      .sort((a, b) => Date.parse(a.aware) - Date.parse(b.aware) || a.issue.number - b.issue.number);
    const prev = matches[0];
    const awareAt = prev ? prev.aware : new Date(now).toISOString();
    const title = issueTitle(f);
    const body = issueBody(f, { awareAt, product: opts.product, runUrl: opts.runUrl, now });
    if (prev && prev.issue.state === 'closed') { out.push({ number: prev.issue.number, closed: true }); continue; } // resolved by the team
    if (prev) { await gh(fetcher, token, 'PATCH', `/repos/${repo}/issues/${prev.issue.number}`, { title, body }); out.push({ number: prev.issue.number, updated: true, awareAt }); }
    else { const i = await gh(fetcher, token, 'POST', `/repos/${repo}/issues`, { title, body, labels: ['cra-clock', 'security'] }); out.push({ number: i.number, created: true, awareAt }); }
  }
  return out;
}

/** the git blob id of a text, so an unchanged badge is not committed again */
export const blobSha = (text) => createHash('sha1').update(`blob ${Buffer.byteLength(text)}\0`).update(text).digest('hex');

/**
 * Whether this run may update the badge branch: never from a pull request, only from the default branch, so a branch or
 * a pull request can never put its own result on the README.
 */
export async function badgeTarget(fetcher, token, repo, env = process.env) {
  if (/^pull_request/.test(env.GITHUB_EVENT_NAME || '')) return { skip: 'pull request runs never update the badge' };
  let def = null;
  try { const ev = JSON.parse(readFileSync(env.GITHUB_EVENT_PATH, 'utf8')); def = ev && ev.repository && ev.repository.default_branch; } catch {}
  if (typeof def !== 'string' || !def) { try { def = (await gh(fetcher, token, 'GET', `/repos/${repo}`)).default_branch; } catch {} }
  if (typeof def !== 'string' || !def) return { skip: 'the default branch could not be determined' };
  if (env.GITHUB_REF !== `refs/heads/${def}`) return { skip: `the badge is only updated from ${def}` };
  return { ok: true };
}

/**
 * Commit badge.svg and badge.json to `branch` (created if missing) with the Git Data API. Only that branch is ever
 * written, and only those two files; anything else on it is kept. Nothing is committed when both files are unchanged.
 */
export async function publishBadge(fetcher, token, repo, branch, files, message) {
  if (!BADGE_BRANCH.test(branch)) throw new Error('refusing to write to ' + branch);
  for (let attempt = 0; ; attempt++) {
    let ref = null;
    try { ref = await gh(fetcher, token, 'GET', `/repos/${repo}/git/ref/heads/${branch}`); } catch (e) { if (e.status !== 404) throw e; }
    let parent = null, baseTree = null;
    if (ref) {
      parent = ref.object && ref.object.sha;
      if (!/^[0-9a-f]{40}$/.test(String(parent))) throw new Error('unexpected answer for the badge branch');
      baseTree = (await gh(fetcher, token, 'GET', `/repos/${repo}/git/commits/${parent}`)).tree.sha;
      if (!/^[0-9a-f]{40}$/.test(String(baseTree))) throw new Error('unexpected answer for the badge branch');
      const have = new Map(((await gh(fetcher, token, 'GET', `/repos/${repo}/git/trees/${baseTree}`)).tree || []).map((e) => [e.path, e.sha]));
      if (files.every((f) => have.get(f.path) === blobSha(f.content))) return { unchanged: true };
    }
    const tree = await gh(fetcher, token, 'POST', `/repos/${repo}/git/trees`, { ...(baseTree ? { base_tree: baseTree } : {}), tree: files.map((f) => ({ path: f.path, mode: '100644', type: 'blob', content: f.content })) });
    const commit = await gh(fetcher, token, 'POST', `/repos/${repo}/git/commits`, { message, tree: tree.sha, parents: parent ? [parent] : [] });
    try {
      if (ref) await gh(fetcher, token, 'PATCH', `/repos/${repo}/git/refs/heads/${branch}`, { sha: commit.sha, force: false });
      else await gh(fetcher, token, 'POST', `/repos/${repo}/git/refs`, { ref: `refs/heads/${branch}`, sha: commit.sha });
      return { committed: commit.sha, created: !ref };
    } catch (e) {
      if (e.status !== 422 || attempt > 0) throw e; // another run moved the branch first: start again once from its new head
    }
  }
}

const runUrlOf = (env = process.env) => (env.GITHUB_SERVER_URL && env.GITHUB_REPOSITORY && env.GITHUB_RUN_ID ? `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}` : '');

/** write the badge files and, with badge-branch, publish them; returns notes for the summary (and the README snippet) and never throws */
export async function emitBadge(state, { outDir, branch, token, fetcher, log, catalogVersion, now = Date.now(), env = process.env }) {
  const notes = [];
  const checkedAt = new Date(now).toISOString();
  const sha = /^[0-9a-f]{40}$/.test(env.GITHUB_SHA || '') ? env.GITHUB_SHA : '';
  const runUrl = httpsUrl(runUrlOf(env)) || '';
  // Per-run details (time, commit, run) go in the commit message, not the image, so an unchanged result is not
  // committed again on every run.
  const svg = badgeSvg(state, { catalogVersion });
  const json = badgeJson(state);
  try {
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, 'badge.svg'), svg);
    writeFileSync(join(outDir, 'badge.json'), json);
  } catch (e) { notes.push(`The badge files could not be written: ${String(e && e.message).slice(0, 120)}`); }
  setOutput('badge-state', state.state); setOutput('badge-message', state.message);
  setOutput('badge-svg', join(outDir, 'badge.svg')); setOutput('badge-json', join(outDir, 'badge.json'));
  let snippet = null;
  const done = () => ({ notes, snippet });
  if (!branch) return done();
  const repo = env.GITHUB_REPOSITORY || '';
  if (!token || !/^[A-Za-z0-9-]{1,39}\/[A-Za-z0-9._-]{1,100}$/.test(repo)) { notes.push('The badge was not published: no token or repository in this run.'); return done(); }
  try {
    const target = await badgeTarget(fetcher, token, repo, env);
    if (!target.ok) { notes.push(`The badge was not published: ${target.skip}.`); return done(); }
    const message = `CRA Clock badge: ${state.message}\n\nChecked ${checkedAt}${sha ? ' at ' + sha : ''}.${runUrl ? '\nRun: ' + runUrl : ''}`;
    const r = await publishBadge(fetcher, token, repo, branch, [{ path: 'badge.svg', content: svg }, { path: 'badge.json', content: json }], message);
    snippet = readmeSnippet(repo, branch);
    notes.push(r.unchanged ? `The badge on ${branch} already says: ${state.message}.` : `Badge published to ${branch}: ${state.message}.`);
  } catch (e) {
    const msg = e && e.status === 403 ? `The badge was not published: GitHub returned 403. Publishing to ${branch} needs contents: write.` : `The badge was not published: ${String(e && e.message).slice(0, 160)}`;
    notes.push(msg);
    log(annotation('warning', msg, 400));
  }
  return done();
}

/** after a run that failed outright: a "check failed" badge, so the last good result is never left standing */
export async function failureBadge({ root = process.env.GITHUB_WORKSPACE || process.cwd(), fetcher = fetch, log = console.log, now = Date.now(), env = process.env } = {}) {
  let branch = '', on = false;
  try { branch = input('badge-branch', ''); on = !!branch || input('badge', 'false').toLowerCase() === 'true'; } catch { return { notes: [], snippet: null }; }
  if (branch && !BADGE_BRANCH.test(branch)) branch = '';
  if (!on) return { notes: [], snippet: null };
  return emitBadge(badgeState({ failed: true, now }), { outDir: join(root, input('output-dir', 'cra-clock')), branch, token: input('github-token'), fetcher, log, now, env });
}

export const FORK_NOTE = 'CRA Clock could not open or update issues (GitHub returned 403). This is expected on pull requests from forks, where the workflow token is read-only. Findings are in this summary only. Set open-issues: false for pull_request events, and let the push or schedule run open the issues.';
export const KEV_NOTE = 'Could not confirm exploitation status: the CISA KEV catalog could not be read, or it came back empty. This is not a clean result. Re-run the job, or check each advisory against the CISA KEV catalog by hand.';

export async function run({ root = process.env.GITHUB_WORKSPACE || process.cwd(), fetcher = fetch, log = console.log, retryDelayMs, now = Date.now() } = {}) {
  const opts = readInputs();
  const outDir = join(root, input('output-dir', 'cra-clock'));
  const files = findLockfiles(root);
  const comps = dedupe(files.flatMap((f) => parseFile(basename(f), readFileSync(f, 'utf8'), relative(root, f).replace(/\\/g, '/'))));
  log(`cra-clock ${VERSION}: ${comps.length} components in ${files.length} lockfiles`);
  const osv = await osvBatch(comps, fetcher);
  const ids = [...new Set([...osv.values()].flat())];
  const details = await osvDetails(ids, fetcher);
  // An unreadable or empty KEV catalog is "unknown", never "nothing is exploited": the report says so and the job exits 2.
  let kv, kevUnknown = false;
  try { kv = await kev(fetcher, { delayMs: retryDelayMs }); } catch { kv = { catalogVersion: '', map: new Map() }; kevUnknown = true; }
  const ep = await epss([...details.values()].flatMap((d) => d.cves), fetcher);
  const findings = assess(comps, osv, details, kv.map, ep, { epssThreshold: opts.epssThreshold, kevUnknown });
  const product = input('product-name', (process.env.GITHUB_REPOSITORY || 'this product').split('/').pop());
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, 'sbom.cdx.json'), JSON.stringify(sbom(comps, { name: product, version: input('product-version', process.env.GITHUB_REF_NAME || ''), tool: VERSION }), null, 2));
  writeFileSync(join(outDir, 'vex.cdx.json'), JSON.stringify(vex(findings, { tool: VERSION }), null, 2));
  const exploited = findings.filter((f) => f.tier === 'exploited');
  const incomplete = findings.filter((f) => f.tier === 'intel-incomplete');
  let issues = [];
  const notes = [];
  const token = input('github-token');
  if (token && opts.openIssues && process.env.GITHUB_REPOSITORY) {
    const runUrl = process.env.GITHUB_SERVER_URL && process.env.GITHUB_RUN_ID ? `${process.env.GITHUB_SERVER_URL}/${process.env.GITHUB_REPOSITORY}/actions/runs/${process.env.GITHUB_RUN_ID}` : '';
    try {
      issues = await syncIssues(token, process.env.GITHUB_REPOSITORY, findings, { product, runUrl }, fetcher);
    } catch (e) {
      if (e.status !== 403) throw e;
      notes.push(FORK_NOTE);
      log(annotation('warning', FORK_NOTE, 1000));
    }
  }
  // with the KEV catalog unknown every advisory is incomplete; the summary already says so, and allow-incomplete-intel would not help
  if (!kevUnknown && incomplete.length) notes.push(`${incomplete.length} advisor${incomplete.length === 1 ? 'y' : 'ies'} could not be fully checked and need${incomplete.length === 1 ? 's' : ''} manual review.${opts.allowIncompleteIntel ? ' allow-incomplete-intel is true, so this does not fail the job.' : ' The job fails until this is resolved or allow-incomplete-intel: true is set.'}`);
  let badge = null;
  if (opts.badge) {
    // a KEV catalog more than 14 days old cannot vouch for "nothing exploited": the badge says check stale instead
    const stale = !kevUnknown && kevStale(kv.catalogVersion, now);
    if (stale) notes.push(`The CISA KEV catalog read in this run (version ${plain(kv.catalogVersion || 'unknown', 32)}) is more than ${KEV_MAX_AGE_DAYS} days old, so the badge says check stale, not clean.`);
    const state = badgeState({ kevUnknown, kevStale: stale, lockfiles: files.length, components: comps.length, exploited: exploited.length, incomplete: incomplete.length, now });
    const b = await emitBadge(state, { outDir, branch: opts.badgeBranch, token, fetcher, log, catalogVersion: kv.catalogVersion, now });
    notes.push(...b.notes);
    badge = { state: state.state, message: state.message, snippet: b.snippet };
  }
  let sum = summary(findings, comps, { files, kevMeta: { catalogVersion: kv.catalogVersion }, kevUnknown, notes });
  // built from the validated repository and branch names only, so it is printed as is, in a code block
  if (badge && badge.snippet) sum += ['', '### README badge', '', 'Paste this into your README (public repositories):', '', ...fenced([badge.snippet], 'markdown'), ''].join('\n');
  writeFileSync(join(outDir, 'report.md'), sum);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, sum + '\n');
  setOutput('components', comps.length); setOutput('exploited', kevUnknown ? 'unknown' : exploited.length); setOutput('likely', findings.filter((f) => f.tier === 'likely').length);
  setOutput('intel-incomplete', incomplete.length); setOutput('kev-status', kevUnknown ? 'unknown' : 'ok');
  setOutput('sbom', join(outDir, 'sbom.cdx.json')); setOutput('vex', join(outDir, 'vex.cdx.json'));
  log(kevUnknown ? 'could not confirm exploitation status: the CISA KEV catalog could not be read' : exploited.length ? `${exploited.length} actively exploited: CRA Article 14 clock running` : 'no actively exploited vulnerabilities');
  const reasons = [];
  if (kevUnknown) reasons.push(KEV_NOTE);
  if (opts.failOn !== 'never' && exploited.length) reasons.push('Actively exploited vulnerability in a shipped component. See the CRA Clock issue or job summary.');
  if (opts.failOn === 'likely' && findings.some((f) => f.tier === 'likely')) reasons.push('Vulnerability above the EPSS threshold in a shipped component.');
  if (incomplete.length && !kevUnknown && !opts.allowIncompleteIntel) reasons.push(`Vulnerability intelligence incomplete for ${incomplete.length} advisor${incomplete.length === 1 ? 'y' : 'ies'}: manual review needed (see the job summary). Set allow-incomplete-intel: true to not fail on this.`);
  return { components: comps, findings, issues, notes, fail: reasons.length > 0, outage: kevUnknown, kevUnknown, reasons };
}

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split(/[\\/]/).pop())) {
  run().then((r) => { if (r.fail) { for (const m of r.reasons) console.log(annotation('error', m, 500)); process.exit(r.outage ? 2 : 1); } })
    .catch(async (e) => { console.log(annotation('error', `cra-clock failed: ${e && e.message}`)); await failureBadge().catch(() => {}); process.exit(2); });
}
