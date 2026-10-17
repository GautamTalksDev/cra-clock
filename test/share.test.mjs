// The growth features: the opt-in README badge (and publishing it), the clock snippet in the issue, and the in-browser
// share card. The rule under test everywhere: an incomplete or failed check is never shown as clean.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { badgeState, badgeSvg, badgeJson, readmeSnippet, day, BADGE_BRANCH } from '../src/badge.mjs';
import { run, readInputs, publishBadge, badgeTarget, emitBadge, failureBadge, blobSha } from '../src/main.mjs';
import { issueBody } from '../src/outputs.mjs';
import { cardVerdict, cardModel, cardText, drawCard, catalogDate } from '../site/public/sharecard.mjs';
import { kevJson } from './kev-fixture.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ENV = ['INPUT_OUTPUT-DIR', 'INPUT_GITHUB-TOKEN', 'INPUT_FAIL-ON', 'INPUT_EPSS-THRESHOLD', 'INPUT_OPEN-ISSUES', 'INPUT_ALLOW-INCOMPLETE-INTEL', 'INPUT_BADGE', 'INPUT_BADGE-BRANCH',
  'GITHUB_REPOSITORY', 'GITHUB_STEP_SUMMARY', 'GITHUB_OUTPUT', 'GITHUB_SERVER_URL', 'GITHUB_RUN_ID', 'GITHUB_EVENT_NAME', 'GITHUB_EVENT_PATH', 'GITHUB_REF', 'GITHUB_SHA'];
beforeEach(() => { for (const k of ENV) delete process.env[k]; process.env['INPUT_OUTPUT-DIR'] = 'out'; });

const NOW = Date.parse('2026-10-12T09:00:00Z');
const SVG_TAGS = new Set(['svg', 'title', 'desc', 'clipPath', 'rect', 'g', 'text']);
const tagsOk = (svg) => [...svg.matchAll(/<\/?([A-Za-z][\w:-]*)/g)].every((m) => SVG_TAGS.has(m[1]));

// ---------------------------------------------------------------- the badge says only what the check established

test('badge: only a complete, successful check with lockfiles and components reads clean', () => {
  const ok = { lockfiles: 2, components: 40, exploited: 0, incomplete: 0, now: NOW };
  assert.deepEqual(badgeState(ok), { state: 'clear', message: 'no actively exploited components, checked 12 Oct 2026', color: 'brightgreen', hex: '#1a7f37' });
  assert.equal(badgeState({ ...ok, failed: true }).state, 'failed');
  assert.equal(badgeState({ ...ok, kevUnknown: true }).state, 'unknown', 'an unreadable KEV catalog is unknown, never clean');
  assert.equal(badgeState({ ...ok, incomplete: 3 }).state, 'review', 'advisories that could not be checked are not clean');
  assert.equal(badgeState({ ...ok, lockfiles: 0, components: 0 }).state, 'no-lockfiles', 'nothing checked is not clean');
  assert.equal(badgeState({ ...ok, components: 0 }).state, 'no-components');
  assert.equal(badgeState({ ...ok, exploited: 1 }).message, '1 actively exploited vulnerability, checked 12 Oct 2026');
  assert.equal(badgeState({ ...ok, exploited: 2, incomplete: 1 }).state, 'exploited', 'exploited outranks review');
  for (const bad of [undefined, -1, 1.5, '0', NaN]) assert.equal(badgeState({ ...ok, exploited: bad }).state, 'failed', `exploited=${bad}`);
  for (const s of ['failed', 'unknown', 'no-lockfiles', 'review', 'exploited']) assert.ok(!/no actively exploited/.test(badgeState({ ...ok, failed: s === 'failed', kevUnknown: s === 'unknown', lockfiles: s === 'no-lockfiles' ? 0 : 2, incomplete: s === 'review' ? 1 : 0, exploited: s === 'exploited' ? 1 : 0 }).message), s);
  assert.ok(!/safe/i.test(JSON.stringify([badgeState(ok), badgeState({ ...ok, exploited: 1 })])));
  assert.equal(day(NOW), '12 Oct 2026');
});

test('badge: the SVG holds counts, a date and validated provenance only, escaped', () => {
  const s = badgeState({ lockfiles: 1, components: 3, exploited: 0, incomplete: 0, now: NOW });
  const svg = badgeSvg(s, { checkedAt: '2026-10-12T09:00:00.000Z', sha: 'a'.repeat(40), runUrl: 'https://github.com/o/r/actions/runs/1', catalogVersion: '2026.10.09' });
  assert.ok(tagsOk(svg));
  assert.match(svg, /<desc>Checked 2026-10-12T09:00:00.000Z; commit a{40}; run https:\/\/github.com\/o\/r\/actions\/runs\/1; CISA KEV catalog 2026.10.09<\/desc>/);
  const evil = badgeSvg(s, { checkedAt: '<x>', sha: 'zz', runUrl: 'javascript:alert(1)', catalogVersion: '</desc><script>alert(1)</script>' });
  assert.ok(tagsOk(evil), 'no injected element');
  assert.ok(!/javascript|zz|<x>/.test(evil));
  assert.deepEqual(Object.keys(JSON.parse(badgeJson(s))), ['schemaVersion', 'label', 'message', 'color', 'cacheSeconds'], 'shields endpoint keys only');
});

test('badge: the README snippet and the branch name accept plain names only', () => {
  assert.equal(readmeSnippet('o/r', 'cra-clock-badge'), '[![CRA Clock](https://raw.githubusercontent.com/o/r/cra-clock-badge/badge.svg)](https://github.com/o/r/commits/cra-clock-badge)');
  assert.equal(readmeSnippet('o/r)](javascript:x)', 'cra-clock-badge'), null);
  assert.equal(readmeSnippet('o/r', 'main'), null);
  for (const b of ['main', 'master', 'cra-clock/x', 'cra-clock..x/../main', 'x-cra-clock', 'cra-clock badge', 'cra-clock' + String.fromCharCode(10) + 'main']) assert.ok(!BADGE_BRANCH.test(b), b);
  assert.ok(BADGE_BRANCH.test('cra-clock-badge') && BADGE_BRANCH.test('cra-clock'));
  process.env['INPUT_BADGE-BRANCH'] = 'main';
  assert.throws(() => readInputs(), /badge-branch must start with cra-clock/);
  process.env['INPUT_BADGE-BRANCH'] = 'cra-clock-badge';
  assert.deepEqual([readInputs().badge, readInputs().badgeBranch], [true, 'cra-clock-badge'], 'a badge branch implies the badge');
  delete process.env['INPUT_BADGE-BRANCH'];
  process.env.INPUT_BADGE = 'yes';
  assert.throws(() => readInputs(), /badge must be true or false/);
  process.env.INPUT_BADGE = 'false';
  assert.equal(readInputs().badge, false, 'off by default');
});

// ---------------------------------------------------------------- the Action writes it, and never a clean one by mistake

const LOG4J = 'GHSA-jfh8-c2jp-5v3q';
/** fake OSV/KEV/EPSS; kev: 'ok' | 'empty'; osv: 'ok' | 'down'; vuln: whether log4j is in the lockfile */
function fake({ kev = 'ok', osv = 'ok', gh = null } = {}) {
  const calls = [];
  const fetcher = async (url, init = {}) => {
    calls.push({ url, method: init.method || 'GET', body: init.body && JSON.parse(init.body) });
    if (url.startsWith('https://api.github.com')) return gh(init.method || 'GET', url.slice('https://api.github.com'.length), init.body && JSON.parse(init.body));
    if (url.endsWith('/querybatch')) {
      if (osv === 'down') return new Response('down', { status: 400 }); // final: no retries
      const q = JSON.parse(init.body).queries;
      return Response.json({ results: q.map((x) => ({ vulns: x.package.purl.includes('log4j') ? [{ id: LOG4J }] : [] })) });
    }
    if (url.includes('/vulns/')) return Response.json({ id: LOG4J, aliases: ['CVE-2021-44228'], summary: 'Log4Shell' });
    if (url.includes('known_exploited')) return kev === 'empty' ? Response.json({}) : Response.json(kevJson([{ cveID: 'CVE-2021-44228', dateAdded: '2021-12-10' }]));
    if (url.includes('api.first.org')) return Response.json({ status: 'OK', total: 1, data: [{ cve: 'CVE-2021-44228', epss: '0.97', percentile: '0.999' }] });
    throw new Error('unexpected ' + url);
  };
  return { fetcher, calls };
}
function repo(files) {
  const root = mkdtempSync(join(tmpdir(), 'cra-badge-'));
  for (const [name, text] of Object.entries(files)) writeFileSync(join(root, name), text);
  return root;
}
const CLEAN = { 'requirements.txt': 'requests==2.32.0\n' };
const VULN = { 'gradle.lockfile': 'org.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath\n' };
const readBadge = (root) => JSON.parse(readFileSync(join(root, 'out', 'badge.json'), 'utf8'));

test('the Action writes the badge only when asked, and it matches the result', async () => {
  const quiet = { log: () => {}, retryDelayMs: 0, now: NOW };
  let root = repo(CLEAN);
  await run({ root, fetcher: fake().fetcher, ...quiet });
  assert.ok(!existsSync(join(root, 'out', 'badge.json')), 'off by default');
  process.env.INPUT_BADGE = 'true';
  process.env.GITHUB_OUTPUT = join(root, 'gh-output');
  await run({ root, fetcher: fake().fetcher, ...quiet });
  assert.match(readBadge(root).message, /^no actively exploited components, checked \d{1,2} [A-Z][a-z]{2} \d{4}$/);
  assert.match(readFileSync(join(root, 'gh-output'), 'utf8'), /^badge-state=clear$/m);
  assert.ok(tagsOk(readFileSync(join(root, 'out', 'badge.svg'), 'utf8')));
  root = repo(VULN);
  await run({ root, fetcher: fake().fetcher, ...quiet });
  assert.match(readBadge(root).message, /^1 actively exploited vulnerability/);
  root = repo(CLEAN);
  const r = await run({ root, fetcher: fake({ kev: 'empty' }).fetcher, ...quiet });
  assert.equal(r.kevUnknown, true);
  assert.match(readBadge(root).message, /^exploitation status unknown/, 'an empty KEV catalog never yields a clean badge');
  root = repo({ 'README.md': 'no lockfiles here' });
  await run({ root, fetcher: fake().fetcher, ...quiet });
  assert.match(readBadge(root).message, /^no lockfiles found/);
});

test('a run that fails outright leaves a "check failed" badge, never the last clean one', async () => {
  const root = repo(CLEAN);
  process.env.INPUT_BADGE = 'true';
  await run({ root, fetcher: fake().fetcher, log: () => {}, retryDelayMs: 0, now: NOW });
  assert.equal(readBadge(root).color, 'brightgreen');
  await assert.rejects(run({ root, fetcher: fake({ osv: 'down' }).fetcher, log: () => {}, retryDelayMs: 0, now: NOW }));
  await failureBadge({ root, fetcher: fake().fetcher, log: () => {}, now: NOW, env: {} });
  assert.equal(readBadge(root).message, 'check failed, 12 Oct 2026');
  assert.equal(readBadge(root).color, 'lightgrey');
});

// ---------------------------------------------------------------- publishing: one branch, two files, default branch only

/** a fake GitHub with one optional existing badge branch; records every write */
const HEAD = 'a'.repeat(40); // the commit the runs in these tests checked, and the head of the default branch
function github({ branchExists = false, same = null, refStatus = 200, defaultBranch = 'main', headSha = HEAD, tip = 'CRA Clock badge: old\n\nChecked 2020-01-01T00:00:00.000Z.', extra = [] } = {}) {
  const writes = [];
  const parent = 'b'.repeat(40);
  const gh = (method, path, body) => {
    if (method === 'GET' && path === '/repos/o/r') return Response.json({ default_branch: defaultBranch });
    if (method === 'GET' && path === `/repos/o/r/git/ref/heads/${defaultBranch}`) return Response.json({ object: { sha: headSha } });
    if (method === 'GET' && path === '/repos/o/r/git/ref/heads/cra-clock-badge') return branchExists ? Response.json({ object: { sha: parent } }) : new Response('{}', { status: 404 });
    if (method === 'GET' && path === `/repos/o/r/git/commits/${parent}`) return Response.json({ tree: { sha: 'e'.repeat(40) }, message: tip });
    if (method === 'GET' && path === `/repos/o/r/git/trees/${'e'.repeat(40)}`) return Response.json({ tree: [...(same ? same.map((f) => ({ path: f.path, sha: blobSha(f.content) })) : [{ path: 'badge.svg', sha: 'old' }]), ...extra.map((p) => ({ path: p, sha: 'x'.repeat(40) }))] });
    writes.push({ method, path, body });
    if (path === '/repos/o/r/git/trees') return Response.json({ sha: 'n'.repeat(40) });
    if (path === '/repos/o/r/git/commits') return Response.json({ sha: 'c'.repeat(40) });
    return new Response(refStatus === 200 ? '{}' : '{"message":"nope"}', { status: refStatus });
  };
  return { gh, writes };
}
const FILES = [{ path: 'badge.svg', content: '<svg/>' }, { path: 'badge.json', content: '{}' }];

test('publishing creates the badge branch with only badge.svg and badge.json', async () => {
  const g = github();
  const r = await publishBadge(fake({ gh: g.gh }).fetcher, 't', 'o/r', 'cra-clock-badge', FILES, 'CRA Clock badge');
  assert.deepEqual(r, { committed: 'c'.repeat(40), created: true });
  assert.deepEqual(g.writes.map((w) => `${w.method} ${w.path}`), ['POST /repos/o/r/git/trees', 'POST /repos/o/r/git/commits', 'POST /repos/o/r/git/refs']);
  assert.deepEqual(g.writes[0].body.tree.map((e) => [e.path, e.mode, e.type]), [['badge.svg', '100644', 'blob'], ['badge.json', '100644', 'blob']]);
  assert.ok(!('base_tree' in g.writes[0].body));
  assert.deepEqual(g.writes[1].body.parents, []);
  assert.equal(g.writes[2].body.ref, 'refs/heads/cra-clock-badge');
});

test('publishing updates the branch without force, and skips an unchanged badge', async () => {
  const g = github({ branchExists: true });
  await publishBadge(fake({ gh: g.gh }).fetcher, 't', 'o/r', 'cra-clock-badge', FILES, 'm');
  assert.deepEqual(g.writes.map((w) => `${w.method} ${w.path}`), ['POST /repos/o/r/git/trees', 'POST /repos/o/r/git/commits', 'PATCH /repos/o/r/git/refs/heads/cra-clock-badge']);
  assert.equal(g.writes[0].body.base_tree, 'e'.repeat(40), 'other files on the branch are kept');
  assert.deepEqual(g.writes[1].body.parents, ['b'.repeat(40)]);
  assert.equal(g.writes[2].body.force, false);
  const same = github({ branchExists: true, same: FILES });
  assert.deepEqual(await publishBadge(fake({ gh: same.gh }).fetcher, 't', 'o/r', 'cra-clock-badge', FILES, 'm'), { unchanged: true });
  assert.equal(same.writes.length, 0);
  await assert.rejects(publishBadge(fake({ gh: same.gh }).fetcher, 't', 'o/r', 'main', FILES, 'm'), /refusing to write to main/);
});

test('only the default branch updates the badge: never a pull request, never another branch', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'cra-ev-'));
  const ev = join(dir, 'event.json');
  writeFileSync(ev, JSON.stringify({ repository: { default_branch: 'trunk' } }));
  const f = fake({ gh: github().gh }).fetcher;
  const sha = HEAD;
  for (const name of ['pull_request', 'pull_request_target', 'pull_request_review', 'workflow_run', 'issue_comment', 'repository_dispatch', 'release', '']) {
    assert.match((await badgeTarget(f, 't', 'o/r', { GITHUB_EVENT_NAME: name, GITHUB_REF: 'refs/heads/trunk', GITHUB_SHA: sha, GITHUB_EVENT_PATH: ev })).skip, /only push, schedule and manual runs/, name);
  }
  assert.match((await badgeTarget(f, 't', 'o/r', { GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/feature', GITHUB_SHA: sha, GITHUB_EVENT_PATH: ev })).skip, /only updated from trunk/);
  const onTrunk = github({ defaultBranch: 'trunk' }).gh;
  for (const name of ['push', 'schedule', 'workflow_dispatch']) {
    assert.deepEqual(await badgeTarget(fake({ gh: onTrunk }).fetcher, 't', 'o/r', { GITHUB_EVENT_NAME: name, GITHUB_REF: 'refs/heads/trunk', GITHUB_SHA: sha, GITHUB_EVENT_PATH: ev }), { ok: true }, name);
  }
  assert.deepEqual(await badgeTarget(f, 't', 'o/r', { GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main', GITHUB_SHA: sha }), { ok: true }, 'falls back to the API for the default branch');
});

test('a refused publish (403) is a note in the summary, not a failed job', async () => {
  const root = repo(CLEAN);
  const dir = mkdtempSync(join(tmpdir(), 'cra-ev-'));
  writeFileSync(join(dir, 'e.json'), JSON.stringify({ repository: { default_branch: 'main' } }));
  Object.assign(process.env, { INPUT_BADGE: 'true', 'INPUT_BADGE-BRANCH': 'cra-clock-badge', 'INPUT_GITHUB-TOKEN': 't', 'INPUT_OPEN-ISSUES': 'false', 'INPUT_FAIL-ON': 'never',
    GITHUB_REPOSITORY: 'o/r', GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main', GITHUB_SHA: HEAD, GITHUB_EVENT_PATH: join(dir, 'e.json') });
  const g = github({ refStatus: 403 });
  const r = await run({ root, fetcher: fake({ gh: (m, p, b) => (m === 'POST' && p === '/repos/o/r/git/trees' ? new Response('{}', { status: 403 }) : g.gh(m, p, b)) }).fetcher, log: () => {}, retryDelayMs: 0, now: NOW });
  assert.equal(r.fail, false);
  assert.ok(r.notes.some((n) => /needs contents: write/.test(n)), r.notes.join(' | '));
  const ok = github();
  const root2 = repo(CLEAN);
  const r2 = await run({ root: root2, fetcher: fake({ gh: ok.gh }).fetcher, log: () => {}, retryDelayMs: 0, now: NOW });
  assert.ok(r2.notes.some((n) => /^Badge published to cra-clock-badge: no actively exploited components/.test(n)), r2.notes.join(' | '));
  const rep = readFileSync(join(root2, 'out', 'report.md'), 'utf8');
  assert.ok(rep.includes('[![CRA Clock](https://raw.githubusercontent.com/o/r/cra-clock-badge/badge.svg)](https://github.com/o/r/commits/cra-clock-badge)'), 'the README snippet, unescaped, in a code block');
  assert.ok(!/\u200b/.test(rep.split('### README badge')[1]), 'no zero-width characters in the snippet');
});

test('the same result on the same day is the same badge, whichever run made it, so it is not committed again', async () => {
  const s = badgeState({ lockfiles: 1, components: 3, exploited: 0, incomplete: 0, now: NOW });
  const outA = mkdtempSync(join(tmpdir(), 'cra-ba-')), outB = mkdtempSync(join(tmpdir(), 'cra-bb-'));
  await emitBadge(s, { outDir: outA, branch: '', fetcher: null, log: () => {}, catalogVersion: '2026.10.09', now: NOW, env: { GITHUB_RUN_ID: '1', GITHUB_SHA: 'a'.repeat(40) } });
  await emitBadge(s, { outDir: outB, branch: '', fetcher: null, log: () => {}, catalogVersion: '2026.10.09', now: NOW + 6 * 3600_000 - 1, env: { GITHUB_RUN_ID: '2', GITHUB_SHA: 'b'.repeat(40) } });
  for (const f of ['badge.svg', 'badge.json']) assert.equal(readFileSync(join(outA, f), 'utf8'), readFileSync(join(outB, f), 'utf8'), f);
});

// ---------------------------------------------------------------- the clock, shareable inside the team

test('the issue has a five-line clock snippet to share, inside a code fence', () => {
  const f = {
    fingerprint: 'fp', tier: 'exploited', component: { name: 'log4j-core', version: '2.14.1', files: [] },
    vuln: { id: LOG4J, cves: ['CVE-2021-44228'], fixed: [], refs: [] }, kev: [{ cve: 'CVE-2021-44228', dateAdded: '2021-12-10' }], epss: null,
  };
  const body = issueBody(f, { awareAt: '2026-10-12T08:00:00.000Z', product: 'Acme Router', now: NOW });
  const block = body.split('Share with your team: the clock in five lines</summary>')[1].split('</details>')[0];
  assert.match(block, /```text\nCRA Clock: actively exploited CVE-2021-44228 in log4j-core 2.14.1 \(Acme Router\)\.\nDetected by CRA Clock: 2026-10-12T08:00:00.000Z\nEarly warning \(CSIRT coordinator and ENISA\): due 2026-10-13T08:00:00.000Z\nVulnerability notification: due 2026-10-15T08:00:00.000Z\nCounted from CRA Clock's detection\. If anyone knew earlier, the deadlines are earlier\. Not legal advice\.\n```/);
  assert.ok(!/[\u2013\u2014]/.test(block));
});

// ---------------------------------------------------------------- the in-browser share card

const complete = { kevKnown: true, kevStale: false, catalogVersion: '2026.10.09', truncated: false, review: 0, exploitedComponents: 0, now: NOW };
test('share card: only a complete check gets a card', () => {
  assert.deepEqual(cardVerdict(complete), { ok: true, kind: 'clear' });
  assert.deepEqual(cardVerdict({ ...complete, exploitedComponents: 2 }), { ok: true, kind: 'exploited' });
  assert.match(cardVerdict({ ...complete, kevKnown: false }).reason, /KEV catalog could not be read/);
  assert.match(cardVerdict({ ...complete, kevStale: true }).reason, /not current/, 'the Worker\'s stale fallback copy');
  assert.match(cardVerdict({ ...complete, catalogVersion: '2026.09.01' }).reason, /not current/, 'older than 14 days');
  assert.match(cardVerdict({ ...complete, catalogVersion: 'garbage' }).reason, /not current/);
  assert.match(cardVerdict({ ...complete, truncated: true }).reason, /not every component/);
  assert.match(cardVerdict({ ...complete, review: 1 }).reason, /1 advisory could not be fully checked/);
  assert.equal(catalogDate('2026.10.09'), Date.UTC(2026, 9, 9));
});

const EXPLOITED = [{ name: 'log4j-core', version: '2.14.1', cve: 'CVE-2021-44228' }, { name: 'secret-internal-lib', version: '1.0.0', cve: 'CVE-2022-22965' }];
const base = { components: 412, advisories: 3, likely: 1, catalogVersion: '2026.10.09', demo: false };
/** a 2D context that records the text drawn */
function recorder() {
  const drawn = [];
  const ctx = new Proxy({ fillText: (t) => drawn.push(String(t)), measureText: (t) => ({ width: String(t).length * 11 }) }, {
    get: (o, k) => (k in o ? o[k] : () => {}), set: () => true,
  });
  return { ctx, drawn };
}

test('share card: no package names on the card or in the text unless the box is ticked', () => {
  for (const kind of ['clear', 'exploited']) {
    const m = cardModel({ ...base, kind, exploited: kind === 'exploited' ? EXPLOITED : [] }, { now: new Date(NOW) });
    const { ctx, drawn } = recorder();
    drawCard(ctx, m);
    const all = drawn.join('\n') + '\n' + cardText(m) + JSON.stringify(m);
    assert.ok(!/log4j|secret-internal-lib|CVE-/.test(all), kind + ': ' + all);
    assert.match(all, /2026\.10\.09/);
  }
  const ticked = cardModel({ ...base, kind: 'exploited', exploited: EXPLOITED }, { includeNames: true, now: new Date(NOW) });
  const { ctx, drawn } = recorder();
  drawCard(ctx, ticked);
  assert.ok(drawn.some((t) => t === 'log4j-core 2.14.1 \u00b7 CVE-2021-44228'));
  assert.match(cardText(ticked), /secret-internal-lib 1\.0\.0/);
  assert.equal(cardModel({ ...base, kind: 'clear', exploited: [] }, { includeNames: true }).names.length, 0, 'a clean card has no names to show');
});

test('share card: however many names are ticked, nothing is drawn over the footer', () => {
  const many = Array.from({ length: 12 }, (_, i) => ({ name: `org.example.group${i}:artifact-with-a-long-name-${i}`, version: `${i}.0.0`, cve: `CVE-2021-4${i}228` }));
  const m = cardModel({ ...base, kind: 'exploited', exploited: many, demo: true }, { includeNames: true, now: new Date(NOW) });
  const at = [];
  const ctx = new Proxy({ fillText: (t, x, y) => at.push({ t: String(t), y }), measureText: (t) => ({ width: String(t).length * 11 }) }, { get: (o, k) => (k in o ? o[k] : () => {}), set: () => true });
  drawCard(ctx, m);
  const footer = at.filter((d) => d.y >= 630 - 62);
  assert.equal(footer.length, 2, 'the two footer texts');
  assert.ok(at.filter((d) => d.y < 630 - 62).every((d) => d.y <= 630 - 90), JSON.stringify(at.filter((d) => d.y > 630 - 90 && d.y < 630 - 62)));
  assert.ok(at.some((d) => /^and \d+ more$/.test(d.t)), 'what does not fit is counted');
});

test('share card: the words say exactly what was checked, with no dashes', () => {
  const clear = cardModel({ ...base, kind: 'clear', exploited: [] }, { now: new Date(2026, 9, 12) });
  assert.equal(clear.headline, '0 actively exploited components in my lockfile.');
  assert.equal(clear.checked, 'Checked 12 Oct 2026 against the CISA KEV catalog 2026.10.09, with OSV and FIRST EPSS.');
  const ex = cardModel({ ...base, kind: 'exploited', exploited: EXPLOITED }, { now: new Date(2026, 9, 12) });
  assert.equal(ex.headline, '2 actively exploited components in my lockfile.');
  assert.match(ex.warning, /If this ships in a product on the EU market, the CRA 24 hour clock would be running\./);
  const demo = cardModel({ ...base, kind: 'exploited', exploited: EXPLOITED, demo: true });
  assert.match(demo.headline, /in the demo lockfile/, 'the demo never claims to be my lockfile');
  assert.match(cardText(demo), /built-in demo project/);
  const hostile = cardModel({ ...base, kind: 'exploited', exploited: [{ name: 'a\u202eb\u0000c', version: '1\n2', cve: 'CVE-1' }] }, { includeNames: true });
  assert.ok(!/[\u0000-\u001f\u202e]/.test(hostile.names.join('')));
  for (const m of [clear, ex, demo]) assert.ok(!/[\u2013\u2014]|--/.test(cardText(m) + JSON.stringify(m)));
});

test('the page: the card is built with DOM APIs only and the CSP still lets nothing upload the lockfile', () => {
  const landing = readFileSync(join(HERE, '..', 'site', 'public', 'landing.js'), 'utf8');
  const card = readFileSync(join(HERE, '..', 'site', 'public', 'sharecard.mjs'), 'utf8');
  for (const src of [landing, card]) assert.ok(!/\.(innerHTML|outerHTML)\b|insertAdjacentHTML\(|document\.write\(|\beval\(|new Function\(/.test(src));
  assert.ok(!/fetch\(|XMLHttpRequest|sendBeacon|WebSocket/.test(card), 'the card module makes no request');
  const csp = /Content-Security-Policy: (.*)/.exec(readFileSync(join(HERE, '..', 'site', 'public', '_headers'), 'utf8'))[1];
  assert.match(csp, /connect-src 'self' https:\/\/api\.osv\.dev https:\/\/api\.first\.org;/);
  assert.match(csp, /img-src 'self' data:;/);
  assert.match(readFileSync(join(HERE, '..', 'site', 'public', 'index.html'), 'utf8'), /<div class="r-share" id="rShare" hidden><\/div>/);
});

// ---------------------------------------------------------------- security review (12 Oct): a short OSV answer is a failed lookup

test('security review: an OSV answer without a result for every component fails the check, never a clean badge', async () => {
  const root = repo(CLEAN);
  process.env.INPUT_BADGE = 'true';
  for (const answer of [{ results: [] }, {}, { results: null }]) {
    const { fetcher } = fake();
    const short = async (url, init) => (String(url).endsWith('/querybatch') ? Response.json(answer) : fetcher(url, init));
    await assert.rejects(run({ root, fetcher: short, log: () => {}, retryDelayMs: 0, now: NOW }), /did not answer for every component/);
    assert.ok(!existsSync(join(root, 'out', 'badge.json')) || readBadge(root).color !== 'brightgreen', JSON.stringify(answer));
    await failureBadge({ root, fetcher, log: () => {}, now: NOW, env: {} });
    assert.equal(readBadge(root).message, 'check failed, 12 Oct 2026');
  }
});

test('security review: the run link in a badge commit message is validated like the rest of its provenance', async () => {
  const s = badgeState({ lockfiles: 1, components: 3, exploited: 0, incomplete: 0, now: NOW });
  const base = { GITHUB_REPOSITORY: 'o/r', GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main', GITHUB_RUN_ID: '7', GITHUB_SHA: 'a'.repeat(40) };
  const commitOf = async (env) => {
    const g = github();
    await emitBadge(s, { outDir: mkdtempSync(join(tmpdir(), 'cra-bm-')), branch: 'cra-clock-badge', token: 't', fetcher: fake({ gh: g.gh }).fetcher, log: () => {}, catalogVersion: '2026.10.09', now: NOW, env });
    return g.writes.find((w) => w.path === '/repos/o/r/git/commits').body.message;
  };
  assert.match(await commitOf({ ...base, GITHUB_SERVER_URL: 'https://github.com' }), /\nRun: https:\/\/github\.com\/o\/r\/actions\/runs\/7$/);
  for (const bad of ['https://github.com\nRun: https://evil.example', 'javascript:alert(1)//', 'http://github.com']) {
    const m = await commitOf({ ...base, GITHUB_SERVER_URL: bad });
    assert.ok(!m.includes('Run:') && !m.includes('evil') && !m.includes('javascript'), m);
  }
});

test('security review: the page gets no share card from a short or failed OSV answer, and reads every page of a paged one', async () => {
  const { osvAnswer, osvAll } = await import('../site/public/sharecard.mjs');
  for (const res of [{ results: [] }, {}, null, { results: [{ vulns: [] }] }, { results: [null, {}] }]) assert.throws(() => osvAnswer(res, 2), /did not answer for every component/);
  // pages are followed to the end, for just the components that have more
  const asked = [];
  const pages = { 'p2': { vulns: [{ id: 'B' }], next_page_token: 'p3' }, 'p3': { vulns: [{ id: 'C' }, { id: 'A' }] } };
  const post = async (queries) => { asked.push(queries); return { results: queries.map((q) => (q.page_token ? pages[q.page_token] : q.package.purl === 'pkg:npm/x@1' ? { vulns: [{ id: 'A' }], next_page_token: 'p2' } : {})) }; };
  assert.deepEqual(await osvAll(post, ['pkg:npm/x@1', 'pkg:npm/y@1']), [['A', 'B', 'C'], []]);
  assert.deepEqual(asked.map((q) => q.map((x) => x.page_token || null)), [[null, null], ['p2'], ['p3']]);
  // a failed page, a short page or a server that never stops paging is a failed check
  await assert.rejects(osvAll(async (q) => (q[0].page_token ? Promise.reject(new Error('HTTP 503')) : { results: [{ next_page_token: 't' }] }), ['pkg:npm/x@1']), /503/);
  await assert.rejects(osvAll(async (q) => (q[0].page_token ? { results: [] } : { results: [{ next_page_token: 't' }] }), ['pkg:npm/x@1']), /did not answer for every component/);
  await assert.rejects(osvAll(async () => ({ results: [{ vulns: [], next_page_token: 'again' }] }), ['pkg:npm/x@1'], 5), /kept paging/);
  const landing = readFileSync(join(HERE, '..', 'site', 'public', 'landing.js'), 'utf8');
  assert.match(landing, /await osvAll\(/, 'the page reads OSV through every page');
  assert.doesNotMatch(landing, /\(res\.results \|\| \[\]\)/);
  assert.equal(cardVerdict({ kevKnown: true, kevStale: false, catalogVersion: '2026.10.11', truncated: true, review: 0, exploitedComponents: 0, now: NOW }).ok, false);
});

test('security review: the Action follows OSV pages to the end: an advisory on page two is found, and a failed page fails the check', async () => {
  process.env.INPUT_BADGE = 'true';
  const base = fake().fetcher;
  const asked = [];
  const paged = ({ failPage2 = false, forever = false } = {}) => async (url, init = {}) => {
    if (String(url).endsWith('/querybatch')) {
      const q = JSON.parse(init.body).queries;
      asked.push(q);
      if (q[0].page_token && failPage2) return new Response('bad', { status: 400 }); // final: no retries
      return Response.json({ results: q.map((x) => (forever ? { vulns: [], next_page_token: 'again' }
        : !x.page_token ? { vulns: [], next_page_token: 'p2' }
          : { vulns: x.package.purl.includes('log4j') ? [{ id: LOG4J }] : [] })) });
    }
    return base(url, init);
  };
  let root = repo(VULN);
  await run({ root, fetcher: paged(), log: () => {}, retryDelayMs: 0, now: NOW });
  assert.match(readBadge(root).message, /^1 actively exploited vulnerability/, 'the advisory on the second page counts');
  assert.equal(asked[1][0].page_token, 'p2');
  root = repo(VULN);
  await assert.rejects(run({ root, fetcher: paged({ failPage2: true }), log: () => {}, retryDelayMs: 0, now: NOW }));
  await failureBadge({ root, fetcher: base, log: () => {}, now: NOW, env: {} });
  assert.equal(readBadge(root).message, 'check failed, 12 Oct 2026');
  root = repo(CLEAN);
  await assert.rejects(run({ root, fetcher: paged({ forever: true }), log: () => {}, retryDelayMs: 0, now: NOW }), /still paging/);
});

test('security review: a KEV catalog more than 14 days old gives a grey "check stale" badge, never a clean one', async () => {
  process.env.INPUT_BADGE = 'true';
  const base = fake().fetcher;
  const kevAt = (catalogVersion, entries = []) => async (url, init) => (String(url).includes('known_exploited') ? Response.json(kevJson(entries, { catalogVersion })) : base(url, init));
  let root = repo(CLEAN);
  await run({ root, fetcher: kevAt('2026.09.20'), log: () => {}, retryDelayMs: 0, now: NOW });
  assert.deepEqual([readBadge(root).message, readBadge(root).color], ['check stale, 12 Oct 2026', 'lightgrey']);
  assert.ok(readFileSync(join(root, 'out', 'report.md'), 'utf8').includes('more than 14 days old'));
  root = repo(CLEAN);
  await run({ root, fetcher: kevAt('not-a-date'), log: () => {}, retryDelayMs: 0, now: NOW });
  assert.equal(readBadge(root).message, 'check stale, 12 Oct 2026', 'a version that is not a date cannot vouch for anything');
  root = repo(CLEAN);
  await run({ root, fetcher: kevAt('2026.09.29'), log: () => {}, retryDelayMs: 0, now: NOW });
  assert.equal(readBadge(root).color, 'brightgreen', '13 days old is still current');
  assert.equal(badgeState({ kevStale: true, lockfiles: 1, components: 3, exploited: 1, incomplete: 0, now: NOW }).state, 'exploited', 'a hit in a stale catalog is still a hit: red outranks grey');
  assert.equal(badgeState({ kevStale: true, lockfiles: 1, components: 3, exploited: 0, incomplete: 0, now: NOW }).state, 'stale', 'but stale data never proves a clean result');
});

test('security review: the README badge example pins the Action by a full commit SHA, with the version in a comment', () => {
  const readme = readFileSync(join(HERE, '..', 'README.md'), 'utf8');
  const section = readme.slice(readme.indexOf('## README badge'));
  const uses = [...section.slice(0, section.indexOf('\n## ', 5) > 0 ? section.indexOf('\n## ', 5) : undefined).matchAll(/uses: GautamTalksDev\/cra-clock@(\S+)(.*)/g)];
  assert.ok(uses.length >= 1);
  for (const [, ref, rest] of uses) {
    assert.match(ref, /^([0-9a-f]{40}|<full-40-character-commit-sha>)$/, `pinned by a full commit SHA, not ${ref}`);
    assert.match(rest, /^ # v\d+\.\d+\.\d+$/, 'the version is in a comment');
  }
});
