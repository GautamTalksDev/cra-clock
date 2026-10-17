// Release gate, round 1 (15 Oct 2026): what two fresh reviewers found in the badge, the share card and the Action, each
// with its regression test. The one rule under all of them: a check that did not read every lockfile, on current data,
// for every advisory, is never shown as clean.
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync, truncateSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { badgeState, badgeSvg, kevStale, readmeSnippet, BADGE_BRANCH } from '../src/badge.mjs';
import { run, findLockfiles, publishBadge, badgeTarget, issueTitle } from '../src/main.mjs';
import { issueBody, summary } from '../src/outputs.mjs';
import { osvDetails } from '../src/intel.mjs';
import { shownCve } from '../src/assess.mjs';
import { cardModel, cardText, cardVerdict, catalogDate, drawCard } from '../site/public/sharecard.mjs';
import { headline } from '../site/public/verdict.mjs';
import { kevJson } from './kev-fixture.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ENV = ['INPUT_OUTPUT-DIR', 'INPUT_GITHUB-TOKEN', 'INPUT_FAIL-ON', 'INPUT_EPSS-THRESHOLD', 'INPUT_OPEN-ISSUES', 'INPUT_ALLOW-INCOMPLETE-INTEL', 'INPUT_BADGE', 'INPUT_BADGE-BRANCH',
  'GITHUB_REPOSITORY', 'GITHUB_STEP_SUMMARY', 'GITHUB_OUTPUT', 'GITHUB_SERVER_URL', 'GITHUB_RUN_ID', 'GITHUB_EVENT_NAME', 'GITHUB_EVENT_PATH', 'GITHUB_REF', 'GITHUB_SHA', 'GITHUB_API_URL'];
beforeEach(() => { for (const k of ENV) delete process.env[k]; process.env['INPUT_OUTPUT-DIR'] = 'out'; });

const NOW = Date.parse('2026-10-12T09:00:00Z');
const LOG4J = 'GHSA-jfh8-c2jp-5v3q';
const HEAD = 'a'.repeat(40);

function net({ kevVersion = '2026.10.06', vuln = null, osvVulns = null } = {}) {
  const calls = [];
  const fetcher = async (url, init = {}) => {
    calls.push({ url, init });
    if (url.endsWith('/querybatch')) {
      const q = JSON.parse(init.body).queries;
      return Response.json({ results: q.map((x) => ({ vulns: osvVulns ? osvVulns(x.package.purl) : x.package.purl.includes('log4j') ? [{ id: LOG4J }] : [] })) });
    }
    if (url.includes('/vulns/')) return Response.json(vuln ? vuln(decodeURIComponent(url.split('/vulns/')[1])) : { id: LOG4J, aliases: ['CVE-2021-44228'], summary: 'Log4Shell' });
    if (url.includes('known_exploited')) return Response.json(kevJson([{ cveID: 'CVE-2021-44228', dateAdded: '2021-12-10' }], { catalogVersion: kevVersion }));
    if (url.includes('api.first.org')) return Response.json({ status: 'OK', total: 1, data: [{ cve: 'CVE-2021-44228', epss: '0.97', percentile: '0.999' }] });
    throw new Error('unexpected ' + url);
  };
  return { fetcher, calls };
}
function repo(files) {
  const root = mkdtempSync(join(tmpdir(), 'cra-g1-'));
  for (const [name, text] of Object.entries(files)) { mkdirSync(dirname(join(root, name)), { recursive: true }); writeFileSync(join(root, name), text); }
  return root;
}
const CLEAN = { 'requirements.txt': 'requests==2.32.0\n' };
const LOG4J_LOCK = { 'gradle.lockfile': 'org.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath\norg.apache.logging.log4j:log4j-api:2.14.1=runtimeClasspath\n' };
const quiet = { log: () => {}, retryDelayMs: 0, now: NOW };
const readBadge = (root) => JSON.parse(readFileSync(join(root, 'out', 'badge.json'), 'utf8'));
const report = (root) => readFileSync(join(root, 'out', 'report.md'), 'utf8');

// ============================================================ a check that did not read everything is not clean

test('gate 1: a lockfile that cannot be parsed makes the check incomplete: not a clean badge, not exit 0', async () => {
  process.env.INPUT_BADGE = 'true';
  process.env.GITHUB_OUTPUT = join(tmpdir(), 'cra-g1-out-' + process.pid);
  writeFileSync(process.env.GITHUB_OUTPUT, '');
  const root = repo({ ...CLEAN, 'web/package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/x': null } }) });
  const r = await run({ root, fetcher: net().fetcher, ...quiet });
  assert.equal(r.coverage.length, 1);
  assert.match(r.coverage[0], /1 lockfile could not be read or parsed \(first: web\/package-lock\.json\)/);
  assert.equal(readBadge(root).message, 'check incomplete, 12 Oct 2026');
  assert.equal(readBadge(root).color, 'lightgrey');
  assert.ok(report(root).includes('### Partly checked: not confirmed clean'));
  assert.ok(!report(root).includes('### No actively exploited vulnerabilities'));
  assert.match(readFileSync(process.env.GITHUB_OUTPUT, 'utf8'), /^coverage=partial$/m);
  assert.equal(r.fail, true);
  assert.ok(r.reasons.some((x) => /The check was incomplete/.test(x)));
  // the same result with allow-incomplete-intel does not fail the job, but is still not shown as clean
  process.env['INPUT_ALLOW-INCOMPLETE-INTEL'] = 'true';
  const root2 = repo({ ...CLEAN, 'package-lock.json': '{ this is a merge conflict' });
  const r2 = await run({ root: root2, fetcher: net().fetcher, ...quiet });
  assert.equal(r2.fail, false);
  assert.equal(readBadge(root2).message, 'check incomplete, 12 Oct 2026');
});

test('gate 1: the walk says what it could not read: more lockfiles than the limit, a file over 50 MB; deep folders are found', () => {
  const root = repo({ 'a/requirements.txt': 'x==1\n', 'b/requirements.txt': 'y==1\n', 'c/requirements.txt': 'z==1\n' });
  const capped = findLockfiles(root, 2);
  assert.equal(capped.length, 2);
  assert.deepEqual([...capped.coverage], ['more than 2 lockfiles were found and only the first 2 were read']);
  assert.equal(Object.keys(capped).join(','), '0,1', 'the list itself is still a plain array');
  const big = repo({ 'ok/requirements.txt': 'x==1\n' });
  writeFileSync(join(big, 'gradle.lockfile'), '');
  truncateSync(join(big, 'gradle.lockfile'), 51 * 1024 * 1024);
  const f = findLockfiles(big);
  assert.equal(f.length, 1);
  assert.match(f.coverage[0], /1 lockfile is over 50 MB and was not read/);
  const deep = repo({ 'a/b/c/d/e/f/g/h/i/j/k/requirements.txt': 'x==1\n' });
  const d = findLockfiles(deep);
  assert.equal(d.length, 1, 'a lockfile eleven folders down is found (it used to be skipped silently below eight)');
  assert.deepEqual([...d.coverage], []);
  assert.deepEqual([...findLockfiles(repo(CLEAN)).coverage], []);
});

test('gate 1: no lockfile, or none with components, is never headlined as "no actively exploited vulnerabilities"', async () => {
  process.env.INPUT_BADGE = 'true';
  let root = repo({ 'README.md': 'nothing to scan' });
  const r = await run({ root, fetcher: net().fetcher, ...quiet });
  assert.equal(r.fail, false);
  assert.ok(report(root).includes('### No lockfiles found') && report(root).includes('**not** a clean result'));
  assert.equal(readBadge(root).message, 'no lockfiles found, 12 Oct 2026');
  root = repo({ 'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'x' } } }) });
  await run({ root, fetcher: net().fetcher, ...quiet });
  assert.ok(report(root).includes('### No components found'));
  assert.ok(!report(root).includes('### No actively exploited vulnerabilities'));
  // gate 16 Oct: a file that parses but is not a lockfile is unreadable, so the check is incomplete
  root = repo({ 'package-lock.json': '{}' });
  await run({ root, fetcher: net().fetcher, ...quiet });
  assert.ok(!report(root).includes('### No actively exploited vulnerabilities'));
});

// ============================================================ stale data, exploited and stale, the CVE, the count

test('gate 1: a stale KEV catalog is said everywhere (summary, output, log), and never hides an exploited component', async () => {
  const logs = [];
  process.env.GITHUB_OUTPUT = join(tmpdir(), 'cra-g1-out2-' + process.pid);
  writeFileSync(process.env.GITHUB_OUTPUT, '');
  let root = repo(CLEAN);
  const r = await run({ root, fetcher: net({ kevVersion: '2026.09.20' }).fetcher, ...quiet, log: (m) => logs.push(m) });
  assert.equal(r.kevStale, true);
  assert.ok(report(root).includes('### Could not confirm exploitation status') && !report(root).includes('### No actively exploited vulnerabilities'), 'no badge needed for that');
  assert.match(readFileSync(process.env.GITHUB_OUTPUT, 'utf8'), /^kev-status=stale$/m);
  assert.ok(logs.some((l) => /could not confirm exploitation status: the CISA KEV catalog is more than 14 days old/.test(l)), logs.join(' | '));
  process.env.INPUT_BADGE = 'true';
  root = repo(LOG4J_LOCK);
  const v = await run({ root, fetcher: net({ kevVersion: '2026.09.20' }).fetcher, ...quiet });
  assert.equal(v.findings.filter((f) => f.tier === 'exploited').length, 2);
  assert.equal(readBadge(root).color, 'red', 'a hit in a stale catalog is still a hit');
  assert.ok(report(root).includes('actively exploited vulnerabilit'));
});

test('gate 1: the exploited count is distinct vulnerabilities: one CVE in two components is one vulnerability', async () => {
  process.env.INPUT_BADGE = 'true';
  const root = repo(LOG4J_LOCK);
  const r = await run({ root, fetcher: net().fetcher, ...quiet });
  assert.equal(r.findings.filter((f) => f.tier === 'exploited').length, 2, 'two findings (component and vulnerability)');
  assert.equal(readBadge(root).message, '1 actively exploited vulnerability, checked 12 Oct 2026');
  assert.ok(report(root).includes('### 1 actively exploited vulnerability: the CRA Article 14 clock is running (2 affected components)'));
  const cm = cardModel({ kind: 'exploited', components: 2, advisories: 2, likely: 0, exploited: [{ name: 'a', version: '1', cve: 'CVE-2021-44228' }, { name: 'b', version: '1', cve: 'CVE-2021-44228' }], catalogVersion: '2026.10.06' });
  assert.match(cm.stats, /^1 vulnerability in CISA KEV/);
});

test('gate 1: the CVE a person reads is the one that is in KEV, not the first CVE of the advisory', async () => {
  const vuln = () => ({ id: LOG4J, aliases: ['CVE-2020-1111', 'CVE-2021-44228'], summary: 'two CVEs' });
  process.env['INPUT_FAIL-ON'] = 'never';
  const root = repo(LOG4J_LOCK);
  const r = await run({ root, fetcher: net({ vuln }).fetcher, ...quiet });
  const f = r.findings.find((x) => x.tier === 'exploited');
  assert.equal(shownCve(f), 'CVE-2021-44228');
  assert.match(issueTitle(f), /actively exploited CVE-2021-44228 in/);
  const body = issueBody(f, { awareAt: '2026-10-12T08:00:00.000Z', product: 'p', runUrl: '', now: NOW });
  assert.ok(body.includes('| Vulnerability | CVE-2021-44228 ') && !/CVE-2020-1111/.test(body.split('### References')[0].replace(/<!--.*?-->/s, '').split('| EPSS')[0]));
  assert.ok(report(root).includes('CVE-2021-44228') && !/\| CVE-2020-1111 \|/.test(report(root)));
});

// ============================================================ OSV answers that are not a real answer

test('gate 1: an empty, id-less or foreign advisory answer is a failed lookup, never "known"', async () => {
  for (const vuln of [() => ({}), () => ({ summary: 'no id' }), () => ({ id: 'SOMETHING-ELSE' })]) {
    const m = await osvDetails([LOG4J], net({ vuln }).fetcher);
    assert.equal(m.get(LOG4J).incomplete, true);
  }
  const root = repo(LOG4J_LOCK);
  const r = await run({ root, fetcher: net({ vuln: () => ({}) }).fetcher, ...quiet });
  assert.ok(r.findings.every((f) => f.tier === 'intel-incomplete'), 'amber, not green');
  assert.equal(r.fail, true);
  // a KEV CVE that is the 55th alias is still found
  const aliases = [...Array.from({ length: 54 }, (_, i) => `CVE-2019-${1000 + i}`), 'CVE-2021-44228'];
  const r2 = await run({ root: repo(LOG4J_LOCK), fetcher: net({ vuln: () => ({ id: LOG4J, aliases, summary: 'many' }) }).fetcher, ...quiet });
  assert.ok(r2.findings.some((f) => f.tier === 'exploited'));
  // an advisory without an id in the list stops the check
  await assert.rejects(run({ root: repo(LOG4J_LOCK), fetcher: net({ osvVulns: () => [{}] }).fetcher, ...quiet }), /advisory without an id/);
});

// ============================================================ publishing the badge

test('gate 1: only push, schedule and manual runs of the default branch, and only while the checked commit is still its head', async () => {
  const gh = (head) => async (url, init = {}) => {
    const p = url.slice('https://api.github.com'.length);
    if (p === '/repos/o/r') return Response.json({ default_branch: 'main' });
    if (p === '/repos/o/r/git/ref/heads/main') return Response.json({ object: { sha: head } });
    throw new Error('unexpected ' + p);
  };
  const env = { GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main', GITHUB_SHA: HEAD };
  assert.deepEqual(await badgeTarget(gh(HEAD), 't', 'o/r', env), { ok: true });
  // a re-run of an old run: the checkout is the old commit, the head has moved on
  assert.match((await badgeTarget(gh('b'.repeat(40)), 't', 'o/r', env)).skip, /aaaaaaa, which is not the head of main now/);
  assert.match((await badgeTarget(gh(HEAD), 't', 'o/r', { ...env, GITHUB_SHA: '' })).skip, /commit of this run is not known/);
  assert.match((await badgeTarget(async () => { throw new Error('down'); }, 't', 'o/r', env)).skip, /default branch could not be determined|not the head/);
});

test('gate 1: a newer result already on the badge branch is never overwritten, and a branch with other files is never written', async () => {
  const BASE = 'b'.repeat(40), TREE = 'e'.repeat(40);
  const make = ({ tip, extra = [] }) => {
    const writes = [];
    const fetcher = async (url, init = {}) => {
      const method = init.method || 'GET', p = url.slice('https://api.github.com'.length);
      if (method === 'GET' && p === '/repos/o/r/git/ref/heads/cra-clock-badge') return Response.json({ object: { sha: BASE } });
      if (method === 'GET' && p === `/repos/o/r/git/commits/${BASE}`) return Response.json({ tree: { sha: TREE }, message: tip });
      if (method === 'GET' && p === `/repos/o/r/git/trees/${TREE}`) return Response.json({ tree: [{ path: 'badge.svg', sha: 'old' }, ...extra.map((x) => ({ path: x, sha: 'x'.repeat(40) }))] });
      writes.push(`${method} ${p}`);
      if (p.endsWith('/git/trees')) return Response.json({ sha: 'n'.repeat(40) });
      if (p.endsWith('/git/commits')) return Response.json({ sha: 'c'.repeat(40) });
      return Response.json({});
    };
    return { fetcher, writes };
  };
  const FILES = [{ path: 'badge.svg', content: '<svg/>' }, { path: 'badge.json', content: '{}' }];
  const newer = make({ tip: 'CRA Clock badge: x\n\nChecked 2026-10-12T10:00:00.000Z at ' + HEAD + '.' });
  assert.deepEqual(await publishBadge(newer.fetcher, 't', 'o/r', 'cra-clock-badge', FILES, 'm', { checkedAt: NOW }), { newer: true });
  assert.deepEqual(newer.writes, [], 'nothing was written');
  const older = make({ tip: 'CRA Clock badge: x\n\nChecked 2026-10-12T08:00:00.000Z.' });
  assert.equal((await publishBadge(older.fetcher, 't', 'o/r', 'cra-clock-badge', FILES, 'm', { checkedAt: NOW })).committed, 'c'.repeat(40));
  const code = make({ tip: 'x', extra: ['src'] });
  await assert.rejects(publishBadge(code.fetcher, 't', 'o/r', 'cra-clock-badge', FILES, 'm', { checkedAt: NOW }), /holds other files \(src\)/);
  assert.deepEqual(code.writes, []);
});

test('gate 1: the GitHub API is the runner\'s own (GITHUB_API_URL, https only), every call has a timeout, and the token never goes elsewhere', async () => {
  const seen = [];
  const f = async (url, init = {}) => { seen.push({ url, signal: init.signal }); return Response.json({ default_branch: 'main' }); };
  process.env.GITHUB_API_URL = 'https://ghe.example.com/api/v3';
  await badgeTarget(f, 't', 'o/r', { GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main', GITHUB_SHA: HEAD });
  assert.ok(seen.length >= 1 && seen.every((s) => s.url.startsWith('https://ghe.example.com/api/v3/repos/o/r')), JSON.stringify(seen.map((s) => s.url)));
  assert.ok(seen.every((s) => s.signal instanceof AbortSignal), 'a timeout on every call');
  seen.length = 0;
  for (const bad of ['http://ghe.example.com/api/v3', 'https://user:pw@evil.example/x', 'https://evil.example/a b', 'javascript:alert(1)']) {
    process.env.GITHUB_API_URL = bad;
    await badgeTarget(f, 't', 'o/r', { GITHUB_EVENT_NAME: 'push', GITHUB_REF: 'refs/heads/main', GITHUB_SHA: HEAD });
  }
  assert.ok(seen.length >= 4 && seen.every((s) => s.url.startsWith('https://api.github.com/')), 'anything else falls back to api.github.com');
});

// ============================================================ the badge itself

test('gate 1: a branch name must be a valid git ref; owners with an underscore work; amber text has enough contrast; no invalid XML characters', () => {
  for (const b of ['cra-clock..x', 'cra-clock.lock', 'cra-clock.', 'cra-clock-x.lock']) assert.ok(!BADGE_BRANCH.test(b), b);
  for (const b of ['cra-clock', 'cra-clock-badge', 'cra-clock.v2', 'cra-clock_ok']) assert.ok(BADGE_BRANCH.test(b), b);
  assert.ok(readmeSnippet('octo_cat/repo', 'cra-clock-badge'));
  const amber = badgeState({ lockfiles: 1, components: 3, exploited: 0, incomplete: 2, now: NOW });
  const lum = (hex) => { const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
  assert.ok(1.05 / (lum(amber.hex) + 0.05) >= 4.5, `contrast of ${amber.hex} with white`);
  const svg = badgeSvg(amber, { catalogVersion: 'a' + String.fromCharCode(0xffff, 0xfffe, 1) + 'b' });
  assert.ok(![...svg].some((ch) => [0xffff, 0xfffe, 1].includes(ch.charCodeAt(0))), 'no characters XML 1.0 forbids');
  assert.equal(badgeState({ lockfiles: 1, components: 3, exploited: 0, incomplete: 0, partial: 1, now: NOW }).state, 'partial');
  assert.equal(badgeState({ lockfiles: 1, components: 3, exploited: 2, incomplete: 0, partial: 1, now: NOW }).state, 'exploited');
});

test('gate 1: a catalog version that is not a real, past calendar day cannot vouch for anything', () => {
  for (const v of ['2099.01.01', '2026.13.45', '2026.02.31', '2026.10.14', '', undefined]) assert.equal(kevStale(v, NOW), true, String(v));
  assert.equal(kevStale('2026.10.12', NOW), false);
  assert.equal(kevStale('2026.10.13', NOW), false, 'tomorrow in UTC is within a day of clock skew');
  assert.equal(catalogDate('2026.13.45', NOW), null);
  assert.equal(catalogDate('2099.01.01', NOW), null);
  assert.ok(catalogDate('2026.10.09', NOW) > 0);
  assert.equal(cardVerdict({ kevKnown: true, kevStale: false, catalogVersion: '2099.01.01', truncated: false, review: 0, exploitedComponents: 0, now: NOW }).ok, false);
});

// ============================================================ the page and its card

test('gate 1: the page headline is not clean when the check was not complete; the card says what was really sent', () => {
  assert.equal(headline({ exploited: 0, advisories: 3, kevKnown: true, complete: false }), 'Partly checked. Not confirmed clean.');
  assert.equal(headline({ exploited: 0, advisories: 0, kevKnown: true, complete: false }), 'Partly checked. Not confirmed clean.');
  assert.equal(headline({ exploited: 2, advisories: 3, kevKnown: true, complete: false }), '2 actively exploited. Your clock would be running.');
  assert.equal(headline({ exploited: 0, advisories: 0, kevKnown: true }), 'No known vulnerabilities.');
  const m = cardModel({ kind: 'clear', components: 3, advisories: 0, likely: 0, catalogVersion: '2026.10.06' }, { now: new Date(NOW) });
  assert.ok(!/never left/i.test(cardText(m)) && /not uploaded to CRA Clock/.test(cardText(m)) && /OSV\.dev/.test(cardText(m)));
  const src = readFileSync(join(HERE, '..', 'site', 'public', 'sharecard.mjs'), 'utf8');
  assert.ok(!/never left my browser/.test(src));
  const land = readFileSync(join(HERE, '..', 'site', 'public', 'landing.js'), 'utf8');
  assert.ok(land.indexOf('all.sort(') > 0 && land.indexOf('all.sort(') < land.indexOf('const seen = new Set(), out = []'), 'sorted by tier before one row per component and CVE is kept');
  assert.match(land, /scannedAt: new Date\(\)/, 'the card shows the time of the check');
  assert.match(land, /now: s\.scannedAt/);
});

test('gate 1: the card draws on a browser without roundRect', () => {
  const calls = [];
  const ctx = new Proxy({}, { get: (_, k) => (k === 'roundRect' ? undefined : k === 'measureText' ? () => ({ width: 10 }) : (...a) => { calls.push(String(k)); return k === 'createLinearGradient' ? { addColorStop() {} } : undefined; }), set: () => true });
  const m = cardModel({ kind: 'clear', components: 3, advisories: 0, likely: 0, catalogVersion: '2026.10.06' }, { now: new Date(NOW) });
  drawCard(ctx, m);
  assert.ok(calls.includes('arcTo') && calls.includes('closePath'));
});

test('gate 1: the summary headline for every state', () => {
  const none = { files: ['x'], kevMeta: { catalogVersion: '2026.10.06' } };
  const comps = [{ name: 'a' }];
  assert.ok(summary([], comps, none).includes('### No actively exploited vulnerabilities'));
  assert.ok(summary([], comps, { ...none, kevStale: true }).includes('### Could not confirm exploitation status'));
  assert.ok(summary([], comps, { ...none, coverage: ['1 lockfile could not be read or parsed (first: a)'] }).includes('### Partly checked: not confirmed clean'));
  assert.ok(summary([], [], { ...none, files: [] }).includes('### No lockfiles found'));
  assert.ok(summary([], [], none).includes('### No components found'));
});
