// Lockfile parsers -> components [{ ecosystem, name, version, purl, file, direct? }]. Zero dependencies.
// A file without its format's shape throws (reported as unreadable); entries that cannot be checked are counted in .skipped.

const enc = (s) => encodeURIComponent(s).replace(/%40/g, '@').replace(/%2F/g, '/');
const purl = {
  npm: (n, v) => `pkg:npm/${n.startsWith('@') ? '%40' + enc(n.slice(1)) : enc(n)}@${enc(v)}`,
  PyPI: (n, v) => `pkg:pypi/${enc(n.toLowerCase().replace(/[-_.]+/g, '-'))}@${enc(v)}`,
  Go: (n, v) => `pkg:golang/${n.split('/').map(enc).join('/')}@${enc(v)}`,
  'crates.io': (n, v) => `pkg:cargo/${enc(n)}@${enc(v)}`,
  RubyGems: (n, v) => `pkg:gem/${enc(n)}@${enc(v)}`,
  Packagist: (n, v) => `pkg:composer/${n.split('/').map(enc).join('/')}@${enc(v)}`,
  Maven: (n, v) => { const [g, a] = n.split(':'); return `pkg:maven/${enc(g)}/${enc(a)}@${enc(v)}`; },
};
const comp = (ecosystem, name, version, file, direct) => (name && version ? { ecosystem, name, version, purl: purl[ecosystem](name, version), file, ...(direct !== undefined ? { direct } : {}) } : null);

// Gate 16 Oct: each parser checks that the file has its format's shape (or throws: the file is unreadable), and counts the
// entries it saw but could not check (git, path, URL or unpinned sources). Those are a coverage note, never silently clean.
const done = (out, skipped = 0) => {
  const list = out.filter(Boolean);
  Object.defineProperty(list, 'skipped', { value: skipped + (out.length - list.length), enumerable: false });
  return list;
};
const SEMVERISH = /^v?\d[0-9A-Za-z.+_-]*$/;

export function npmLock(text, file = 'package-lock.json') {
  const j = JSON.parse(text);
  const out = [];
  let skipped = 0;
  if (j && j.packages && typeof j.packages === 'object') {
    const root = j.packages[''] || {};
    const directs = new Set([...Object.keys(root.dependencies || {}), ...Object.keys(root.devDependencies || {})]);
    for (const [path, p] of Object.entries(j.packages)) {
      if (!path) continue;
      if (!p || typeof p !== 'object') throw new Error('a package entry is not an object');
      if (p.link) continue;
      if (!path.includes('node_modules/')) continue; // a workspace folder: its own dependencies are listed separately
      const name = p.name || path.split('node_modules/').pop();
      if (!p.version || !SEMVERISH.test(p.version)) { skipped++; continue; }
      out.push(comp('npm', name, p.version, file, path === 'node_modules/' + name && directs.has(name)));
    }
  } else if (j && j.dependencies && typeof j.dependencies === 'object') {
    const walk = (deps, top) => { for (const [n, d] of Object.entries(deps || {})) { if (d && d.version && SEMVERISH.test(d.version)) out.push(comp('npm', n, d.version, file, top)); else skipped++; walk(d && d.dependencies, false); } };
    walk(j.dependencies, true);
  } else if (!(j && 'lockfileVersion' in j)) throw new Error('no packages or dependencies section');
  return done(out, skipped);
}

export function yarnLock(text, file = 'yarn.lock') {
  if (String(text).trim() && !/^# yarn lockfile v1/m.test(text) && !/^__metadata:/m.test(text) && !/^"?[^\s#][^\n]*@[^\n]*:\s*$/m.test(text)) throw new Error('not a yarn.lock');
  const out = [];
  let skipped = 0;
  let names = null;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line) && line.endsWith(':') && !line.startsWith('#') && !line.startsWith('__metadata')) {
      const raw = line.slice(0, -1).split(',').map((s) => s.trim().replace(/^"|"$/g, ''));
      // a patch entry (yarn berry) repeats a package that has its own npm entry
      if (raw.every((s) => s.includes('@patch:'))) { names = null; continue; }
      names = raw.map((s) => s.slice(0, s.lastIndexOf('@')) || s).map((s) => (s.includes('@npm:') ? s.slice(s.indexOf('@npm:') + 5) : s));
      if (!names[0] || /[:\s]/.test(names[0].replace(/^@/, ''))) { skipped++; names = null; }
    } else if (names && /^\s+version:?\s+/.test(line)) {
      const v = line.trim().replace(/^version:?\s+/, '').replace(/^"|"$/g, '');
      if (SEMVERISH.test(v)) out.push(comp('npm', names[0], v, file)); else skipped++;
      names = null;
    }
  }
  return done(out, skipped);
}

export function pnpmLock(text, file = 'pnpm-lock.yaml') {
  if (String(text).trim() && !/^lockfileVersion:/m.test(text)) throw new Error('not a pnpm-lock.yaml');
  const out = [];
  let skipped = 0;
  let inPk = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^(packages|snapshots):/.test(line)) { inPk = line.startsWith('packages') && !/\{\}\s*$/.test(line); continue; }
    if (/^\S/.test(line)) { inPk = false; continue; }
    if (!inPk || !/^ {2}\S.*:\s*$/.test(line)) continue;
    const key = line.trim().replace(/:\s*$/, '').replace(/^'|'$/g, '');
    // v6+: [/]name@version[(peers)]; v5: [host]/name/version[_peers]
    let m = key.match(/^\/?((?:@[^/@\s]+\/)?[^@\s/][^@\s]*)@([^():\s]+)/);
    if (!m) m = key.match(/^(?:[A-Za-z0-9.-]+\.[A-Za-z]{2,})?\/((?:@[^/@\s]+\/)?[^@\s/]+)\/(\d[^/():\s_]*)(?:_\S*)?$/);
    if (m && SEMVERISH.test(m[2])) out.push(comp('npm', m[1], m[2], file)); else skipped++;
  }
  return done(out, skipped);
}

export function requirements(text, file = 'requirements.txt') {
  const out = [];
  let skipped = 0;
  for (let line of text.split(/\r?\n/)) {
    line = line.replace(/(^|\s)#.*/, '').trim().replace(/\\$/, '').trim();
    if (!line || /^--?(hash|i|index-url|extra-index-url|f|find-links|trusted-host|no-index|pre|prefer-binary|only-binary|no-binary|require-hashes)\b/.test(line)) continue;
    const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+!-]+)\s*(;.*|--hash\S*.*)?$/);
    if (m) out.push(comp('PyPI', m[1], m[2], file, true)); else skipped++; // -r, -c, -e, >=, ~=, URL and bare names
  }
  return done(out, skipped);
}

export function poetryLock(text, file = 'poetry.lock') {
  if (String(text).trim() && !/^\[\[package\]\]/m.test(text) && !/^\[metadata\]/m.test(text) && !/^package\s*=\s*\[\s*\]/m.test(text)) throw new Error('not a poetry.lock');
  const out = [];
  let name = null;
  for (const line of text.split(/\r?\n/)) {
    if (line.trim() === '[[package]]') { name = null; continue; }
    const n = line.match(/^name\s*=\s*"([^"]+)"/); if (n) { name = n[1]; continue; }
    const v = line.match(/^version\s*=\s*"([^"]+)"/); if (v && name) { out.push(comp('PyPI', name, v[1], file)); name = null; }
  }
  return done(out);
}

export function pipfileLock(text, file = 'Pipfile.lock') {
  const j = JSON.parse(text), out = [];
  if (!j || typeof j !== 'object' || (!j._meta && !j.default && !j.develop)) throw new Error('not a Pipfile.lock');
  let skipped = 0;
  for (const sec of ['default', 'develop']) for (const [n, d] of Object.entries(j[sec] || {})) {
    const v = String((d && d.version) || '').replace(/^==/, '');
    if (v) out.push(comp('PyPI', n, v, file, sec === 'default')); else skipped++; // git, path or editable
  }
  return done(out, skipped);
}

export function goMod(text, file = 'go.mod') {
  if (String(text).trim() && !/^\s*module\s+\S+/m.test(text)) throw new Error('not a go.mod');
  const out = [];
  let skipped = 0;
  let block = null;
  for (let line of text.split(/\r?\n/)) {
    line = line.replace(/\/\/.*/, '').trim();
    const open = line.match(/^(require|replace)\s*\($/);
    if (open) { block = open[1]; continue; }
    if (block && line === ')') { block = null; continue; }
    if (block === 'replace' || /^replace\s/.test(line)) { if (line) skipped++; continue; } // a replaced module is not what OSV is asked about
    const m = (block ? line : line.replace(/^require\s+/, '')).match(/^(\S+)\s+(v\S+)$/);
    if ((block === 'require' || /^require\s/.test(line)) && m) out.push(comp('Go', m[1], m[2], file));
  }
  return done(out, skipped);
}

export function cargoLock(text, file = 'Cargo.lock') {
  if (String(text).trim() && !/^\[\[package\]\]/m.test(text) && !/^version\s*=\s*\d+/m.test(text)) throw new Error('not a Cargo.lock');
  const out = [];
  let name = null;
  for (const line of text.split(/\r?\n/)) {
    if (line.trim() === '[[package]]') { name = null; continue; }
    const n = line.match(/^name\s*=\s*"([^"]+)"/); if (n) { name = n[1]; continue; }
    const v = line.match(/^version\s*=\s*"([^"]+)"/); if (v && name) { out.push(comp('crates.io', name, v[1], file)); name = null; }
  }
  return done(out);
}

export function gemfileLock(text, file = 'Gemfile.lock') {
  if (String(text).trim() && !/^ {2}specs:/m.test(text)) throw new Error('not a Gemfile.lock');
  const out = [];
  let skipped = 0;
  let specs = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^ {2}specs:/.test(line)) { specs = true; continue; }
    if (/^\S/.test(line)) specs = false;
    if (!specs || !/^ {4}\S/.test(line)) continue;
    const m = line.match(/^ {4}([A-Za-z0-9_.-]+) \(([^)\s]+)\)$/);
    if (m) out.push(comp('RubyGems', m[1], m[2].replace(/-(?:x86|x64|x86_64|aarch64|arm|arm64|armv7|universal|java|jruby|mswin|mswin32|mingw|mingw32|darwin|linux|musl|freebsd)(?:[-_.][A-Za-z0-9_.-]*)?$/, ''), file));
    else skipped++;
  }
  return done(out, skipped);
}

/** Gradle dependency locking: "group:artifact:version=configurations" per line */
export function gradleLock(text, file = 'gradle.lockfile') {
  const out = [];
  let skipped = 0;
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('#') || /^empty=/.test(t)) continue;
    const m = t.match(/^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([A-Za-z0-9_.+-]+)=/);
    if (m) out.push(comp('Maven', `${m[1]}:${m[2]}`, m[3], file)); else skipped++;
  }
  return done(out, skipped);
}

export function composerLock(text, file = 'composer.lock') {
  const j = JSON.parse(text), out = [];
  if (!j || (!Array.isArray(j.packages) && !Array.isArray(j['packages-dev']))) throw new Error('not a composer.lock');
  for (const sec of ['packages', 'packages-dev']) for (const p of j[sec] || []) out.push(comp('Packagist', p && p.name, String((p && p.version) || '').replace(/^v/, ''), file, false));
  return done(out);
}

export const PARSERS = {
  'package-lock.json': npmLock, 'npm-shrinkwrap.json': npmLock, 'yarn.lock': yarnLock, 'pnpm-lock.yaml': pnpmLock,
  'requirements.txt': requirements, 'poetry.lock': poetryLock, 'Pipfile.lock': pipfileLock, 'go.mod': goMod,
  'Cargo.lock': cargoLock, 'Gemfile.lock': gemfileLock, 'composer.lock': composerLock, 'gradle.lockfile': gradleLock,
};

/** guess the lockfile format from its content, for renamed files (e.g. "package-lock (1).json"); null if unknown */
export function sniff(text) {
  const t = String(text || '').slice(0, 200_000);
  const head = t.trimStart();
  if (head.startsWith('{')) {
    let j; try { j = JSON.parse(t); } catch { return null; }
    if (j && typeof j === 'object') {
      if ('lockfileVersion' in j) return 'package-lock.json';
      if (j._meta && (j.default || j.develop)) return 'Pipfile.lock';
      if (Array.isArray(j.packages) && ('content-hash' in j || '_readme' in j)) return 'composer.lock';
    }
    return null;
  }
  if (/^lockfileVersion:/m.test(t) && /^(packages|importers|snapshots):/m.test(t)) return 'pnpm-lock.yaml';
  if (/^# yarn lockfile v1/m.test(t) || /^__metadata:/m.test(t)) return 'yarn.lock';
  if (/^module\s+\S+/m.test(t) && /^go\s+\d/m.test(t)) return 'go.mod';
  if (/^GEM\r?\n\s+remote:/m.test(t) && /^ {2}specs:/m.test(t)) return 'Gemfile.lock';
  if (/^\[\[package\]\]/m.test(t)) return /^python-versions\s*=/m.test(t) ? 'poetry.lock' : 'Cargo.lock';
  if (/^# This is a Gradle generated file/m.test(t) || /^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+:[A-Za-z0-9_.+-]+=\S/m.test(t)) return 'gradle.lockfile';
  if (/^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?\s*==\s*\S+/m.test(t)) return 'requirements.txt';
  return null;
}

/** true only for the lockfile names in PARSERS itself; a file called "constructor" or "toString" must not reach Object.prototype */
export const isLockfileName = (name) => Object.hasOwn(PARSERS, name);

/** like parseFile, but it says when the file could not be read as its format: { components, error, skipped } */
export function parseFileChecked(basename, text, path = basename) {
  if (!isLockfileName(basename)) return { components: [], error: null, skipped: 0 };
  try {
    const components = PARSERS[basename](text, path);
    return { components, error: null, skipped: components.skipped || 0 };
  } catch (e) { return { components: [], error: String((e && e.message) || e).slice(0, 120), skipped: 0 }; }
}

export function parseFile(basename, text, path = basename) { return parseFileChecked(basename, text, path).components; }

/** de-duplicate by purl, keeping every file a component appears in */
export function dedupe(components) {
  const m = new Map();
  for (const c of components) {
    const e = m.get(c.purl);
    if (e) { if (!e.files.includes(c.file)) e.files.push(c.file); e.direct = e.direct || c.direct; }
    else m.set(c.purl, { ...c, files: [c.file] });
  }
  return [...m.values()];
}
