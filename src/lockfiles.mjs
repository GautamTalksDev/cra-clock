// Lockfile parsers -> components [{ ecosystem, name, version, purl, file, direct? }]. Zero dependencies.
// Each parser is defensive: malformed input yields fewer components, never an exception that stops the scan.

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

export function npmLock(text, file = 'package-lock.json') {
  const j = JSON.parse(text);
  const out = [];
  if (j.packages) {
    const root = j.packages[''] || {};
    const directs = new Set([...Object.keys(root.dependencies || {}), ...Object.keys(root.devDependencies || {})]);
    for (const [path, p] of Object.entries(j.packages)) {
      if (!path || p.link) continue;
      const name = p.name || path.split('node_modules/').pop();
      out.push(comp('npm', name, p.version, file, path === 'node_modules/' + name && directs.has(name)));
    }
  } else if (j.dependencies && typeof j.dependencies === 'object') {
    const walk = (deps, top) => { for (const [n, d] of Object.entries(deps || {})) { out.push(comp('npm', n, d.version, file, top)); walk(d.dependencies, false); } };
    walk(j.dependencies, true);
  } else throw new Error('no packages or dependencies section');
  return out.filter(Boolean);
}

export function yarnLock(text, file = 'yarn.lock') {
  const out = [];
  let names = null;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line) && line.endsWith(':') && !line.startsWith('#') && !line.startsWith('__metadata')) {
      names = line.slice(0, -1).split(',').map((s) => s.trim().replace(/^"|"$/g, '')).map((s) => s.slice(0, s.lastIndexOf('@')) || s)
        .map((s) => (s.includes('@npm:') ? s.slice(s.indexOf('@npm:') + 5) : s));
    } else if (names && /^\s+version:?\s+/.test(line)) {
      const v = line.trim().replace(/^version:?\s+/, '').replace(/^"|"$/g, '');
      out.push(comp('npm', names[0], v, file));
      names = null;
    }
  }
  return out.filter(Boolean);
}

export function pnpmLock(text, file = 'pnpm-lock.yaml') {
  const out = [];
  let inPk = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^(packages|snapshots):\s*$/.test(line)) { inPk = line.startsWith('packages'); continue; }
    if (/^\S/.test(line)) { inPk = false; continue; }
    if (!inPk) continue;
    const m = line.match(/^ {2}'?\/?((?:@[^/@\s]+\/)?[^@\s/][^@\s]*)@([^():'\s]+)/) ||
      line.match(/^ {2}'?\/((?:@[^/@\s]+\/)?[^@\s/]+)\/(\d[^/():'\s_]*)(?:_[^:'\s]*)?'?:\s*$/);
    if (m) out.push(comp('npm', m[1], m[2], file));
    else if (/^ {2}\S.*:\s*$/.test(line)) throw new Error('a package key could not be read');
  }
  return out.filter(Boolean);
}

export function requirements(text, file = 'requirements.txt') {
  const out = [];
  for (let line of text.split(/\r?\n/)) {
    line = line.replace(/#.*/, '').trim();
    const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+!-]+)/);
    if (m) out.push(comp('PyPI', m[1], m[2], file, true));
  }
  return out.filter(Boolean);
}

export function poetryLock(text, file = 'poetry.lock') {
  const out = [];
  let name = null;
  for (const line of text.split(/\r?\n/)) {
    if (line.trim() === '[[package]]') { name = null; continue; }
    const n = line.match(/^name\s*=\s*"([^"]+)"/); if (n) { name = n[1]; continue; }
    const v = line.match(/^version\s*=\s*"([^"]+)"/); if (v && name) { out.push(comp('PyPI', name, v[1], file)); name = null; }
  }
  return out.filter(Boolean);
}

export function pipfileLock(text, file = 'Pipfile.lock') {
  const j = JSON.parse(text), out = [];
  for (const sec of ['default', 'develop']) for (const [n, d] of Object.entries(j[sec] || {})) {
    const v = (d.version || '').replace(/^==/, '');
    out.push(comp('PyPI', n, v, file, sec === 'default'));
  }
  return out.filter(Boolean);
}

export function goMod(text, file = 'go.mod') {
  const out = [];
  let block = false;
  for (let line of text.split(/\r?\n/)) {
    line = line.replace(/\/\/.*/, '').trim();
    if (/^require\s*\($/.test(line)) { block = true; continue; }
    if (block && line === ')') { block = false; continue; }
    const m = (block ? line : line.replace(/^require\s+/, '')).match(/^(\S+)\s+(v\S+)$/);
    if ((block || /^require\s/.test(line)) && m) out.push(comp('Go', m[1], m[2], file));
  }
  return out.filter(Boolean);
}

export function cargoLock(text, file = 'Cargo.lock') {
  const out = [];
  let name = null;
  for (const line of text.split(/\r?\n/)) {
    if (line.trim() === '[[package]]') { name = null; continue; }
    const n = line.match(/^name\s*=\s*"([^"]+)"/); if (n) { name = n[1]; continue; }
    const v = line.match(/^version\s*=\s*"([^"]+)"/); if (v && name) { out.push(comp('crates.io', name, v[1], file)); name = null; }
  }
  return out.filter(Boolean);
}

export function gemfileLock(text, file = 'Gemfile.lock') {
  const out = [];
  let specs = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^ {2}specs:/.test(line)) { specs = true; continue; }
    if (/^\S/.test(line)) specs = false;
    const m = specs && line.match(/^ {4}([A-Za-z0-9_.-]+) \(([^)\s]+)\)$/);
    if (m) out.push(comp('RubyGems', m[1], m[2].replace(/-(?:x86|x64|x86_64|aarch64|arm|arm64|armv7|universal|java|jruby|mswin|mswin32|mingw|mingw32|darwin|linux|musl|freebsd)(?:[-_.][A-Za-z0-9_.-]*)?$/, ''), file));
  }
  return out.filter(Boolean);
}

/** Gradle dependency locking: "group:artifact:version=configurations" per line */
export function gradleLock(text, file = 'gradle.lockfile') {
  const out = [];
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+):([A-Za-z0-9_.+-]+)=/);
    if (m) out.push(comp('Maven', `${m[1]}:${m[2]}`, m[3], file));
  }
  return out.filter(Boolean);
}

export function composerLock(text, file = 'composer.lock') {
  const j = JSON.parse(text), out = [];
  for (const sec of ['packages', 'packages-dev']) for (const p of j[sec] || []) out.push(comp('Packagist', p.name, String(p.version || '').replace(/^v/, ''), file, false));
  return out.filter(Boolean);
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

// a lockfile that really lists no dependencies (only the project itself)
function emptyOk(basename, text) {
  if (!String(text || '').trim()) return true;
  if (basename === 'package-lock.json' || basename === 'npm-shrinkwrap.json') {
    try { const j = JSON.parse(text); return !!(j.packages && Object.keys(j.packages).every((k) => k === '')) || !!(j.dependencies && !Object.keys(j.dependencies).length); } catch { return false; }
  }
  if (basename === 'go.mod') return !/^\s*require\b/m.test(text);
  return false;
}

/** like parseFile, but it says when the file could not be read as its format: { components, error } */
export function parseFileChecked(basename, text, path = basename) {
  if (!isLockfileName(basename)) return { components: [], error: null };
  try {
    const components = PARSERS[basename](text, path);
    if (!components.length && basename !== 'requirements.txt' && !emptyOk(basename, text)) return { components, error: 'no components could be read from a non-empty file' };
    return { components, error: null };
  } catch (e) { return { components: [], error: String((e && e.message) || e).slice(0, 120) }; }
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
