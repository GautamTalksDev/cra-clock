import test from 'node:test';
import assert from 'node:assert/strict';
import { parseFileChecked } from '../src/lockfiles.mjs';

const NL = String.fromCharCode(10);
const lines = (...l) => l.join(NL) + NL;

test('gate 16 Oct: a non-empty lockfile that yields nothing, or a pnpm key it cannot read, is an error, never complete', () => {
  assert.ok(parseFileChecked('package-lock.json', '{}').error);
  assert.ok(parseFileChecked('Cargo.lock', lines('# nothing here', 'version = 3')).error);
  assert.ok(parseFileChecked('pnpm-lock.yaml', lines("lockfileVersion: '9.0'", 'packages:', '  weird-key-without-version:', '    resolution: {}')).error);
  assert.equal(parseFileChecked('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages: { '': {} } })).error, null);
  assert.equal(parseFileChecked('go.mod', lines('module x', '', 'go 1.22')).error, null);
});

test('gate 16 Oct: pnpm v5 keys are read', () => {
  const r = parseFileChecked('pnpm-lock.yaml', lines('lockfileVersion: 5.4', 'packages:', '  /lodash/4.17.20:', '    resolution: {}', '  /@babel/core/7.0.0_abc:', '    resolution: {}'));
  assert.equal(r.error, null);
  assert.deepEqual(r.components.map((c) => c.purl), ['pkg:npm/lodash@4.17.20', 'pkg:npm/%40babel/core@7.0.0']);
});

test('gate 16 Oct: Gemfile.lock platform gems are checked under their plain version', () => {
  const t = lines('GEM', '  remote: https://rubygems.org/', '  specs:', '    nokogiri (1.13.0-x86_64-linux)', '    ffi (1.15.5-x64-mingw-ucrt)', '    rack (2.2.3)');
  assert.deepEqual(parseFileChecked('Gemfile.lock', t).components.map((c) => c.purl), ['pkg:gem/nokogiri@1.13.0', 'pkg:gem/ffi@1.15.5', 'pkg:gem/rack@2.2.3']);
});

test('gate 16 Oct: yarn aliases are checked as the real package', () => {
  const t = lines('# yarn lockfile v1', '', '"foo@npm:lodash@^4":', '  version "4.17.20"', '', '"bar@npm:@babel/core@^7":', '  version "7.0.0"');
  assert.deepEqual(parseFileChecked('yarn.lock', t).components.map((c) => c.purl), ['pkg:npm/lodash@4.17.20', 'pkg:npm/%40babel/core@7.0.0']);
});
