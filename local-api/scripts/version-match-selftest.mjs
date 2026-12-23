// Autoteste sem banco do comparador de versões (src/version-match.ts).
// Uso: npx tsx scripts/version-match-selftest.mjs
import assert from 'node:assert/strict';
import {
  parseVersion,
  compareVersions,
  checkVersionAgainstRanges
} from '../src/version-match.ts';

const lt = (a, b) => assert.ok(compareVersions(a, b) < 0, `${a} < ${b}`);
const eq = (a, b) => assert.equal(compareVersions(a, b), 0, `${a} == ${b}`);

// ordem
lt('3.8.2', '3.8.3');
lt('3.8.9', '3.8.10');
lt('1.9', '1.10.0');
eq('1.2', '1.2.0');
eq('v3.0.2', '3.0.2');
eq('openssl-3.0.2', '3.0.2');
eq('pkg@1.4.0', '1.4.0');
lt('2.0.0-rc1', '2.0.0');
lt('2.0.0-alpha', '2.0.0-beta1');
lt('1.2.3', '1.2.3-1'); // como _NUMS_RE de version_compare.py
lt('2.0.0-beta2', '2.0.0-rc1');
lt('2.0.0-rc1', '2.0.0-rc2');
lt('1.9.9', '2.0.0-rc1');
lt('1.1.1v', '1.1.1w');
lt('1.1.1', '1.1.1a');
lt('2.4.4', '2.4.4-p1');
lt('2.4.4-p1', '2.4.4-p2');
eq('1.0.0+build.5', '1.0.0');
// não analisáveis
for (const bad of ['', 'abc', 'latest', '1.0-weird', null, undefined, 3]) {
  assert.equal(parseVersion(bad), null, String(bad));
}

const R = (range_type, introduced, fixed, last_affected, source = 'nvd') => ({
  range_type,
  introduced,
  fixed,
  last_affected,
  source
});
const check = (version, ranges, compares = []) =>
  checkVersionAgainstRanges('CVE-0000-0001', version, ranges, compares);

// fixed exclusivo, introduced inclusivo
const semver = [R('SEMVER', '3.7.0', '3.8.3', null)];
assert.equal(check('3.8.2', semver).verdict, 'affected');
assert.equal(check('3.7.0', semver).verdict, 'affected');
assert.equal(check('3.8.3', semver).verdict, 'not_affected');
assert.equal(check('3.6.9', semver).verdict, 'not_affected');
assert.deepEqual(check('3.8.2', semver).fixed_versions, ['3.8.3']);
// rc da versão corrigida ainda é afetado
assert.equal(check('3.8.3-rc1', semver).verdict, 'affected');
// introduced null = desde o início; last_affected inclusivo
const upTo = [R('custom', null, null, '2.1')];
assert.equal(check('0.1', upTo).verdict, 'affected');
assert.equal(check('2.1.0', upTo).verdict, 'affected');
assert.equal(check('2.1.1', upTo).verdict, 'not_affected');
// faixa aberta (só introduced)
assert.equal(check('9.0', [R('ECOSYSTEM', '1.0', null, null, 'osv-ghsa')]).verdict, 'affected');
// GIT pulado -> unknown
const git = check('1.0', [R('GIT', null, 'abc1234', null, 'osv-git')]);
assert.equal(git.verdict, 'unknown');
assert.equal(git.skipped_ranges.length, 1);
// sem faixas / versão não analisável -> unknown
assert.equal(check('1.0', []).verdict, 'unknown');
assert.equal(check('latest', semver).verdict, 'unknown');
// várias linhas (OpenSSL 1.1.1 e 3.0): união
const lines = [
  R('SEMVER', '1.1.1', '1.1.1n', null, 'cvelist'),
  R('SEMVER', '3.0.0', '3.0.2', null, 'cvelist')
];
const r1 = check('3.0.1', lines);
assert.equal(r1.verdict, 'affected');
assert.deepEqual(r1.fixed_versions, ['3.0.2']);
assert.equal(r1.sources_disagree, false);
assert.equal(check('1.1.1n', lines).verdict, 'not_affected');
// fontes divergentes
const dis = check('3.8.2', [R('SEMVER', null, '3.8.3', null, 'cvelist'), R('SEMVER', null, '3.8.2', null, 'nvd')]);
assert.equal(dis.verdict, 'affected');
assert.equal(dis.sources_disagree, true);
assert.deepEqual(dis.sources_affected, ['cvelist']);
assert.deepEqual(dis.sources_not_affected, ['nvd']);
// compare ordenado por evidência
const cmp = check('3.8.2', semver, [
  { url: 'https://github.com/a/b/compare/1...2', method: 'proxima-tag', confidence: 'estrutural' },
  { url: 'https://github.com/a/b/compare/3...4', method: 'versao-declarada', confidence: 'commit' }
]);
assert.deepEqual(cmp.version_compare.map((c) => c.confidence), ['commit', 'estrutural']);

// filtro de fonte: prefixo e exato; available_sources não depende do filtro
const mixed = [
  R('SEMVER', null, '111.18.0', null, 'osv-rustsec'),
  R('SEMVER', '3.0.0', '3.0.2', null, 'cvelist-adp'),
  R('SEMVER', '3.0.0', '3.0.2', null, 'nvd')
];
assert.deepEqual(check('3.0.2', mixed).fixed_versions, ['111.18.0']);
const onlyCve = checkVersionAgainstRanges('CVE-0000-0001', '3.0.2', mixed, [], ['cvelist']);
assert.equal(onlyCve.verdict, 'not_affected');
assert.deepEqual(onlyCve.available_sources, ['cvelist-adp', 'nvd', 'osv-rustsec']);
assert.equal(checkVersionAgainstRanges('X', '3.0.1', mixed, [], ['osv']).matched_ranges[0].source, 'osv-rustsec');
assert.equal(checkVersionAgainstRanges('X', '3.0.1', mixed, [], ['osv-r']).verdict, 'unknown');

console.log('[OK] version-match selftest passou');
