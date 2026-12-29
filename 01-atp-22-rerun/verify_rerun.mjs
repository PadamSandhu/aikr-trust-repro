import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, realpathSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';

const EXPECTED_INPUT_DIGESTS = {
  'evidence/original-2026-11-12/assessment.json':
    '37b953716dfbeea3727c5a6e1c7488c8ecff7184f8a01cf54e439338c8e3fe86',
  'evidence/rerun-2026-11-13/assessment.json':
    'd0cd64c8e8d4bd70651b9206ccdf7ed5788766bc70aedb03978f8dcfd1c1bc2c',
  'run.mjs':
    '49a6e615c9172d9d272d650af82233ef9895f2a24a559f23d389398b5b05f358',
  'setup.sh':
    'b71f38ee70380a9e349fd9113e500eca5c699a19e2b921ff4e6cd9d0ce832954',
  'SHA256SUMS':
    'd1b725717c307f7a467e4c6fae2cf45087d5cecdf1309a8806fdc9c68b9b67a4',
};

const baseDir = process.argv[2];
if (!baseDir || baseDir.startsWith('-')) {
  console.error('Usage: node verify_rerun.mjs <extracted-trust-demonstration-dir>');
  process.exit(2);
}

const realBase = realpathSync(baseDir);

function readContainedFile(relPath) {
  if (typeof relPath !== 'string' || relPath.length === 0 || relPath.includes('\\') || isAbsolute(relPath)) {
    throw new Error(`Disallowed path outside base directory: ${relPath}`);
  }
  const realTarget = realpathSync(resolve(realBase, relPath));
  const rel = relative(realBase, realTarget);
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Path escapes base directory: ${relPath}`);
  }
  return readFileSync(realTarget);
}

const sha256Buf = (buf) => createHash('sha256').update(buf).digest('hex');
const sha256Rel = (relPath) => sha256Buf(readContainedFile(relPath));

for (const [relPath, expectedHex] of Object.entries(EXPECTED_INPUT_DIGESTS)) {
  const actualHex = sha256Rel(relPath);
  assert.equal(
    actualHex,
    expectedHex,
    `Pinned input digest mismatch for ${relPath}`,
  );
}

const sha256Lines = readContainedFile('SHA256SUMS')
  .toString('utf8')
  .trim()
  .split(/\r?\n/)
  .filter(Boolean);
for (const line of sha256Lines) {
  const match = /^([0-9a-f]{64}) [ *](.+)$/.exec(line);
  assert.ok(match, `Malformed SHA256SUMS line: ${line}`);
  const [, wantHex, relPath] = match;
  assert.equal(sha256Rel(relPath), wantHex, `SHA256SUMS mismatch on ${relPath}`);
}

const orig = JSON.parse(
  readContainedFile('evidence/original-2026-11-12/assessment.json').toString('utf8'),
);
const nov13 = JSON.parse(
  readContainedFile('evidence/rerun-2026-11-13/assessment.json').toString('utf8'),
);
const fresh = JSON.parse(
  readContainedFile('results/assessment.json').toString('utf8'),
);

assert.deepEqual(fresh.summary, {
  upstreamPassed: 40,
  scenariosPassed: 22,
  scenarioCount: 22,
  failures: 0,
});
assert.deepEqual(fresh.summary, orig.summary);
assert.deepEqual(fresh.summary, nov13.summary);

assert.equal(fresh.source.commit, 'f4ced09aaad2c10fc371fc8e7a0cde642984790f');
assert.deepEqual(fresh.source, orig.source);
assert.deepEqual(fresh.source, nov13.source);

for (const suite of fresh.suites) {
  assert.equal(suite.exit, 0, `Suite ${suite.name} exited non-zero`);
  assert.equal(suite.fail, 0, `Suite ${suite.name} had failures`);
}

const normalizeSuites = (suites) =>
  suites.map(({ name, command, exit, pass, fail, skipped, error }) => ({
    name,
    command,
    exit,
    pass,
    fail,
    skipped,
    error: error ?? null,
  }));

assert.deepEqual(normalizeSuites(fresh.suites), normalizeSuites(orig.suites));
assert.deepEqual(normalizeSuites(fresh.suites), normalizeSuites(nov13.suites));
assert.deepEqual(fresh.scenarios, orig.scenarios);
assert.deepEqual(fresh.scenarios, nov13.scenarios);
assert.deepEqual(fresh.controls, orig.controls);
assert.deepEqual(fresh.controls, nov13.controls);

const resultFiles = readdirSync(resolve(realBase, 'results'), {
  withFileTypes: true,
})
  .filter((d) => d.isFile())
  .map((d) => d.name)
  .sort();
const digests = Object.fromEntries(
  resultFiles.map((f) => [f, sha256Rel(`results/${f}`)]),
);

const summaryReport = {
  verifiedAt: new Date().toISOString(),
  packageCommit: '29c8ce870152cbc28a5161f6b16e4f36257e1580',
  sutCommit: fresh.source.commit,
  runnerNodeVersion: fresh.node,
  profilesVersion: fresh.source.profilesVersion,
  packageSha256SumsEntriesVerified: sha256Lines.length,
  sourceManifestFilesChecked: fresh.source.files.length,
  sourceManifestExactMatchOriginal: true,
  sourceManifestExactMatchNov13Rerun: true,
  suitesExactMatch: true,
  scenariosExactMatch: true,
  controlsExactMatch: true,
  summary: fresh.summary,
  suiteBreakdown: fresh.suites.map((s) => ({
    name: s.name,
    exit: s.exit,
    pass: s.pass,
    fail: s.fail,
    skipped: s.skipped,
  })),
  inputEvidenceDigests: EXPECTED_INPUT_DIGESTS,
  freshResultDigests: digests,
};

console.log(JSON.stringify(summaryReport, null, 2));
