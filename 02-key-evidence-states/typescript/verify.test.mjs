import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto';
import { dirname, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  decodeBase64UrlExact,
  evaluateBundle,
  parseInstantMsOrNull,
  parseIsoDurationMs,
  parseStrictJson,
  readContainedFile,
  runSuite,
  sha256Hex,
  toJcsBytes,
  toJcsString,
} from './verify.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const suiteDir = resolve(here, '..');

function makeEd25519Key(kid) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawPub = spki.subarray(spki.length - 32).toString('base64url');
  return { kid, publicKey: rawPub, privateKey };
}

function signJcs(payload, signer) {
  const sig = cryptoSign(null, toJcsBytes(payload), signer.privateKey).toString(
    'base64url',
  );
  return { payload, sig: { alg: 'Ed25519', kid: signer.kid, value: sig } };
}

function stampObject(signedObj, tsaSigner, timeIso) {
  const digest =
    'sha256:' +
    sha256Hex(toJcsBytes({ payload: signedObj.payload, sig: signedObj.sig }));
  const ts = signJcs({ digest, time: timeIso, type: 'timestamp' }, tsaSigner);
  return { ...signedObj, timestamp: ts };
}

test('matches all 11 cases and 11 mutations in expected.json (22/22)', () => {
  const report = runSuite(suiteDir);
  assert.equal(report.sha256FilesVerified, 22);
  assert.deepEqual(report.mismatches, []);
  assert.equal(Object.keys(report.cases).length, 11);
  assert.equal(Object.keys(report.mutations).length, 11);
});

test('extends coverage to 3-hop lineage chain and intermediate revocation/expiry gaps', () => {
  const tsa = makeEd25519Key('tsa-1');
  const k2024 = makeEd25519Key('k-2024');
  const k2025 = makeEd25519Key('k-2025');
  const k2026 = makeEd25519Key('k-2026');
  const k2027 = makeEd25519Key('k-2027');

  const policyDoc = {
    identifier: 'urn:example:multi-hop',
    anchor: {
      kid: k2024.kid,
      publicKey: k2024.publicKey,
      validFrom: '2024-01-01T00:00:00Z',
      validUntil: '2025-04-01T00:00:00Z',
    },
    timestampAuthority: { kid: tsa.kid, publicKey: tsa.publicKey },
    stalenessBound: 'PT24H',
    onUnknown: 'hold',
    lineageComplete: true,
  };

  const l1 = stampObject(
    signJcs(
      {
        identifier: policyDoc.identifier,
        predecessor: 'k-2024',
        successor: 'k-2025',
        successorPublicKey: k2025.publicKey,
        successorValidFrom: '2025-02-01T00:00:00Z',
        successorValidUntil: '2026-04-01T00:00:00Z',
        type: 'lineage',
      },
      k2024,
    ),
    tsa,
    '2025-02-01T00:00:00Z',
  );

  const l2 = stampObject(
    signJcs(
      {
        identifier: policyDoc.identifier,
        predecessor: 'k-2025',
        successor: 'k-2026',
        successorPublicKey: k2026.publicKey,
        successorValidFrom: '2026-02-01T00:00:00Z',
        successorValidUntil: '2027-04-01T00:00:00Z',
        type: 'lineage',
      },
      k2025,
    ),
    tsa,
    '2026-02-01T00:00:00Z',
  );

  const l3Valid = stampObject(
    signJcs(
      {
        identifier: policyDoc.identifier,
        predecessor: 'k-2026',
        successor: 'k-2027',
        successorPublicKey: k2027.publicKey,
        successorValidFrom: '2026-08-01T00:00:00Z',
        successorValidUntil: null,
        type: 'lineage',
      },
      k2026,
    ),
    tsa,
    '2026-08-01T00:00:00Z',
  );

  const stmt = stampObject(
    signJcs(
      {
        claim: '3-hop delegation statement',
        identifier: policyDoc.identifier,
        kid: 'k-2027',
        signedAt: '2026-10-10T12:00:00Z',
        type: 'statement',
      },
      k2027,
    ),
    tsa,
    '2026-10-10T12:00:00Z',
  );

  const buildBundle = (historyObj, customStmt = stmt) => {
    const rawHistoryBytes = Buffer.from(JSON.stringify(historyObj), 'utf8');
    return {
      caseDoc: {
        id: 'X01',
        evaluationInstant: '2026-10-11T00:00:00Z',
        lookup: {
          status: 'ok',
          fetchedAt: '2026-10-10T23:00:00Z',
          sha256: sha256Hex(rawHistoryBytes),
        },
      },
      policyDoc,
      statementDoc: customStmt,
      rawHistoryBytes,
    };
  };

  // X01: 3-hop valid chain -> pass, OK_CURRENT
  assert.deepEqual(
    evaluateBundle(
      buildBundle({
        identifier: policyDoc.identifier,
        keys: [],
        lineage: [l1, l2, l3Valid],
        revocations: [],
      }),
    ),
    { result: 'pass', decision: 'admit', reason: 'OK_CURRENT' },
  );

  // X02: intermediate k-2026 signs l3 AFTER k-2026's validity interval closed -> fail, LINEAGE_OUTSIDE_INTERVAL
  const l3Late = stampObject(
    signJcs(l3Valid.payload, k2026),
    tsa,
    '2027-05-01T00:00:00Z',
  );
  assert.deepEqual(
    evaluateBundle(
      buildBundle({
        identifier: policyDoc.identifier,
        keys: [],
        lineage: [l1, l2, l3Late],
        revocations: [],
      }),
    ),
    { result: 'fail', decision: 'refuse', reason: 'LINEAGE_OUTSIDE_INTERVAL' },
  );

  // X03: intermediate k-2026 was revoked BEFORE signing l3Valid -> fail, BAD_LINEAGE
  const revK2026 = signJcs(
    {
      effectiveFrom: '2026-07-01T00:00:00Z',
      identifier: policyDoc.identifier,
      kid: 'k-2026',
      reason: 'compromised',
      type: 'revocation',
    },
    k2026,
  );
  assert.deepEqual(
    evaluateBundle(
      buildBundle({
        identifier: policyDoc.identifier,
        keys: [],
        lineage: [l1, l2, l3Valid],
        revocations: [revK2026],
      }),
    ),
    { result: 'fail', decision: 'refuse', reason: 'BAD_LINEAGE' },
  );

  // Precedence: predecessor REVOCATION_UNVERIFIABLE must NOT mask a forged leaf signature (fail > could-not-determine)
  const brokenRevK2025 = {
    payload: {
      effectiveFrom: '2026-01-01T00:00:00Z',
      identifier: policyDoc.identifier,
      kid: 'k-2025',
      reason: 'tampered',
      type: 'revocation',
    },
    sig: { alg: 'Ed25519', kid: 'k-2025', value: revK2026.sig.value },
  };
  const forgedLeafStmt = {
    ...stmt,
    sig: { ...stmt.sig, value: revK2026.sig.value },
  };
  assert.deepEqual(
    evaluateBundle(
      buildBundle(
        {
          identifier: policyDoc.identifier,
          keys: [],
          lineage: [l1, l2, l3Valid],
          revocations: [brokenRevK2025],
        },
        forgedLeafStmt,
      ),
    ),
    { result: 'fail', decision: 'refuse', reason: 'BAD_SIGNATURE' },
  );

  // Cross-type replay: submitting a valid timestamped lineage entry as statementDoc must fail BAD_SIGNATURE
  assert.deepEqual(
    evaluateBundle(
      buildBundle(
        {
          identifier: policyDoc.identifier,
          keys: [],
          lineage: [l1, l2, l3Valid],
          revocations: [],
        },
        l3Valid,
      ),
    ),
    { result: 'fail', decision: 'refuse', reason: 'BAD_SIGNATURE' },
  );
});

test('RFC 8785 JCS edge cases, strict parsing, base64url canonicality, and path containment', () => {
  const obj = {
    '\uE000': 'private-use-bmp',
    '\uD83D\uDE00': 'supplementary-surrogate-pair',
    a: 'ascii',
  };
  assert.equal(
    toJcsString(obj),
    '{"a":"ascii","😀":"supplementary-surrogate-pair","\uE000":"private-use-bmp"}',
  );
  assert.equal(
    toJcsString([0, -0, 1e-6, 1e-7, 1e20, 1e21]),
    '[0,0,0.000001,1e-7,100000000000000000000,1e+21]',
  );

  // Duplicate keys and unpaired surrogates rejected
  assert.throws(() => parseStrictJson('{"a":1,"a":2}'), /Duplicate JSON object key/);
  assert.throws(() => toJcsString('\uD800'), /unpaired UTF-16 surrogates/);

  // Calendar rollover and empty ISO durations rejected
  assert.equal(parseInstantMsOrNull('2026-02-31T00:00:00Z'), null);
  assert.ok(parseInstantMsOrNull('2026-02-28T23:59:59Z') !== null);
  assert.throws(() => parseIsoDurationMs('P'), /Unsupported ISO-8601 duration/);
  assert.throws(() => parseIsoDurationMs('PT'), /Unsupported ISO-8601 duration/);

  // Non-canonical base64url trailing bits rejected on 32-byte value
  const canonical32 = Buffer.alloc(32, 0).toString('base64url'); // ends in 'A' (000000)
  const nonCanonical32 = canonical32.slice(0, -1) + 'B'; // sets unused trailing bit
  assert.ok(decodeBase64UrlExact(canonical32, 32) !== null);
  assert.equal(decodeBase64UrlExact(nonCanonical32, 32), null);

  // Path traversal rejected
  assert.throws(() => readContainedFile(suiteDir, '../README.md'), /escapes base directory/);
  assert.throws(() => readContainedFile(suiteDir, '/etc/hosts'), /Disallowed path/);
});
