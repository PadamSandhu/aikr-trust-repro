import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const RFC3339_UTC_RE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d{1,9})?Z$/;
const ISO_DURATION_RE =
  /^P(?=[0-9T])(?:(\d+)D)?(?:T(?=\d)(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/;

/**
 * Validate raw JSON text against I-JSON / RFC 8785 constraints:
 * rejects duplicate object member names and unpaired UTF-16 surrogates,
 * then parses into standard JS values.
 */
export function parseStrictJson(rawText) {
  let idx = 0;
  const len = rawText.length;

  const skipWs = () => {
    while (idx < len) {
      const c = rawText.charCodeAt(idx);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        idx++;
      } else {
        break;
      }
    }
  };

  const scanString = () => {
    if (rawText.charCodeAt(idx) !== 0x22) {
      throw new SyntaxError(`Expected '"' at offset ${idx}`);
    }
    const start = idx;
    idx++;
    while (idx < len) {
      const c = rawText.charCodeAt(idx);
      if (c === 0x22) {
        idx++;
        const parsed = JSON.parse(rawText.slice(start, idx));
        if (!parsed.isWellFormed()) {
          throw new TypeError('RFC 8785 forbids unpaired UTF-16 surrogates');
        }
        return parsed;
      }
      if (c === 0x5c) {
        idx += 2;
        continue;
      }
      idx++;
    }
    throw new SyntaxError('Unterminated JSON string');
  };

  const scanValue = () => {
    skipWs();
    if (idx >= len) {
      throw new SyntaxError('Unexpected end of JSON input');
    }
    const ch = rawText[idx];
    if (ch === '"') {
      return scanString();
    }
    if (ch === '{') {
      idx++;
      skipWs();
      const seen = new Set();
      if (rawText[idx] === '}') {
        idx++;
        return;
      }
      while (idx < len) {
        skipWs();
        const key = scanString();
        if (seen.has(key)) {
          throw new SyntaxError(`Duplicate JSON object key: ${JSON.stringify(key)}`);
        }
        seen.add(key);
        skipWs();
        if (rawText[idx] !== ':') {
          throw new SyntaxError(`Expected ':' at offset ${idx}`);
        }
        idx++;
        scanValue();
        skipWs();
        if (rawText[idx] === ',') {
          idx++;
          continue;
        }
        if (rawText[idx] === '}') {
          idx++;
          return;
        }
        throw new SyntaxError(`Expected ',' or '}' at offset ${idx}`);
      }
      throw new SyntaxError('Unterminated JSON object');
    }
    if (ch === '[') {
      idx++;
      skipWs();
      if (rawText[idx] === ']') {
        idx++;
        return;
      }
      while (idx < len) {
        scanValue();
        skipWs();
        if (rawText[idx] === ',') {
          idx++;
          continue;
        }
        if (rawText[idx] === ']') {
          idx++;
          return;
        }
        throw new SyntaxError(`Expected ',' or ']' at offset ${idx}`);
      }
      throw new SyntaxError('Unterminated JSON array');
    }
    const tokenMatch = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(
      rawText.slice(idx),
    );
    if (!tokenMatch) {
      throw new SyntaxError(`Unexpected JSON token at offset ${idx}`);
    }
    idx += tokenMatch[0].length;
  };

  scanValue();
  skipWs();
  if (idx !== len) {
    throw new SyntaxError(`Trailing data after root JSON value at offset ${idx}`);
  }
  return JSON.parse(rawText);
}

/**
 * Serialize a JSON-compatible value into RFC 8785 (JCS) canonical UTF-8 text.
 */
export function toJcsString(value) {
  if (value === null) {
    return 'null';
  }
  const kind = typeof value;
  if (kind === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (kind === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError('RFC 8785 forbids non-finite numbers');
    }
    return Object.is(value, -0) ? '0' : String(value);
  }
  if (kind === 'string') {
    if (!value.isWellFormed()) {
      throw new TypeError('RFC 8785 forbids unpaired UTF-16 surrogates');
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => toJcsString(item)).join(',') + ']';
  }
  if (kind === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const members = keys.map((k) => {
      if (!k.isWellFormed()) {
        throw new TypeError('RFC 8785 forbids unpaired UTF-16 surrogates');
      }
      return JSON.stringify(k) + ':' + toJcsString(value[k]);
    });
    return '{' + members.join(',') + '}';
  }
  throw new TypeError(`Unsupported JCS type: ${kind}`);
}

export function toJcsBytes(value) {
  return Buffer.from(toJcsString(value), 'utf8');
}

export function sha256Hex(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

export function readContainedFile(baseDir, relPath) {
  if (
    typeof relPath !== 'string' ||
    relPath.length === 0 ||
    relPath.includes('\\') ||
    isAbsolute(relPath)
  ) {
    throw new Error(`Disallowed path outside base directory: ${relPath}`);
  }
  const realBase = realpathSync(baseDir);
  const realTarget = realpathSync(resolve(realBase, relPath));
  const rel = relative(realBase, realTarget);
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`Path escapes base directory: ${relPath}`);
  }
  return readFileSync(realTarget);
}

export function decodeBase64UrlExact(input, expectedLen) {
  if (typeof input !== 'string' || input.length === 0 || input.includes('=')) {
    return null;
  }
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    return null;
  }
  const buf = Buffer.from(input, 'base64url');
  if (buf.length !== expectedLen || buf.toString('base64url') !== input) {
    return null;
  }
  return buf;
}

export function verifyEd25519Jcs(publicKeyB64u, payload, sigObj, expectedKid) {
  if (!sigObj || sigObj.alg !== 'Ed25519' || sigObj.kid !== expectedKid) {
    return false;
  }
  const rawPub = decodeBase64UrlExact(publicKeyB64u, 32);
  const rawSig = decodeBase64UrlExact(sigObj.value, 64);
  if (!rawPub || !rawSig) {
    return false;
  }
  try {
    const pubKey = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, rawPub]),
      format: 'der',
      type: 'spki',
    });
    return cryptoVerify(null, toJcsBytes(payload), pubKey, rawSig);
  } catch {
    return false;
  }
}

export function parseIsoDurationMs(iso) {
  if (typeof iso !== 'string') {
    throw new Error(`Unsupported ISO-8601 duration: ${iso}`);
  }
  const match = ISO_DURATION_RE.exec(iso);
  if (!match) {
    throw new Error(`Unsupported ISO-8601 duration: ${iso}`);
  }
  const days = Number(match[1] ?? 0);
  const hours = Number(match[2] ?? 0);
  const minutes = Number(match[3] ?? 0);
  const seconds = Number(match[4] ?? 0);
  const ms = (((days * 24 + hours) * 60 + minutes) * 60 + seconds) * 1000;
  if (!Number.isSafeInteger(ms)) {
    throw new Error(`Duration overflow: ${iso}`);
  }
  return ms;
}

export function parseInstantMsOrNull(iso) {
  if (typeof iso !== 'string') {
    return null;
  }
  const match = RFC3339_UTC_RE.exec(iso);
  if (!match) {
    return null;
  }
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) {
    return null;
  }
  // Reject calendar rollovers such as 2026-02-31T00:00:00Z -> 2026-03-03
  if (new Date(ms).toISOString().slice(0, 19) !== match[1]) {
    return null;
  }
  return ms;
}

function parseInstantMsStrict(iso) {
  const ms = parseInstantMsOrNull(iso);
  if (ms === null) {
    throw new Error(`Invalid RFC 3339 UTC timestamp: ${iso}`);
  }
  return ms;
}

function inInterval(instantMs, validFromIso, validUntilIso) {
  const fromMs = parseInstantMsOrNull(validFromIso);
  if (fromMs === null || instantMs < fromMs) {
    return false;
  }
  if (validUntilIso !== null && validUntilIso !== undefined) {
    const untilMs = parseInstantMsOrNull(validUntilIso);
    if (untilMs === null || instantMs >= untilMs) {
      return false;
    }
  }
  return true;
}

function verifyTimestampToken(stampedObj, tsObj, tsa) {
  if (!tsObj || !tsObj.payload || !tsObj.sig) {
    return { ok: false };
  }
  if (tsObj.payload.type !== 'timestamp') {
    return { ok: false };
  }
  const expectedDigest =
    'sha256:' +
    sha256Hex(toJcsBytes({ payload: stampedObj.payload, sig: stampedObj.sig }));
  if (tsObj.payload.digest !== expectedDigest) {
    return { ok: false };
  }
  const sigOk = verifyEd25519Jcs(
    tsa.publicKey,
    tsObj.payload,
    tsObj.sig,
    tsa.kid,
  );
  if (!sigOk) {
    return { ok: false };
  }
  const timeMs = parseInstantMsOrNull(tsObj.payload.time);
  if (timeMs === null) {
    return { ok: false };
  }
  return { ok: true, timeMs };
}

function evaluateRevocationsForKey(historyDoc, policyIdentifier, keyRecord) {
  if (!Array.isArray(historyDoc.revocations)) {
    return { status: 'no_source', effectiveFromMs: null };
  }
  let earliestMs = null;
  for (const entry of historyDoc.revocations) {
    const targetsKey =
      entry?.payload?.kid === keyRecord.kid || entry?.sig?.kid === keyRecord.kid;
    if (!targetsKey) {
      continue;
    }
    const validStructure =
      entry?.payload?.type === 'revocation' &&
      entry?.payload?.identifier === policyIdentifier &&
      entry?.payload?.kid === keyRecord.kid;
    const effMs = validStructure
      ? parseInstantMsOrNull(entry.payload.effectiveFrom)
      : null;
    const sigOk =
      effMs !== null &&
      verifyEd25519Jcs(
        keyRecord.publicKey,
        entry.payload,
        entry.sig,
        keyRecord.kid,
      );
    if (!sigOk) {
      return { status: 'unverifiable', effectiveFromMs: null };
    }
    if (earliestMs === null || effMs < earliestMs) {
      earliestMs = effMs;
    }
  }
  return { status: 'ok', effectiveFromMs: earliestMs };
}

function hasUnverifiedStructuralPath(policyDoc, lineageList, anchorKid, targetKid) {
  const visited = new Set([anchorKid]);
  const queue = [anchorKid];
  while (queue.length > 0) {
    const curr = queue.shift();
    for (const entry of lineageList) {
      const p = entry?.payload;
      if (!p || p.type !== 'lineage' || p.identifier !== policyDoc.identifier) {
        continue;
      }
      if (p.predecessor !== curr || typeof p.successor !== 'string') {
        continue;
      }
      if (p.successor === targetKid) {
        return true;
      }
      if (!visited.has(p.successor)) {
        visited.add(p.successor);
        queue.push(p.successor);
      }
    }
  }
  return false;
}

function resolveLineageChain(policyDoc, historyDoc, targetKid) {
  if (typeof targetKid !== 'string' || targetKid.length === 0) {
    return { status: 'fail', reason: 'BAD_LINEAGE', key: null };
  }
  const anchorKey = {
    kid: policyDoc.anchor.kid,
    publicKey: policyDoc.anchor.publicKey,
    validFrom: policyDoc.anchor.validFrom,
    validUntil: policyDoc.anchor.validUntil ?? null,
  };
  if (targetKid === anchorKey.kid) {
    return { status: 'pass', reason: '', key: anchorKey };
  }

  const lineageList = Array.isArray(historyDoc.lineage) ? historyDoc.lineage : [];
  if (!hasUnverifiedStructuralPath(policyDoc, lineageList, anchorKey.kid, targetKid)) {
    if (policyDoc.lineageComplete) {
      return { status: 'fail', reason: 'NO_LINEAGE', key: null };
    }
    return { status: 'unknown', reason: 'LINEAGE_NOT_ESTABLISHED', key: null };
  }

  const stateKeyOf = (k, unknownReason) =>
    `${k.kid}|${k.publicKey}|${k.validFrom}|${k.validUntil ?? ''}|${unknownReason}`;
  const seenStates = new Set([stateKeyOf(anchorKey, '')]);
  const queue = [{ key: anchorKey, visitedKids: [anchorKey.kid], unknownReason: '' }];

  let sawOutsideInterval = false;
  let fallbackUnknown = null;

  while (queue.length > 0) {
    const current = queue.shift();
    for (const entry of lineageList) {
      const p = entry?.payload;
      if (!p || p.type !== 'lineage' || p.identifier !== policyDoc.identifier) {
        continue;
      }
      if (p.predecessor !== current.key.kid || typeof p.successor !== 'string') {
        continue;
      }
      if (current.visitedKids.includes(p.successor)) {
        continue;
      }

      const sigOk = verifyEd25519Jcs(
        current.key.publicKey,
        entry.payload,
        entry.sig,
        current.key.kid,
      );
      if (!sigOk) {
        continue;
      }
      const tsRes = verifyTimestampToken(
        entry,
        entry.timestamp,
        policyDoc.timestampAuthority,
      );
      if (!tsRes.ok) {
        continue;
      }
      if (!inInterval(tsRes.timeMs, current.key.validFrom, current.key.validUntil)) {
        sawOutsideInterval = true;
        continue;
      }

      const predRev = evaluateRevocationsForKey(
        historyDoc,
        policyDoc.identifier,
        current.key,
      );
      let nextUnknown = current.unknownReason;
      if (predRev.status === 'unverifiable') {
        if (nextUnknown === '') {
          nextUnknown = 'REVOCATION_UNVERIFIABLE';
        }
      } else if (predRev.status === 'no_source') {
        if (nextUnknown === '') {
          nextUnknown = 'NO_STATUS_SOURCE';
        }
      } else if (
        predRev.effectiveFromMs !== null &&
        predRev.effectiveFromMs <= tsRes.timeMs
      ) {
        continue;
      }

      const nextKey = {
        kid: p.successor,
        publicKey: p.successorPublicKey,
        validFrom: p.successorValidFrom,
        validUntil: p.successorValidUntil ?? null,
      };

      if (p.successor === targetKid) {
        if (nextUnknown === '') {
          return { status: 'pass', reason: '', key: nextKey };
        }
        if (fallbackUnknown === null) {
          fallbackUnknown = { status: 'unknown', reason: nextUnknown, key: nextKey };
        }
        continue;
      }

      const sk = stateKeyOf(nextKey, nextUnknown);
      if (!seenStates.has(sk)) {
        seenStates.add(sk);
        queue.push({
          key: nextKey,
          visitedKids: [...current.visitedKids, nextKey.kid],
          unknownReason: nextUnknown,
        });
      }
    }
  }

  if (fallbackUnknown !== null) {
    return fallbackUnknown;
  }
  return {
    status: 'fail',
    reason: sawOutsideInterval ? 'LINEAGE_OUTSIDE_INTERVAL' : 'BAD_LINEAGE',
    key: null,
  };
}

function makeDecision(result, policyDoc) {
  if (result === 'pass') {
    return 'admit';
  }
  if (result === 'fail') {
    return 'refuse';
  }
  return policyDoc.onUnknown ?? 'hold';
}

/**
 * Clean-room evaluator implementing the 8 ordered checks in
 * trust/key-evidence-states-v0/README.md.
 */
export function evaluateBundle({ caseDoc, policyDoc, statementDoc, rawHistoryBytes }) {
  const evalMs = parseInstantMsStrict(caseDoc.evaluationInstant);
  const stalenessMs = parseIsoDurationMs(policyDoc.stalenessBound);
  const failures = [];
  const unknowns = [];

  // 1. source
  if (caseDoc.lookup?.status !== 'ok' || rawHistoryBytes === null || rawHistoryBytes === undefined) {
    return {
      result: 'could-not-determine',
      decision: makeDecision('could-not-determine', policyDoc),
      reason: 'SOURCE_UNAVAILABLE',
    };
  }

  // 2. history-digest
  const actualDigest = sha256Hex(rawHistoryBytes);
  if (actualDigest !== caseDoc.lookup.sha256) {
    return {
      result: 'fail',
      decision: makeDecision('fail', policyDoc),
      reason: 'HISTORY_DIGEST_MISMATCH',
    };
  }

  const historyDoc = parseStrictJson(rawHistoryBytes.toString('utf8'));

  // 3. freshness
  const fetchedAtMs = parseInstantMsStrict(caseDoc.lookup.fetchedAt);
  const lookupAgeMs = evalMs - fetchedAtMs;
  if (lookupAgeMs > stalenessMs || lookupAgeMs < 0) {
    unknowns.push('STALE_LOOKUP');
  }

  // 4. lineage
  const targetKid = statementDoc?.sig?.kid;
  const lineageRes = resolveLineageChain(policyDoc, historyDoc, targetKid);
  if (lineageRes.status === 'fail') {
    failures.push(lineageRes.reason);
  } else if (lineageRes.status === 'unknown') {
    unknowns.push(lineageRes.reason);
  }

  // 5. signature (runs whenever a leaf key was cryptographically resolved, even if predecessor revocation was unknown)
  if (lineageRes.key !== null) {
    const p = statementDoc?.payload;
    const domainValid =
      p?.type === 'statement' &&
      p?.identifier === policyDoc.identifier &&
      (p?.kid === undefined || p.kid === lineageRes.key.kid);
    const sigOk =
      domainValid &&
      verifyEd25519Jcs(
        lineageRes.key.publicKey,
        statementDoc.payload,
        statementDoc.sig,
        lineageRes.key.kid,
      );
    if (!sigOk) {
      failures.push('BAD_SIGNATURE');
    }
  }

  // 6. signing-time
  let signingTimeMs = evalMs;
  let signingTimeAttested = false;
  let timestampFailed = false;
  if (statementDoc.timestamp !== undefined && statementDoc.timestamp !== null) {
    const tsRes = verifyTimestampToken(
      statementDoc,
      statementDoc.timestamp,
      policyDoc.timestampAuthority,
    );
    if (!tsRes.ok) {
      failures.push('BAD_TIMESTAMP');
      timestampFailed = true;
    } else {
      signingTimeMs = tsRes.timeMs;
      signingTimeAttested = true;
    }
  }

  // 7. interval & 8. revocation
  if (lineageRes.key !== null && !timestampFailed) {
    const key = lineageRes.key;
    const insideInterval = inInterval(signingTimeMs, key.validFrom, key.validUntil);
    if (!insideInterval) {
      if (signingTimeAttested) {
        failures.push('KEY_OUTSIDE_VALIDITY');
      } else {
        unknowns.push('SIGNING_TIME_UNATTESTED');
      }
    }

    const revRes = evaluateRevocationsForKey(historyDoc, policyDoc.identifier, key);
    if (revRes.status === 'no_source') {
      unknowns.push('NO_STATUS_SOURCE');
    } else if (revRes.status === 'unverifiable') {
      unknowns.push('REVOCATION_UNVERIFIABLE');
    } else if (
      revRes.effectiveFromMs !== null &&
      revRes.effectiveFromMs <= signingTimeMs
    ) {
      if (signingTimeAttested) {
        failures.push('KEY_REVOKED');
      } else {
        unknowns.push('SIGNING_TIME_UNATTESTED');
      }
    }
  }

  // Fail outranks could-not-determine
  if (failures.length > 0) {
    return {
      result: 'fail',
      decision: makeDecision('fail', policyDoc),
      reason: failures[0],
    };
  }
  if (unknowns.length > 0) {
    return {
      result: 'could-not-determine',
      decision: makeDecision('could-not-determine', policyDoc),
      reason: unknowns[0],
    };
  }

  const key = lineageRes.key;
  const revAtEval = evaluateRevocationsForKey(historyDoc, policyDoc.identifier, key);
  const validAtEval = inInterval(evalMs, key.validFrom, key.validUntil);
  const unrevokedAtEval =
    revAtEval.effectiveFromMs === null || revAtEval.effectiveFromMs > evalMs;
  const passReason = validAtEval && unrevokedAtEval ? 'OK_CURRENT' : 'OK_HISTORICAL';

  return {
    result: 'pass',
    decision: makeDecision('pass', policyDoc),
    reason: passReason,
  };
}

function flipFirstBase64UrlByte(b64u) {
  const buf = Buffer.from(b64u, 'base64url');
  buf[0] ^= 0xff;
  return buf.toString('base64url');
}

function loadCaseInputs(suiteDir, caseId) {
  const fixturesDir = resolve(suiteDir, 'fixtures');
  const caseDoc = parseStrictJson(
    readContainedFile(fixturesDir, `cases/${caseId}.json`).toString('utf8'),
  );
  const policyDoc = parseStrictJson(
    readContainedFile(fixturesDir, caseDoc.policy).toString('utf8'),
  );
  const statementDoc = parseStrictJson(
    readContainedFile(fixturesDir, caseDoc.statement).toString('utf8'),
  );
  let rawHistoryBytes = null;
  if (caseDoc.lookup?.status === 'ok' && caseDoc.lookup?.document) {
    rawHistoryBytes = readContainedFile(fixturesDir, caseDoc.lookup.document);
  }
  return { caseDoc, policyDoc, statementDoc, rawHistoryBytes };
}

function reserializeHistory(inputs, mutator) {
  const doc = parseStrictJson(inputs.rawHistoryBytes.toString('utf8'));
  mutator(doc);
  const updatedBytes = Buffer.from(JSON.stringify(doc, null, 2) + '\n', 'utf8');
  inputs.rawHistoryBytes = updatedBytes;
  inputs.caseDoc.lookup.sha256 = sha256Hex(updatedBytes);
}

const MUTATIONS = {
  M01: {
    base: 'C01',
    apply(inputs) {
      inputs.statementDoc.sig.value = flipFirstBase64UrlByte(
        inputs.statementDoc.sig.value,
      );
    },
  },
  M02: {
    base: 'C01',
    apply(inputs) {
      const shifted =
        parseInstantMsStrict(inputs.caseDoc.evaluationInstant) + 3 * 86400_000;
      inputs.caseDoc.evaluationInstant = new Date(shifted)
        .toISOString()
        .replace('.000Z', 'Z');
    },
  },
  M03: {
    base: 'C01',
    apply(inputs) {
      reserializeHistory(inputs, (h) => {
        h.lineage = h.lineage.filter((l) => l.payload.successor !== 'k-2026');
      });
    },
  },
  M04: {
    base: 'C01',
    apply(inputs) {
      reserializeHistory(inputs, (h) => {
        h.lineage[0].sig.value = flipFirstBase64UrlByte(h.lineage[0].sig.value);
      });
    },
  },
  M05: {
    base: 'C02',
    apply(inputs) {
      inputs.policyDoc.anchor.validUntil = '2026-01-15T00:00:00Z';
    },
  },
  M06: {
    base: 'C02',
    apply(inputs) {
      const t = parseInstantMsStrict(inputs.statementDoc.timestamp.payload.time) + 1000;
      inputs.statementDoc.timestamp.payload.time = new Date(t)
        .toISOString()
        .replace('.000Z', 'Z');
    },
  },
  M07: {
    base: 'C02',
    apply(inputs) {
      delete inputs.statementDoc.timestamp;
    },
  },
  M08: {
    base: 'C06',
    apply(inputs) {
      reserializeHistory(inputs, (h) => {
        const t = parseInstantMsStrict(h.revocations[0].payload.effectiveFrom) + 1000;
        h.revocations[0].payload.effectiveFrom = new Date(t)
          .toISOString()
          .replace('.000Z', 'Z');
      });
    },
  },
  M09: {
    base: 'C01',
    apply(inputs) {
      inputs.caseDoc.lookup = {
        status: 'unavailable',
        error: 'connection timed out',
        fetchedAt: inputs.caseDoc.lookup.fetchedAt,
        method: inputs.caseDoc.lookup.method,
        source: inputs.caseDoc.lookup.source,
      };
      inputs.rawHistoryBytes = null;
    },
  },
  M10: {
    base: 'C01',
    apply(inputs) {
      reserializeHistory(inputs, (h) => {
        delete h.revocations;
      });
    },
  },
  M11: {
    base: 'C01',
    apply(inputs) {
      const doc = parseStrictJson(inputs.rawHistoryBytes.toString('utf8'));
      doc.revocations.push({ tampered: true });
      inputs.rawHistoryBytes = Buffer.from(JSON.stringify(doc), 'utf8');
    },
  },
};

export function verifySha256Sums(suiteDir) {
  const lines = readContainedFile(suiteDir, 'SHA256SUMS')
    .toString('utf8')
    .trim()
    .split(/\r?\n/)
    .filter(Boolean);
  for (const line of lines) {
    const match = /^([0-9a-f]{64}) [ *](.+)$/.exec(line);
    if (!match) {
      throw new Error(`Malformed SHA256SUMS line: ${line}`);
    }
    const [, expectedHex, relPath] = match;
    const actualHex = sha256Hex(readContainedFile(suiteDir, relPath));
    if (actualHex !== expectedHex) {
      throw new Error(
        `SHA-256 mismatch on ${relPath}: expected ${expectedHex}, got ${actualHex}`,
      );
    }
  }
  return lines.length;
}

export function runSuite(suiteDir) {
  const filesChecked = verifySha256Sums(suiteDir);
  const expected = parseStrictJson(
    readContainedFile(suiteDir, 'expected.json').toString('utf8'),
  );

  const report = {
    engine: 'aikr-trust-repro/typescript-cleanroom',
    node: process.version,
    sha256FilesVerified: filesChecked,
    cases: {},
    mutations: {},
    mismatches: [],
  };

  for (const [caseId, want] of Object.entries(expected.cases)) {
    const got = evaluateBundle(loadCaseInputs(suiteDir, caseId));
    report.cases[caseId] = got;
    if (
      got.result !== want.result ||
      got.decision !== want.decision ||
      got.reason !== want.reason
    ) {
      report.mismatches.push({ id: caseId, want, got });
    }
  }

  for (const [mutId, want] of Object.entries(expected.mutations)) {
    const spec = MUTATIONS[mutId];
    if (!spec || spec.base !== want.base) {
      throw new Error(`Missing or mismatched mutation definition for ${mutId}`);
    }
    const inputs = loadCaseInputs(suiteDir, spec.base);
    spec.apply(inputs);
    const got = evaluateBundle(inputs);
    report.mutations[mutId] = { base: spec.base, ...got };
    if (
      got.result !== want.result ||
      got.decision !== want.decision ||
      got.reason !== want.reason
    ) {
      report.mismatches.push({ id: mutId, want, got });
    }
  }

  return report;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  let full = false;
  let dirArg = null;
  for (const arg of process.argv.slice(2)) {
    if (arg === '--full') {
      full = true;
      continue;
    }
    if (arg.startsWith('-')) {
      console.error(`Usage: node verify.mjs [--full] [suite-dir] (unknown flag: ${arg})`);
      process.exit(2);
    }
    dirArg = arg;
  }
  const suiteDir = resolve(dirArg ?? resolve(import.meta.dirname, '..'));
  const res = runSuite(suiteDir);
  const total =
    Object.keys(res.cases).length + Object.keys(res.mutations).length;
  const passed = total - res.mismatches.length;
  const out = full
    ? {
        engine: res.engine,
        node: res.node,
        platform: `${process.platform}/${process.arch}`,
        sha256FilesVerified: res.sha256FilesVerified,
        passed,
        total,
        cases: res.cases,
        mutations: res.mutations,
        mismatches: res.mismatches,
      }
    : {
        engine: res.engine,
        node: res.node,
        platform: `${process.platform}/${process.arch}`,
        sha256FilesVerified: res.sha256FilesVerified,
        passed,
        total,
        mismatches: res.mismatches,
      };
  console.log(JSON.stringify(out, null, 2));
  process.exitCode = res.mismatches.length === 0 ? 0 : 1;
}
