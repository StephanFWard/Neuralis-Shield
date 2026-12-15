'use strict';

const crypto = require('node:crypto');
const { config: defaults, validateConfig } = require('./config');

const MANIFEST_VERSION = 1;
const HASH_ALGORITHM = 'sha256';
const HMAC_ALGORITHM = 'sha256';
const HEX_256 = /^[a-f0-9]{64}$/;

function canonicalSerialize(value) {
  const ancestors = new Set();

  function visit(current) {
    if (current === null) return 'null';
    if (typeof current === 'string' || typeof current === 'boolean') return JSON.stringify(current);
    if (typeof current === 'number') {
      if (!Number.isFinite(current)) throw new TypeError('Canonical data cannot contain non-finite numbers');
      return Object.is(current, -0) ? '0' : JSON.stringify(current);
    }
    if (typeof current !== 'object') throw new TypeError('Canonical data must contain only JSON-compatible values');
    if (ancestors.has(current)) throw new TypeError('Canonical data cannot contain cycles');
    if (Object.getOwnPropertySymbols(current).length > 0) throw new TypeError('Canonical data cannot contain symbol keys');

    ancestors.add(current);
    try {
      if (Array.isArray(current)) {
        const values = [];
        for (let index = 0; index < current.length; index += 1) {
          const descriptor = Object.getOwnPropertyDescriptor(current, String(index));
          if (!descriptor || !Object.hasOwn(descriptor, 'value')) {
            throw new TypeError('Canonical arrays cannot contain holes or accessor properties');
          }
          values.push(visit(descriptor.value));
        }
        return `[${values.join(',')}]`;
      }

      const prototype = Object.getPrototypeOf(current);
      if (prototype !== Object.prototype && prototype !== null) {
        throw new TypeError('Canonical records must be plain objects');
      }
      const entries = Object.keys(current).sort().map((key) => {
        const descriptor = Object.getOwnPropertyDescriptor(current, key);
        if (!descriptor || !Object.hasOwn(descriptor, 'value')) {
          throw new TypeError('Canonical objects cannot contain accessor properties');
        }
        return `${JSON.stringify(key)}:${visit(descriptor.value)}`;
      });
      return `{${entries.join(',')}}`;
    } finally {
      ancestors.delete(current);
    }
  }

  return visit(value);
}

function sha256(value) {
  return crypto.createHash(HASH_ALGORITHM).update(value).digest('hex');
}

function evaluateIntegrityProposition({ authentic, unchanged, authorized }) {
  const propositions = { authentic: Boolean(authentic), unchanged: Boolean(unchanged), authorized: Boolean(authorized) };
  const valid = propositions.authentic && propositions.unchanged && propositions.authorized;
  const explanation = `P (authentic) ${propositions.authentic ? 'is true' : 'is false'}, `
    + `Q (unchanged) ${propositions.unchanged ? 'is true' : 'is false'}, and `
    + `R (authorized source) ${propositions.authorized ? 'is true' : 'is false'}; `
    + `therefore P ∧ Q ∧ R = ${valid ? 'TRUE' : 'FALSE'}.`;
  return { ...propositions, result: valid, explanation };
}

function validateRecordId(id) {
  if (typeof id === 'string' && id.length > 0) return canonicalSerialize(id);
  if (typeof id === 'number' && Number.isFinite(id)) return canonicalSerialize(id);
  throw new TypeError('Record IDs must be non-empty strings or finite numbers');
}

function merkleRoot(entries) {
  if (entries.length === 0) return sha256('nie:empty:v1');
  let level = entries.map(({ idKey, serialized }) => sha256(`nie:leaf:v1\0${idKey}\0${serialized}`));
  while (level.length > 1) {
    const next = [];
    for (let index = 0; index < level.length; index += 2) {
      const right = level[index + 1] || level[index];
      next.push(sha256(`nie:node:v1\0${level[index]}\0${right}`));
    }
    level = next;
  }
  return level[0];
}

async function prepareEntries(records, getRecordId, chunkSize, maxRecords) {
  if (!Array.isArray(records) || records.length === 0) {
    throw new TypeError('records must be a non-empty array');
  }
  if (records.length > maxRecords) throw new RangeError(`Batch exceeds maxRecords (${maxRecords})`);

  const entries = [];
  const seenIds = new Set();
  for (let start = 0; start < records.length; start += chunkSize) {
    const end = Math.min(start + chunkSize, records.length);
    for (let index = start; index < end; index += 1) {
      const record = records[index];
      const idKey = validateRecordId(getRecordId(record));
      if (seenIds.has(idKey)) throw new TypeError(`Duplicate record ID at index ${index}`);
      seenIds.add(idKey);
      entries.push({ idKey, serialized: canonicalSerialize(record) });
    }
    if (end < records.length) await new Promise((resolve) => setImmediate(resolve));
  }
  entries.sort((left, right) => (left.idKey < right.idKey ? -1 : left.idKey > right.idKey ? 1 : 0));
  return entries;
}

function createManifestPayload(manifest) {
  if (!manifest || typeof manifest !== 'object'
    || manifest.version !== MANIFEST_VERSION
    || manifest.algorithm !== 'HMAC-SHA256/MERKLE-SHA256'
    || typeof manifest.batchId !== 'string' || manifest.batchId.length === 0
    || typeof manifest.sourceId !== 'string' || manifest.sourceId.length === 0
    || typeof manifest.createdAt !== 'string' || Number.isNaN(Date.parse(manifest.createdAt))
    || typeof manifest.nonce !== 'string' || !/^[a-f0-9]{32}$/.test(manifest.nonce)
    || !Number.isSafeInteger(manifest.recordCount) || manifest.recordCount < 1
    || typeof manifest.rootHash !== 'string' || !HEX_256.test(manifest.rootHash)) {
    throw new TypeError('Manifest structure is invalid');
  }
  return {
    version: manifest.version,
    algorithm: manifest.algorithm,
    batchId: manifest.batchId,
    sourceId: manifest.sourceId,
    createdAt: manifest.createdAt,
    nonce: manifest.nonce,
    recordCount: manifest.recordCount,
    rootHash: manifest.rootHash,
  };
}

function signPayload(payload, key) {
  return crypto.createHmac(HMAC_ALGORITHM, key).update(canonicalSerialize(payload)).digest('hex');
}

function verifySignature(payload, signature, key) {
  if (typeof signature !== 'string' || !HEX_256.test(signature)) return false;
  const expected = Buffer.from(signPayload(payload, key), 'hex');
  const actual = Buffer.from(signature, 'hex');
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

function resultWithStats(authentic, unchanged, authorized, failures, startedAt, recordsProcessed) {
  const symbolicLogic = evaluateIntegrityProposition({ authentic, unchanged, authorized });
  return {
    valid: symbolicLogic.result,
    failures,
    symbolicLogic,
    stats: {
      recordsProcessed,
      processingTimeMs: Number(process.hrtime.bigint() - startedAt) / 1e6,
    },
  };
}

function createIntegrityEngine(options = {}) {
  const secretKey = Buffer.isBuffer(options.secretKey)
    ? Buffer.from(options.secretKey)
    : typeof options.secretKey === 'string' ? Buffer.from(options.secretKey, 'utf8') : null;
  if (!secretKey || secretKey.length < 32) throw new TypeError('secretKey must contain at least 32 bytes');
  if (typeof options.getRecordId !== 'function') throw new TypeError('getRecordId function is required');
  if (!Array.isArray(options.authorizedSources) || options.authorizedSources.length === 0) {
    throw new TypeError('authorizedSources must be a non-empty array');
  }
  if (options.authorizedSources.some((source) => typeof source !== 'string' || source.length === 0)) {
    throw new TypeError('authorizedSources must contain non-empty strings');
  }

  const engineConfig = { ...defaults, ...(options.configOverride || {}) };
  const validation = validateConfig(engineConfig);
  if (!validation.valid) throw new TypeError(validation.errors.join('; '));
  const authorizedSources = new Set(options.authorizedSources);
  const safeConfig = Object.freeze({
    hashAlgorithm: HASH_ALGORITHM,
    hmacAlgorithm: HMAC_ALGORITHM,
    chunkSize: engineConfig.chunkSize,
    maxRecords: engineConfig.maxRecords,
  });

  function validateBatchMetadata(batchId, sourceId) {
    if (typeof batchId !== 'string' || batchId.length === 0 || batchId.length > 256) {
      throw new TypeError('batchId must be a non-empty string of at most 256 characters');
    }
    if (typeof sourceId !== 'string' || !authorizedSources.has(sourceId)) {
      throw new Error('sourceId is not in the authorized source list');
    }
  }

  return Object.freeze({
    config: safeConfig,

    async sealBatch({ batchId, records, sourceId } = {}) {
      const startedAt = process.hrtime.bigint();
      validateBatchMetadata(batchId, sourceId);
      const entries = await prepareEntries(records, options.getRecordId, safeConfig.chunkSize, safeConfig.maxRecords);
      const payload = {
        version: MANIFEST_VERSION,
        algorithm: 'HMAC-SHA256/MERKLE-SHA256',
        batchId,
        sourceId,
        createdAt: new Date().toISOString(),
        nonce: crypto.randomBytes(16).toString('hex'),
        recordCount: entries.length,
        rootHash: merkleRoot(entries),
      };
      const manifest = Object.freeze({ ...payload, signature: signPayload(payload, secretKey) });
      return {
        manifest,
        symbolicLogic: evaluateIntegrityProposition({ authentic: true, unchanged: true, authorized: true }),
        stats: {
          recordsProcessed: entries.length,
          chunkCount: Math.ceil(entries.length / safeConfig.chunkSize),
          processingTimeMs: Number(process.hrtime.bigint() - startedAt) / 1e6,
        },
      };
    },

    async verifyBatch({ batchId, records, manifest, sourceId } = {}) {
      const startedAt = process.hrtime.bigint();
      const failures = [];
      let authentic = false;
      let unchanged = false;
      let authorized = false;
      let recordsProcessed = Array.isArray(records) ? records.length : 0;
      let payload;

      try {
        payload = createManifestPayload(manifest);
        authentic = verifySignature(payload, manifest.signature, secretKey);
        if (!authentic) failures.push({ type: 'INVALID_SIGNATURE', message: 'Manifest HMAC verification failed' });
      } catch {
        failures.push({ type: 'INVALID_MANIFEST', message: 'Manifest structure is invalid' });
      }

      if (payload) {
        try {
          const entries = await prepareEntries(records, options.getRecordId, safeConfig.chunkSize, safeConfig.maxRecords);
          recordsProcessed = entries.length;
          const batchMatches = typeof batchId === 'string' && batchId === payload.batchId;
          const contentMatches = entries.length === payload.recordCount && merkleRoot(entries) === payload.rootHash;
          unchanged = batchMatches && contentMatches;
          if (!batchMatches) failures.push({ type: 'BATCH_ID_MISMATCH', message: 'Expected batch ID does not match the signed manifest' });
          if (!contentMatches) failures.push({ type: 'CONTENT_MISMATCH', message: 'Record count or Merkle root does not match the manifest' });
        } catch (error) {
          failures.push({ type: 'INVALID_RECORDS', message: error.message });
        }
        authorized = typeof sourceId === 'string'
          && sourceId === payload.sourceId
          && authorizedSources.has(payload.sourceId);
        if (!authorized) failures.push({ type: 'UNAUTHORIZED_SOURCE', message: 'Verification source is not authorized for this manifest' });
      } else {
        failures.push({ type: 'CONTENT_MISMATCH', message: 'Records cannot be checked without a valid manifest structure' });
        failures.push({ type: 'UNAUTHORIZED_SOURCE', message: 'Source authorization cannot be checked without a valid manifest structure' });
      }

      return resultWithStats(authentic, unchanged, authorized, failures, startedAt, recordsProcessed);
    },

    getConfig() {
      return safeConfig;
    },
  });
}

module.exports = {
  createIntegrityEngine,
  canonicalSerialize,
  evaluateIntegrityProposition,
};