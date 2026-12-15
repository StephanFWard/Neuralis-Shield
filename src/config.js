'use strict';

/**
 * Configuration module for Neuralis Integrity Engine (NIE).
 * Centralizes all system settings, defaults, and environment variable mappings.
 */

const DEFAULTS = Object.freeze({
  maxBatchRecords: 100000,
  maxBatchBytes: 128 * 1024 * 1024,
  maxRecordBytes: 2 * 1024 * 1024,
  chunkSize: 500,
  maxManifestAgeMs: 0,
  futureTimestampToleranceMs: 300000,
});

function getEnvNumber(name, fallback) {
  const value = process.env[name];
  if (value === undefined || value === '') return fallback;
  const parsed = Number(value);
  return Number.isSafeInteger(parsed) ? parsed : fallback;
}

const config = Object.freeze({
  maxBatchRecords: getEnvNumber('NIE_MAX_BATCH_RECORDS', DEFAULTS.maxBatchRecords),
  maxBatchBytes: getEnvNumber('NIE_MAX_BATCH_BYTES', DEFAULTS.maxBatchBytes),
  maxRecordBytes: getEnvNumber('NIE_MAX_RECORD_BYTES', DEFAULTS.maxRecordBytes),
  chunkSize: getEnvNumber('NIE_CHUNK_SIZE', DEFAULTS.chunkSize),
  maxManifestAgeMs: getEnvNumber('NIE_MAX_MANIFEST_AGE_MS', DEFAULTS.maxManifestAgeMs),
  futureTimestampToleranceMs: getEnvNumber(
    'NIE_FUTURE_TIMESTAMP_TOLERANCE_MS',
    DEFAULTS.futureTimestampToleranceMs,
  ),
});

function validateConfig(candidate) {
  const errors = [];
  const limits = [
    ['maxBatchRecords', 1, 1000000],
    ['maxBatchBytes', 1, 1024 * 1024 * 1024],
    ['maxRecordBytes', 1, 64 * 1024 * 1024],
    ['chunkSize', 1, 10000],
    ['maxManifestAgeMs', 0, Number.MAX_SAFE_INTEGER],
    ['futureTimestampToleranceMs', 0, 24 * 60 * 60 * 1000],
  ];

  for (const [name, minimum, maximum] of limits) {
    if (!Number.isSafeInteger(candidate[name]) || candidate[name] < minimum || candidate[name] > maximum) {
      errors.push(`${name} must be an integer between ${minimum} and ${maximum}`);
    }
  }

  return { valid: errors.length === 0, errors };
}

module.exports = { config, DEFAULTS, validateConfig, getEnvNumber };