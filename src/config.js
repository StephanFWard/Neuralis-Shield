'use strict';

const DEFAULTS = Object.freeze({
  chunkSize: 500,
  maxRecords: 100000,
});

function readPositiveInteger(name, fallback, maximum) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') return fallback;
  if (!/^[1-9]\d*$/.test(raw)) return fallback;
  const value = Number(raw);
  return value <= maximum ? value : fallback;
}

const config = Object.freeze({
  chunkSize: readPositiveInteger('NIE_CHUNK_SIZE', DEFAULTS.chunkSize, 10000),
  maxRecords: readPositiveInteger('NIE_MAX_RECORDS', DEFAULTS.maxRecords, 1000000),
});

function validateConfig(value = config) {
  const errors = [];
  if (!Number.isInteger(value.chunkSize) || value.chunkSize < 1 || value.chunkSize > 10000) {
    errors.push('chunkSize must be an integer between 1 and 10000');
  }
  if (!Number.isInteger(value.maxRecords) || value.maxRecords < 1 || value.maxRecords > 1000000) {
    errors.push('maxRecords must be an integer between 1 and 1000000');
  }
  return { valid: errors.length === 0, errors };
}

module.exports = { config, DEFAULTS, validateConfig };