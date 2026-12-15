'use strict';

const { config, DEFAULTS, validateConfig } = require('./config');
const { canonicalize } = require('./canonical-json');
const { merkleRoot } = require('./merkle');
const { evaluateIntegrityProposition, explainSymbolicLogicModel } = require('./symbolic-logic');
const { createIntegrityEngine } = require('./integrity-engine');

module.exports = {
  config,
  DEFAULTS,
  validateConfig,
  canonicalize,
  merkleRoot,
  evaluateIntegrityProposition,
  explainSymbolicLogicModel,
  createIntegrityEngine,
};