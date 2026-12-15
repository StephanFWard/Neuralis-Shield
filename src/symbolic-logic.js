'use strict';

function evaluateIntegrityProposition({ authentic, unchanged, authorized } = {}) {
  const p = authentic === true;
  const q = unchanged === true;
  const r = authorized === true;
  return { authentic: p, unchanged: q, authorized: r, result: p && q && r };
}

function explainSymbolicLogicModel(propositions = {}) {
  const result = evaluateIntegrityProposition(propositions);
  const state = (value) => value ? 'true' : 'false';
  return [
    `P (manifest authentication) = ${state(result.authentic)}`,
    `Q (record contents match the signed Merkle root) = ${state(result.unchanged)}`,
    `R (source and replay acceptance policy passes) = ${state(result.authorized)}`,
    `Accept only when P AND Q AND R are all true; result = ${state(result.result)}.`,
  ].join(' ');
}

module.exports = { evaluateIntegrityProposition, explainSymbolicLogicModel };