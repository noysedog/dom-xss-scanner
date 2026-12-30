'use strict';
const test = require('node:test');
const assert = require('node:assert');
const M = require('../core/messages.js');
const { buildMarker } = require('../core/targets.js');

const marker = buildMarker('ab12');

test('le forme da provare sono stringa, oggetto e JSON, in questo ordine', () => {
  const t = M.postTargets();
  assert.deepEqual(t.map((x) => x.shape), ['string', 'object', 'json']);
  assert.ok(t.every((x) => x.kind === 'message' && x.where === 'message'));
});

test('stringa: il messaggio è il marcatore puro', () => {
  assert.equal(M.buildMessage('string', marker), marker);
});

test('oggetto: il marcatore è sotto ogni chiave comune', () => {
  const o = M.buildMessage('object', marker);
  assert.equal(typeof o, 'object');
  assert.ok(M.KEYS.length >= 10);
  for (const k of M.KEYS) assert.equal(o[k], marker);
});

test('json: è una stringa che si riparsa nell\'oggetto', () => {
  const s = M.buildMessage('json', marker);
  assert.equal(typeof s, 'string');
  assert.deepEqual(JSON.parse(s), M.buildMessage('object', marker));
});

test('nessuna dipendenza dal browser: le funzioni sono pure', () => {
  assert.equal(typeof M.buildMessage, 'function');
  assert.doesNotThrow(() => M.postTargets());
});
