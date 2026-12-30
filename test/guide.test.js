'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { next, at } = require('../core/guide.js');

const state = (x) => ({ status: 'ok', restored: false, verifying: null, pageVerified: false, flows: [], ...x });
const ui = (x) => ({ listOpen: false, opened: new Set(), copied: new Set(), marked: new Set(), ...x });
const cand = { id: 'f1', verdict: 'candidate', verifiable: true, tried: false, source: 'location.hash', where: { url: 'https://t/js/app.js?v=2', line: 212 }, steps: [] };
const conf = { ...cand, id: 'f2', verdict: 'confirmed', tried: true };

const CASES = [
  ['browser non supportato', state({ status: 'unsupported' }), ui(), 'banner'],
  ['pagina non analizzata', state({ status: 'unknown' }), ui(), 'reload'],
  ['pagina dalla memoria', state({ restored: true }), ui(), 'reload'],
  ['nessun flusso', state(), ui(), 'verify-page'],
  ['candidato, elenco chiuso', state({ flows: [cand] }), ui(), 'candidates'],
  ['candidato, elenco aperto', state({ flows: [cand] }), ui({ listOpen: true }), 'verify:f1'],
  ['verifica in corso', state({ flows: [cand], verifying: { done: 0, total: 1 } }), ui(), 'progress'],
  ['confermato da leggere', state({ flows: [cand, conf] }), ui(), 'path:f2'],
  ['confermato letto', state({ flows: [conf] }), ui({ opened: new Set(['f2']) }), 'copy:f2'],
  ['tutto fatto', state({ flows: [conf], pageVerified: true }), ui({ opened: new Set(['f2']), copied: new Set(['f2']) }), null]
];
for (const [name, s, u, want] of CASES) test('Guida: ' + name, () => assert.equal(next(s, u).target, want));
test('Guida: il suggerimento per postMessage parla di event.origin', () => {
  const { manualHint } = require('../core/guide.js');
  assert.match(manualHint({ source: 'MessageEvent', indirect: true }), /event\.origin/);
});
test('Guida: dopo la lettura di un caso manuale propone il marcatore, poi prosegue', () => {
  const f = { ...cand, source: 'input.value', indirect: true, verifiable: false };
  const s = state({ flows: [f], pageVerified: true });
  assert.match(next(s, ui({ listOpen: true })).text, /self-XSS/);
  assert.equal(next(s, ui({ listOpen: true, opened: new Set(['f1']) })).target, 'marker:f1');
  assert.equal(next(s, ui({ listOpen: true, opened: new Set(['f1']), marked: new Set(['f1']) })).target, null);
});
test('Guida: ogni fase si può riaprire', () => {
  const s = state({ flows: [conf, cand], pageVerified: true });
  assert.deepEqual([0, 1, 2, 3, 4].map((p) => at(p, s, ui({ listOpen: true })).target), ['reload', 'verify-page', 'verify:f1', 'path:f2', 'copy:f2']);
  assert.equal(at(2, s, ui()).target, 'candidates');
  assert.deepEqual([2, 3, 4].map((p) => at(p, state(), ui()).phase), [2, 3, 4]);
  assert.equal(at(4, state(), ui()).target, null);
});
test('Guida: la lettura indica file, riga e che cosa cercare', () => {
  const text = next(state({ flows: [conf] }), ui()).text;
  assert.match(text, /"app\.js" e vai alla riga 212/);
  assert.match(text, /if o un replace/);
  assert.equal(at(3, state({ flows: [conf] }), ui()).text, text);
  assert.doesNotMatch(next(state({ flows: [{ ...conf, where: { url: '', line: 0 } }] }), ui()).text, /Debugger/);
});
test('Guida: caso manuale con istruzioni proprie', () => {
  const f = { ...cand, source: 'window.name', verifiable: false };
  const s = next(state({ flows: [f], pageVerified: true }), ui({ listOpen: true }));
  assert.equal(s.target, 'path:f1');
  assert.match(s.text, /window\.open/);
});
