'use strict';
const test = require('node:test');
const assert = require('node:assert');
const R = require('../core/report.js');

const PAGE = "https://t/es/8#user=1dxsab12%22'%3Cab12";
const flow = {
  source: 'location.hash', sink: 'innerHTML', verdict: 'confirmed', context: "attributo href tra '", survived: ["'"],
  param: 'hash: user', pageUrl: 'https://t/es/8#user=1', proofUrl: PAGE,
  parts: [{ text: "<a href='" }, { text: 'x' }], where: { url: 'https://cdn/agent.js', line: 1, col: 9 },
  steps: [{ op: 'location.hash', at: PAGE + ':205' }, { op: 'concat', at: PAGE + ':210' }, { op: 'concat', at: PAGE + ':210' },
    { op: 'function', at: PAGE + ':212' }, { op: 'innerHTML', at: 'https://cdn/agent.js:1' }]
};

test('passaggi brevi e senza ripetizioni', () => {
  assert.deepEqual(R.steps(flow).map((s) => [s.op, s.at, s.times]), [
    ['location.hash', 'https://t/es/8:205', 1], ['concat', 'https://t/es/8:210', 2],
    ['chiamata di funzione', 'https://t/es/8:212', 1], ['innerHTML', 'https://cdn/agent.js:1', 1]]);
});
test('indica la riga della pagina quando il sink è in uno script intermedio', () => {
  assert.equal(R.caller(flow), 'https://t/es/8:212');
  assert.equal(R.caller({ ...flow, where: { url: PAGE, line: 212 }, steps: flow.steps.slice(0, 4) }), '');
});
test('il report conserva l\'indirizzo di prova completo', () => {
  assert.ok(R.text(flow).includes('Indirizzo di prova: ' + PAGE + '\n'));
  assert.ok(!R.text({ ...flow, proofUrl: null, survived: null, param: null }).includes('Indirizzo di prova'));
});
