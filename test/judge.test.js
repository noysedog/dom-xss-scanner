'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { judge, buildMarker, htmlContext, jsContext } = require('../core/judge.js');
const T = require('../core/targets.js');

const M = buildMarker('ab12');
// report('innerHTML', 'location.search', ['<b>', [valore], '</b>']): le parti tra [] sono tracciate
function report(sink, source, parts, path) {
  let str = '';
  const taint = [];
  for (const p of parts) {
    const s = Array.isArray(p) ? p[0] : p;
    const location = { filename: 'https://t/app.js', line: 3, pos: 1 };
    if (Array.isArray(p)) taint.push({ begin: str.length, end: str.length + s.length, flow: [
      { operation: 'function', source: false, arguments: ['ReportTaintSink', 'taint_reporting.js:1'], location },
      { operation: sink, source: false, arguments: [path || ''], location },
      { operation: 'toUpperCase', source: false, arguments: ['x'], location },
      { operation: source, source: true, arguments: [], location }] });
    str += s;
  }
  return { sink, str, taint };
}
const verdict = (sink, parts, source = 'location.search', path) => {
  const f = judge(report(sink, source, parts, path), { origin: 'https://t', markerId: 'ab12' });
  return f.length ? f[0].verdict : 'none';
};

const HTML = [
  ['testo', ['<b>', [M]], 'confirmed'],
  ['valore innocuo', ['<b>', ['Mario']], 'candidate'],
  ['tag sanificati', ['<b>', ['dxsab12"\''], '&lt;&gt;', ['`ab12']], 'blocked'],
  ['"<" scritto dalla pagina non conta', [['dxsab12"\''], '<', ['ab12']], 'blocked'],
  ['attributo: virgoletta intatta', ['<input value="', ['dxsab12"\'`ab12'], '">'], 'confirmed'],
  ['attributo: virgoletta codificata', ['<input value="', ['dxsab12'], '&quot;', ['\'<>`ab12'], '">'], 'blocked'],
  ['attributo tra apici: contano gli apici', ["<input value='", ['dxsab12"<>ab12'], "'>"], 'blocked'],
  ['attributo senza virgolette', ['<input value=', [M], '>'], 'confirmed'],
  ['href: inizio URL', ['<a href="', ['dxsab12ab12'], '">'], 'confirmed'],
  ['href: dopo il percorso', ['<a href="/x?', ['dxsab12ab12'], '">'], 'blocked'],
  ['commento chiudibile', ['<!-- ', [M]], 'confirmed'],
  ['script inline, stringa protetta', ['<script>a="', ['dxsab12\\"\'ab12'], '"</script>'], 'blocked'],
  ['script inline, "<" intatto', ['<script>a="', ['dxsab12\\"<ab12'], '"</script>'], 'confirmed'],
  ['marcatore tagliato: non prova nulla', ['<a href="', ['abcdxsab12"'.slice(0, 9)], '">'], 'candidate'],
  ['maiuscole', ['<b>', [M.toUpperCase()]], 'confirmed']
];
for (const [name, parts, want] of HTML) test('HTML: ' + name, () => assert.equal(verdict('innerHTML', parts), want));

const CODE = [
  ['stringa chiudibile', ['f("', [M], '")'], 'confirmed'],
  ['virgoletta protetta', ['f("', ['dxsab12\\"\'ab12'], '")'], 'blocked'],
  ['barra protetta, virgoletta libera', ['f("', ['dxsab12\\\\"ab12'], '")'], 'confirmed'],
  ['codice libero', ['x=', [M]], 'confirmed'],
  ['solo lettere e cifre', ['x=', ['dxsab12ab12']], 'blocked'],
  ['commento', ['// ', [M]], 'blocked'],
  ['template', ['x=`a${1}', [M], '`'], 'confirmed']
];
for (const [name, parts, want] of CODE) test('Codice: ' + name, () => assert.equal(verdict('eval', parts), want));

test('URL: conta solo se il valore decide lo schema', () => {
  assert.equal(verdict('location.href', [['dxsab12ab12']]), 'confirmed');
  assert.equal(verdict('location.href', ['/p?', ['dxsab12ab12']]), 'none');
  assert.equal(verdict('a.href', [['https://t/p?x=1']], 'location.href'), 'none');
  assert.equal(verdict('script.src', ['https://', ['dxsab12ab12']]), 'confirmed');
  assert.equal(verdict('script.src', ['https://cdn/', ['dxsab12ab12']]), 'none');
});
test('ignora sorgenti e sink non rilevanti', () => {
  assert.equal(verdict('innerHTML', [[M]], 'element.attribute'), 'none');
  assert.equal(verdict('innerHTML', [[M]], 'location.host'), 'none');
  assert.equal(verdict('fetch.url', [[M]]), 'none');
  assert.equal(verdict('constructor', [[M]]), 'none');
  assert.equal(verdict('innerHTML', [[M]], 'toString'), 'none');
});
test('element.append conta solo su <script>', () => {
  assert.equal(verdict('element.append', [[M]], 'location.search', "//xhtml:div[@id='o']/"), 'none');
  assert.equal(verdict('element.append', [[M]], 'location.search', '//xhtml:script/'), 'confirmed');
  assert.equal(verdict('element.append', [[M]], 'location.search', '/'), 'candidate');
});
test('il percorso va dalla sorgente al sink, con la riga dello script', () => {
  const [f] = judge(report('innerHTML', 'location.search', [[M]]), { origin: 'https://t', markerId: 'ab12' });
  assert.deepEqual(f.steps.map((s) => s.op), ['location.search', 'toUpperCase', 'innerHTML']);
  assert.equal(f.steps[0].at, 'https://t/app.js:3');
  assert.deepEqual(f.where, { url: 'https://t/app.js', line: 3, col: 1 });
});
test('sorgenti indirette: visibili, mai confermate', () => {
  for (const s of ['input.value', 'localStorage.getItem', 'document.cookie', 'WebSocket.MessageEvent.data', 'MessageEvent', 'window.MessageEvent']) {
    const [f] = judge(report('innerHTML', s, [[M]]), {});
    assert.deepEqual([f.verdict, f.passed, f.indirect], ['candidate', true, true]);
  }
  assert.equal(verdict('innerHTML', [['dxsab12"ab12']], 'input.value'), 'blocked');
});
test('MessageEvent: verificabile via postMessage ma mai confermato', () => {
  const [f] = judge(report('innerHTML', 'MessageEvent', [[M]]), {});
  assert.equal(f.auto, 'message');     // il marcatore parte via postMessage
  assert.equal(f.indirect, true);      // ma l'origine va controllata a mano
  assert.deepEqual([f.verdict, f.passed], ['candidate', true]);
});
test('un marcatore incollato a mano vale come quello nell\'URL', () => {
  assert.equal(judge(report('innerHTML', 'window.name', [[M]]), {})[0].verdict, 'confirmed');
  assert.equal(judge(report('innerHTML', 'window.name', [['dxsabcd e altro']]), {})[0].verdict, 'candidate');
});
test('il campo di testo si riconosce dagli argomenti', () => {
  const r = report('innerHTML', 'element.attribute', [['a']]);
  const src = r.taint[0].flow.find((f) => f.source);
  src.arguments = ["//xhtml:input[@id='q']", 'value="a"'];
  assert.equal(judge(r, {})[0].source, 'input.value');
  src.arguments = ["//xhtml:input[@id='q']", 'class="a"'];
  assert.equal(judge(r, {}).length, 0);
});
test('la pagina si prova sostituendo e poi conservando il valore', () => {
  const u = 'https://t/?id=ID-1';
  const t = T.forPage(u, 12);
  assert.deepEqual(t.map((x) => x.name + (x.append ? '+' : '')), ['(hash intero)', 'id', 'id+']);
  assert.equal(T.apply(u, t[2], 'M'), 'https://t/?id=ID-1M');
});
test('i marcatori rimasti nell\'indirizzo vengono tolti', () => {
  assert.equal(T.clean("https://t/?a=1&b=dxsab12%22'%3C%3E%60ab12#x" + M), 'https://t/?a=1&b=#x');
  assert.equal(T.clean('https://t/?a=dxsabcd'), 'https://t/?a=dxsabcd');
});
test('report malformati non lanciano errori', () => {
  for (const r of [null, {}, { sink: 'innerHTML' }, { sink: 'innerHTML', str: 'x', taint: [{}, null, { begin: 0, end: 1, flow: [null] }] }]) {
    assert.deepEqual(judge(r, {}), []);
  }
});
test('contesti: casi limite', () => {
  assert.equal(htmlContext('a < b ', 6).type, 'text');
  assert.equal(htmlContext('<a title="x>y">', 15).type, 'text');
  assert.equal(htmlContext('<textarea><b ', 13).type, 'rawtext');
  assert.equal(htmlContext("<a onclick=\"f('", 15).handler, true);
  assert.equal(jsContext('a="\\""+', 7).type, 'js');
});
test('marcatore uguale nei due moduli', () => assert.equal(T.buildMarker('ab12'), M));
test('punti di inserimento: il resto dell\'URL non cambia', () => {
  const u = 'https://t/p?a=1&b=%20x&c#/r?k=v&z=2';
  const t = T.list(u);
  assert.deepEqual(t.map((x) => x.name), ['a', 'b', 'c', 'k', 'z', '(hash intero)']);
  assert.equal(T.apply(u, t[1], 'M'), 'https://t/p?a=1&b=M&c#/r?k=v&z=2');
  assert.equal(T.apply(u, t[3], 'M'), 'https://t/p?a=1&b=%20x&c#/r?k=M&z=2');
  assert.equal(T.apply(u, t[5], 'M'), 'https://t/p?a=1&b=%20x&c#M');
  assert.equal(T.apply('https://t/p', T.list('https://t/p')[0], 'M'), 'https://t/p#M');
});
test('per un flusso si prova prima il parametro con lo stesso valore', () => {
  assert.equal(T.forFlow('https://t/?a=1&b=ciao', { auto: 'query', value: 'ciao' }, 8)[0].name, 'b');
  assert.equal(T.forFlow('https://t/?a=1', { auto: 'hash', value: '' }, 8)[0].name, '(hash intero)');
});
