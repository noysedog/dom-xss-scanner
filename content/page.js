// Gira nel mondo della pagina, dove le stringhe conservano il tracciamento.
// Interviene solo dove Foxhound da solo non basta:
//  - document.write dopo il caricamento cancella i listener, compreso il nostro;
//  - ShadowRoot.innerHTML, setHTMLUnsafe e setAttribute('on…') non generano report.
(() => {
  'use strict';

  if (typeof String.tainted !== 'function') return;

  // content/listener.js (mondo isolato) ci ordina di inviare un postMessage. Lo facciamo da qui,
  // così parte dal window della pagina: event.origin resta quello della pagina e il dato è un
  // oggetto nativo della pagina. Il payload arriva come stringa (niente Xray sugli oggetti).
  window.addEventListener('__dxsPost', (ev) => {
    try {
      const d = JSON.parse((ev.wrappedJSObject || ev).detail);
      window.postMessage(d.asObject ? JSON.parse(d.payload) : d.payload, d.origin || '*');
    } catch (e) { /* ignora */ }
  }, true);

  const bridge = window.__dxsBridge;
  delete window.__dxsBridge;
  if (typeof bridge !== 'function') return;

  const apply = Reflect.apply;
  const describe = Object.getOwnPropertyDescriptor;
  const define = Object.defineProperty;
  const stringify = JSON.stringify;
  const doc = document;

  bridge('active', location.href.taint.length > 0);

  const report = (sink, value) => {
    try {
      const s = typeof value === 'string' ? value : String(value);
      if (s.taint.length) bridge('report', sink, s, stringify(s.taint));
    } catch (e) { /* mai interferire con la pagina */ }
  };

  const wrapMethod = (proto, name, before) => {
    const d = proto && describe(proto, name);
    if (!d || typeof d.value !== 'function') return;
    const original = d.value;
    const wrapped = { [name](...args) { before(this, args); return apply(original, this, args); } }[name];
    define(wrapped, 'length', { value: original.length, configurable: true });
    define(proto, name, { ...d, value: wrapped });
  };

  const open = Document.prototype.open;
  const reopen = (self) => {
    if (self !== doc || doc.readyState !== 'complete') return;
    apply(open, doc, []);
    bridge('attach');
  };
  wrapMethod(Document.prototype, 'write', reopen);
  wrapMethod(Document.prototype, 'writeln', reopen);
  wrapMethod(Element.prototype, 'setHTMLUnsafe', (self, args) => report('setHTMLUnsafe', args[0]));
  wrapMethod(ShadowRoot.prototype, 'setHTMLUnsafe', (self, args) => report('setHTMLUnsafe', args[0]));

  wrapMethod(Element.prototype, 'setAttribute', (self, args) => {
    if (typeof args[0] === 'string' && /^on/i.test(args[0])) report('eventHandler', args[1]);
  });

  const inner = describe(ShadowRoot.prototype, 'innerHTML');
  if (inner && inner.set) {
    define(ShadowRoot.prototype, 'innerHTML', {
      ...inner, set(value) { report('ShadowRoot.innerHTML', value); apply(inner.set, this, [value]); }
    });
  }
})();
