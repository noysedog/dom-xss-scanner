// Riceve i report di Foxhound, li giudica e inoltra solo i flussi utili.
(() => {
  'use strict';

  const MAX_SENT = 300;
  const sent = new Set();
  const top = window === window.top;
  let active = false;

  const send = (msg) => { try { browser.runtime.sendMessage(msg).catch(() => {}); } catch (e) { /* estensione ricaricata */ } };

  // Un iframe vuoto creato dalla pagina non ha un indirizzo proprio: vale quello di chi lo contiene.
  function address() {
    try { for (let w = window; ; w = w.parent) if (!/^about:/.test(w.location.href) || w === w.parent) return new URL(w.location.href); } catch (e) { return new URL(location.href); }
  }
  function markerId() {
    const m = /dxs([a-z0-9]{4})/.exec(address().href);
    return m ? m[1] : null;
  }
  // Letti subito: la pagina può ripulire l'URL prima di usare il valore.
  const loadMarker = markerId();
  const loadUrl = address();
  function pageUrl() {
    const now = address();
    const cleaned = !now.search && !now.hash && now.origin + now.pathname === loadUrl.origin + loadUrl.pathname;
    return (cleaned ? loadUrl : now).href;
  }

  function handle(sink, str, taint) {
    if (sent.size >= MAX_SENT) return;
    const flows = DXSJudge.judge({ sink: sink, str: str, taint: taint }, { origin: address().origin, markerId: markerId() || loadMarker });
    for (const f of flows) {
      const key = [f.source, f.sink, f.where.url, f.where.line, f.where.col, f.verdict, f.markerId].join('|');
      if (sent.has(key)) continue;
      sent.add(key);
      send({ kind: 'flow', flow: f, url: pageUrl() });
    }
  }

  function onReport(ev) {
    try {
      const d = (ev.wrappedJSObject || ev).detail;
      handle(String(d.sink), String(d.str), JSON.parse(JSON.stringify(d.str.taint)));
    } catch (e) { /* report non valido, per esempio creato dalla pagina */ }
  }

  const attach = () => {
    window.removeEventListener('__taintreport', onReport, true);
    window.addEventListener('__taintreport', onReport, true);
  };
  attach();

  const foxhound = typeof String.tainted === 'function';
  const announce = (restored) => send({ kind: 'page', top: top, url: pageUrl(), restored: restored, foxhound: foxhound, active: active });

  // Ponte per content/page.js, che lo preleva e lo cancella prima degli script della pagina.
  exportFunction((cmd, a, b, c) => {
    if (cmd === 'active') { active = !!a; announce(false); }
    else if (cmd === 'attach') attach();
    else if (cmd === 'report') { try { handle(String(a), String(b), JSON.parse(c)); } catch (e) { /* ignora */ } }
  }, window, { defineAs: '__dxsBridge' });

  // In Foxhound l'annuncio parte dal ponte: prima di allora non si sa se il tracciamento è attivo.
  if (!foxhound) announce(false);
  else document.addEventListener('DOMContentLoaded', () => { if (!active) announce(false); }, true);
  window.addEventListener('pageshow', (e) => { if (e.persisted) announce(true); }, true);

  // Evidenzia per qualche secondo l'elemento di un flusso.
  browser.runtime.onMessage.addListener((msg) => {
    if (!msg) return;
    if (msg.kind === 'postmessage') {
      // Stringa nel detail: evita i problemi Xray sugli oggetti tra i due mondi.
      try { window.dispatchEvent(new CustomEvent('__dxsPost', { detail: JSON.stringify({ payload: msg.payload, asObject: msg.asObject, origin: msg.origin }) })); } catch (e) { /* ignora */ }
      return;
    }
    if (msg.kind !== 'highlight') return;
    try {
      const ns = (p) => (p === 'xhtml' ? 'http://www.w3.org/1999/xhtml' : null);
      const el = document.evaluate(msg.path.replace(/\/$/, ''), document, ns, 9, null).singleNodeValue;
      if (!el) return;
      el.scrollIntoView({ block: 'center' });
      el.animate([{ outline: '3px solid #e5484d', outlineOffset: '2px' }, { outline: '3px solid #e5484d', outlineOffset: '2px' }], 2500);
    } catch (e) { /* elemento non più presente */ }
  });
})();
