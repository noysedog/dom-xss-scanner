// Punti dell'URL in cui inserire il marcatore: funzioni pure.
(function (root) {
  'use strict';

  const MARK_CHARS = '"\'<>`';
  const buildMarker = (id) => 'dxs' + id + MARK_CHARS + id;
  const safeDecode = (s) => { try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch (e) { return s; } };

  /** Toglie dall'indirizzo i marcatori rimasti da prove precedenti. */
  const clean = (url) => url.replace(/dxs([a-z0-9]{4})(?:["'<>`]|%(?:22|27|3C|3E|60))*\1/gi, '');
  const newId = () => Array.from(crypto.getRandomValues(new Uint8Array(4)), (b) => 'abcdefghijklmnopqrstuvwxyz234567'[b % 32]).join('');

  function pairs(raw, where) {
    return raw.split('&').map((p, i) => {
      const eq = p.indexOf('=');
      return p ? { where: where, index: i, name: safeDecode(eq === -1 ? p : p.slice(0, eq)), value: eq === -1 ? '' : safeDecode(p.slice(eq + 1)) } : null;
    }).filter(Boolean);
  }

  function split(url) {
    const h = url.indexOf('#');
    const hash = h === -1 ? '' : url.slice(h + 1);
    const rest = h === -1 ? url : url.slice(0, h);
    const q = rest.indexOf('?');
    return { base: q === -1 ? rest : rest.slice(0, q), query: q === -1 ? '' : rest.slice(q + 1), hash: hash };
  }

  // Nell'hash i parametri possono seguire un percorso: "#/rotta?a=b".
  function hashParams(hash) {
    const q = hash.indexOf('?');
    const head = q === -1 ? '' : hash.slice(0, q + 1);
    const tail = hash.slice(head.length);
    return /=/.test(tail) ? { head: head, tail: tail } : null;
  }

  /** Tutti i punti di inserimento di un URL. L'hash intero c'è sempre, anche se vuoto. */
  function list(url) {
    const u = split(url);
    const out = u.query ? pairs(u.query, 'query') : [];
    const hp = hashParams(u.hash);
    if (hp) out.push(...pairs(hp.tail, 'hash'));
    out.push({ where: 'hash', index: -1, name: '(hash intero)', value: safeDecode(u.hash) });
    return out;
  }

  /** Cambia solo il punto indicato: il resto dell'URL resta identico. */
  function apply(url, target, marker) {
    const value = target.append ? encodeURIComponent(target.value) + marker : marker;
    const u = split(url);
    const set = (raw) => raw.split('&').map((p, i) => {
      if (i !== target.index) return p;
      const eq = p.indexOf('=');
      return (eq === -1 ? p : p.slice(0, eq)) + '=' + value;
    }).join('&');
    let query = u.query, hash = u.hash;
    if (target.where === 'query') query = set(query);
    else if (target.index === -1) hash = value;
    else { const hp = hashParams(hash); hash = hp.head + set(hp.tail); }
    return u.base + (query ? '?' + query : '') + (hash ? '#' + hash : '');
  }

  /** Come i punti dati, ma conservando il valore: alcune pagine pretendono un prefisso. */
  const keeping = (targets) => targets.filter((t) => t.value).map((t) => ({ ...t, append: true }));

  /** Punti da provare per l'intera pagina: prima tutte le sostituzioni, poi le aggiunte. */
  function forPage(url, max) {
    const all = list(url).reverse();
    return all.concat(keeping(all)).slice(0, max);
  }

  /** Punti da provare per un flusso, dal più probabile. */
  function forFlow(url, flow, max) {
    const value = safeDecode(flow.value || '');
    const score = (t) => (t.value === value ? 3 : t.value && value && (value.includes(t.value) || t.value.includes(value)) ? 2 : 0);
    const sorted = list(url)
      .filter((t) => flow.auto === 'url' || t.where === flow.auto)
      .map((t, i) => ({ t: t, i: i, s: score(t) }))
      .sort((a, b) => b.s - a.s || a.i - b.i)
      .map((x) => x.t);
    return sorted.concat(keeping(sorted)).slice(0, max);
  }

  const api = { clean: clean, newId: newId, list: list, apply: apply, forFlow: forFlow, forPage: forPage, split: split, buildMarker: buildMarker };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.DXSTargets = api;
})(globalThis);
