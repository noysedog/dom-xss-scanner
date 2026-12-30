// Giudizio sui report di Foxhound: funzioni pure, nessuna API del browser.
(function (root) {
  'use strict';

  const MARK_CHARS = '"\'<>`';
  const MAX_TEXT = 1000000;
  const MAX_RANGES = 200;

  // Sorgenti che un attaccante può controllare. auto: 'query'/'hash'/'url' si verificano
  // cambiando l'URL; 'message' inviando un postMessage. null: solo a mano.
  const WHOLE_URL = new Set(['location.href', 'document.documentURI', 'document.baseURI', 'document.URL', 'document.referrer']);
  const SOURCES = {
    'location.search': 'query', 'location.hash': 'hash',
    'location.href': 'url', 'document.documentURI': 'url', 'document.baseURI': 'url', 'document.URL': 'url',
    'location.pathname': null, 'document.referrer': null, 'window.name': null,
    'MessageEvent': 'message', 'window.MessageEvent': 'message'
  };
  // Valori che da soli non bastano: serve prima un modo per farli arrivare alla vittima.
  // Restano "da verificare" anche quando i caratteri passano intatti.
  // postMessage: lo inviamo dal window della pagina, quindi event.origin resta quello della
  // pagina e un handler che controlla l'origine passa comunque. Indiretto: mai 'confirmed'.
  const INDIRECT = new Set([
    'input.value', 'textarea.value', 'localStorage.getItem', 'sessionStorage.getItem', 'document.cookie',
    'WebSocket.MessageEvent.data', 'XMLHttpRequest.response', 'XMLHttpRequest.response.json',
    'MessageEvent', 'window.MessageEvent'
  ]);

  const HTML = 'html', CODE = 'code', URL_ = 'url', SCRIPT_URL = 'script-url';
  const SINKS = {
    'innerHTML': HTML, 'outerHTML': HTML, 'insertAdjacentHTML': HTML, 'document.write': HTML, 'document.writeln': HTML,
    'iframe.srcdoc': HTML, 'Range.createContextualFragment(fragment)': HTML, 'ShadowRoot.innerHTML': HTML, 'setHTMLUnsafe': HTML,
    'eval': CODE, 'Function.ctor': CODE, 'setTimeout': CODE, 'setInterval': CODE, 'eventHandler': CODE,
    'script.text': CODE, 'script.textContent': CODE, 'script.innerHTML': CODE, 'element.append': CODE, 'element.prepend': CODE,
    'script.src': SCRIPT_URL,
    'location.href': URL_, 'location.assign': URL_, 'location.replace': URL_, 'window.open': URL_,
    'a.href': URL_, 'area.href': URL_, 'form.action': URL_, 'iframe.src': URL_, 'embed.src': URL_, 'object.data': URL_
  };
  const URL_ATTRS = new Set(['href', 'src', 'action', 'formaction', 'data', 'xlink:href']);
  const RAW_TEXT = new Set(['script', 'style', 'textarea', 'title', 'xmp', 'noembed', 'noframes', 'iframe']);

  // ---------- contesto JavaScript ----------
  // Ritorna 'code', 'comment' oppure il delimitatore della stringa aperta in pos.
  function jsState(src, pos) {
    const templates = [];
    let mode = 'code';
    for (let i = 0; i < pos; i++) {
      const c = src[i];
      if (mode === 'code') {
        if (c === '"' || c === "'" || c === '`') mode = c;
        else if (c === '/' && src[i + 1] === '/') { mode = 'line'; i++; }
        else if (c === '/' && src[i + 1] === '*') { mode = 'block'; i++; }
        else if (templates.length && c === '{') templates[templates.length - 1]++;
        else if (templates.length && c === '}' && --templates[templates.length - 1] === 0) { templates.pop(); mode = '`'; }
      } else if (mode === 'line') {
        if (c === '\n') mode = 'code';
      } else if (mode === 'block') {
        if (c === '*' && src[i + 1] === '/') { mode = 'code'; i++; }
      } else if (c === '\\') {
        i++;
      } else if (mode === '`' && c === '$' && src[i + 1] === '{') {
        templates.push(1); mode = 'code'; i++;
      } else if (c === mode || (c === '\n' && mode !== '`')) {
        mode = 'code';
      }
    }
    return mode === 'line' || mode === 'block' ? 'comment' : mode;
  }

  function jsContext(src, pos) {
    const s = jsState(src, pos);
    if (s === 'code') return { type: 'js', label: 'codice JavaScript', any: MARK_CHARS };
    if (s === 'comment') return { type: 'js-comment', label: 'commento JavaScript', never: true };
    return { type: 'js-string', label: 'stringa JavaScript ' + s, needs: s, js: true };
  }

  // ---------- contesto HTML ----------
  function htmlContext(src, pos) {
    let i = 0;
    while (i < pos) {
      const lt = src.indexOf('<', i);
      if (lt === -1 || lt >= pos) break;
      if (src.startsWith('<!--', lt)) {
        const end = src.indexOf('-->', lt + 4);
        if (end === -1 || end + 3 > pos) return { type: 'comment', label: 'commento HTML', needs: '>' };
        i = end + 3;
        continue;
      }
      if (!/[a-zA-Z/!?]/.test(src[lt + 1] || '')) {
        // "<" subito prima del valore: il valore decide il nome del tag
        if (lt + 1 === pos) return { type: 'tag', label: 'nome di un tag', needs: '>' };
        i = lt + 1;
        continue;
      }
      const tag = readTag(src, lt, pos);
      if (tag.context) return tag.context;
      i = tag.end;
      if (RAW_TEXT.has(tag.name)) {
        const close = src.toLowerCase().indexOf('</' + tag.name, i);
        if (close === -1 || close >= pos) {
          if (tag.name === 'script') return scriptBody(src.slice(i, close === -1 ? undefined : close), pos - i);
          return { type: 'rawtext', label: 'dentro <' + tag.name + '>', needs: '<' };
        }
        i = close;
      }
    }
    return { type: 'text', label: 'testo HTML', needs: '<' };
  }

  // Anche dentro una stringa JS un "</script>" chiude il blocco: basta "<".
  function scriptBody(body, pos) {
    const c = jsContext(body, pos);
    return { type: 'script', label: 'blocco <script>, ' + c.label, any: (c.needs || c.any || '') + '<', js: true };
  }

  function readTag(src, lt, pos) {
    const m = /^<\/?([^\s/>]*)/.exec(src.slice(lt, lt + 200));
    const name = m[1].toLowerCase();
    let i = lt + m[0].length;
    if (i >= pos) return { context: { type: 'tag', label: 'nome di un tag', needs: '>' } };
    for (;;) {
      while (i < src.length && /[\s/]/.test(src[i])) i++;
      if (i >= pos) return { context: { type: 'tag', label: 'dentro il tag <' + name + '>', needs: '>' } };
      if (src[i] === '>') return { name: name, end: i + 1 };
      const start = i;
      i++;
      while (i < src.length && !/[\s/>=]/.test(src[i])) i++;
      if (i > pos || (i === pos && src[i] !== '=')) return { context: { type: 'tag', label: 'dentro il tag <' + name + '>', needs: '>' } };
      const attr = src.slice(start, i).toLowerCase();
      while (i < src.length && /\s/.test(src[i])) i++;
      if (src[i] !== '=') continue;
      i++;
      while (i < src.length && i < pos && /\s/.test(src[i])) i++;
      const q = src[i] === '"' || src[i] === "'" ? src[i] : '';
      if (q && i < pos) i++;
      const valueStart = i;
      if (q && valueStart <= pos) {
        const end = src.indexOf(q, valueStart);
        if (end === -1 || end >= pos) return { context: attrContext(attr, q, src, valueStart, pos) };
        i = end + 1;
      } else {
        while (i < src.length && !/[\s>]/.test(src[i])) i++;
        if (i > pos || valueStart === pos) return { context: attrContext(attr, '', src, valueStart, pos) };
      }
    }
  }

  function attrContext(attr, q, src, start, pos) {
    const c = {
      type: 'attr', needs: q || '>',
      label: 'attributo ' + attr + (q ? ' tra ' + q : ' senza virgolette')
    };
    if (URL_ATTRS.has(attr) && src.slice(start, pos).trim() === '') c.urlStart = true;
    if (attr.startsWith('on')) {
      c.handler = true;
      const js = jsContext(src.slice(start, pos), pos - start);
      c.any = c.needs + (js.needs || js.any || '');
      c.js = true;
      delete c.needs;
      c.label += ', ' + js.label;
    }
    return c;
  }

  // ---------- marcatore ----------
  const buildMarker = (id) => 'dxs' + id + MARK_CHARS + id;

  // Caratteri del marcatore arrivati intatti; contano solo quelli tracciati.
  function readMarker(str, id, isTainted) {
    const low = str.toLowerCase();
    const out = [];
    for (let at = low.indexOf('dxs' + id); at !== -1; at = low.indexOf('dxs' + id, at + 1)) {
      const from = at + 3 + id.length;
      const stop = low.indexOf(id, from);
      const to = stop === -1 || stop > from + 80 ? Math.min(str.length, from + MARK_CHARS.length) : stop;
      const raw = new Set(), unescaped = new Set();
      for (let i = from; i < to; i++) {
        if (MARK_CHARS.indexOf(str[i]) === -1 || !isTainted(i)) continue;
        raw.add(str[i]);
        let b = 0;
        while (str[i - 1 - b] === '\\') b++;
        if (b % 2 === 0) unescaped.add(str[i]);
      }
      out.push({ at: at, end: stop === -1 ? to : stop + id.length, raw: raw, unescaped: unescaped, complete: stop !== -1 });
    }
    return out;
  }

  // ---------- report ----------
  // Foxhound chiama "element.attribute" anche il testo scritto in un campo.
  const sourceOf = (range) => {
    const s = range.flow.filter((f) => f && f.source).pop();
    if (!s) return '';
    const a = s.arguments || [];
    if (s.operation === 'element.attribute' && /xhtml:input(\[[^/]*\])?\/?$/.test(a[0]) && /^value=/.test(a[1])) return 'input.value';
    return String(s.operation);
  };
  const isKnown = (source) => INDIRECT.has(source) || Object.prototype.hasOwnProperty.call(SOURCES, source);

  // Il marcatore può venire dall'URL oppure essere stato inserito a mano.
  function markerIn(str, urlId) {
    if (urlId && str.toLowerCase().includes('dxs' + urlId)) return urlId;
    const m = /dxs([a-z0-9]{4})[^]{0,80}?\1/i.exec(str);
    return m ? m[1].toLowerCase() : null;
  }

  function whereOf(range) {
    for (const f of range.flow) {
      const l = f && f.location;
      if (!l || !l.filename || /^moz-extension:|taint_reporting/.test(l.filename)) continue;
      return { url: String(l.filename).slice(0, 500), line: +l.line || 0, col: +l.pos || 0 };
    }
    return { url: '', line: 0, col: 0 };
  }

  function stepsOf(range) {
    return range.flow.filter((f) => f && f.operation && !(f.arguments && f.arguments[0] === 'ReportTaintSink')).reverse().slice(0, 20).map((f) => ({
      op: String(f.operation).slice(0, 80),
      at: f.location && f.location.filename && !/^moz-extension:/.test(f.location.filename)
        ? String(f.location.filename).slice(0, 300) + ':' + f.location.line : ''
    }));
  }

  const sinkPath = (range, sink) => {
    const f = range.flow.find((x) => x && x.operation === sink && x.arguments && x.arguments.length);
    return f ? String(f.arguments[0]) : '';
  };

  function excerpt(str, from, to, isTainted) {
    const a = Math.max(0, from - 60), b = Math.min(str.length, Math.max(from, Math.min(to, from + 120)) + 60);
    const parts = [];
    for (let i = a; i < b; i++) {
      const t = isTainted(i);
      const last = parts[parts.length - 1];
      if (last && last.tainted === t) last.text += str[i];
      else parts.push({ text: str[i], tainted: t });
    }
    if (a > 0) parts.unshift({ text: '…', tainted: false });
    if (b < str.length) parts.push({ text: '…', tainted: false });
    return parts;
  }

  // Il valore decide lo schema dell'URL, o almeno l'host per gli script?
  function controlsUrl(kind, str, pos, source, origin) {
    const before = str.slice(0, pos).replace(/^[\u0000-\u0020]+/, '');
    if (before === '') return !(WHOLE_URL.has(source) && source !== 'document.referrer' && origin && str.trim().startsWith(origin));
    return kind === SCRIPT_URL && /^(https?:)?\/\/[^/?#]*$/i.test(before);
  }

  function contextAt(kind, str, pos, source, origin) {
    if (kind === HTML) return htmlContext(str, pos);
    if (kind === CODE) return jsContext(str, pos);
    if (!controlsUrl(kind, str, pos, source, origin)) return null;
    return { type: 'url', label: kind === SCRIPT_URL ? "host o schema dell'URL dello script" : "inizio dell'URL", urlStart: true };
  }

  function passes(ctx, mark) {
    if (ctx.never) return false;
    if (ctx.urlStart) return true;
    const ok = ctx.js ? mark.unescaped : mark.raw;
    if (ctx.needs) return ctx.needs.split('').every((c) => ok.has(c));
    // In un blocco script "<" vale anche se preceduto da una barra rovesciata.
    return ctx.any.split('').some((c) => ok.has(c) || (ctx.type === 'script' && c === '<' && mark.raw.has(c)));
  }

  const RANK = { confirmed: 3, candidate: 2, blocked: 1 };

  /**
   * @param report {sink, str, taint} come arriva da Foxhound
   * @param env {origin, markerId} markerId: marcatore presente nell'URL della pagina
   * @returns un flusso per ogni sorgente controllabile
   */
  function judge(report, env) {
    const sink = String(report && report.sink || '');
    const kind = Object.prototype.hasOwnProperty.call(SINKS, sink) ? SINKS[sink] : null;
    if (!kind || typeof report.str !== 'string' || !Array.isArray(report.taint)) return [];
    const str = report.str.slice(0, MAX_TEXT);
    const ranges = report.taint.slice(0, MAX_RANGES).filter((r) => r && Array.isArray(r.flow) && r.end > r.begin && r.begin < str.length);
    const best = new Map();
    const markerId = markerIn(str, env && env.markerId);

    for (const range of ranges) {
      const source = sourceOf(range);
      if (!isKnown(source)) continue;
      const indirect = INDIRECT.has(source);
      const same = ranges.filter((r) => sourceOf(r) === source);
      const isTainted = (i) => same.some((r) => i >= r.begin && i < r.end);
      const path = sinkPath(range, sink);

      let unsure = false;
      if (sink === 'element.append' || sink === 'element.prepend') {
        const last = path.split('/').filter(Boolean).pop() || '';
        if (last && !/^xhtml:script\b/.test(last)) continue;   // testo in un elemento normale: innocuo
        unsure = !last;                                        // elemento non ancora nella pagina
      }
      if (sink === 'innerHTML' && /xhtml:(textarea|title|style)(\[[^/]*\])?\/?$/.test(path)) continue;

      const all = markerId ? readMarker(str, markerId, isTainted).filter((m) => isTainted(m.at)) : [];
      const marks = all.filter((m) => m.at >= range.begin && m.at < range.end);
      if (all.length && !marks.length) continue;   // resto dello stesso valore, spezzato dalla pagina
      const tries = marks.length ? marks : [null];
      for (const mark of tries) {
        const pos = mark ? mark.at : range.begin;
        const ctx = contextAt(kind, str, pos, source, env && env.origin);
        if (!ctx) continue;
        const passed = !!mark && passes(ctx, mark);
        const verdict = !mark || unsure ? 'candidate' : passed ? (indirect ? 'candidate' : 'confirmed')
          // Marcatore tagliato: i caratteri mancanti non dimostrano che la pagina li neutralizzi.
          : ctx.handler || !mark.complete ? 'candidate' : 'blocked';
        const flow = {
          source: source, sink: sink, kind: kind, auto: SOURCES[source] || null, indirect: indirect, passed: passed, unsure: unsure,
          verdict: verdict, context: ctx.label,
          survived: mark ? Array.from(ctx.js ? mark.unescaped : mark.raw) : null,
          markerId: mark ? markerId : null,
          value: str.slice(range.begin, Math.min(range.end, range.begin + 200)),
          parts: excerpt(str, pos, mark ? mark.end : range.end, isTainted),
          where: whereOf(range), steps: stepsOf(range), path: path.slice(0, 300)
        };
        const old = best.get(source);
        if (!old || RANK[flow.verdict] > RANK[old.verdict] || (flow.markerId && !old.markerId)) best.set(source, flow);
      }
    }
    return Array.from(best.values());
  }

  const api = { judge: judge, buildMarker: buildMarker, htmlContext: htmlContext, jsContext: jsContext };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.DXSJudge = api;
})(globalThis);
