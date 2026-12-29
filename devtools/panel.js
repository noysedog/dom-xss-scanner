// Pannello DevTools. I dati della pagina entrano solo come testo, mai come HTML.
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const VERSION = browser.runtime.getManifest().version;
  const BANNERS = {
    unsupported: 'Browser non supportato. Questo plugin funziona solo con Foxhound: qui non può rilevare nulla.',
    inactive: 'Il tracciamento di Foxhound è disattivato (tainting.active in about:config): qui non viene rilevato nulla.',
    unknown: 'Questa pagina non è ancora analizzata. Ricaricala; le pagine interne del browser non sono analizzabili.',
    restored: 'La pagina è stata ripresa dalla memoria del browser: ricaricala per analizzarla.'
  };
  const ui = { listOpen: false, oldOpen: false, opened: new Set(), copied: new Set(), marked: new Set(), guide: false };
  let snap = null;
  $('version').textContent = 'v' + VERSION;

  const theme = (t) => { document.documentElement.dataset.theme = t === 'dark' ? 'dark' : 'light'; };
  theme(browser.devtools.panels.themeName);
  browser.devtools.panels.onThemeChanged.addListener(theme);

  const port = browser.runtime.connect({ name: 'panel' });
  const cmd = (name, extra) => port.postMessage({ cmd: name, ...extra });
  port.onMessage.addListener((m) => { if (m.type === 'state') { snap = m.state; render(); } });
  port.onDisconnect.addListener(() => banner('Connessione con il plugin persa: chiudi e riapri gli strumenti per sviluppatori.'));
  cmd('init', { tabId: browser.devtools.inspectedWindow.tabId });

  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v == null || v === false) continue;
      if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : v);
    }
    el.append(...kids.flat().filter((x) => x != null && x !== false));
    return el;
  }

  function banner(text) { $('banner').textContent = text || ''; $('banner').hidden = !text; }

  const fileOf = (w) => {
    if (!w.url) return '';
    try { const u = new URL(w.url); return (u.pathname.split('/').pop() || u.host) + ':' + w.line; } catch (e) { return w.url + ':' + w.line; }
  };

  // La riga utile è quella della pagina, non quella di uno script intermedio.
  const shortPlace = (f) => { const c = DXSReport.caller(f); return c ? c.split('/').pop() : fileOf(f.where); };

  // ---------- flussi ----------
  function outcome(f) {
    const pass = f.survived && f.survived.length ? ['   passano: ', h('b', null, f.survived.join(' '))] : [];
    if (f.verdict === 'confirmed') return ['contesto: ' + f.context, ...pass];
    if (f.verdict === 'blocked') return ['contesto: ' + f.context + '. Neutralizzato: i caratteri che servono non arrivano.', ...pass];
    if (f.indirect && f.passed) return ['contesto: ' + f.context + '. I caratteri passano intatti. ' + DXSGuide.manualHint(f), ...pass];
    if (f.tried) return ['contesto: ' + f.context + '. Il marcatore non ha dato conferma. ' + DXSGuide.manualHint(f)];
    if (!f.verifiable) return ['contesto: ' + f.context + '. ' + DXSGuide.manualHint(f)];
    return ['contesto: ' + f.context];
  }

  // Per l'esportazione: tutti i dati, senza riduzioni.
  function proof(f) {
    const { source, sink, context, survived, param, pageUrl, proofUrl, where, steps, verdict } = f;
    return JSON.stringify({ source, sink, context, survived, param, pageUrl, proofUrl, where, steps, verdict, value: f.parts.map((p) => p.text).join('') }, null, 2);
  }

  async function copyText(text, button) {
    let done = true;
    try { await navigator.clipboard.writeText(text); } catch (e) {
      const t = h('textarea'); t.value = text; document.body.append(t); t.select(); done = document.execCommand('copy'); t.remove();
    }
    button.textContent = done ? 'Copiato' : 'Copia non riuscita';
    setTimeout(render, 900);
    return done;
  }
  const copy = async (f, button) => { if (await copyText(DXSReport.text(f), button)) ui.copied.add(f.id); };
  const copyMarker = async (f, button) => {
    const id = DXSTargets.newId();
    if (!await copyText(DXSTargets.buildMarker(id), button)) return;
    cmd('marker', { id: id });
    ui.marked.add(f.id);
    ui.marker = 'dxs' + id;
  };

  function row(f) {
    return h('article', { class: 'flow ' + f.verdict },
      h('h2', null, h('span', { class: 'flowname' }, f.source + ' → ' + f.sink), h('span', { class: 'where', title: DXSReport.caller(f) ? 'Sink in ' + fileOf(f.where) : f.where.url }, shortPlace(f))),
      h('p', { class: 'meta' }, outcome(f)),
      h('p', { class: 'meta' }, f.pageUrl.replace(/[?#].*$/, ''), f.param ? ' · provato su ' + f.param : f.markerId && ' · marcatore incollato a mano'),
      h('p', { class: 'str' }, f.parts.map((p) => (p.tainted ? h('mark', null, p.text) : p.text))),
      h('div', { class: 'row' },
        h('details', { open: ui.opened.has(f.id) && !ui.closed?.has(f.id), ontoggle: (e) => toggled(f.id, e.target.open) },
          h('summary', { 'data-guide': 'path:' + f.id }, 'Percorso (' + DXSReport.steps(f).length + ' passaggi)'),
          h('ol', null, DXSReport.steps(f).map((s) => h('li', null, s.op + (s.times > 1 ? ' ×' + s.times : '') + ' ', h('span', null, s.at))))),
        f.current && f.verifiable && h('button', { 'data-guide': 'verify:' + f.id, disabled: !!snap.verifying, onclick: () => cmd('verify', { id: f.id }) }, f.tried ? 'Ripeti' : 'Verifica'),
        f.current && !f.verifiable && h('button', { 'data-guide': 'marker:' + f.id, onclick: (e) => copyMarker(f, e.target) }, 'Copia marcatore'),
        f.current && !f.verifiable && ui.marked.has(f.id) && h('span', { class: 'meta' }, 'negli appunti: ' + ui.marker),
        f.current && /xhtml:/.test(f.path) && h('button', { onclick: () => cmd('highlight', { id: f.id }) }, 'Evidenzia'),
        h('button', { 'data-guide': 'copy:' + f.id, onclick: (e) => copy(f, e.target) }, 'Copia report')));
  }

  ui.closed = new Set();
  function toggled(id, open) {
    if (open) { ui.opened.add(id); ui.closed.delete(id); } else if (ui.opened.has(id)) ui.closed.add(id);
    guide();
  }

  function render() {
    if (!snap) return;
    const here = snap.flows.filter((f) => f.current);
    const old = snap.flows.filter((f) => !f.current);
    const ok = here.filter((f) => f.verdict === 'confirmed');
    const rest = here.filter((f) => f.verdict !== 'confirmed');
    const todo = rest.filter((f) => f.verdict === 'candidate' && !f.tried).length;
    const tried = rest.length - todo;

    banner(snap.status !== 'ok' ? BANNERS[snap.status] : snap.restored ? BANNERS.restored : '');
    $('n-ok').textContent = ok.length;
    $('l-ok').textContent = ok.length === 1 ? 'confermato' : 'confermati';
    $('candidates').textContent = todo + ' da verificare' + (tried ? ' · ' + tried + ' già provati' : '');
    $('candidates').disabled = !rest.length;
    $('candidates').setAttribute('aria-expanded', String(ui.listOpen));

    const v = snap.verifying;
    $('progress').hidden = !v;
    if (v) { $('bar').max = v.total; $('bar').value = v.done; $('progress-text').textContent = 'Prova ' + Math.min(v.done + 1, v.total) + ' di ' + v.total + ' · ' + v.name; }
    $('verify-page').disabled = !!v || snap.leaving || snap.status !== 'ok' || !/^https?:/.test(snap.url);
    $('clear').disabled = !!v;
    $('export').disabled = !snap.flows.length;

    const y = window.scrollY;
    $('list-ok').replaceChildren(...(ok.length ? ok.map(row) : snap.status === 'ok'
      ? [h('p', { class: 'empty' }, rest.length ? 'Nessun flusso confermato, per ora.' : 'Nessun dato controllabile dall\'esterno è arrivato a un punto pericoloso.')] : []));
    $('list-todo').hidden = !ui.listOpen;
    $('list-todo').replaceChildren(...rest.map(row));
    const oldOk = old.filter((f) => f.verdict === 'confirmed').length;
    $('previous').hidden = !old.length;
    $('previous').textContent = 'Altre pagine visitate: ' + old.length + (old.length === 1 ? ' flusso' : ' flussi') + (oldOk ? ', ' + oldOk + (oldOk === 1 ? ' confermato' : ' confermati') : '');
    $('previous').setAttribute('aria-expanded', String(ui.oldOpen));
    $('list-old').hidden = !ui.oldOpen || !old.length;
    $('list-old').replaceChildren(...old.map(row));
    window.scrollTo(0, y);
    guide();
  }

  // ---------- guida ----------
  let lastTarget = null;
  let lastShown = '';
  let chosen = null;     // fase scelta a mano; null = passo attuale
  let chosenOver = '';   // passo attuale al momento della scelta
  function guide() {
    const on = ui.guide && !!snap;
    $('guide-toggle').setAttribute('aria-pressed', String(ui.guide));
    $('guide').hidden = !on;
    if (!on) { $('underline').hidden = true; $('connector').toggleAttribute('hidden', true); lastTarget = null; return; }
    const state = { ...snap, flows: snap.flows.filter((f) => f.current) };
    const now = DXSGuide.next(state, ui);
    const nowKey = snap.url + '|' + now.title + '|' + now.target;
    // Quando il lavoro avanza la guida torna da sola al passo attuale.
    if (chosen !== null && chosenOver !== nowKey && !(now.target || '').startsWith('candidates')) chosen = null;
    if (chosen === null) chosenOver = nowKey;
    const s = chosen === null ? now : DXSGuide.at(chosen, state, ui);
    const shown = JSON.stringify([s.phase, s.title, s.text]);
    if (shown !== lastShown) {
      lastShown = shown;
      const focused = $('guide-phases').contains(document.activeElement);
      $('guide-phases').replaceChildren(...s.phases.map((p, i) => h('li', null,
        h('button', { 'aria-current': i === s.phase && 'step', onclick: () => choose(i) }, p))));
      if (focused) $('guide-phases').children[s.phase].firstElementChild.focus();
      $('guide-n').textContent = s.phase + 1;
      $('guide-title').textContent = s.title;
      $('guide-text').textContent = s.text;
    }
    $('guide-now').hidden = chosen === null;
    const target = s.target && document.querySelector('[data-guide="' + CSS.escape(s.target) + '"]');
    if (target && s.target !== lastTarget) target.scrollIntoView({ block: 'nearest' });
    lastTarget = s.target;
    point(target);
  }

  function choose(phase) { chosen = phase; lastTarget = null; guide(); }

  // Sottolinea il controllo e lo collega al riquadro con una linea.
  function point(target) {
    const r = target && target.getBoundingClientRect();
    const g = $('guide').getBoundingClientRect();
    const visible = !!r && r.width > 0 && r.bottom > 0 && r.top < window.innerHeight;
    $('underline').hidden = !visible;
    $('connector').toggleAttribute('hidden', !visible);
    if (!visible) return;
    Object.assign($('underline').style, { left: r.left + 'px', top: r.bottom + 1 + 'px', width: r.width + 'px' });
    const x = r.left + r.width / 2, y = r.bottom + 4;
    const gx = Math.max(g.left + 14, Math.min(x, g.right - 14));
    const mid = (y + g.top) / 2;
    $('connector').firstElementChild.setAttribute('d', g.top > y ? `M${gx} ${g.top}C${gx} ${mid} ${x} ${mid} ${x} ${y}` : '');
  }

  const setGuide = (on) => { ui.guide = on; browser.storage.local.set({ guide: on }); guide(); };
  browser.storage.local.get({ guide: true }).then((c) => { ui.guide = c.guide; guide(); });

  // ---------- comandi ----------
  document.querySelectorAll('[data-cmd]').forEach((b) => b.addEventListener('click', () => cmd(b.dataset.cmd)));
  $('candidates').addEventListener('click', () => { ui.listOpen = !ui.listOpen; render(); });
  $('previous').addEventListener('click', () => { ui.oldOpen = !ui.oldOpen; render(); });
  $('guide-toggle').addEventListener('click', () => setGuide(!ui.guide));
  $('guide-now').addEventListener('click', () => choose(null));
  $('guide-close').addEventListener('click', () => { setGuide(false); $('guide-toggle').focus(); });
  $('export').addEventListener('click', () => {
    const data = { version: VERSION, exported: new Date().toISOString(), flows: snap.flows.map((f) => JSON.parse(proof(f))) };
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
    h('a', { href: url, download: 'dom-xss-' + data.exported.slice(0, 10) + '.json' }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  window.addEventListener('scroll', guide, { passive: true });
  window.addEventListener('resize', guide);
})();
