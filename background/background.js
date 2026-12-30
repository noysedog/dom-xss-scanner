// Stato per tab, badge e verifica con marcatore.
'use strict';

const MAX_FLOWS = 300;
const MAX_TARGETS_FLOW = 8;
const MAX_TARGETS_PAGE = 12;
const LOAD_TIMEOUT = 12000;   // ms di attesa massima per un caricamento
const SETTLE = 1200;          // ms concessi agli script dopo il caricamento
const RANK = { confirmed: 3, candidate: 2, blocked: 1 };

const tabs = new Map();    // tabId -> stato
const ports = new Map();   // tabId -> Set<Port>
const pending = new Set();

const newState = () => ({ url: '', status: 'unknown', restored: false, leaving: false, flows: new Map(), seq: 0, verified: new Set(), job: null, manualId: null });
const stateOf = (tabId) => {
  if (!tabs.has(tabId)) tabs.set(tabId, newState());
  return tabs.get(tabId);
};
const isWeb = (url) => /^https?:/.test(url || '');
const pageOf = (url) => String(url || '').replace(/[?#].*$/, '');
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- pannello ----------
function snapshot(tabId) {
  const s = stateOf(tabId);
  const here = pageOf(s.url);
  const flows = Array.from(s.flows.values(), (f) => ({ ...f, current: f.topPage === here })).sort((a, b) => RANK[b.verdict] - RANK[a.verdict] || a.tried - b.tried || b.ts - a.ts);
  return {
    url: s.url, status: s.status, restored: s.restored, leaving: s.leaving, flows: flows, pageVerified: s.verified.has(pageOf(s.url)),
    verifying: s.job && { done: s.job.done, total: s.job.total, name: s.job.name }
  };
}

function update(tabId) {
  if (pending.has(tabId)) return;
  pending.add(tabId);
  setTimeout(() => {
    pending.delete(tabId);
    if (!tabs.has(tabId)) return;
    const snap = snapshot(tabId);
    const n = snap.flows.filter((f) => f.current && f.verdict === 'confirmed').length;
    browser.browserAction.setBadgeText({ tabId: tabId, text: n ? String(n) : '' }).catch(() => {});
    browser.browserAction.setBadgeBackgroundColor({ tabId: tabId, color: '#c62f36' }).catch(() => {});
    (ports.get(tabId) || []).forEach((p) => p.postMessage({ type: 'state', state: snap }));
  }, 100);
}

// ---------- messaggi dalle pagine ----------
// Vale come prova solo il marcatore di questa verifica, l'ultimo copiato o quello nell'indirizzo.
// Gli altri sono resti di prove precedenti, per esempio salvati dal sito nello storage.
function freshOnly(s, f, url) {
  const id = f.markerId;
  if (!id || id === s.manualId || (s.job && id === s.job.id) || (!s.job && url.includes('dxs' + id))) return f;
  return { ...f, markerId: null, survived: null, passed: false, verdict: 'candidate' };
}

function addFlow(tabId, frameId, msg) {
  const s = stateOf(tabId);
  const f = freshOnly(s, msg.flow, msg.url);
  const key = [frameId ? pageOf(msg.url) : '', f.source, f.sink, pageOf(f.where.url), f.where.line, f.where.col].join('|');
  const old = s.flows.get(key);
  // Con un marcatore l'esito è una prova: prevale su ciò che si era solo osservato.
  if (old && old.verdict === 'confirmed' && (f.verdict !== 'confirmed' || (s.job && old.jobStart === s.job.start))) {
    if (f.verdict === 'confirmed') s.job.proven.add(s.job.name);
    return;   // la prima prova trovata è la più semplice
  }
  if (s.job && f.verdict === 'confirmed') s.job.proven.add(s.job.name);
  if (old && !f.markerId && old.tried) return;
  if (!old && s.flows.size >= MAX_FLOWS) {
    const drop = Array.from(s.flows).find(([, x]) => x.verdict !== 'confirmed');
    if (!drop) return;
    s.flows.delete(drop[0]);
  }
  // Durante una verifica l'indirizzo contiene il marcatore: si conserva quello di partenza.
  const pageUrl = old ? old.pageUrl : s.job && pageOf(msg.url) === pageOf(s.job.base) ? s.job.base : msg.url;
  s.flows.set(key, {
    ...f, id: old ? old.id : 'f' + (++s.seq), ts: Date.now(), frameId: frameId, framed: frameId !== 0,
    topPage: pageOf(s.job ? s.job.base : s.url || msg.url), pageUrl: pageUrl, proofUrl: f.markerId ? msg.url : old ? old.proofUrl : null,
    param: f.markerId ? (s.job && f.markerId === s.job.id ? s.job.name : null) : old ? old.param : null,
    jobStart: s.job ? s.job.start : null,
    tried: !!f.markerId || !!(old && old.tried),
    verifiable: isWeb(pageUrl) && !!f.auto && (f.auto === 'message' || frameId === 0)
  });
  update(tabId);
}

browser.runtime.onMessage.addListener((msg, sender) => {
  const tabId = sender.tab && sender.tab.id;
  if (!msg || tabId == null) return;
  if (msg.kind === 'page' && msg.top) {
    if (arrivals.has(tabId)) arrivals.get(tabId)();
    const s = stateOf(tabId);
    if (!s.job) s.url = msg.url;
    s.restored = msg.restored;
    s.leaving = false;
    s.status = !msg.foxhound ? 'unsupported' : msg.active ? 'ok' : 'inactive';
    update(tabId);
  } else if (msg.kind === 'flow' && msg.flow) {
    addFlow(tabId, sender.frameId, msg);
  }
});

// Cambi di indirizzo senza caricamento (applicazioni a pagina singola).
browser.tabs.onUpdated.addListener((tabId, info) => {
  const s = tabs.get(tabId);
  if (!s || s.job) return;
  // Finché il nuovo documento non arriva, l'indirizzo noto è quello del sito precedente:
  // verificarlo manderebbe richieste al sito sbagliato.
  if (info.status) { s.leaving = info.status === 'loading'; update(tabId); }
  if (!info.url) return;
  // Se la pagina toglie i parametri dall'indirizzo, restano quelli da verificare.
  if (!/[?#]/.test(info.url) && pageOf(s.url) === info.url) return;
  s.url = info.url;
  update(tabId);
});

// ---------- verifica ----------
// Attende un documento nuovo e poi la fine del caricamento. Lo stato della scheda da solo
// non basta: un cambio di hash risulta "completato" senza che la pagina sia ripartita.
const arrivals = new Map();   // tabId -> funzione da chiamare all'arrivo del documento
async function loaded(tabId) {
  const limit = Date.now() + LOAD_TIMEOUT;
  await Promise.race([new Promise((r) => arrivals.set(tabId, r)), wait(LOAD_TIMEOUT)]);
  arrivals.delete(tabId);
  while (Date.now() < limit && (await browser.tabs.get(tabId)).status !== 'complete') await wait(50);
}

// Se cambia solo l'hash il browser non ricarica: va chiesto in modo esplicito.
async function load(tabId, url) {
  const now = (await browser.tabs.get(tabId)).url;
  const onlyHash = now.split('#')[0] === url.split('#')[0];
  if (onlyHash && now !== url) await browser.tabs.update(tabId, { url: url, loadReplace: true });
  const ready = loaded(tabId);
  await (onlyHash ? browser.tabs.reload(tabId) : browser.tabs.update(tabId, { url: url, loadReplace: true }));
  await ready;
}

// Una nuova verifica riparte da zero: niente esiti o marcatori della precedente.
function forget(s, page, flowId) {
  s.flows.forEach((f, key) => {
    if (flowId ? f.id !== flowId : f.topPage !== page || !f.verifiable || f.auto === 'message') return;
    if (!flowId && f.param) s.flows.delete(key);
    else s.flows.set(key, { ...f, verdict: 'candidate', tried: false, markerId: null, survived: null, passed: false, param: null, proofUrl: null });
  });
}

const originOf = (url) => { try { return new URL(url).origin; } catch (e) { return null; } };

// Porta la scheda sulla pagina del flusso se non ci è già: il listener della pagina
// dev'essere registrato prima di ricevere il messaggio.
async function ensureLoaded(tabId, base) {
  const now = (await browser.tabs.get(tabId)).url;
  if (pageOf(now) !== pageOf(base)) await load(tabId, base);
}

// Invia un postMessage al frame del flusso, col marcatore della prova in corso.
async function postMessageTarget(tabId, t, marker) {
  const value = DXSMessages.buildMessage(t.shape, marker);
  const asObject = value !== null && typeof value === 'object';
  const payload = asObject ? JSON.stringify(value) : value;
  await browser.tabs.sendMessage(tabId, { kind: 'postmessage', payload: payload, asObject: asObject, origin: t.origin }, { frameId: t.frameId || 0 }).catch(() => {});
}

async function verify(tabId, base, targets, flowId) {
  const s = stateOf(tabId);
  if (s.job || !isWeb(base) || !targets.length) return;
  const job = { base: base, done: 0, total: targets.length, name: '', id: null, stop: false, start: Date.now(), proven: new Set() };
  s.job = job;
  forget(s, pageOf(base), flowId);
  const flow = () => Array.from(s.flows.values()).find((f) => f.id === flowId);
  try {
    let dirty = false;   // l'URL è stato sporcato con un marcatore e va ripulito alla fine
    let primed = false;
    for (const t of targets) {
      if (job.stop) break;
      const name = t.where + ': ' + t.name;
      if (t.append && job.proven.has(name)) { job.done++; continue; }
      job.name = name;
      update(tabId);
      job.id = DXSTargets.newId();
      if (t.kind === 'message') {
        if (!primed) { await ensureLoaded(tabId, base); primed = true; }
        await postMessageTarget(tabId, t, DXSTargets.buildMarker(job.id));
      } else {
        dirty = true;
        await load(tabId, DXSTargets.apply(base, t, DXSTargets.buildMarker(job.id)));
      }
      await wait(SETTLE);
      job.done++;
      if (flowId && (!flow() || flow().verdict === 'confirmed')) break;
    }
    if (!job.stop) {
      if (!flowId) s.verified.add(pageOf(base));
      s.flows.forEach((f) => { if (flowId ? f.id === flowId : f.verifiable && pageOf(f.pageUrl) === pageOf(base)) f.tried = true; });
    }
    if (dirty) await load(tabId, base);
  } catch (e) {
    // scheda chiusa durante la verifica
  } finally {
    s.job = null;
    s.url = base;
    update(tabId);
  }
}

function command(tabId, m) {
  const s = stateOf(tabId);
  const flow = Array.from(s.flows.values()).find((f) => f.id === m.id);
  if (m.cmd === 'verify-page' && s.leaving) return undefined;
  if (m.cmd === 'verify-page') {
    const base = DXSTargets.clean(s.url);
    return verify(tabId, base, DXSTargets.forPage(base, MAX_TARGETS_PAGE));
  }
  if (m.cmd === 'marker') s.manualId = m.id;
  if (m.cmd === 'verify' && flow && flow.verifiable) {
    const base = DXSTargets.clean(flow.pageUrl);
    if (flow.auto === 'message') {
      const targets = DXSMessages.postTargets(flow).map((t) => ({ ...t, frameId: flow.frameId, origin: originOf(flow.pageUrl) }));
      return verify(tabId, base, targets, flow.id);
    }
    return verify(tabId, base, DXSTargets.forFlow(base, flow, MAX_TARGETS_FLOW), flow.id);
  }
  if (m.cmd === 'stop' && s.job) s.job.stop = true;
  if (m.cmd === 'clear' && !s.job) { s.flows.clear(); s.verified.clear(); update(tabId); }
  if (m.cmd === 'reload') browser.tabs.reload(tabId, { bypassCache: true }).catch(() => {});
  if (m.cmd === 'highlight' && flow) browser.tabs.sendMessage(tabId, { kind: 'highlight', path: flow.path }, { frameId: flow.frameId }).catch(() => {});
  return undefined;
}

browser.runtime.onConnect.addListener((port) => {
  if (port.name !== 'panel') return;
  let tabId = null;
  port.onMessage.addListener((m) => {
    if (m.cmd === 'init') {
      tabId = m.tabId;
      if (!ports.has(tabId)) ports.set(tabId, new Set());
      ports.get(tabId).add(port);
      browser.tabs.get(tabId).then((t) => {
        const s = stateOf(tabId);
        if (!s.url) s.url = t.url;
        port.postMessage({ type: 'state', state: snapshot(tabId) });
      }).catch(() => {});
    } else if (tabId != null) command(tabId, m);
  });
  port.onDisconnect.addListener(() => { if (ports.has(tabId)) ports.get(tabId).delete(port); });
});

browser.tabs.onRemoved.addListener((tabId) => {
  const s = tabs.get(tabId);
  if (s && s.job) s.job.stop = true;
  tabs.delete(tabId);
  ports.delete(tabId);
});
