// Guida: sceglie il prossimo passo in base allo stato reale. Funzioni pure.
// target è il valore di data-guide del controllo da indicare.
(function (root) {
  'use strict';

  const MANUAL = {
    'window.name': 'Da una tua pagina apri questo indirizzo con window.open(indirizzo, valore): il secondo argomento diventa window.name.',
    'MessageEvent': 'Apri il codice che riceve il messaggio e controlla se verifica event.origin. Se non lo fa, invia tu un messaggio con postMessage da un\'altra pagina.',
    'window.MessageEvent': 'Apri il codice che riceve il messaggio e controlla se verifica event.origin. Se non lo fa, invia tu un messaggio con postMessage da un\'altra pagina.',
    'document.referrer': 'Metti il valore nell\'indirizzo di una tua pagina e da lì segui un link verso questa.',
    'location.pathname': 'Modifica a mano il percorso nella barra degli indirizzi e guarda se il valore arriva intatto.'
  };

  const INPUT = 'Il valore lo scrive chi usa la pagina: da solo è un self-XSS. Cerca se il campo si può riempire da un link, per esempio con un parametro.';
  const STORED = 'Il valore è salvato nel browser: cerca dove viene scritto e se un link o un messaggio può deciderlo.';
  const REMOTE = 'Il valore arriva dal server: cerca se un altro utente o un parametro della richiesta può deciderlo.';
  const ORIGIN = 'Inviato dal window della pagina, quindi event.origin è quello della pagina: un vero attaccante posta da un altro dominio. Controlla come l\'handler tratta event.origin.';
  const INDIRECT = {
    'MessageEvent': ORIGIN, 'window.MessageEvent': ORIGIN,
    'input.value': INPUT, 'textarea.value': INPUT,
    'localStorage.getItem': STORED, 'sessionStorage.getItem': STORED, 'document.cookie': STORED,
    'WebSocket.MessageEvent.data': REMOTE, 'XMLHttpRequest.response': REMOTE, 'XMLHttpRequest.response.json': REMOTE
  };

  function manualHint(f) {
    if (f.framed) return 'Il flusso è in un iframe: apri l\'indirizzo dell\'iframe in una scheda e verifica da lì.';
    if (f.unsure) return 'Il testo finisce in un elemento non ancora inserito nella pagina: è un problema solo se è uno <script>. Controlla la riga indicata.';
    if (f.indirect) return INDIRECT[f.source] || REMOTE;
    return MANUAL[f.source] || 'La pagina trasforma o convalida il valore. Leggi il percorso e adatta il valore a mano.';
  }

  const Report = typeof module !== 'undefined' && module.exports ? require('./report.js') : root.DXSReport;

  // Dice file e riga precisi, e che cosa guardare una volta arrivati lì.
  function readHint(f) {
    const at = Report.caller(f) || (f.where.url ? f.where.url.replace(/[?#].*$/, '') + ':' + f.where.line : '');
    const m = /([^/]*):(\d+)$/.exec(at);
    const where = m
      ? 'Poi apri la scheda Debugger, premi Ctrl+P, cerca il file "' + (m[1] || '(index)') + '" e vai alla riga ' + m[2] + ': lì il valore entra nella pagina. '
      : '';
    return 'Clicca "Percorso" per vedere da dove passa il valore. ' + where +
      'Leggi il codice vicino: un if o un replace potrebbe bloccare un payload vero anche se il marcatore è passato.';
  }

  const PHASES = ['Prepara', 'Raccogli', 'Verifica', 'Analizza', 'Riporta'];
  const step = (phase, target, title, text) => ({ phase: phase, phases: PHASES, target: target, title: title, text: text });

  /**
   * @param s {status, restored, verifying, pageVerified, flows}
   * @param ui {listOpen, opened:Set, copied:Set, marked:Set} cosa ha già fatto l'utente
   */
  function next(s, ui) {
    if (s.status === 'unsupported') return step(0, 'banner', 'Apri il sito in Foxhound', 'Questo browser non traccia i dati, quindi qui il pannello non può trovare nulla.');
    if (s.status === 'inactive') return step(0, 'banner', 'Attiva il tracciamento', 'In about:config imposta tainting.active su true, poi ricarica la pagina.');
    if (s.status === 'unknown') return step(0, 'reload', 'Ricarica la pagina', 'Il pannello deve essere attivo prima che partano gli script del sito.');
    if (s.restored) return step(0, 'reload', 'Ricarica la pagina', 'Il browser l\'ha ripresa dalla memoria senza rieseguire gli script.');
    if (s.verifying) return step(2, 'progress', 'Attendi la verifica', 'La pagina si ricarica più volte con un marcatore innocuo. Alla fine torna l\'indirizzo di partenza.');

    const confirmed = s.flows.filter((f) => f.verdict === 'confirmed');
    const unread = confirmed.find((f) => !ui.opened.has(f.id));
    if (unread) return step(3, 'path:' + unread.id, 'Leggi il percorso', readHint(unread));
    const uncopied = confirmed.find((f) => !ui.copied.has(f.id));
    if (uncopied) return step(4, 'copy:' + uncopied.id, 'Copia il report', 'Contiene indirizzo, percorso e caratteri passati. Prima di segnalare, dimostra l\'esecuzione con un payload adatto al contesto: una CSP potrebbe bloccarla.');

    const auto = s.flows.filter((f) => f.verdict === 'candidate' && f.verifiable && !f.tried);
    if (auto.length) {
      if (!ui.listOpen) return step(2, 'candidates', 'Apri i flussi da verificare', 'Un tuo valore arriva a un punto pericoloso. Non sappiamo ancora se la pagina lo neutralizza.');
      return step(2, 'verify:' + auto[0].id, 'Verifica questo flusso', 'La pagina si ricarica con un marcatore nell\'indirizzo. Invia richieste al sito: controlla che sia nel perimetro del programma.');
    }
    if (!s.pageVerified) return step(1, 'verify-page', 'Verifica la pagina', 'Prova un marcatore in ogni parametro e nell\'hash. Invia richieste al sito: controlla che sia nel perimetro del programma.');

    const manual = s.flows.find((f) => f.verdict === 'candidate' && (!ui.opened.has(f.id) || (!f.tried && !ui.marked.has(f.id))));
    if (manual) {
      if (!ui.listOpen) return step(2, 'candidates', 'Apri i flussi da verificare', 'Quelli rimasti vanno provati a mano.');
      if (!ui.opened.has(manual.id)) return step(3, 'path:' + manual.id, 'Prova a mano questo flusso', manualHint(manual));
      return step(2, 'marker:' + manual.id, 'Copia il marcatore', 'Incollalo al posto del valore e ripeti l\'azione sulla pagina: il pannello lo riconosce e mostra quali caratteri passano.');
    }
    return step(1, null, 'Esplora il sito', 'Usa menu, ricerche e filtri: ogni nuova pagina o parametro può creare un flusso. La guida riparte appena ne trova uno.');
  }

  /** Passo di una fase scelta dall'utente, per tornare indietro o guardare avanti. */
  function at(phase, s, ui) {
    const confirmed = s.flows.filter((f) => f.verdict === 'confirmed');
    const others = s.flows.filter((f) => f.verdict !== 'confirmed');
    const open = step(phase, 'candidates', 'Apri i flussi da verificare', 'I flussi non confermati sono in questo elenco.');
    if (phase === 0) return step(0, 'reload', 'Ricarica la pagina', 'Riparte dagli script del sito. I flussi già trovati restano nel pannello.');
    if (phase === 1) return step(1, 'verify-page', 'Verifica la pagina', 'Ripete la prova su ogni parametro e sull\'hash, ripartendo da zero. Invia richieste al sito: controlla che sia nel perimetro del programma.');
    if (phase === 2) {
      const f = others.find((x) => x.verifiable) || others[0];
      if (f && !ui.listOpen) return open;
      if (f) return f.verifiable
        ? step(2, 'verify:' + f.id, 'Verifica questo flusso', 'Se lo hai già provato, "Ripeti" riparte da zero.')
        : step(2, 'marker:' + f.id, 'Copia il marcatore', manualHint(f));
      if (confirmed.length) return step(2, 'verify:' + confirmed[0].id, 'Ripeti la verifica', 'Controlla che il flusso si confermi ancora.');
    }
    if (phase === 3) {
      if (confirmed.length) return step(3, 'path:' + confirmed[0].id, 'Leggi il percorso', readHint(confirmed[0]));
      if (others.length) return ui.listOpen ? step(3, 'path:' + others[0].id, 'Leggi il percorso', manualHint(others[0])) : open;
    }
    if (phase === 4) {
      if (confirmed.length) return step(4, 'copy:' + confirmed[0].id, 'Copia il report', 'Contiene indirizzo, percorso e caratteri passati. Con "Esporta" salvi tutti i flussi.');
      return step(4, null, 'Niente da riportare', 'Su questa pagina non ci sono ancora flussi confermati.');
    }
    return step(phase, 'verify-page', 'Nessun flusso su questa pagina', 'Prima serve un flusso: verifica la pagina oppure usa i suoi controlli.');
  }

  const api = { next: next, at: at, manualHint: manualHint, PHASES: PHASES };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.DXSGuide = api;
})(globalThis);
