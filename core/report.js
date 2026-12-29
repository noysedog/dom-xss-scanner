// Report leggibile di un flusso: funzioni pure.
(function (root) {
  'use strict';

  // "https://sito/pagina?x=1#y:206" -> "https://sito/pagina:206"
  const place = (at) => String(at || '').replace(/[?#].*(?=:\d+$)/, '');

  /** Passaggi con posizione breve; quelli uguali e consecutivi diventano uno solo. */
  function steps(flow) {
    const out = [];
    for (const s of flow.steps) {
      const at = place(s.at);
      const last = out[out.length - 1];
      if (last && last.op === s.op && last.at === at) last.times++;
      else out.push({ op: s.op === 'function' ? 'chiamata di funzione' : s.op, at: at, times: 1 });
    }
    return out;
  }

  /** Se il sink è dentro un altro script, il punto da cui è stato chiamato. */
  function caller(flow) {
    const file = (at) => at.replace(/:\d+$/, '');
    const sink = place(flow.where.url + ':' + flow.where.line);
    const from = steps(flow).reverse().find((s) => s.at && file(s.at) !== file(sink));
    return from ? from.at : '';
  }

  const VERDICTS = { confirmed: 'confermato', candidate: 'da verificare', blocked: 'neutralizzato' };

  function text(flow) {
    const from = caller(flow);
    const lines = [
      'DOM XSS: ' + flow.source + ' → ' + flow.sink + ' (' + VERDICTS[flow.verdict] + ')',
      '',
      'Pagina: ' + flow.pageUrl,
      flow.param && 'Parametro: ' + flow.param,
      flow.proofUrl && 'Indirizzo di prova: ' + flow.proofUrl,
      'Contesto: ' + flow.context,
      flow.survived && 'Caratteri che passano: ' + (flow.survived.join(' ') || 'nessuno'),
      'Valore nel sink: ' + flow.parts.map((p) => p.text).join(''),
      'Sink: ' + place(flow.where.url + ':' + flow.where.line),
      from && 'Chiamato da: ' + from,
      '',
      'Percorso:'
    ].filter((l) => typeof l === 'string');
    return lines.concat(steps(flow).map((s, i) => (i + 1) + '. ' + s.op + (s.times > 1 ? ' ×' + s.times : '') + (s.at ? '  ' + s.at : ''))).join('\n') + '\n';
  }

  const api = { text: text, steps: steps, caller: caller };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.DXSReport = api;
})(globalThis);
