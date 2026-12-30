// Messaggi da inviare per verificare i flussi con sorgente postMessage: funzioni pure.
// Il marcatore viene costruito altrove (core/targets.js) e passato a buildMessage.
(function (root) {
  'use strict';

  // Chiavi comuni in cui un handler legge il payload di un messaggio.
  const KEYS = ['html', 'message', 'msg', 'data', 'payload', 'content', 'body', 'text', 'value', 'url', 'src', 'name'];

  // Forme da provare, in ordine. 'message' è il tipo di bersaglio per verify().
  // Limite noto: la forma "oggetto" può mancare gli handler che pretendono una
  // struttura rigida; "stringa" e "json" restano come ripiego.
  function postTargets() {
    return [
      { kind: 'message', where: 'message', name: 'stringa', shape: 'string' },
      { kind: 'message', where: 'message', name: 'oggetto', shape: 'object' },
      { kind: 'message', where: 'message', name: 'JSON', shape: 'json' }
    ];
  }

  // Valore concreto del messaggio per una forma, col marcatore già inserito.
  function buildMessage(shape, marker) {
    if (shape === 'string') return marker;
    const obj = {};
    for (const k of KEYS) obj[k] = marker;
    return shape === 'json' ? JSON.stringify(obj) : obj;
  }

  const api = { postTargets: postTargets, buildMessage: buildMessage, KEYS: KEYS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.DXSMessages = api;
})(globalThis);
