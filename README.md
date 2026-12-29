# DOM XSS Scanner

Pannello DevTools per trovare e verificare DOM XSS durante i test di sicurezza autorizzati.

> **Dalla versione 3.0 il browser supportato è [Foxhound](https://github.com/SAP/project-foxhound), non più Firefox.**

## Installazione

1. Scarica il file `.xpi` dall'[ultima release](https://github.com/noysedog/dom-xss-scanner/releases/latest), oppure crealo con `scripts/build.sh`.
2. In Foxhound apri `about:addons`, poi ingranaggio > "Installa componente aggiuntivo da file".
3. Scegli il file `.xpi`.

Il plugin resta installato anche dopo il riavvio. Per aggiornarlo installa il nuovo `.xpi` sopra il precedente.

## Uso

1. Apri il sito, poi DevTools > "DOM XSS".
2. Segui la **Guida**: indica il prossimo passo e sottolinea il controllo da usare. Si attiva e disattiva dal pulsante omonimo.
3. In primo piano ci sono solo i flussi confermati. Gli altri sono in "da verificare".

La verifica ricarica la pagina e invia richieste al sito. Parte solo quando la chiedi tu: usala solo su sistemi che sei autorizzato a testare.

## Test

```
node --test test/*.test.js
FOXHOUND=/percorso/foxhound test/run.py
```

## Pubblicare una versione

1. Aggiorna `version` in `manifest.json` e fai commit e push.
2. `git tag -a v3.0.1 -m "Note della versione"` e poi `git push origin v3.0.1`.

GitHub Actions esegue i test, crea il pacchetto e pubblica la release con le note del tag.

## Licenza

MIT
