#!/bin/bash
# Crea dist/dom-xss-scanner-<versione>.xpi
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
version=$(sed -n 's/^ *"version": *"\([^"]*\)".*/\1/p' manifest.json)
out=dist/dom-xss-scanner-$version.xpi
mkdir -p dist
rm -f -- "$out"
zip -qrX "$out" manifest.json background content core devtools icons/icon.svg LICENSE
echo "$out"
