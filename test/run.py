#!/usr/bin/env python3
"""Prova il plugin in Foxhound senza finestra, con profili temporanei.

Uso: FOXHOUND=/percorso/foxhound test/run.py [nome del caso ...]
"""
import base64, http.server, json, os, shutil, socket, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FOXHOUND = os.environ.get("FOXHOUND") or shutil.which("foxhound")
WORKERS = 4
PAY = quote("<img src=x onerror=window.pwn=1>")
LATE = "addEventListener('load',function(){setTimeout(function(){%s},50)})"
SCRIPT = "var s=document.createElement('script');"

# nome: (indirizzo dopo il percorso, script della pagina, esito atteso[, CSP])
# v = parametro x; o = elemento vuoto. Esiti: confirmed, candidate, blocked, none.
CASES = {
    "hash": ("#" + PAY, "o.innerHTML=decodeURIComponent(location.hash.slice(1))", "confirmed"),
    "hash_param": ("#/r?a=1&k=ciao", "o.innerHTML=new URLSearchParams(location.hash.split('?')[1]).get('k')", "confirmed"),
    "query": ("?a=1&x=" + PAY, "o.innerHTML=v", "confirmed"),
    "safe_escaped": ("?x=" + PAY, "o.innerHTML=v.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')", "blocked"),
    "safe_text": ("?x=" + PAY, "o.textContent=v", "none"),
    "safe_append": ("?x=" + PAY, "o.append(v)", "none"),
    "safe_encoded": ("?x=" + PAY, "o.innerHTML=location.search", "blocked"),
    "safe_number": ("?x=12", "o.innerHTML=parseInt(v,10)||0", "none"),
    "safe_word": ("?page=home", "o.innerHTML='<a class=home>Torna alla home</a>'", "none"),
    "safe_static_query": ("?page=2&sort=asc", "o.innerHTML='<a href=\"?page=2&sort=asc\">2</a>'", "none"),
    "safe_path": ("/news?z=1", "o.innerHTML='<ul class=news><li>Latest news</li></ul>'", "none"),
    "safe_link": ("?x=ciao", "var a=document.createElement('a');a.href='/cerca?q='+v", "none"),
    "csp": ("?x=" + PAY, "o.innerHTML=v", "confirmed", "script-src 'self'"),
    "replace_state": ("?x=" + PAY, "history.replaceState(0,'',location.pathname);o.innerHTML=v", "confirmed"),
    "array": ("?x=" + PAY, "o.innerHTML=[v]", "confirmed"),
    "short_param": ("?x=1", "setTimeout('window.z='+v,5)", "confirmed"),
    "storage_noise": ("?x=abcd", "for(var i=0;i<30;i++){localStorage['k'+i]='z'.repeat(40)+i}o.innerHTML='<b>'+v+'</b>'", "confirmed"),
    "attribute": ("?x=ciao", "o.innerHTML='<input value=\"'+v.replace(/[<>]/g,'')+'\">'", "confirmed"),
    "attribute_safe": ("?x=ciao", "o.innerHTML='<input value=\"'+v.replace(/[\"<>]/g,'')+'\">'", "blocked"),
    "js_string_safe": ("?x=ciao", "eval('window.q=\"'+v.replace(/[\\\\\"]/g,'\\\\$&')+'\"')", "blocked"),
    "js_string": ("?x=ciao", "try{eval('window.q=\"'+v+'\"')}catch(e){}", "confirmed"),
    "uppercase": ("?x=ciao", "o.innerHTML=v.toUpperCase()", "confirmed"),
    "base64": ("?x=" + quote(base64.b64encode(b"<i>x</i>").decode()), "o.innerHTML=atob(v)", "candidate"),
    "json": ("?x=" + quote('{"a":"<i>"}'), "o.innerHTML=JSON.parse(v).a", "candidate"),
    "fresh_iframe": ("?x=ciao", "var f=document.createElement('iframe');document.body.append(f);f.contentDocument.body.innerHTML=v", "confirmed"),
    "write": ("?x=ciao", "document.write(v)", "confirmed"),
    "write_late": ("?x=ciao", LATE % "document.write('<p>');document.write(v);document.close()", "confirmed"),
    "script_append": ("?x=ciao", SCRIPT + "document.body.append(s);s.append(v)", "confirmed"),
    "script_text": ("?x=ciao", SCRIPT + "s.text=v", "confirmed"),
    "script_host": ("?x=cdn.test", SCRIPT + "s.src='//'+v+'/a.js'", "confirmed"),
    "trusted_types": ("?x=ciao", "o.innerHTML=trustedTypes.createPolicy('a',{createHTML:function(s){return s}}).createHTML(v)", "confirmed"),
    "shadow": ("?x=ciao", "o.attachShadow({mode:'open'}).innerHTML=v", "confirmed"),
    "html_unsafe": ("?x=ciao", "o.setHTMLUnsafe(v)", "confirmed"),
    "location": ("?x=" + quote("javascript:window.pwn=1"), "location=v", "confirmed"),
    "location_checked": ("?x=" + quote("/home"), "if(v[0]==='/')location.hash=v;else o.textContent='no'", "none"),
    "window_name": ("", "if(!window.name)window.name='<i>n</i>';o.innerHTML=window.name", "candidate"),
    "post_message": ("", "addEventListener('message',function(e){o.innerHTML=e.data.h});postMessage({h:'<i>m</i>'},'*')", "candidate"),
    "message_marker": ("", "addEventListener('message',function(e){o.innerHTML=e.data});postMessage('dxszz99\"\\'<>`zz99','*')", "candidate"),
    # pmv_: la verifica postMessage parte dal pannello; la pagina si auto-invia un valore innocuo
    # così il flusso compare, poi verify() posta le forme col marcatore. Mai "confirmed" (indiretto).
    "pmv_string": ("", "addEventListener('message',function(e){if(typeof e.data==='string')o.innerHTML=e.data});postMessage('ciao','*')", "candidate"),
    "pmv_object": ("", "addEventListener('message',function(e){if(e.data&&e.data.html)o.innerHTML=e.data.html});postMessage({html:'ciao'},'*')", "candidate"),
    "pmv_json": ("", "addEventListener('message',function(e){try{var d=JSON.parse(e.data);if(d.html)o.innerHTML=d.html}catch(_){}});postMessage(JSON.stringify({html:'ciao'}),'*')", "candidate"),
    "pmv_origin": ("", "addEventListener('message',function(e){if(e.origin!==location.origin)return;if(typeof e.data==='string')o.innerHTML=e.data});postMessage('ciao','*')", "candidate"),
    "pmv_foreign": ("", "addEventListener('message',function(e){if(e.origin!=='https://evil.example')return;o.innerHTML=e.data});postMessage('ciao','*')", "none"),
    "stale_marker": ("", "window.name='dxsold1\"\\'<>`old1';o.innerHTML=window.name", "candidate"),
    "stale_url": ("?x=dxsold1%22%3Cold1", "o.innerHTML=v", "confirmed"),
    "prefix": ("?x=ID-12", "if(v.indexOf('ID-')===0)o.innerHTML=v", "confirmed"),
    "truncated": ("?x=ID-abc", "if(v.indexOf('ID-')===0)o.innerHTML='<a href=\"'+v.substr(3,10)+'\">x</a>'", "candidate"),
    "storage": ("", "localStorage.setItem('k','a1b2');o.innerHTML=localStorage.getItem('k')", "candidate"),
    "cookie": ("", "document.cookie='c=a1b2';o.innerHTML=document.cookie", "candidate"),
    "input": ("", "document.body.insertAdjacentHTML('beforeend','<input id=i value=a1b2>');o.innerHTML=document.getElementById('i').value", "candidate"),
    "safe_attribute": ("", "o.setAttribute('data-t','a1b2');o.innerHTML=o.getAttribute('data-t')", "none"),
    "event_attribute": ("?x=ciao", "o.setAttribute('onclick',v)", "confirmed"),
    "forged_report": ("?x=ciao", "dispatchEvent(new CustomEvent('__taintreport',{detail:{sink:'innerHTML',str:'zz'}}))", "none"),
}
PRELUDE = "var p=new URLSearchParams(location.search),v=p.get('x'),o=document.getElementById('o');"

# Aggiunto a una copia del background: espone lo stato e i comandi al banco di prova.
HOOK = """
setInterval(async () => {
  const c = await (await fetch('http://127.0.0.1:%d/__cmd')).json().catch(() => null);
  const [tab] = await browser.tabs.query({ active: true });
  if (c && c.cmd) command(tab.id, c);
  await fetch('http://127.0.0.1:%d/__state', { method: 'POST', body: JSON.stringify(snapshot(tab.id)) }).catch(() => {});
}, 100);
"""


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body, kind="text/html", csp=None):
        self.send_response(200)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        if csp:
            self.send_header("Content-Security-Policy", csp)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_POST(self):
        self.server.state = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen += 1
        self.reply("")

    def do_GET(self):
        name = urlsplit(self.path).path.strip("/").split("/")[0]
        if name == "__cmd":
            cmd, self.server.cmd = self.server.cmd, None
            return self.reply(json.dumps(cmd), "application/json")
        case = CASES.get(name.removesuffix(".js"))
        if not case:
            return self.reply("")
        if name.endswith(".js"):
            return self.reply(PRELUDE + case[1], "text/javascript")
        self.reply(f"<!doctype html><title>t</title><body><div id=o></div><script src='/{name}.js'></script>",
                   csp=case[3] if len(case) > 3 else None)


class Browser:
    """Foxhound con il plugin installato, guidato tramite Marionette."""

    def __init__(self, tmp):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.state, self.server.cmd, self.server.seen = {}, None, 0
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.port = self.server.server_address[1]
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            control = s.getsockname()[1]
        profile, ext = os.path.join(tmp, "profile"), os.path.join(tmp, "ext")
        os.makedirs(profile)
        for d in ("background", "content", "core", "devtools", "icons"):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(ext, d))
        shutil.copy(os.path.join(ROOT, "manifest.json"), ext)
        script = os.path.join(ext, "background", "background.js")
        with open(script) as f:
            source = f.read()
        # Le pagine di prova sono locali e rapide: l'attesa dopo il caricamento può essere breve.
        fast = source.replace("SETTLE = 1200", "SETTLE = 450")
        assert fast != source
        with open(script, "w") as f:
            f.write(fast + HOOK % (self.port, self.port))
        with open(os.path.join(profile, "user.js"), "w") as f:
            f.write(f'user_pref("marionette.port",{control});user_pref("app.update.auto",false);')
        self.process = subprocess.Popen([FOXHOUND, "--headless", "--marionette", "--no-remote", "--profile", profile],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.connect(control, ext)
        except Exception:
            self.close()
            raise

    def connect(self, control, ext):
        for _ in range(100):
            try:
                self.sock = socket.create_connection(("127.0.0.1", control), 2)
                break
            except OSError:
                time.sleep(.2)
        self.sock.settimeout(45)
        self.file, self.n = self.sock.makefile("rb"), 0
        self.read()
        self.call("WebDriver:NewSession", {"pageLoadStrategy": "none"})
        self.call("Addon:Install", {"path": ext, "temporary": True})

    def read(self):
        size = b""
        while (c := self.file.read(1)) != b":":
            size += c
        return json.loads(self.file.read(int(size)))

    def call(self, name, params):
        self.n += 1
        data = json.dumps([0, self.n, name, params]).encode()
        self.sock.sendall(str(len(data)).encode() + b":" + data)
        reply = self.read()
        if reply[2]:
            raise RuntimeError(f"{name}: {reply[2].get('message')}")
        return reply[3]

    def until(self, check, timeout):
        """Attende uno stato inviato dopo la chiamata che soddisfa check."""
        start, end = self.server.seen, time.time() + timeout
        while time.time() < end:
            if self.server.seen > start + 1 and check(self.server.state):
                return True
            time.sleep(.05)
        return False

    def run(self, name):
        query, _, expected = CASES[name][:3]
        path = f"/{name}"
        if name.startswith("pmv_"):
            return self.run_message(name, path, expected)
        self.server.cmd = {"cmd": "marker", "id": "zz99"}   # come se l'utente avesse copiato questo marcatore
        time.sleep(.25)
        self.call("WebDriver:Navigate", {"url": f"http://127.0.0.1:{self.port}{path}{query}"})
        time.sleep(.7)
        page = lambda s: [f for f in s.get("flows", []) if urlsplit(f["pageUrl"]).path.startswith(path)]
        passive = bool(page(self.server.state))
        note = ""
        if self.until(lambda s: s.get("status") == "ok" and not s.get("leaving"), 5):
            self.server.cmd = {"cmd": "verify-page"}
            if not self.until(lambda s: s.get("verifying"), 3) or not self.until(lambda s: not s.get("verifying"), 40):
                note = "verifica non completata"
        else:
            note = f"pagina non analizzata (stato: {self.server.state.get('status')})"
        verdicts = [f["verdict"] for f in page(self.server.state)]
        got = next((v for v in ("confirmed", "candidate", "blocked") if v in verdicts), "none")
        # Le pagine precedenti restano in memoria, ma non devono mescolarsi a questa.
        if any(f["current"] != (f in page(self.server.state)) for f in self.server.state["flows"]):
            note += " flussi di altre pagine tra quelli correnti"
        if any("old1" in (f["markerId"] or "") for f in page(self.server.state)):
            note += " marcatore vecchio accettato"
        # Il flusso deve comparire già alla prima visita, non solo con il marcatore.
        if expected != "none" and not passive:
            note += " non visto alla prima visita"
        return name, expected, got, note.strip()

    def run_message(self, name, path, expected):
        """Verifica un flusso postMessage: naviga, attende il flusso, lancia verify sul singolo flusso."""
        self.call("WebDriver:Navigate", {"url": f"http://127.0.0.1:{self.port}{path}"})
        self.until(lambda s: s.get("status") == "ok" and not s.get("leaving"), 5)
        page = lambda s: [f for f in s.get("flows", []) if urlsplit(f["pageUrl"]).path.startswith(path)]
        self.until(lambda s: page(s), 4)
        flows = page(self.server.state)
        note = ""
        if not flows:
            return name, expected, "none", note
        fid = flows[0]["id"]
        self.server.cmd = {"cmd": "verify", "id": fid}
        if not self.until(lambda s: s.get("verifying"), 4) or not self.until(lambda s: not s.get("verifying"), 30):
            note = "verifica non completata"
        f = next((x for x in page(self.server.state) if x["id"] == fid), None)
        got = f["verdict"] if f else "none"
        if got == "confirmed":
            note += " confermato per postMessage (deve restare candidate)"
        if expected == "candidate" and f and not f.get("passed"):
            note += " il marcatore non è passato in verifica"
        if expected == "candidate" and f and not f.get("param"):
            note += " non risulta provato"
        return name, expected, got, note.strip()

    def close(self):
        self.process.terminate()
        try:
            self.process.wait(8)
        except subprocess.TimeoutExpired:
            self.process.kill()
        self.server.shutdown()


def work(names):
    with tempfile.TemporaryDirectory(prefix="dxs-", ignore_cleanup_errors=True) as tmp:
        browser = Browser(tmp)
        try:
            return [browser.run(n) for n in names]
        finally:
            browser.close()


def main():
    if not FOXHOUND:
        sys.exit("Foxhound non trovato: imposta la variabile FOXHOUND.")
    names = sys.argv[1:] or list(CASES)
    unknown = [n for n in names if n not in CASES]
    if unknown:
        sys.exit("Casi sconosciuti: " + ", ".join(unknown))
    groups = [g for g in (names[i::WORKERS] for i in range(WORKERS)) if g]
    with ThreadPoolExecutor(len(groups)) as pool:
        results = [r for rs in pool.map(work, groups) for r in rs]
    bad = [r for r in results if r[1] != r[2] or r[3]]
    for name, expected, got, note in bad:
        print(f"FALLITO {name}: atteso {expected}, ottenuto {got}. {note}")
    print(f"Superati {len(results) - len(bad)} su {len(results)}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
