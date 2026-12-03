from flask import Flask
import ndi_logs

app = Flask(__name__)
ndi_logs.install(app)          # <- c'est TOUT ce qu'il faut côté serveur

PAGE = """<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Démo : journal d'exploitation</title>
<style>
:root{--bg:#0f172a;--card:#1e293b;--bd:#334155;--tx:#e2e8f0;--mu:#a8b3c7;--ac:#38bdf8;
      --info:#93c5fd;--warn:#fbbf24;--err:#fb923c;--crit:#f87171}
*{box-sizing:border-box}
body{margin:0;font:15px/1.55 system-ui,sans-serif;background:var(--bg);color:var(--tx)}
header,main,footer{max-width:1000px;margin:auto;padding:14px 16px}
header{display:flex;align-items:center;gap:12px;border-bottom:1px solid var(--bd)}
.brand{flex:1;font-size:18px;font-weight:700}
.hero{padding:56px 0 28px}
h1{font-size:clamp(28px,5vw,44px);line-height:1.12;margin:0 0 14px;max-width:20ch;letter-spacing:-.01em}
.lead{color:var(--mu);max-width:62ch;margin:0}
button,.btn{font:inherit;color:var(--tx);background:#0b1220;border:1px solid var(--bd);border-radius:6px;
  padding:7px 14px;cursor:pointer;text-decoration:none;display:inline-block;transition:border-color .15s}
button:hover,.btn:hover{border-color:var(--ac)}
.primary{background:var(--ac);border-color:var(--ac);color:#06202e;font-weight:600}
:focus-visible{outline:2px solid var(--ac);outline-offset:2px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:8px 0 32px}
.card{background:var(--card);border:1px solid var(--bd);border-left:4px solid var(--c);border-radius:8px;
  padding:14px;display:flex;flex-direction:column;gap:10px}
.card h2{font-size:16px;margin:0}
.card p{margin:0;color:var(--mu);flex:1}
.meta{display:flex;align-items:center;gap:8px;color:var(--mu);font-size:13px}
.b{padding:1px 8px;border-radius:99px;font-size:12px;font-weight:600;color:#0b1220;background:var(--c)}
.s-error{--c:var(--err)}.s-crit{--c:var(--crit)}.s-warn{--c:var(--warn)}
.how{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:14px 18px 14px 34px;margin:0 0 24px}
.how h2{font-size:16px;margin:0 0 6px -18px}
.how li{margin:3px 0;color:var(--mu)}
.how strong{color:var(--tx)}
footer{color:var(--mu);font-size:13px;border-top:1px solid var(--bd)}
code{background:#0b1220;border:1px solid var(--bd);border-radius:4px;padding:1px 6px}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
</style>
<script src="/ndi/logger.js" data-component="Frontend-UI" data-app-version="demo-1.0"></script>
</head>
<body>
<header>
  <span class="brand">Site de démo</span>
  <a class="btn primary" href="/admin">Ouvrir /admin</a>
</header>
<main>
  <section class="hero">
    <h1>Provoquez une panne, retrouvez sa cause.</h1>
    <p class="lead">Chaque bouton déclenche une vraie erreur. Elle est enregistrée automatiquement,
    puis expliquée dans le journal d'administration.</p>
  </section>

  <div class="grid">
    <section class="card s-error">
      <h2>Erreur JavaScript</h2>
      <p>Lit une propriété sur une valeur null dans le navigateur.</p>
      <div class="meta"><span class="b">ERROR</span>Frontend-UI</div>
      <button onclick="null.x" aria-label="Provoquer une erreur JavaScript">Provoquer</button>
    </section>
    <section class="card s-crit">
      <h2>Crash serveur</h2>
      <p>La route /demo/crash divise par zéro côté serveur.</p>
      <div class="meta"><span class="b">CRITICAL</span>Backend</div>
      <button onclick="fetch('/demo/crash')" aria-label="Provoquer un crash serveur">Provoquer</button>
    </section>
    <section class="card s-warn">
      <h2>Page introuvable</h2>
      <p>Appelle une route qui n'existe pas (erreur 404).</p>
      <div class="meta"><span class="b">WARNING</span>Frontend-UI</div>
      <button onclick="fetch('/introuvable')" aria-label="Provoquer une erreur 404">Provoquer</button>
    </section>
    <section class="card s-error">
      <h2>Promesse rejetée</h2>
      <p>Rejette une promesse sans que le code la traite.</p>
      <div class="meta"><span class="b">ERROR</span>Frontend-UI</div>
      <button onclick="Promise.reject(new Error('Promesse rejetée'))" aria-label="Provoquer une promesse rejetée">Provoquer</button>
    </section>
    <section class="card s-error">
      <h2>Requête SQL en erreur</h2>
      <p>Interroge une table qui n'existe pas dans la base de données.</p>
      <div class="meta"><span class="b">ERROR</span>Base de données</div>
      <button onclick="fetch('/demo/sql')" aria-label="Provoquer une erreur SQL">Provoquer</button>
    </section>
    <section class="card s-error">
      <h2>API externe en panne</h2>
      <p>Appelle un service distant qui refuse la connexion.</p>
      <div class="meta"><span class="b">ERROR</span>API externe</div>
      <button onclick="fetch('/demo/api')" aria-label="Provoquer une panne d'API externe">Provoquer</button>
    </section>
  </div>

  <ol class="how">
    <h2>Pour voir le résultat</h2>
    <li><strong>Cliquez</strong> sur un ou plusieurs boutons ci-dessus.</li>
    <li><strong>Ouvrez</strong> la page d'administration.</li>
    <li><strong>Lisez</strong> la cause probable et l'action proposée pour chaque erreur.</li>
  </ol>
</main>
<footer>Mot de passe administrateur par défaut : <code>ndi2026</code></footer>
</body>
</html>"""

@app.route("/")
def index():
    return PAGE

@app.route("/demo/crash")
def crash():
    return str(1 / 0)

@app.route("/demo/sql")
def demo_sql():
    conn = ndi_logs.db_connect(":memory:")      # connexion surveillée
    conn.execute("SELECT * FROM commandes_inexistantes WHERE id = 42")
    return "ok"

@app.route("/demo/api")
def demo_api():
    ndi_logs.call_api("http://127.0.0.1:9/paiement?token=abc", timeout=2)   # appel surveillé
    return "ok"

if __name__ == "__main__":
    app.run(port=5000, debug=True)
