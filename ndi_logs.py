"""NDI Logs : module d'exploitation prêt à injecter dans un site Flask.

    import ndi_logs
    ndi_logs.install(app)          # 1 ligne : API + /admin + capture des erreurs serveur

Front : <script src="/ndi/logger.js"></script>   Admin : /admin (jeton NDI_ADMIN_TOKEN)
Dans le code backend : ndi_logs.log_event("ERROR", "Paiement", "message", extra={...})
"""
import os, re, io, csv, json, time, hmac, hashlib, sqlite3, functools, traceback, collections
from contextlib import closing
from datetime import datetime, timezone, timedelta
from flask import Blueprint, request, jsonify, g, Response, send_from_directory, has_request_context

def _pick_db_path():
    """Chemin de la base. Si le dossier n'est pas inscriptible (ex. Vercel : disque en lecture seule),
    on bascule sur /tmp, le seul endroit où l'on peut écrire."""
    p = os.environ.get("NDI_LOGS_DB") or "logs.db"
    if not os.access(os.path.dirname(os.path.abspath(p)), os.W_OK):
        p = os.path.join("/tmp", os.path.basename(p) or "logs.db")
    return p

DB_PATH = _pick_db_path()
ADMIN_TOKEN = os.environ.get("NDI_ADMIN_TOKEN", "ndi2026")  # À CHANGER
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ndi_static")
SEV = {"INFO": 0, "WARNING": 1, "ERROR": 2, "CRITICAL": 3}
bp = Blueprint("ndi_logs", __name__)

SCHEMA = """CREATE TABLE IF NOT EXISTS logs(
 id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, severity TEXT NOT NULL, source TEXT,
 component TEXT, message TEXT NOT NULL, stack TEXT, url TEXT, user_agent TEXT, app_version TEXT,
 session_id TEXT, correlation_id TEXT, breadcrumbs TEXT, extra TEXT, fingerprint TEXT,
 status TEXT DEFAULT 'open', assignee TEXT, note TEXT, resolved_at TEXT, layer TEXT);
CREATE INDEX IF NOT EXISTS i_ts ON logs(ts);
CREATE INDEX IF NOT EXISTS i_cid ON logs(correlation_id);
CREATE INDEX IF NOT EXISTS i_fp ON logs(fingerprint);"""
SELECT = ("SELECT *, (SELECT COUNT(*) FROM logs l2 WHERE l2.fingerprint = logs.fingerprint) "
          "AS occurrences FROM logs")

# ---- Diagnostic par règles : (regex, cause probable, action, escalade) -> MODIFIABLE ----
RULES = [
    (r"operationalerror|programmingerror|sqlite3?\.|no such (table|column)|database is locked|\bsql:",
     "Requête SQL en erreur ou base de données indisponible (table/colonne absente, syntaxe, verrou)",
     "Vérifier la requête indiquée, l'existence des tables/colonnes et l'état de la base", "dev"),
    (r"connectionpool|pool exhausted|too many connections", "Saturation du pool de connexions à la base de données",
     "Chercher les requêtes lentes/verrous, augmenter le pool, redémarrer la BD si besoin", "ops"),
    (r"timeout|timed out|etimedout|504", "Délai dépassé : service lent ou injoignable",
     "Vérifier l'état du service appelé et la charge ; relancer si bloqué", "ops"),
    (r"jwt|token|unauthori[sz]ed|\b401\b|expired", "Authentification invalide ou expirée",
     "Vérifier clé de signature, expiration des jetons et service d'authentification", "ops"),
    (r"\b403\b|forbidden", "Droits insuffisants", "Vérifier les rôles/permissions de l'utilisateur", "ops"),
    (r"failed to fetch|networkerror|err_connection|econnrefused|connection refused", "Serveur injoignable ou réseau coupé",
     "Vérifier que le serveur tourne, le port, le pare-feu et le réseau", "ops"),
    (r"cannot read propert|undefined|null|typeerror|referenceerror", "Bug de code : valeur null/undefined non gérée",
     "Transmettre aux développeurs avec la stack et le fil d'Ariane", "dev"),
    (r"syntaxerror|unexpected token", "Réponse ou code mal formé (JSON/JS invalide)", "Transmettre aux développeurs", "dev"),
    (r"\b404\b|not found|failed to load|ressource non chargée", "Ressource ou route introuvable",
     "Vérifier l'URL, le déploiement des fichiers et les routes", "dev"),
    (r"no space|disk|quota", "Espace disque ou quota saturé", "Libérer de l'espace / augmenter le quota", "ops"),
    (r"\b500\b|internal server error|exception|traceback|zerodivision", "Erreur interne du serveur",
     "Lire la stack côté serveur et transmettre aux développeurs", "dev"),
]

LAYERS = ("interface", "code", "base", "api")

def infer_layer(source, comp):
    """Niveau du projet où l'erreur est survenue : interface / code / base / api."""
    c = (comp or "").lower()
    if re.search(r"base|database|\bdb\b|sql", c): return "base"
    if re.search(r"api|service|web|nginx|apache|proxy", c): return "api"
    return "interface" if source == "frontend" else "code"

def diagnose(message="", component="", stack=""):
    for text in (str(message).lower(), f"{message} {stack}".lower()):   # le message d'abord, puis la stack
        for rx, cause, action, who in RULES:
            if re.search(rx, text):
                return {"cause": cause, "action": action, "escalate": who}
    return {"cause": "Cause non identifiée automatiquement", "action": "Examiner la stack et le contexte", "escalate": "dev"}

# ---- Utilitaires ----
def db():
    c = sqlite3.connect(DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c

def init_db():
    with closing(db()) as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
        if "layer" not in [r[1] for r in c.execute("PRAGMA table_info(logs)")]:  # migration d'une ancienne base
            c.execute("ALTER TABLE logs ADD COLUMN layer TEXT")
            for r in c.execute("SELECT id, source, component FROM logs").fetchall():
                c.execute("UPDATE logs SET layer=? WHERE id=?", (infer_layer(r["source"], r["component"]), r["id"]))
        c.execute("CREATE INDEX IF NOT EXISTS i_layer ON logs(layer)")
        c.commit()

def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

def norm_ts(v, default_now=True):
    try:
        s = str(v).strip()
        if re.fullmatch(r"\d{10,13}", s):
            dt = datetime.fromtimestamp(int(s) / (1000 if len(s) == 13 else 1), tz=timezone.utc)
        else:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    except Exception:
        return now_iso() if default_now else None

def clip(s, n):
    return None if s is None else str(s)[:n]

SENSITIVE_KEY = re.compile(r"pass(word|wd)?$|pwd|token|secret|authorization|cookie|api[-_]?key|jwt|card|cvv", re.I)
TEXT_PATTERNS = [
    (re.compile(r"eyJ[\w-]+\.[\w-]+\.[\w-]+"), "[JWT]"),
    (re.compile(r"(?i)bearer\s+[\w.\-~+/]+=*"), "Bearer [REDACTED]"),
    (re.compile(r"(?i)(password|passwd|pwd|token|secret|api[_-]?key)(\s*[=:]\s*)[^\s&,;]+"), r"\1\2[REDACTED]"),
]

def redact_text(s):
    s = str(s)
    for rx, rep in TEXT_PATTERNS:
        s = rx.sub(rep, s)
    return s

def redact_obj(o, depth=0):
    if depth > 6:
        return "[...]"
    if isinstance(o, dict):
        return {k: "[REDACTED]" if SENSITIVE_KEY.search(str(k)) else redact_obj(v, depth + 1) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [redact_obj(v, depth + 1) for v in o[:50]]
    return redact_text(o) if isinstance(o, str) else o

def store(e, source="frontend"):
    sev = str(e.get("severity") or "ERROR").upper()
    sev = {"WARN": "WARNING", "ERR": "ERROR", "FATAL": "CRITICAL"}.get(sev, sev)
    if sev not in SEV:
        sev = "ERROR"
    msg = clip(redact_text(e.get("message") or "(sans message)"), 2000)
    comp = clip(e.get("component") or "Inconnu", 100)
    norm = re.sub(r"\d+", "N", msg)[:200]
    fp = hashlib.sha1(f"{comp}|{norm}".encode()).hexdigest()[:12]
    ctx = has_request_context()
    row = (norm_ts(e.get("ts")), sev, source, comp, msg,
           clip(redact_text(e.get("stack") or ""), 8000) or None, clip(e.get("url"), 500),
           clip(e.get("user_agent") or (request.headers.get("User-Agent") if ctx else None), 300),
           clip(e.get("app_version"), 50), clip(e.get("session_id"), 80),
           clip(e.get("correlation_id") or (request.headers.get("X-Correlation-ID") if ctx else None), 80),
           json.dumps(redact_obj(e.get("breadcrumbs")), ensure_ascii=False)[:4000] if e.get("breadcrumbs") else None,
           json.dumps(redact_obj(e.get("extra")), ensure_ascii=False)[:4000] if e.get("extra") else None, fp,
           e.get("layer") if e.get("layer") in LAYERS else infer_layer(source, comp))
    with closing(db()) as c:
        cur = c.execute("INSERT INTO logs(ts,severity,source,component,message,stack,url,user_agent,app_version,"
                        "session_id,correlation_id,breadcrumbs,extra,fingerprint,layer) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", row)
        c.commit()
        return cur.lastrowid

def log_event(severity, component, message, **kw):
    """À appeler depuis n'importe où dans le backend. Ne lève jamais d'exception."""
    try:
        if has_request_context():
            kw.setdefault("url", request.url)
        return store({"severity": severity, "component": component, "message": message, **kw}, source="backend")
    except Exception:
        return None

# ---- Niveau « base de données » : sqlite3.connect(..., factory=...) via db_connect ----
def _log_db(e, sql):
    if getattr(e, "_ndi", False):          # évite le double enregistrement (cursor + connexion)
        return
    try: e._ndi = True
    except Exception: pass
    log_event("ERROR", "Base de données", f"{type(e).__name__}: {e} | SQL: {redact_text(str(sql))[:300]}",
              stack=traceback.format_exc(), layer="base")

class _LoggedCursor(sqlite3.Cursor):
    def execute(self, sql, *a):
        try: return super().execute(sql, *a)
        except sqlite3.Error as e: _log_db(e, sql); raise
    def executemany(self, sql, *a):
        try: return super().executemany(sql, *a)
        except sqlite3.Error as e: _log_db(e, sql); raise

class LoggedConnection(sqlite3.Connection):
    def cursor(self, factory=_LoggedCursor): return super().cursor(factory)
    def execute(self, sql, *a):
        try: return super().execute(sql, *a)
        except sqlite3.Error as e: _log_db(e, sql); raise

def db_connect(path, **kw):
    """Remplace sqlite3.connect : toute requête SQL en erreur est enregistrée (puis relancée)."""
    return sqlite3.connect(path, factory=LoggedConnection, **kw)

# ---- Niveau « API / serveur web » : appel HTTP sortant surveillé ----
def call_api(url, timeout=5, component="API externe", **kw):
    """Appelle une URL ; échec réseau, délai dépassé ou HTTP 4xx/5xx => enregistré puis relancé."""
    import urllib.request, urllib.error
    try:
        with urllib.request.urlopen(url, timeout=timeout, **kw) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        log_event("ERROR" if e.code >= 500 else "WARNING", component, f"HTTP {e.code} sur {redact_text(url)}", layer="api"); raise
    except Exception as e:
        log_event("ERROR", component, f"{type(e).__name__}: {e} ({redact_text(url)})", layer="api",
                  stack=traceback.format_exc()); raise

def row_out(r):
    d = dict(r)
    for k in ("breadcrumbs", "extra"):
        try:
            d[k] = json.loads(d[k]) if d[k] else None
        except Exception:
            pass
    d["diagnosis"] = diagnose(d.get("message", ""), d.get("component", ""), d.get("stack") or "")
    return d

def build_where(a):
    w, p = [], []
    if a.get("since"):
        w.append("ts >= ?"); p.append(norm_ts(a["since"]))
    elif a.get("hours", type=float):
        w.append("ts >= ?"); p.append(norm_ts((datetime.now(timezone.utc) - timedelta(hours=a.get("hours", type=float))).isoformat()))
    if a.get("until"):
        w.append("ts < ?"); p.append(norm_ts(a["until"]))
    for col in ("severity", "component", "status", "source", "correlation_id", "layer"):
        v = a.get(col)
        if v:
            w.append(f"{col} = ?"); p.append(v.upper() if col == "severity" else v)
    if a.get("q"):
        w.append("(message LIKE ? OR stack LIKE ? OR component LIKE ? OR url LIKE ?)")
        p += [f"%{a['q']}%"] * 4
    return (" WHERE " + " AND ".join(w)) if w else "", p

_hits = {}
def rate_ok(ip, limit=120, window=60):
    now, dq = time.time(), _hits.setdefault(ip, collections.deque())
    while dq and dq[0] < now - window:
        dq.popleft()
    if len(dq) >= limit:
        return False
    dq.append(now)
    return True

def admin_required(f):
    @functools.wraps(f)
    def w(*a, **k):
        if not hmac.compare_digest(request.headers.get("X-Admin-Token", ""), ADMIN_TOKEN):
            return jsonify(error="non autorisé"), 401
        return f(*a, **k)
    return w

@bp.after_request
def cors(r):
    r.headers["Access-Control-Allow-Origin"] = "*"
    r.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Admin-Token, X-Correlation-ID"
    r.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, OPTIONS"
    return r

# ---- Routes ----
@bp.route("/api/logs", methods=["POST"])  # public : reçoit les erreurs des navigateurs
def ingest():
    if (request.content_length or 0) > 65536:
        return jsonify(error="payload trop gros"), 413
    if not rate_ok(request.remote_addr or "?"):
        return jsonify(error="trop de requêtes"), 429
    data = request.get_json(silent=True, force=True)
    items = data.get("logs") if isinstance(data, dict) and "logs" in data else data
    items = items if isinstance(items, list) else [items]
    ids = [store(e, source=e.get("source", "frontend")) for e in items[:20] if isinstance(e, dict)]
    return jsonify(ok=True, ids=ids), 201

@bp.route("/api/logs")
@admin_required
def list_logs():
    where, p = build_where(request.args)
    order = ("CASE severity WHEN 'CRITICAL' THEN 3 WHEN 'ERROR' THEN 2 WHEN 'WARNING' THEN 1 ELSE 0 END DESC, ts DESC"
             if request.args.get("sort") == "severity" else "ts DESC")
    limit = min(request.args.get("limit", 100, type=int), 500)
    with closing(db()) as c:
        total = c.execute("SELECT COUNT(*) FROM logs" + where, p).fetchone()[0]
        rows = c.execute(f"{SELECT}{where} ORDER BY {order} LIMIT ? OFFSET ?", p + [limit, request.args.get("offset", 0, type=int)]).fetchall()
    return jsonify(total=total, items=[row_out(r) for r in rows])

@bp.route("/api/logs/<int:i>", methods=["GET", "PATCH"])
@admin_required
def one(i):
    with closing(db()) as c:
        if request.method == "PATCH":
            d = request.get_json(silent=True) or {}
            sets, p = [], []
            if d.get("status") in ("open", "in_progress", "resolved"):
                sets += ["status=?", "resolved_at=?"]
                p += [d["status"], now_iso() if d["status"] == "resolved" else None]
            for k in ("assignee", "note"):
                if k in d:
                    sets.append(f"{k}=?"); p.append(clip(d[k], 1000))
            if sets:
                c.execute(f"UPDATE logs SET {','.join(sets)} WHERE id=?", p + [i]); c.commit()
        r = c.execute(SELECT + " WHERE id=?", (i,)).fetchone()
    return jsonify(row_out(r)) if r else (jsonify(error="introuvable"), 404)

@bp.route("/api/stats")
@admin_required
def stats():
    where, p = build_where(request.args)
    with closing(db()) as c:
        q = lambda sql, extra=(): c.execute(sql, list(p) + list(extra)).fetchall()
        res_cond = (where + " AND " if where else " WHERE ") + "resolved_at IS NOT NULL"
        mttr = c.execute("SELECT AVG((julianday(resolved_at)-julianday(ts))*1440) FROM logs" + res_cond, p).fetchone()[0]
        return jsonify(
            total=c.execute("SELECT COUNT(*) FROM logs" + where, p).fetchone()[0],
            by_severity={r[0]: r[1] for r in q(f"SELECT severity, COUNT(*) FROM logs{where} GROUP BY severity")},
            by_component={r[0]: r[1] for r in q(f"SELECT component, COUNT(*) FROM logs{where} GROUP BY component ORDER BY 2 DESC")},
            open=c.execute("SELECT COUNT(*) FROM logs" + (where + " AND " if where else " WHERE ") + "status!='resolved'", p).fetchone()[0],
            mttr_minutes=round(mttr, 1) if mttr is not None else None)

@bp.route("/api/incidents")  # chaînes d'événements partageant un correlation_id
@admin_required
def incidents():
    where, p = build_where(request.args)
    cond = (where + " AND " if where else " WHERE ") + "correlation_id IS NOT NULL AND correlation_id != ''"
    out = []
    with closing(db()) as c:
        groups = c.execute(f"SELECT correlation_id, MIN(ts) first_ts, MAX(ts) last_ts, COUNT(*) n FROM logs{cond} "
                           "GROUP BY correlation_id HAVING n >= ? ORDER BY last_ts DESC LIMIT 50",
                           p + [request.args.get("min", 2, type=int)]).fetchall()
        for gp in groups:
            evs = [dict(r) for r in c.execute("SELECT id, ts, severity, component, message, status FROM logs "
                                              "WHERE correlation_id=? ORDER BY ts, id", (gp["correlation_id"],))]
            for ev in evs:
                ev["diagnosis"] = diagnose(ev["message"], ev["component"])
            out.append({**dict(gp), "events": evs})
    return jsonify(out)

@bp.route("/api/export")
@admin_required
def export():
    where, p = build_where(request.args)
    with closing(db()) as c:
        rows = [row_out(r) for r in c.execute(f"{SELECT}{where} ORDER BY ts", p)]
    if request.args.get("format") == "csv":
        cols = ["id", "ts", "severity", "source", "component", "message", "url", "correlation_id", "status", "assignee", "note"]
        safe = lambda v: "'" + v if isinstance(v, str) and v[:1] in "=+-@" else v  # anti injection de formules
        out = io.StringIO(); w = csv.writer(out); w.writerow(cols)
        for r in rows:
            w.writerow([safe(r.get(k)) for k in cols])
        return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=logs.csv"})
    return Response(json.dumps(rows, ensure_ascii=False, indent=1), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=logs.json"})

@bp.route("/api/demo/seed", methods=["POST"])  # scénario « panne d'hier » avec UNE cause racine
@admin_required
def seed():
    base = datetime.now(timezone.utc).replace(hour=14, minute=32, second=10, microsecond=0) - timedelta(days=1)
    cid = "req-" + hashlib.sha1(str(time.time()).encode()).hexdigest()[:8]
    chain = [(0, "ERROR", "Database", "ConnectionPool exhausted: timeout after 30000ms"),
             (3, "ERROR", "Auth-Service", "JWT validation failed: upstream timeout (user lookup)"),
             (5, "CRITICAL", "Payment-API", "TypeError: Cannot read properties of null (reading 'userId')"),
             (6, "ERROR", "Frontend-UI", "POST /api/checkout failed with status 500")]
    for off, sev, comp, msg in chain:
        store({"ts": (base + timedelta(seconds=off)).isoformat(), "severity": sev, "component": comp, "message": msg,
               "correlation_id": cid, "url": "https://exemple.local/checkout", "app_version": "1.0.0"},
              source="frontend" if comp == "Frontend-UI" else "backend")
    return jsonify(ok=True, correlation_id=cid)

@bp.route("/admin")
def admin_page():
    return send_from_directory(STATIC, "admin.html")

@bp.route("/ndi/logger.js")
def logger_js():
    return send_from_directory(STATIC, "logger.js", mimetype="application/javascript")

def install(app):
    init_db()
    app.register_blueprint(bp)

    @app.errorhandler(Exception)
    def _on_exception(e):
        from werkzeug.exceptions import HTTPException
        if isinstance(e, HTTPException) and (e.code or 500) < 500:
            return e
        log_event("CRITICAL", "Backend", f"{type(e).__name__}: {e}", stack=traceback.format_exc())
        g.ndi_logged = True
        if isinstance(e, HTTPException):
            return e
        return jsonify(error="Erreur interne", correlation_id=request.headers.get("X-Correlation-ID")), 500

    @app.after_request
    def _on_response(r):
        if r.status_code >= 500 and not g.get("ndi_logged") and request.blueprint != "ndi_logs":
            log_event("ERROR", "Backend", f"HTTP {r.status_code} sur {request.method} {request.path}")
        return r
