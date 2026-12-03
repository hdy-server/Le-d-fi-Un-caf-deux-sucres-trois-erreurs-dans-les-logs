/*! NDI Logger : à ajouter dans <head> de chaque page, AVANT les autres scripts :
 <script src="/ndi/logger.js" data-endpoint="/api/logs" data-component="Frontend-UI" data-app-version="1.0.0"></script>
 API manuelle : NDILog.error("msg", {extra}) / .warn / .info / .setComponent("Panier") / .setUser("id") */
(function () {
  "use strict";
  if (window.NDILog) return;
  var s = document.currentScript, d = (s && s.dataset) || {};
  var cfg = { endpoint: d.endpoint || "/api/logs", component: d.component || "Frontend-UI", version: d.appVersion || "unknown" };
  var origFetch = window.fetch ? window.fetch.bind(window) : null;
  var QKEY = "ndi_log_queue", crumbs = [], lastCid = null, user = null, sent = 0, lastKey = "", lastKeyAt = 0;

  function uid() { return (window.crypto && crypto.randomUUID) ? crypto.randomUUID() : "id-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 8); }
  var sid; try { sid = sessionStorage.getItem("ndi_sid") || uid(); sessionStorage.setItem("ndi_sid", sid); } catch (e) { sid = uid(); }

  function crumb(type, msg) { crumbs.push({ t: new Date().toISOString(), type: type, msg: String(msg).slice(0, 120) }); if (crumbs.length > 5) crumbs.shift(); }
  function describe(el) {
    if (!el || !el.tagName) return "?";
    var txt = (el.tagName === "INPUT" || el.tagName === "TEXTAREA") ? (el.name || el.type) : (el.innerText || el.getAttribute("aria-label") || "");
    return el.tagName.toLowerCase() + (el.id ? "#" + el.id : "") + (txt ? ' "' + txt.trim().slice(0, 30) + '"' : "");
  }

  function readQ() { try { return JSON.parse(localStorage.getItem(QKEY) || "[]"); } catch (e) { return []; } }
  function writeQ(q) { try { localStorage.setItem(QKEY, JSON.stringify(q.slice(-50))); } catch (e) {} }
  function post(entries) {
    if (!origFetch) { try { navigator.sendBeacon(cfg.endpoint, JSON.stringify({ logs: entries })); } catch (e) {} return; }
    origFetch(cfg.endpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ logs: entries }), keepalive: true })
      .then(function (r) { if (!r.ok && r.status >= 500) throw 0; })
      .catch(function () { writeQ(readQ().concat(entries)); });  // hors-ligne : on garde pour plus tard
  }
  function flush() { var q = readQ(); if (q.length) { writeQ([]); post(q); } }

  function report(severity, message, o) {
    try {
      o = o || {};
      var key = severity + message, now = Date.now();
      if (key === lastKey && now - lastKeyAt < 2000) return;  // anti-rafale
      lastKey = key; lastKeyAt = now;
      if (++sent > 200) return;
      post([{ ts: new Date().toISOString(), severity: severity, component: o.component || cfg.component, message: String(message),
        stack: o.stack, url: location.href, user_agent: navigator.userAgent, app_version: cfg.version, session_id: sid,
        correlation_id: o.cid || lastCid, breadcrumbs: crumbs.slice(), extra: Object.assign({ viewport: innerWidth + "x" + innerHeight, user: user }, o.extra) }]);
    } catch (e) {}
  }

  // 1) Erreurs JS + ressources qui ne chargent pas
  window.addEventListener("error", function (e) {
    var t = e.target;
    if (t && t !== window && (t.src || t.href)) return report("WARNING", "Ressource non chargée: " + (t.src || t.href), { extra: { tag: t.tagName } });
    report("ERROR", e.message || "Erreur JS", { stack: e.error && e.error.stack, extra: { file: e.filename + ":" + e.lineno + ":" + e.colno } });
  }, true);
  // 2) Promesses rejetées
  window.addEventListener("unhandledrejection", function (e) {
    var r = e.reason; report("ERROR", "Promesse rejetée: " + (r && r.message || r), { stack: r && r.stack });
  });
  // 3) fetch : erreurs HTTP + réseau + correlation ID envoyé au serveur
  if (origFetch) window.fetch = function (input, init) {
    var url = typeof input === "string" ? input : (input && input.url) || "";
    if (url.indexOf(cfg.endpoint) !== -1) return origFetch(input, init);
    var cid = uid(), method = ((init && init.method) || (input && input.method) || "GET").toUpperCase(), t0 = Date.now(), same = false;
    lastCid = cid;
    try { same = new URL(url, location.href).origin === location.origin; } catch (e) {}
    if (same) { init = init || {}; var h = new Headers(init.headers || (input && input.headers) || {}); h.set("X-Correlation-ID", cid); init.headers = h; }
    crumb("fetch", method + " " + url);
    return origFetch(input, init).then(function (res) {
      if (res.status >= 400) report(res.status >= 500 ? "ERROR" : "WARNING", method + " " + url + " a échoué avec le statut " + res.status, { cid: cid, extra: { status: res.status, ms: Date.now() - t0 } });
      return res;
    }, function (err) {
      report("ERROR", "Échec réseau: " + method + " " + url + " (" + (err && err.message) + ")", { cid: cid, extra: { ms: Date.now() - t0 } });
      throw err;
    });
  };
  // Fil d'Ariane : remplace la capture d'écran manquante
  document.addEventListener("click", function (e) { crumb("click", describe(e.target.closest ? e.target.closest("a,button,input,select,[role=button]") || e.target : e.target)); }, true);
  window.addEventListener("hashchange", function () { crumb("nav", location.hash); });
  window.addEventListener("popstate", function () { crumb("nav", location.pathname); });
  window.addEventListener("online", flush);
  setInterval(flush, 30000); flush();
  crumb("page", location.pathname);

  window.NDILog = {
    error: function (m, x) { report("ERROR", m, { extra: x }); }, warn: function (m, x) { report("WARNING", m, { extra: x }); },
    info: function (m, x) { report("INFO", m, { extra: x }); }, critical: function (m, x) { report("CRITICAL", m, { extra: x }); },
    setComponent: function (c) { cfg.component = c; }, setUser: function (u) { user = u; }, flush: flush
  };
})();
