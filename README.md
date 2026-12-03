# NDI Logs — module d'exploitation « prêt à injecter »

## Lancer la démo (2 min)
```
pip install -r requirements.txt
python app_demo.py            # http://localhost:5000  (admin : /admin, mot de passe ndi2026)
```
Cliquez sur les boutons de la démo → les erreurs apparaissent dans `/admin`.
Pour le scénario « panne d'hier » (1 cause racine → 4 erreurs en chaîne) :
```
curl -X POST -H "X-Admin-Token: ndi2026" http://localhost:5000/api/demo/seed
```
Puis `/admin` → période « Hier » → onglet « Incidents ».

## Injecter dans le site de la nuit (3 étapes)
1. Copier `ndi_logs.py` et le dossier `ndi_static/` dans le projet.
2. Serveur Flask : `import ndi_logs` puis `ndi_logs.install(app)`.
   Mot de passe : `set NDI_ADMIN_TOKEN=...` (Windows) / `export NDI_ADMIN_TOKEN=...`.
3. Dans le `<head>` de chaque page : `<script src="/ndi/logger.js" data-component="Frontend-UI"></script>`

Dans le code backend : `ndi_logs.log_event("ERROR", "Paiement", "message", extra={"commande": 12})`

## Si le sujet impose une autre stack (Node, PHP, FastAPI…)
Lancer `app_demo.py` tel quel sur le port 5001 et mettre `data-endpoint="http://localhost:5001/api/logs"`
dans le script (CORS déjà activé). Le contrat est juste `POST /api/logs` (JSON) : on peut aussi le réécrire.

## Ce que capture le front automatiquement
Erreurs JS, promesses rejetées, ressources non chargées, `fetch` en échec (4xx/5xx/réseau),
5 dernières actions (fil d'Ariane), session, version, navigateur, correlation ID (envoyé au serveur
dans `X-Correlation-ID` pour relier erreurs front et back). Les secrets (password, token, JWT…) sont masqués.

## À personnaliser la nuit même
- `RULES` dans `ndi_logs.py` : cause probable + action selon le message (diagnostic automatique).
- Noms de composants : `data-component` / `NDILog.setComponent("Panier")`.
- Changer `NDI_ADMIN_TOKEN` ; en production, servir en HTTPS.
