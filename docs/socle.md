# Socle d'administration commun — module réutilisable (kyslog 1.5.1)

Le socle implémente, une seule fois, la norme d'administration des applis locales : premier démarrage, accès
(comptes locaux à TOTP facultatif, Keycloak, Active Directory, passerelle SSO, jetons d'API), rôles
`reader ⊂ operator ⊂ admin`, journal d'audit chaîné, configuration exportable/importable avec révisions, alertes
e-mail, mises à jour, page Système, À propos, menu utilisateur (langue et thème choisis par le navigateur).
kyslog est la première appli qui l'utilise ; kisk et automation le reprennent tel quel.

## Contenu

| Fichier | Rôle |
|---|---|
| `site/app/socle/__init__.py` | `Appli` (identité et variables `<APPLI>_*`), `Socle` (assemble tout), règles de rôle `REGLES_SOCLE` |
| `site/app/socle/messages.py` | messages d'erreur FR/EN par clé stable (`{"detail", "key"}`), langue de la requête |
| `site/app/socle/stockage.py` | tables `socle_*` (réglages, comptes, jetons, audit, révisions, problèmes) dans la base SQLite de l'appli ; migration 1.x |
| `site/app/socle/acces.py` | enrôlement, assistant, connexion en deux temps, comptes locaux, TOTP, jetons, Keycloak (OIDC + PKCE), AD (ldap3), secours console |
| `site/app/socle/audit.py` | journal chaîné SHA-256, vérification de la chaîne |
| `site/app/socle/config.py` | sections exportables, YAML, secrets chiffrés (scrypt + AES-GCM), aperçu, application avec retour arrière, révisions |
| `site/app/socle/alertes.py` | problèmes, e-mails (relais SMTP, Gmail, Microsoft 365, Outlook.com, OAuth 2.0 XOAUTH2), rapport du jour |
| `site/app/socle/maj.py` | vérification des releases (GitHub, GitLab, serveur HTTP, aucune), À propos |
| `site/app/socle/systeme.py` | page Système (machine, heure, NTP, certificat) |
| `site/app/socle/routes.py` | routes `/api/v1/*` communes, alias 1.x, middleware (CSRF, identité, rôle, langue, en-têtes) |
| `site/app/socle/ctl.py` | console `<appli>-ctl enroll-code [--new] \| reset-admin \| version` |
| `site/app/static/socle/prefs.js` | langue et thème du navigateur (`localStorage` `<appli>.lang` / `<appli>.theme`), posés avant le rendu |
| `site/app/static/socle/i18n.js` | textes FR/EN du socle ; `{appli}` remplacé au chargement par le `data-appli` de `<html>` |
| `site/app/static/socle/socle.js` | écrans : connexion, assistant, Accès & sécurité, Système, Mises à jour, Configuration, Alertes, Journal d'audit, À propos, Mon compte, menu utilisateur |
| `site/app/static/socle/socle.css` | compléments de style à la charte |

Dépendances Python : `fastapi`, `httpx`, `PyJWT[crypto]` (fournit `cryptography`), `ldap3`, `qrcode`, `PyYAML` —
celles de `site/requirements.txt`.

## Reprendre le socle dans une appli (kisk, automation)

1. **Copier** `site/app/socle/` dans le package Python de l'appli et `site/app/static/socle/` dans ses fichiers
   statiques. Ne pas les modifier dans l'appli : une correction se fait dans kyslog puis se recopie.
2. **Assembler** dans le `main.py` de l'appli :
   ```python
   from .socle import Appli, Socle
   appli = Appli.depuis_env("kisk", VERSION, base=DONNEES / "kisk.sqlite")   # lit KISK_DONNEES, KISK_ADMIN_USER…
   socle = Socle(appli, TITRES_ALERTES)          # titres FR/EN des problèmes propres à l'appli (facultatif)
   socle.publiques |= {"/api/v1/health"}         # routes publiques de l'appli
   socle.alias_1x |= {"/api/sante"}              # anciens chemins servis une version (en-tête Deprecation)
   socle.regles.append((("GET",), "/api/v1/items", "reader"))   # rôles propres, avant les règles du socle
   socle.config.section("settings", lire, ecrire, schema)       # réglages de l'appli dans l'export
   socle.alertes.verifier = problemes_appli      # () -> [{"cle", "niveau", "code", "params"}]
   socle.alertes.rapport_texte = rapport_appli   # (langue) -> (titre, texte)
   socle.ports = lambda: {...}                   # données de la page Ports (facultatif)
   socle.installer(app)                          # routes + middleware, après la création de l'app FastAPI
   ```
   Dans le `lifespan` : `socle.demarre = time.time()`, puis lancer `socle.maj.boucle()` et `socle.alertes.boucle()`.
   Par défaut une route `/api/*` non listée demande `reader` en lecture et `admin` en écriture.
3. **Console** : un module `app/ctl.py` qui appelle `socle.ctl.main(_appli())`, installé dans l'image comme
   `/usr/local/bin/<appli>-ctl` (voir le `Dockerfile` de kyslog).
4. **Interface** : dans `index.html`, `<html data-appli="kisk">`, charger `socle/prefs.js` dans `<head>` (avant la
   feuille de style), puis `socle/i18n.js` après le dictionnaire de l'appli et `socle/socle.js` avant `app.js`.
   L'appli fournit les fonctions du noyau commun à la charte (`$`, `$$`, `esc`, `t`, `tn`, `nf`, `api` avec
   `ErreurApi {status, cle}`, `toast`, `copier`, `champJetons`, `htmlChargement`, `htmlErreur`, `fmtDateHeure`,
   `relatif`, `estAnnulation`, `octets`, `MOI`, `aLeRole`, `LANGUE`) — voir `static/noyau.js` de kyslog — et pose :
   ```js
   window.SOCLE = { appli: 'kisk', accueil: '#/inventaire', marque: grand => '…html…', fonctions: ['…', '…'] };
   ```
   Le routeur de l'appli ajoute `SOCLE_ECRANS` à ses écrans, remplit le menu « Administration » avec
   `socleNavAdmin()` et le menu utilisateur avec `remplirMenuUtilisateur()` ; à l'ouverture il appelle
   `/api/v1/auth/methods`, puis `ecranAssistant` si `needs_enrollment`, sinon `ecranConnexion`.
5. **Déploiement** : variables `<APPLI>_ADMIN_USER` (défaut `<appli>-admin`), `<APPLI>_ADMIN_PASSWORD_FILE`
   (secret Docker, saute l'assistant), `<APPLI>_ADMIN_TOTP`, `<APPLI>_ADRESSE_ANNONCEE`, `<APPLI>_CLE_PASSERELLE`,
   `<APPLI>_DEPOT_MAJ`. Le code d'enrôlement est écrit dans `<données>/secrets/enroll-code` et dans les journaux
   (« Code d'enrôlement / Enrolment code »).
6. **Migration** : `Stockage.migrer_v1()` reprend le compte local, Keycloak et AD d'une appli 1.x de la charte
   (table `comptes_locaux` et réglages d'accès de kyslog 1.4) ; pour une autre structure, écrire l'équivalent dans l'appli avant `Socle(...)`.
7. **Tests** : reprendre `site/tests/test_socle.py` et `site/tests/test_acces.py` en remplaçant `kyslog` par le
   nom de l'appli, et `site/tests/test_socle_neutre.py` tel quel (il localise le socle par le package `app`).

## Nom de l'appli : toujours par configuration, jamais en dur

Le socle ne contient aucun nom d'appli (contrôlé par `site/tests/test_socle_neutre.py`, à reprendre tel quel) :

- **Serveur** : `Appli.nom` (premier argument de `Appli.depuis_env`) — préfixe des variables, cookies, jetons,
  en-tête CSRF `X-Requested-With`, User-Agent et image des mises à jour (`Maj(version, depot, nom)`, `nom`
  obligatoire).
- **Interface** : attribut `data-appli` de `<html>`, lu par `prefs.js` (clés `localStorage`) et par `i18n.js`, qui
  remplace chaque `{appli}` de ses textes au chargement. Les messages affichés par le noyau de l'appli avec `t()`
  sans paramètre (`api.injoignable`) portent donc le bon nom ; `ts()` reste valable. `window.SOCLE.appli` doit valoir
  la même chose que `data-appli`.
- Ne jamais surcharger un texte du socle dans l'appli pour corriger un nom : corriger le socle dans kyslog, puis le
  recopier octet pour octet (1.5.1 : `api.injoignable` disait « kyslog » partout ; kisk 1.5.0 le masquait par une
  surcharge dans `noyau.js`, retirée en 1.5.1).

## Ce que l'appli garde

Son métier, ses réglages propres (page *Réglages*), ses problèmes d'alerte et le texte de son rapport, sa page Ports
(données `tools/docs/ports_data.py`). Tout le reste de l'administration vient du socle, à l'identique dans chaque
appli.
