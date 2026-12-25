# kyslog — contrat d'API (2026-12-20)

Backend FastAPI (`site/app/`), SPA statique servie par le même processus depuis `site/app/static/`
(`/` -> `index.html`, `/static/...` -> fichiers). Tout est JSON UTF-8, heures en ISO 8601 avec fuseau (Europe/Paris).
Accès (v1.1, module `site/app/acces.py`) — sans identité : 401 sur `/api/*` sauf les routes publiques ci-dessous ;
l'interface (`/`, `/static/*`) est publique. Identités :
- **passerelle** : en-tête secret `X-Kyslog-Cle` posé par un reverse-proxy SSO (Authelia, Authentik…) -> `admin`, nom = `Remote-User` ;
- **local** (compte de secours) : créé par l'assistant de premier démarrage, mot de passe + TOTP -> `admin` ;
- **oidc** (Keycloak) et **ad** (Active Directory, LDAPS) : rôle déduit des groupes (`admin` ou `lecture`).
Session = cookie `kyslog_session` (HttpOnly, SameSite=Strict, Secure en https), 8 h d'inactivité, 24 h max.
Rôle `lecture` : GET seulement, et rien sous `/api/acces/*` (403).
Toute requête qui modifie (PUT/POST/DELETE) exige `X-Requested-With: kyslog` (anti-CSRF), routes publiques comprises.

## Gravités (RFC 5424) et facilités
gravite 0..7 = emerg, alert, crit, err, warning, notice, info, debug.
facilite 0..23 = kern, user, mail, daemon, auth, syslog, lpr, news, uucp, cron, authpriv, ftp, ntp, audit, alert,
clock, local0..local7.

## Objet message
```json
{"id": 123, "recu": "2026-12-20T14:03:12.345+01:00", "horodatage": "2026-12-20T14:03:12+01:00",
 "hote": "esxi01", "ip_source": "192.0.2.11", "facilite": 3, "facilite_nom": "daemon",
 "gravite": 6, "gravite_nom": "info", "appli": "sshd", "pid": "1234", "msgid": null,
 "message": "Accepted password for root", "protocole": "udp", "format": "rfc3164"}
```
`format` = rfc3164 | rfc5424 | brut. `horodatage` = heure annoncée par l'équipement (peut être null).

## Routes
| Méthode | Route | Rôle |
|---|---|---|
| GET | `/api/sante` | `{ok, version, demarre, recus, rejetes, ecoute:{udp,tcp}}` (sans en-tête secret : healthcheck) |
| GET | `/api/moi` | `{utilisateur, role: admin\|lecture, role_libelle, source: passerelle\|local\|oidc\|ad\|dev}` |
| GET | `/api/messages` | recherche. Filtres : `q` (plein texte FTS5 : mots, "phrase", préfixe*, OR, NOT), `hote` (répétable), `appli` (répétable), `ip` , `gravite_max` (0..7, garde gravite <= n), `facilite` (répétable, nom ou numéro), `depuis`, `jusqua` (ISO), `avant_id` (pagination vers le passé), `limite` (1..1000, défaut 200). Réponse `{messages:[...], suivant_avant_id:int|null}` triés du plus récent au plus ancien |
| GET | `/api/messages/{id}` | un message + `brut` (trame reçue) |
| GET | `/api/direct` | flux SSE temps réel, mêmes filtres que `/api/messages` (sauf pagination). Événement `message` = objet message JSON ; commentaire `: ping` toutes les 15 s |
| GET | `/api/stats` | `depuis`, `jusqua` (défaut : dernières 24 h), mêmes filtres. Réponse `{depuis, jusqua, pas_secondes, histogramme:[{t, total, g:[n0..n7]}], par_gravite:[n0..n7], top_hotes:[{hote,n}], top_applis:[{appli,n}], total, debit_minute}` |
| GET | `/api/sources` | `[{hote, ip_source, premier, dernier, total, erreurs_24h, total_24h}]` (erreurs = gravite <= 3) |
| GET | `/api/reglages` | `{retention_jours, nb_messages, taille_base_octets, plus_ancien, ecoute:{udp,tcp}, version, adresse_annoncee, langue}` (`langue` = fr\|en, langue de l'interface et des messages d'erreur, défaut `KYSLOG_LANGUE` puis en ; `adresse_annoncee` = IP/nom à donner aux équipements, `KYSLOG_ADRESSE_ANNONCEE`, null si non défini) |
| PUT | `/api/reglages` | corps partiel `{retention_jours: 1..3650, langue: fr\|en}` -> objet réglages (admin) |
| GET | `/api/export.csv` | mêmes filtres que `/api/messages`, `limite` jusqu'à 100000, CSV `;` UTF-8 BOM |

## À propos et mises à jour (v1.3)
| Méthode | Route | Rôle |
|---|---|---|
| GET | `/api/a-propos` | `{nom, version, auteurs[], licence ("AGPL-3.0-or-later"), depot, url_depot, url_releases, commande_maj, image, maj: objet maj}` (`commande_maj` = `docker compose pull && docker compose up -d`, `image` = `ghcr.io/<propriétaire>/kyslog`` (tout rôle) |
| GET | `/api/maj` | `{actuelle, active, derniere, maj_disponible, url, notes, publiee, verifie, erreur}` : dernière release GitHub de `KYSLOG_DEPOT_MAJ` (défaut `gregoryrochevirt/kyslog`, vide = `active:false`), contrôlée au démarrage puis toutes les 6 h ; `erreur` = motif si GitHub injoignable |
| POST | `/api/maj/verifier` | (admin) contrôle immédiat -> objet maj |
kyslog ne se met pas à jour seul : l'interface affiche `commande_maj` (à lancer sur l'hôte Docker, dans `deploiement/`).

## Accès (connexion, premier démarrage, Keycloak, Active Directory)
| Méthode | Route | Public | Rôle |
|---|---|---|---|
| GET | `/api/acces/etat` | oui | `{installe, local, oidc, ad, passerelle, connecte: objet moi\|null, langue}` : `installe=false` = afficher l'assistant ; `oidc` = bouton « Se connecter avec Keycloak » ; `local\|\|ad` = formulaire identifiant/mot de passe |
| POST | `/api/acces/connexion` | oui | `{utilisateur, mot_de_passe, totp}` : compte local (TOTP obligatoire) sinon AD (`DOMAINE\\nom`, `nom` ou UPN ; `totp` ignoré). Pose le cookie, renvoie l'objet moi + `ok`. 401 identifiants, 403 aucun groupe autorisé, 429 après 5 échecs en 5 min, 503 annuaire injoignable |
| POST | `/api/acces/deconnexion` | oui | efface le cookie, `{ok, redirection}` (fin de session Keycloak si connecté par Keycloak) : naviguer vers `redirection` |
| GET | `/auth/oidc?suivant=/#/…` | oui | redirection 302 vers Keycloak (PKCE) ; retour `/auth/callback` -> 302 vers `suivant`, ou vers `/?erreur=<motif>` en cas de refus (afficher le motif sur la page de connexion) |
| POST | `/api/acces/installation/debut` | oui | `{code}` (code d'installation des journaux du conteneur ; pas exigé pour un admin déjà connecté qui ajoute un compte local) -> `{jeton, totp_secret, otpauth_uri, qr_svg}` (`qr_svg` = SVG à insérer tel quel, ou null) |
| POST | `/api/acces/installation/fin` | oui | `{jeton, utilisateur, mot_de_passe (12+), totp}` -> crée le compte local admin, ouvre la session (si personne n'était connecté), renvoie l'objet moi. 422 règles, 400 TOTP faux/expiré (15 min) |
| GET | `/api/acces/config` | admin | `{oidc:{actif, emetteur, client_id, portees, claim_groupes, claim_utilisateur, groupes_admin[], groupes_lecture[], url_publique, secret_defini}, ad:{actif, serveurs[], starttls, verifier_tls, ca_pem, base_dn, compte_liaison, attribut_utilisateur, groupes_admin[], groupes_lecture[], mot_de_passe_defini}, locaux:[{utilisateur, cree, derniere_connexion}] (epoch s), passerelle}` |
| PUT | `/api/acces/oidc` | admin | champs partiels de `oidc` + `secret` (absent = inchangé, "" = effacé) -> config. Activer exige émetteur, client_id, secret, ≥ 1 groupe |
| PUT | `/api/acces/ad` | admin | champs partiels de `ad` + `mot_de_passe` (du compte de liaison, même règle) -> config. `serveurs` = `ldaps://hote:636` (ou `ldap://` + `starttls`). `attribut_utilisateur` ∈ sAMAccountName, userPrincipalName, uid, mail. `ca_pem` = CA de l'annuaire (PEM), vide = magasin système |
| POST | `/api/acces/oidc/tester` | admin | découverte de l'émetteur enregistré -> `{ok, emetteur, autorisation, secret_defini}` |
| POST | `/api/acces/ad/tester` | admin | `{utilisateur?, mot_de_passe?}` : liaison du compte de service, puis (si fourni) authentification d'un utilisateur -> `{ok, serveur, liaison, ms, utilisateur?, groupes?[], role?}` |
| DELETE | `/api/acces/locaux/{utilisateur}` | admin | supprime un compte local (409 si c'est le dernier moyen d'accès) -> config |

Redirect URI à déclarer dans le client Keycloak : `<url publique>/auth/callback` ; post-logout : `<url publique>/`.

Erreurs : `{detail: "texte"}` dans la langue réglée (messages écrits en français, traduits en anglais par `site/app/langue.py`) avec 400/401/403/404/422.
