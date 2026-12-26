# kyslog — contrat d'API (1.5.0, 2026-12-26)

Backend FastAPI (`site/app/`), SPA statique servie par le même processus depuis `site/app/static/`
(`/` -> `index.html`, `/static/...` -> fichiers). Tout est JSON UTF-8, heures en ISO 8601 avec fuseau.
Depuis 1.5.0 l'API est versionnée sous **`/api/v1/`** ; les chemins 1.x (`/api/sante`, `/api/reglages`,
`/api/acces/*`…) restent servis **pendant la version 1.5** avec l'en-tête `Deprecation: true`, puis disparaîtront.
Le socle commun (accès, audit, configuration, alertes, mises à jour, système) vit dans `site/app/socle/` :
voir [`socle.md`](socle.md).

## Identités et rôles
Sans identité : 401 sur `/api/*` sauf les routes publiques (`/api/v1/health`, `/api/v1/auth/*`, `/api/v1/setup/*`,
`/api/v1/about`) ; l'interface (`/`, `/static/*`) est publique. Rôles emboîtés **reader ⊂ operator ⊂ admin** :
- `reader` : toute lecture (GET) hors `access`, `config` et `alerts` : messages, direct, stats, sources, réglages,
  système, mises à jour, audit, ports (règle de la norme, menu § 3.2) ;
- `operator` : en plus, lancer une vérification des mises à jour et acquitter un problème d'alerte ;
- `admin` : tout, dont `/api/v1/access/*`, `/api/v1/config/*`, `/api/v1/alerts`, les écritures de réglages.

Identités :
- **passerelle** : en-tête secret `X-Kyslog-Cle` posé par un reverse-proxy SSO -> `admin`, nom = `Remote-User` ;
- **local** : comptes locaux (toujours actifs, secours), rôle par compte, TOTP **facultatif** par compte ;
- **oidc** (Keycloak) et **ad** (Active Directory, LDAPS/StartTLS) : rôle déduit des groupes
  (`groupes_admin`, `groupes_operateur`, `groupes_lecture`) ;
- **jeton d'API** : `Authorization: Bearer kyslog_<…>` (rôle et expiration fixés à la création ; pas d'en-tête CSRF).

Session = cookie `kyslog_session` (HttpOnly, SameSite=Strict, Secure en https). Toute requête qui modifie
(PUT/POST/PATCH/DELETE) avec cookie exige `X-Requested-With: kyslog` (anti-CSRF).
Langue des réponses : en-tête `X-Langue` (fr|en) envoyé par l'interface (langue du navigateur), sinon
`Accept-Language`, sinon anglais. Erreurs : `{"detail": "texte traduit", "key": "clé.stable"}` ; une action
destructive sans réauthentification récente répond 401 `auth.reauth` (redemander le mot de passe ou le code TOTP).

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

## Exploitation (kyslog)
| Méthode | Route v1 | Alias 1.x | Rôle |
|---|---|---|---|
| GET | `/api/v1/health` | `/api/sante` | public : `{ok, version, demarre, recus, rejetes, ecoute:{udp,tcp}, tampon_udp}` (healthcheck) |
| GET | `/api/v1/messages` | `/api/messages` | reader. Filtres : `q` (FTS5 : mots, "phrase", préfixe*, OR, NOT), `hote` et `appli` (répétables), `ip`, `gravite_max` (0..7), `facilite` (répétable, nom ou numéro), `depuis`, `jusqua` (ISO), `avant_id` (pagination), `limite` (1..1000, défaut 200) -> `{messages:[...], suivant_avant_id}` |
| GET | `/api/v1/messages/{id}` | `/api/messages/{id}` | reader : un message + `brut` (trame reçue) |
| GET | `/api/v1/live` | `/api/direct` | reader : flux SSE, mêmes filtres ; événement `message`, commentaire `: ping` toutes les 15 s |
| GET | `/api/v1/stats` | `/api/stats` | reader : `{depuis, jusqua, pas_secondes, histogramme, par_gravite, top_hotes, top_applis, total, debit_minute}` |
| GET | `/api/v1/sources` | `/api/sources` | reader : `[{hote, ip_source, premier, dernier, total, erreurs_24h, total_24h}]` |
| GET | `/api/v1/settings` | `/api/reglages` | reader : `{retention_jours, alerte_gravite_max, alerte_muette_heures, nb_messages, taille_base_octets, plus_ancien, ecoute, version, adresse_annoncee}` |
| PUT | `/api/v1/settings` | `/api/reglages` | admin : corps partiel `{retention_jours: 1..3650, alerte_gravite_max: -1..7 (-1 = jamais), alerte_muette_heures: 0..8760 (0 = jamais)}` |
| GET | `/api/v1/export.csv` | `/api/export.csv` | reader : mêmes filtres que messages, `limite` jusqu'à 100000, CSV `;` UTF-8 BOM |

La langue n'est plus un réglage serveur (1.4 : `langue` dans `/api/reglages`) : elle est choisie par le navigateur.

## Connexion et compte
| Méthode | Route v1 | Alias 1.x | Rôle |
|---|---|---|---|
| GET | `/api/v1/auth/methods` | `/api/acces/etat` (forme 1.x) | public : `{local, oidc, ad, passerelle, needs_enrollment, nom, hote, version, connecte}` |
| POST | `/api/v1/auth/login` | `/api/acces/connexion` (TOTP dans le même appel) | public : `{username, password}` -> objet moi (session ouverte) ou `{etape: "totp"\|"totp_enrolement", ticket, qr_svg?, totp_secret?, otpauth?}` (deuxième écran). 401, 403 aucun groupe, 429 après 5 échecs en 5 min, 503 annuaire injoignable |
| POST | `/api/v1/auth/totp` | — | public : `{ticket, code}` -> objet moi |
| POST | `/api/v1/auth/logout` | `/api/acces/deconnexion` | `{ok, redirection}` (fin de session Keycloak si besoin) |
| GET | `/auth/oidc?suivant=/#/…`, `/auth/callback` | — | redirections Keycloak (PKCE) |
| GET | `/api/v1/me` | `/api/moi` | `{utilisateur, role, source, totp?, …}` |
| POST | `/api/v1/me/password` | — | compte local : `{current, password, confirmation}` |
| POST | `/api/v1/me/totp/start`, `/enable`, `/disable` | — | compte local : activer (QR code + clé, puis code) ou désactiver (code courant) la double authentification |

## Premier démarrage (assistant)
| Méthode | Route | Rôle |
|---|---|---|
| GET | `/api/v1/setup/status` | public : étape courante, compte par défaut (`KYSLOG_ADMIN_USER`, défaut `kyslog-admin`) |
| POST | `/api/v1/setup/start` | `{code}` : code d'enrôlement `XXXX-XXXX-XXXX-XXXX` (journaux du conteneur, fichier `secrets/enroll-code`) -> session d'assistant |
| POST | `/api/v1/setup/account` | `{session, username, password, confirmation, totp: bool}` (mot de passe ≥ 12) -> `{qr_svg, totp_secret, otpauth}` si TOTP coché |
| POST | `/api/v1/setup/totp` | `{session, code}` : active le TOTP |
| PUT | `/api/v1/setup/access`, POST `/api/v1/setup/access/test` | Keycloak / AD facultatifs (mêmes champs que `/api/v1/access/*`) |
| POST | `/api/v1/setup/finish` | ouvre la session administrateur, invalide le code |
Alias 1.x : `/api/acces/installation/debut` et `/fin` (création en un temps, TOTP obligatoire comme en 1.x).

## Accès & sécurité (admin)
| Méthode | Route v1 | Alias 1.x | Rôle |
|---|---|---|---|
| GET | `/api/v1/access` | `/api/acces/config` | `{oidc:{…, groupes_admin[], groupes_operateur[], groupes_lecture[], secret_defini}, ad:{…, mot_de_passe_defini}, locaux:[…], passerelle}` |
| PUT | `/api/v1/access/oidc` | `/api/acces/oidc` | champs partiels + `secret` (absent = inchangé, "" = effacé) |
| PUT | `/api/v1/access/ad` | `/api/acces/ad` | champs partiels + `mot_de_passe` du compte de liaison |
| POST | `/api/v1/access/oidc/test`, `/api/v1/access/ad/test` | `/api/acces/oidc/tester`, `/api/acces/ad/tester` | test de la configuration enregistrée |
| GET/POST | `/api/v1/access/local` | — | liste / création `{username, password, confirmation, role, totp: bool}` (TOTP coché = QR code à la première connexion) |
| PATCH | `/api/v1/access/local/{u}` | — | `{role}` |
| POST | `/api/v1/access/local/{u}/totp/reset` | — | QR code redemandé à la prochaine connexion (réauthentification) |
| DELETE | `/api/v1/access/local/{u}` | `/api/acces/locaux/{u}` | réauthentification ; 409 si c'est le dernier administrateur |
| GET/POST | `/api/v1/access/tokens` | — | jetons d'API `{name, role, days}` -> le jeton n'est montré qu'une fois |
| DELETE | `/api/v1/access/tokens/{id}` | — | révocation |

## Administration
| Méthode | Route v1 | Alias 1.x | Rôle |
|---|---|---|---|
| GET | `/api/v1/system` | — | reader : machine (nom, adresse annoncée, OS, noyau, charge, mémoire, heure, fuseau, NTP), certificat HTTPS (reverse-proxy) |
| GET | `/api/v1/updates` | `/api/maj` | reader : `{actuelle, active, source, derniere, maj_disponible, url, notes, publiee, verifie, erreur}` |
| POST | `/api/v1/updates/check` | `/api/maj/verifier` | operator : contrôle immédiat |
| PUT | `/api/v1/updates/source` | — | admin : `{type: github\|gitlab\|http\|aucune, depot, url, projet}` |
| GET | `/api/v1/about` | `/api/a-propos` | public : `{nom, version, auteurs, licence, depot, url_depot, url_releases, commande_maj, image, maj}` |
| GET | `/api/v1/ports` | — | reader : données de la page Ports |
| GET | `/api/v1/audit` | — | reader : journal d'audit chaîné (SHA-256) : `filtre`, `q`, `avant_id`, `limite` (1..1000) |
| GET | `/api/v1/audit/verify` | — | vérifie la chaîne  |
| GET | `/api/v1/config/schema` | — | admin (toute la configuration) : sections exportables (`access`, `alerts`, `updates`, `settings`) |
| GET/POST | `/api/v1/config/export` | — | YAML sans secrets (GET) ou avec secrets chiffrés par une phrase de passe ≥ 12 (POST, scrypt + AES-GCM, réauthentification) |
| POST | `/api/v1/config/preview` | — | différences champ par champ d'un fichier importé |
| POST | `/api/v1/config/apply` | — | applique (réauthentification), crée une révision ; retour arrière si une section échoue |
| GET | `/api/v1/config/revisions`, POST `/api/v1/config/revisions/{id}/revert` | — | historique et annulation |
| GET/PUT | `/api/v1/alerts` | — | admin (toutes les alertes) : problèmes en cours + serveur d'envoi (relais SMTP, Gmail, Microsoft 365, Outlook.com), destinataires, langue, rapport du jour |
| PUT | `/api/v1/alerts/secret` | — | mot de passe SMTP (jamais relu) |
| POST | `/api/v1/alerts/test` | — | e-mail de test |
| POST | `/api/v1/alerts/oauth/start`, `/finish`, DELETE `/api/v1/alerts/oauth` | — | OAuth 2.0 Microsoft (code d'appareil, XOAUTH2) |
| POST | `/api/v1/alerts/problems/{cle}/ack` | — | operator : acquitter un problème |

Problèmes détectés chaque minute par kyslog : messages de gravité ≤ `alerte_gravite_max` des 15 dernières minutes,
sources muettes depuis `alerte_muette_heures` (vues dans les 7 derniers jours), trames rejetées.

## Console du conteneur
`docker exec kyslog kyslog-ctl enroll-code [--new]` (affiche / régénère le code d'enrôlement),
`kyslog-ctl reset-admin` (secours : supprime les comptes locaux administrateurs, invalide les sessions et affiche un nouveau code d'enrôlement ; l'assistant revient),
`kyslog-ctl version`.
