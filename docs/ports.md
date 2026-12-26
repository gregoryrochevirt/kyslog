# kyslog — Ports et flux réseau

kyslog reçoit le syslog en UDP et en TCP sur 514 et sert son interface en HTTP sur 8080 (mettez un reverse proxy TLS devant). Toutes ses connexions sortantes sont optionnelles. Pas de syslog sur TLS (6514).

### Derrière un reverse proxy TLS avec SSO

Recommandé : syslog direct sur l'hôte, interface par le proxy.

![Derrière un reverse proxy TLS avec SSO](images/ports-proxy-sso-fr.svg)

### Seul sur le réseau local

Sans proxy : interface en HTTP sur 8080, comptes locaux (TOTP recommandé). À réserver au LAN.

![Seul sur le réseau local](images/ports-lan-fr.svg)

_TCP ━━ · UDP ╍╍ · Autre (série, Bluetooth, local…) ┈┈ — la flèche part de qui ouvre la connexion ; pastille en tirets : optionnel._

## Flux

| Source → Destination | Port | Protocole |
|---|---|---|
| Équipements → Hôte kyslog — 514 sur l'hôte → 5514 dans le conteneur | 514 | UDP |
| Équipements → Hôte kyslog _(optionnel)_ — à la place ou en plus d'UDP (RFC 6587) | 514 | TCP |
| Navigateur → Reverse proxy _(optionnel)_ — recommandé (TLS du proxy) | 443 | TCP |
| Reverse proxy (ou navigateur du LAN) → Conteneur kyslog — HTTP clair : limiter à l'adresse du proxy | 8080 | TCP |
| Navigateur → Fournisseur OIDC _(optionnel)_ | 443 | TCP |
| Conteneur kyslog → Fournisseur OIDC _(optionnel)_ | 443 | TCP |
| Conteneur kyslog → Contrôleurs AD _(optionnel)_ | 636 | TCP |
| Conteneur kyslog → Contrôleurs AD _(optionnel)_ — StartTLS en option | 389 | TCP |
| Conteneur kyslog → api.github.com _(optionnel)_ — vérification des mises à jour (6 h) | 443 | TCP |
| Conteneur kyslog → Serveur SMTP _(optionnel)_ — e-mails d'alerte | 587 / 465 / 25 | TCP |
| Conteneur kyslog → login.microsoftonline.com _(optionnel)_ — OAuth 2.0 SMTP, Microsoft 365 / Outlook.com seulement | 443 | TCP |
| Hôte Docker → ghcr.io _(optionnel)_ — à l'installation et aux mises à jour | 443 | TCP |

**À savoir**

- Derrière un reverse proxy avec SSO, sans l'en-tête secret KYSLOG_CLE_PASSERELLE, kyslog demande sa propre connexion.
- Les comptes locaux (TOTP facultatif) ne font aucune connexion réseau.

_Logos : Simple Icons (CC0). Les noms et logos cités sont des marques de leurs propriétaires respectifs, utilisés pour désigner les produits._

_Généré par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py._
