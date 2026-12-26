# kyslog — Ports et flux réseau

kyslog reçoit le syslog en UDP et en TCP (port 514 publié sur l'hôte, 5514 dans le conteneur non root) et sert son interface en HTTP sur 8080 : mettez un reverse proxy TLS devant. Ses connexions sortantes sont, toutes optionnelles : fournisseur OIDC, contrôleurs AD, serveur SMTP des alertes (et Microsoft pour OAuth 2.0) et source des mises à jour (GitHub par défaut). kyslog ne propose pas de syslog sur TLS (6514).

## Tableau des flux

| Source | Destination | Port | Protocole | Sens | Service | Obligatoire | Chiffré | Défaut | Où le changer |
|---|---|---|---|---|---|---|---|---|---|
| Équipements (switchs, ESXi, pare-feu…) | Hôte kyslog | 514 | UDP | entrant | syslog RFC 3164 / 5424 | oui | non | 514 hôte → 5514 conteneur | .env : KYSLOG_PORT_SYSLOG (hôte) ; KYSLOG_PORT_UDP (conteneur, 0 = coupé) |
| Équipements | Hôte kyslog | 514 | TCP | entrant | syslog TCP (RFC 6587, LF ou longueur en tête) | optionnel (ou UDP) | non | 514 hôte → 5514 conteneur | .env : KYSLOG_PORT_SYSLOG ; KYSLOG_PORT_TCP (0 = coupé) |
| Navigateur | Reverse proxy | 443 | TCP | entrant | interface web HTTPS | recommandé | oui (TLS du proxy) | 443 | configuration du reverse proxy |
| Reverse proxy (ou navigateur du LAN) | Conteneur kyslog | 8080 | TCP | entrant | interface + API (HTTP, flux SSE du direct) | oui | non (HTTP clair) | 8080 | .env : KYSLOG_PORT_HTTP et KYSLOG_ECOUTE_HTTP (adresse) |
| Navigateur | Fournisseur OIDC (Keycloak…) | 443 | TCP | sortant | connexion OIDC (redirection) | optionnel | oui | URL de l'émetteur | Administration › Accès & sécurité › Keycloak |
| Conteneur kyslog | Fournisseur OIDC | 443 | TCP | sortant | découverte, jeton, clés JWKS | optionnel | oui | URL de l'émetteur | Administration › Accès & sécurité › Keycloak |
| Conteneur kyslog | Contrôleurs AD | 636 | TCP | sortant | LDAPS | optionnel | oui | ldaps://…:636 | Administration › Accès & sécurité › Active Directory (serveurs) |
| Conteneur kyslog | Contrôleurs AD | 389 | TCP | sortant | LDAP (StartTLS en option) | optionnel | avec StartTLS seulement | ldap://…:389 | Administration › Accès & sécurité › Active Directory |
| Conteneur kyslog | api.github.com | 443 | TCP | sortant | vérification des mises à jour (6 h) | optionnel | oui | actif | Administration › Mises à jour › Source (GitHub, GitLab, serveur HTTP, aucune) |
| Conteneur kyslog | Serveur SMTP (relais, Gmail, Microsoft 365) | 587 / 465 / 25 | TCP | sortant | e-mails d'alerte et rapport du jour | optionnel | STARTTLS (587), TLS (465), selon le réglage (25) | désactivé | Administration › Alertes › Serveur d'envoi |
| Conteneur kyslog | login.microsoftonline.com | 443 | TCP | sortant | OAuth 2.0 (code d'appareil, jeton SMTP.Send) | Microsoft 365 / Outlook.com seulement | oui | désactivé | Administration › Alertes › OAuth 2.0 |
| Hôte Docker | ghcr.io | 443 | TCP | sortant | téléchargement de l'image (docker compose pull) | à l'installation / mise à jour | oui | ghcr.io | KYSLOG_VERSION, ou construire depuis les sources |

### Remarques

- Le conteneur écoute 5514 (non root, aucune capacité) ; la publication 514 → 5514 est faite par Docker.
- Derrière un reverse proxy avec SSO, limitez 8080 à l'adresse du proxy (KYSLOG_ECOUTE_HTTP) : sans l'en-tête secret KYSLOG_CLE_PASSERELLE, kyslog demande sa propre connexion.
- Les comptes locaux (TOTP facultatif) ne font aucune connexion réseau.

## Schémas de déploiement

### Conteneur derrière un reverse proxy TLS avec SSO

Déploiement recommandé : syslog direct sur l'hôte, interface par le proxy.

![Conteneur derrière un reverse proxy TLS avec SSO](images/ports-proxy-sso-fr.svg)

### Conteneur seul sur le réseau local

Sans proxy : interface en HTTP sur 8080, comptes locaux (TOTP recommandé). À réserver au LAN.

![Conteneur seul sur le réseau local](images/ports-lan-fr.svg)

## Règles de pare-feu (annexe)

### Hôte Linux, nftables (entrant)

```sh
# syslog depuis le réseau des équipements, interface depuis le proxy seulement
nft add rule inet filter input ip saddr 192.0.2.0/24 udp dport 514 accept
nft add rule inet filter input ip saddr 192.0.2.0/24 tcp dport 514 accept
nft add rule inet filter input ip saddr 198.51.100.10 tcp dport 8080 accept
# Docker publie ses ports avant la chaîne input : filtrer aussi dans DOCKER-USER
iptables -I DOCKER-USER -p tcp --dport 8080 ! -s 198.51.100.10 -j DROP
```

### Sortant (optionnel)

```sh
# OIDC + GitHub + OAuth Microsoft (443/TCP), AD (636/TCP, ou 389/TCP avec StartTLS), SMTP (587/465/25)
nft add rule inet filter output tcp dport { 443, 636, 389, 587, 465, 25 } accept
```

_Page générée par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py._
