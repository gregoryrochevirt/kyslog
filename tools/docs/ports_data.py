"""Flux réseau de kyslog (source unique de la page Ports : doc, schémas, interface).

Relevé dans le code (2026-12-26, 1.5.0) : site/app/main.py (KYSLOG_PORT_UDP/TCP, uvicorn 8080), site/app/reception.py
(écoute UDP + TCP, pas de TLS syslog), site/app/socle/acces.py (OIDC par httpx, AD par ldap3 ldap:// ou ldaps://,
StartTLS en option), site/app/socle/maj.py (api.github.com, ou GitLab / serveur HTTP choisis dans Mises à jour),
site/app/socle/alertes.py (SMTP 25/465/587, OAuth 2.0 Microsoft par login.microsoftonline.com), Dockerfile,
deploiement/docker-compose.yml.
Adresses : exemples RFC 5737 uniquement.
"""

ICI = 'kyslog'

DONNEES = {
    'id': 'kyslog',
    'name': 'kyslog',
    'intro': {
        'fr': "kyslog reçoit le syslog en UDP et en TCP (port 514 publié sur l'hôte, 5514 dans le conteneur non root) et "
              "sert son interface en HTTP sur 8080 : mettez un reverse proxy TLS devant. Ses "
              "connexions sortantes sont, toutes optionnelles : fournisseur OIDC, contrôleurs AD, serveur SMTP des alertes "
              "(et Microsoft pour OAuth 2.0) et source des mises à jour (GitHub par défaut). "
              "kyslog ne propose pas de syslog sur TLS (6514).",
        'en': "kyslog receives syslog over UDP and TCP (port 514 published on the host, 5514 inside the non-root "
              "container) and serves its UI over HTTP on 8080: put a TLS reverse proxy in front. Its outbound "
              "connections are all optional: OIDC provider, AD domain controllers, alert mail server (and Microsoft "
              "for OAuth 2.0) and the update source (GitHub by default). "
              "kyslog does not offer syslog over TLS (6514).",
    },
    'flows': [
        {'id': 'syslog-udp', 'src': {'fr': 'Équipements (switchs, ESXi, pare-feu…)', 'en': 'Devices (switches, ESXi, firewalls…)'},
         'dst': {'fr': 'Hôte kyslog', 'en': 'kyslog host'}, 'port': '514', 'proto': 'UDP', 'dir': 'in',
         'service': {'fr': 'syslog RFC 3164 / 5424', 'en': 'syslog RFC 3164 / 5424'}, 'required': True, 'enc': False,
         'default': {'fr': '514 hôte → 5514 conteneur', 'en': '514 host → 5514 container'},
         'change': {'fr': '.env : KYSLOG_PORT_SYSLOG (hôte) ; KYSLOG_PORT_UDP (conteneur, 0 = coupé)',
                    'en': '.env: KYSLOG_PORT_SYSLOG (host); KYSLOG_PORT_UDP (container, 0 = off)'}},
        {'id': 'syslog-tcp', 'src': {'fr': 'Équipements', 'en': 'Devices'},
         'dst': {'fr': 'Hôte kyslog', 'en': 'kyslog host'}, 'port': '514', 'proto': 'TCP', 'dir': 'in',
         'service': {'fr': 'syslog TCP (RFC 6587, LF ou longueur en tête)', 'en': 'syslog TCP (RFC 6587, LF or octet counting)'},
         'required': {'fr': 'optionnel (ou UDP)', 'en': 'optional (or UDP)'}, 'enc': False,
         'default': {'fr': '514 hôte → 5514 conteneur', 'en': '514 host → 5514 container'},
         'change': {'fr': '.env : KYSLOG_PORT_SYSLOG ; KYSLOG_PORT_TCP (0 = coupé)', 'en': '.env: KYSLOG_PORT_SYSLOG; KYSLOG_PORT_TCP (0 = off)'}},
        {'id': 'ui-https', 'src': {'fr': 'Navigateur', 'en': 'Browser'}, 'dst': {'fr': 'Reverse proxy', 'en': 'Reverse proxy'},
         'port': '443', 'proto': 'TCP', 'dir': 'in', 'service': {'fr': 'interface web HTTPS', 'en': 'web UI over HTTPS'},
         'required': {'fr': 'recommandé', 'en': 'recommended'}, 'enc': {'fr': 'oui (TLS du proxy)', 'en': 'yes (proxy TLS)'},
         'default': '443', 'change': {'fr': 'configuration du reverse proxy', 'en': 'reverse proxy configuration'}},
        {'id': 'ui-http', 'src': {'fr': 'Reverse proxy (ou navigateur du LAN)', 'en': 'Reverse proxy (or LAN browser)'},
         'dst': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'}, 'port': '8080', 'proto': 'TCP', 'dir': 'in',
         'service': {'fr': 'interface + API (HTTP, flux SSE du direct)', 'en': 'UI + API (HTTP, live SSE stream)'},
         'required': True, 'enc': {'fr': 'non (HTTP clair)', 'en': 'no (plain HTTP)'}, 'default': '8080',
         'change': {'fr': '.env : KYSLOG_PORT_HTTP et KYSLOG_ECOUTE_HTTP (adresse)', 'en': '.env: KYSLOG_PORT_HTTP and KYSLOG_ECOUTE_HTTP (address)'}},
        {'id': 'oidc-nav', 'src': {'fr': 'Navigateur', 'en': 'Browser'}, 'dst': {'fr': 'Fournisseur OIDC (Keycloak…)', 'en': 'OIDC provider (Keycloak…)'},
         'port': '443', 'proto': 'TCP', 'dir': 'out', 'service': {'fr': 'connexion OIDC (redirection)', 'en': 'OIDC sign-in (redirect)'},
         'required': False, 'enc': True, 'default': {'fr': 'URL de l\'émetteur', 'en': 'issuer URL'},
         'change': {'fr': 'Administration › Accès & sécurité › Keycloak', 'en': 'Administration › Access & security › Keycloak'}},
        {'id': 'oidc-srv', 'src': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'}, 'dst': {'fr': 'Fournisseur OIDC', 'en': 'OIDC provider'},
         'port': '443', 'proto': 'TCP', 'dir': 'out', 'service': {'fr': 'découverte, jeton, clés JWKS', 'en': 'discovery, token, JWKS keys'},
         'required': False, 'enc': True, 'default': {'fr': 'URL de l\'émetteur', 'en': 'issuer URL'},
         'change': {'fr': 'Administration › Accès & sécurité › Keycloak', 'en': 'Administration › Access & security › Keycloak'}},
        {'id': 'ldaps', 'src': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'}, 'dst': {'fr': 'Contrôleurs AD', 'en': 'AD domain controllers'},
         'port': '636', 'proto': 'TCP', 'dir': 'out', 'service': 'LDAPS', 'required': False, 'enc': True,
         'default': 'ldaps://…:636', 'change': {'fr': 'Administration › Accès & sécurité › Active Directory (serveurs)', 'en': 'Administration › Access & security › Active Directory (servers)'}},
        {'id': 'ldap', 'src': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'}, 'dst': {'fr': 'Contrôleurs AD', 'en': 'AD domain controllers'},
         'port': '389', 'proto': 'TCP', 'dir': 'out', 'service': {'fr': 'LDAP (StartTLS en option)', 'en': 'LDAP (optional StartTLS)'},
         'required': False, 'enc': {'fr': 'avec StartTLS seulement', 'en': 'only with StartTLS'},
         'default': 'ldap://…:389', 'change': {'fr': 'Administration › Accès & sécurité › Active Directory', 'en': 'Administration › Access & security › Active Directory'}},
        {'id': 'github', 'src': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'}, 'dst': 'api.github.com',
         'port': '443', 'proto': 'TCP', 'dir': 'out', 'service': {'fr': 'vérification des mises à jour (6 h)', 'en': 'update check (every 6 h)'},
         'required': False, 'enc': True, 'default': {'fr': 'actif', 'en': 'on'},
         'change': {'fr': 'Administration › Mises à jour › Source (GitHub, GitLab, serveur HTTP, aucune)',
                    'en': 'Administration › Updates › Source (GitHub, GitLab, HTTP server, none)'}},
        {'id': 'smtp', 'src': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'}, 'dst': {'fr': 'Serveur SMTP (relais, Gmail, Microsoft 365)', 'en': 'SMTP server (relay, Gmail, Microsoft 365)'},
         'port': '587 / 465 / 25', 'proto': 'TCP', 'dir': 'out', 'service': {'fr': 'e-mails d\'alerte et rapport du jour', 'en': 'alert e-mails and daily report'},
         'required': False, 'enc': {'fr': 'STARTTLS (587), TLS (465), selon le réglage (25)', 'en': 'STARTTLS (587), TLS (465), per setting (25)'},
         'default': {'fr': 'désactivé', 'en': 'off'},
         'change': {'fr': 'Administration › Alertes › Serveur d\'envoi', 'en': 'Administration › Alerts › Sending server'}},
        {'id': 'oauth-ms', 'src': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'}, 'dst': 'login.microsoftonline.com',
         'port': '443', 'proto': 'TCP', 'dir': 'out', 'service': {'fr': 'OAuth 2.0 (code d\'appareil, jeton SMTP.Send)', 'en': 'OAuth 2.0 (device code, SMTP.Send token)'},
         'required': {'fr': 'Microsoft 365 / Outlook.com seulement', 'en': 'Microsoft 365 / Outlook.com only'}, 'enc': True,
         'default': {'fr': 'désactivé', 'en': 'off'},
         'change': {'fr': 'Administration › Alertes › OAuth 2.0', 'en': 'Administration › Alerts › OAuth 2.0'}},
        {'id': 'image', 'src': {'fr': 'Hôte Docker', 'en': 'Docker host'}, 'dst': 'ghcr.io', 'port': '443', 'proto': 'TCP', 'dir': 'out',
         'service': {'fr': 'téléchargement de l\'image (docker compose pull)', 'en': 'image download (docker compose pull)'},
         'required': {'fr': 'à l\'installation / mise à jour', 'en': 'at install / update'}, 'enc': True, 'default': 'ghcr.io',
         'change': {'fr': 'KYSLOG_VERSION, ou construire depuis les sources', 'en': 'KYSLOG_VERSION, or build from source'}},
    ],
    'notes': [
        {'fr': "Le conteneur écoute 5514 (non root, aucune capacité) ; la publication 514 → 5514 est faite par Docker.",
         'en': 'The container listens on 5514 (non-root, no capabilities); Docker publishes 514 → 5514.'},
        {'fr': "Derrière un reverse proxy avec SSO, limitez 8080 à l'adresse du proxy (KYSLOG_ECOUTE_HTTP) : sans l'en-tête "
               "secret KYSLOG_CLE_PASSERELLE, kyslog demande sa propre connexion.",
         'en': 'Behind an SSO reverse proxy, bind 8080 to the proxy-facing address (KYSLOG_ECOUTE_HTTP): without the '
               'KYSLOG_CLE_PASSERELLE secret header, kyslog asks for its own sign-in.'},
        {'fr': "Les comptes locaux (TOTP facultatif) ne font aucune connexion réseau.", 'en': 'Local accounts (optional TOTP) make no network connection.'},
    ],
    'deployments': [
        {'id': 'proxy-sso', 'title': {'fr': 'Conteneur derrière un reverse proxy TLS avec SSO', 'en': 'Container behind a TLS reverse proxy with SSO'},
         'desc': {'fr': 'Déploiement recommandé : syslog direct sur l\'hôte, interface par le proxy.',
                  'en': 'Recommended deployment: syslog straight to the host, UI through the proxy.'},
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 4, 'label': {'fr': 'Navigateur', 'en': 'Browser'},
              'sub': [{'fr': 'administrateur', 'en': 'administrator'}]},
             {'id': 'equip', 'col': 0, 'row': 5, 'rows': 3, 'label': {'fr': 'Équipements', 'en': 'Devices'},
              'sub': [{'fr': 'switchs, ESXi, pare-feu', 'en': 'switches, ESXi, firewalls'}, '192.0.2.0/24']},
             {'id': 'proxy', 'col': 1, 'row': 0, 'rows': 2, 'label': {'fr': 'Reverse proxy TLS', 'en': 'TLS reverse proxy'},
              'sub': ['Traefik / Authelia / nginx', {'fr': 'SSO, en-tête secret', 'en': 'SSO, secret header'}]},
             {'id': 'idp', 'col': 1, 'row': 2, 'rows': 2, 'label': {'fr': 'Fournisseur OIDC', 'en': 'OIDC provider'},
              'sub': ['Keycloak…']},
             {'id': 'kyslog', 'col': 2, 'row': 0, 'rows': 8, 'label': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'},
              'sub': [{'fr': 'écoute 8080/TCP (HTTP)', 'en': 'listens 8080/TCP (HTTP)'},
                      {'fr': 'écoute 5514/UDP + 5514/TCP', 'en': 'listens 5514/UDP + 5514/TCP'},
                      {'fr': 'publié 514 sur l\'hôte', 'en': 'published as 514 on the host'}, 'SQLite FTS5']},
             {'id': 'ad', 'col': 3, 'row': 0, 'rows': 3, 'label': {'fr': 'Contrôleurs AD', 'en': 'AD domain controllers'},
              'sub': ['192.0.2.11, 192.0.2.12']},
             {'id': 'smtp', 'col': 3, 'row': 3, 'rows': 2, 'label': {'fr': 'Serveur SMTP', 'en': 'SMTP server'},
              'sub': ['smtp.example.com']},
             {'id': 'gh', 'col': 3, 'row': 5, 'rows': 3, 'label': {'fr': 'Internet', 'en': 'Internet'},
              'sub': ['api.github.com', 'ghcr.io', 'login.microsoftonline.com']},
         ],
         'zones': [{'label': {'fr': 'Hôte Docker (198.51.100.20)', 'en': 'Docker host (198.51.100.20)'}, 'nodes': ['kyslog']}],
         'links': [
             {'from': 'nav', 'to': 'proxy', 'port': '443', 'proto': 'tcp', 'label': 'HTTPS', 'flow': 'ui-https'},
             {'from': 'nav', 'to': 'idp', 'port': '443', 'proto': 'tcp', 'label': 'OIDC', 'flow': 'oidc-nav'},
             {'from': 'proxy', 'to': 'kyslog', 'port': '8080', 'proto': 'tcp', 'label': 'HTTP', 'flow': 'ui-http'},
             {'from': 'kyslog', 'to': 'idp', 'port': '443', 'proto': 'tcp', 'label': {'fr': 'jeton, JWKS', 'en': 'token, JWKS'}, 'flow': 'oidc-srv'},
             {'from': 'equip', 'to': 'kyslog', 'port': '514', 'proto': 'tcp+udp', 'label': 'syslog', 'flow': 'syslog-udp'},
             {'from': 'kyslog', 'to': 'ad', 'port': '636', 'proto': 'tcp', 'label': 'LDAPS', 'flow': 'ldaps'},
             {'from': 'kyslog', 'to': 'ad', 'port': '389', 'proto': 'tcp', 'label': 'LDAP', 'flow': 'ldap'},
             {'from': 'kyslog', 'to': 'smtp', 'port': '587', 'proto': 'tcp', 'label': {'fr': 'alertes', 'en': 'alerts'}, 'flow': 'smtp'},
             {'from': 'kyslog', 'to': 'gh', 'port': '443', 'proto': 'tcp', 'label': {'fr': 'mises à jour', 'en': 'updates'}, 'flow': 'github'},
             {'from': 'kyslog', 'to': 'gh', 'port': '443', 'proto': 'tcp', 'label': 'OAuth 2.0', 'flow': 'oauth-ms'},
         ]},
        {'id': 'lan', 'title': {'fr': 'Conteneur seul sur le réseau local', 'en': 'Standalone container on the local network'},
         'desc': {'fr': 'Sans proxy : interface en HTTP sur 8080, comptes locaux (TOTP recommandé). À réserver au LAN.',
                  'en': 'No proxy: UI over HTTP on 8080, local accounts (TOTP recommended). LAN only.'},
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 2, 'label': {'fr': 'Navigateur du LAN', 'en': 'LAN browser'},
              'sub': ['192.0.2.50']},
             {'id': 'equip', 'col': 0, 'row': 2, 'rows': 3, 'label': {'fr': 'Équipements', 'en': 'Devices'},
              'sub': ['192.0.2.0/24']},
             {'id': 'kyslog', 'col': 1, 'row': 0, 'rows': 5, 'label': {'fr': 'Hôte kyslog (Docker)', 'en': 'kyslog host (Docker)'},
              'sub': ['198.51.100.20', {'fr': '8080/TCP → 8080', 'en': '8080/TCP → 8080'},
                      {'fr': '514/UDP+TCP → 5514', 'en': '514/UDP+TCP → 5514'}]},
             {'id': 'gh', 'col': 2, 'row': 1, 'rows': 3, 'label': 'Internet', 'sub': ['api.github.com', 'ghcr.io']},
         ],
         'links': [
             {'from': 'nav', 'to': 'kyslog', 'port': '8080', 'proto': 'tcp', 'label': 'HTTP', 'flow': 'ui-http'},
             {'from': 'equip', 'to': 'kyslog', 'port': '514', 'proto': 'tcp+udp', 'label': 'syslog', 'flow': 'syslog-tcp'},
             {'from': 'kyslog', 'to': 'gh', 'port': '443', 'proto': 'tcp', 'label': {'fr': 'MAJ, image', 'en': 'updates, image'}, 'flow': 'image'},
         ]},
    ],
    'firewall': [
        {'title': {'fr': 'Hôte Linux, nftables (entrant)', 'en': 'Linux host, nftables (inbound)'}, 'lang': 'sh',
         'code': {'fr': "# syslog depuis le réseau des équipements, interface depuis le proxy seulement\n"
                        "nft add rule inet filter input ip saddr 192.0.2.0/24 udp dport 514 accept\n"
                        "nft add rule inet filter input ip saddr 192.0.2.0/24 tcp dport 514 accept\n"
                        "nft add rule inet filter input ip saddr 198.51.100.10 tcp dport 8080 accept\n"
                        "# Docker publie ses ports avant la chaîne input : filtrer aussi dans DOCKER-USER\n"
                        "iptables -I DOCKER-USER -p tcp --dport 8080 ! -s 198.51.100.10 -j DROP\n",
                  'en': "# syslog from the device network, UI from the proxy only\n"
                        "nft add rule inet filter input ip saddr 192.0.2.0/24 udp dport 514 accept\n"
                        "nft add rule inet filter input ip saddr 192.0.2.0/24 tcp dport 514 accept\n"
                        "nft add rule inet filter input ip saddr 198.51.100.10 tcp dport 8080 accept\n"
                        "# Docker publishes ports before the input chain: also filter in DOCKER-USER\n"
                        "iptables -I DOCKER-USER -p tcp --dport 8080 ! -s 198.51.100.10 -j DROP\n"}},
        {'title': {'fr': 'Sortant (optionnel)', 'en': 'Outbound (optional)'}, 'lang': 'sh',
         'code': {'fr': "# OIDC + GitHub + OAuth Microsoft (443/TCP), AD (636/TCP, ou 389/TCP avec StartTLS), SMTP (587/465/25)\n"
                        "nft add rule inet filter output tcp dport { 443, 636, 389, 587, 465, 25 } accept\n",
                  'en': "# OIDC + GitHub + Microsoft OAuth (443/TCP), AD (636/TCP, or 389/TCP with StartTLS), SMTP (587/465/25)\n"
                        "nft add rule inet filter output tcp dport { 443, 636, 389, 587, 465, 25 } accept\n"}},
    ],
}
