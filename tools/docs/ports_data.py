"""Flux réseau de kyslog (source unique de la page Ports : doc, schémas, interface) — format Ports v2 commun
(projets/docs/ports-uniformes, en-tête de ports_schema.py).

Relevé dans le code (2026-12-26, 1.5.1) : site/app/main.py (KYSLOG_PORT_UDP/TCP = 5514, KYSLOG_PORT_PUBLIE = 514),
Dockerfile (uvicorn 8080, EXPOSE 8080 5514/udp 5514/tcp), site/app/reception.py (écoute UDP + TCP, pas de syslog
TLS), site/app/socle/acces.py (OIDC par httpx, AD par ldap3 ldap:// ou ldaps://, StartTLS en option),
site/app/socle/maj.py (api.github.com, ou GitLab / serveur HTTP choisis dans Mises à jour), site/app/socle/alertes.py
(SMTP 25/465/587, OAuth 2.0 Microsoft par login.microsoftonline.com), deploiement/docker-compose.yml (514 → 5514,
8080 → 8080). Adresses : exemples RFC 5737 uniquement.
"""

# Icône de l'appli (favicon.svg, trois lignes de journal + point) en tracé 24×24.
ICONE_KYSLOG = 'M5 7h9 M5 11h14 M5 15h7 M5 19h11 M18 4.5a2.5 2.5 0 100 5 2.5 2.5 0 000-5z'

DONNEES = {
    'id': 'kyslog',
    'name': 'kyslog',
    'icon_app': ICONE_KYSLOG,
    'intro': {
        'fr': "kyslog reçoit le syslog en UDP et en TCP sur 514 et sert son interface en HTTP sur 8080 (mettez un "
              "reverse proxy TLS devant). Toutes ses connexions sortantes sont optionnelles. Pas de syslog sur TLS (6514).",
        'en': 'kyslog receives syslog over UDP and TCP on 514 and serves its UI over HTTP on 8080 (put a TLS reverse '
              'proxy in front). All its outbound connections are optional. No syslog over TLS (6514).',
    },
    'flows': [
        {'id': 'syslog-udp', 'src': {'fr': 'Équipements', 'en': 'Devices'}, 'dst': {'fr': 'Hôte kyslog', 'en': 'kyslog host'},
         'port': '514', 'proto': 'UDP', 'required': True,
         'note': {'fr': '514 sur l\'hôte → 5514 dans le conteneur', 'en': '514 on the host → 5514 in the container'}},
        {'id': 'syslog-tcp', 'src': {'fr': 'Équipements', 'en': 'Devices'}, 'dst': {'fr': 'Hôte kyslog', 'en': 'kyslog host'},
         'port': '514', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'à la place ou en plus d\'UDP (RFC 6587)', 'en': 'instead of or along with UDP (RFC 6587)'}},
        {'id': 'ui-https', 'src': {'fr': 'Navigateur', 'en': 'Browser'}, 'dst': 'Reverse proxy',
         'port': '443', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'recommandé (TLS du proxy)', 'en': 'recommended (proxy TLS)'}},
        {'id': 'ui-http', 'src': {'fr': 'Reverse proxy (ou navigateur du LAN)', 'en': 'Reverse proxy (or LAN browser)'},
         'dst': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'}, 'port': '8080', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'HTTP clair : limiter à l\'adresse du proxy', 'en': 'plain HTTP: restrict to the proxy address'}},
        {'id': 'oidc-nav', 'src': {'fr': 'Navigateur', 'en': 'Browser'}, 'dst': {'fr': 'Fournisseur OIDC', 'en': 'OIDC provider'},
         'port': '443', 'proto': 'TCP', 'required': False},
        {'id': 'oidc-srv', 'src': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'},
         'dst': {'fr': 'Fournisseur OIDC', 'en': 'OIDC provider'}, 'port': '443', 'proto': 'TCP', 'required': False},
        {'id': 'ldaps', 'src': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'},
         'dst': {'fr': 'Contrôleurs AD', 'en': 'AD domain controllers'}, 'port': '636', 'proto': 'TCP', 'required': False},
        {'id': 'ldap', 'src': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'},
         'dst': {'fr': 'Contrôleurs AD', 'en': 'AD domain controllers'}, 'port': '389', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'StartTLS en option', 'en': 'optional StartTLS'}},
        {'id': 'github', 'src': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'}, 'dst': 'api.github.com',
         'port': '443', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'vérification des mises à jour (6 h)', 'en': 'update check (every 6 h)'}},
        {'id': 'smtp', 'src': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'},
         'dst': {'fr': 'Serveur SMTP', 'en': 'SMTP server'}, 'port': '587 / 465 / 25', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'e-mails d\'alerte', 'en': 'alert e-mails'}},
        {'id': 'oauth-ms', 'src': {'fr': 'Conteneur kyslog', 'en': 'kyslog container'}, 'dst': 'login.microsoftonline.com',
         'port': '443', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'OAuth 2.0 SMTP, Microsoft 365 / Outlook.com seulement',
                  'en': 'SMTP OAuth 2.0, Microsoft 365 / Outlook.com only'}},
        {'id': 'image', 'src': {'fr': 'Hôte Docker', 'en': 'Docker host'}, 'dst': 'ghcr.io', 'port': '443', 'proto': 'TCP',
         'required': False, 'note': {'fr': 'à l\'installation et aux mises à jour', 'en': 'at install and update time'}},
    ],
    'notes': [
        {'fr': "Derrière un reverse proxy avec SSO, sans l'en-tête secret KYSLOG_CLE_PASSERELLE, kyslog demande sa propre "
               "connexion.",
         'en': 'Behind an SSO reverse proxy, without the KYSLOG_CLE_PASSERELLE secret header, kyslog asks for its own '
               'sign-in.'},
        {'fr': 'Les comptes locaux (TOTP facultatif) ne font aucune connexion réseau.',
         'en': 'Local accounts (optional TOTP) make no network connection.'},
    ],
    'deployments': [
        {'id': 'proxy-sso', 'title': {'fr': 'Derrière un reverse proxy TLS avec SSO', 'en': 'Behind a TLS reverse proxy with SSO'},
         'desc': {'fr': 'Recommandé : syslog direct sur l\'hôte, interface par le proxy.',
                  'en': 'Recommended: syslog straight to the host, UI through the proxy.'},
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 4, 'icon': 'navigateur', 'label': {'fr': 'Navigateur', 'en': 'Browser'},
              'sub': [{'fr': 'admin', 'en': 'admin'}]},
             {'id': 'equip', 'col': 0, 'row': 4, 'rows': 3, 'icon': 'reseau', 'label': {'fr': 'Équipements', 'en': 'Devices'},
              'sub': [{'fr': 'switchs, ESXi…', 'en': 'switches, ESXi…'}, '192.0.2.0/24']},
             {'id': 'proxy', 'col': 1, 'row': 0, 'rows': 2, 'icon': 'serveur', 'label': 'Reverse proxy',
              'sub': [{'fr': 'TLS, SSO', 'en': 'TLS, SSO'}]},
             {'id': 'idp', 'col': 1, 'row': 2, 'rows': 2, 'icon': 'keycloak', 'label': {'fr': 'Fournisseur OIDC', 'en': 'OIDC provider'},
              'sub': ['Keycloak…']},
             {'id': 'kyslog', 'col': 2, 'row': 0, 'rows': 15, 'icon': 'self', 'label': 'kyslog',
              'sub': [{'fr': 'conteneur non root', 'en': 'non-root container'}, '198.51.100.20']},
             {'id': 'ad', 'col': 1, 'row': 7, 'rows': 2, 'icon': 'annuaire', 'label': {'fr': 'Contrôleurs AD', 'en': 'AD domain controllers'},
              'sub': ['192.0.2.11, .12']},
             {'id': 'smtp', 'col': 1, 'row': 9, 'rows': 2, 'icon': 'mail', 'label': {'fr': 'Serveur SMTP', 'en': 'SMTP server'},
              'sub': ['smtp.example.com']},
             {'id': 'gh', 'col': 1, 'row': 11, 'rows': 2, 'icon': 'github', 'label': 'GitHub', 'sub': ['api.github.com']},
             {'id': 'ms', 'col': 1, 'row': 13, 'rows': 2, 'icon': 'internet', 'label': 'Microsoft 365',
              'sub': ['login.microsoftonline.com']},
         ],
         'zones': [{'label': {'fr': 'Hôte Docker', 'en': 'Docker host'}, 'nodes': ['kyslog']}],
         'links': [
             {'from': 'nav', 'to': 'proxy', 'port': '443', 'proto': 'tcp', 'flow': 'ui-https'},
             {'from': 'nav', 'to': 'idp', 'port': '443', 'proto': 'tcp', 'flow': 'oidc-nav'},
             {'from': 'proxy', 'to': 'kyslog', 'port': '8080', 'proto': 'tcp', 'flow': 'ui-http'},
             {'from': 'kyslog', 'to': 'idp', 'port': '443', 'proto': 'tcp', 'flow': 'oidc-srv'},
             {'from': 'equip', 'to': 'kyslog', 'port': '514', 'proto': 'udp', 'flow': 'syslog-udp'},
             {'from': 'equip', 'to': 'kyslog', 'port': '514', 'proto': 'tcp', 'flow': 'syslog-tcp'},
             {'from': 'kyslog', 'to': 'ad', 'port': '636', 'proto': 'tcp', 'flow': 'ldaps'},
             {'from': 'kyslog', 'to': 'ad', 'port': '389', 'proto': 'tcp', 'flow': 'ldap'},
             {'from': 'kyslog', 'to': 'smtp', 'port': '587', 'proto': 'tcp', 'flow': 'smtp'},
             {'from': 'kyslog', 'to': 'gh', 'port': '443', 'proto': 'tcp', 'flow': 'github'},
             {'from': 'kyslog', 'to': 'ms', 'port': '443', 'proto': 'tcp', 'flow': 'oauth-ms'},
         ]},
        {'id': 'lan', 'title': {'fr': 'Seul sur le réseau local', 'en': 'Standalone on the local network'},
         'desc': {'fr': 'Sans proxy : interface en HTTP sur 8080, comptes locaux (TOTP recommandé). À réserver au LAN.',
                  'en': 'No proxy: UI over HTTP on 8080, local accounts (TOTP recommended). LAN only.'},
         'nodes': [
             {'id': 'nav', 'col': 0, 'row': 0, 'rows': 2, 'icon': 'navigateur', 'label': {'fr': 'Navigateur du LAN', 'en': 'LAN browser'},
              'sub': ['192.0.2.50']},
             {'id': 'equip', 'col': 0, 'row': 2, 'rows': 2, 'icon': 'reseau', 'label': {'fr': 'Équipements', 'en': 'Devices'},
              'sub': ['192.0.2.0/24']},
             {'id': 'kyslog', 'col': 1, 'row': 0, 'rows': 4, 'icon': 'self', 'label': 'kyslog',
              'sub': [{'fr': 'hôte Docker', 'en': 'Docker host'}, '198.51.100.20']},
             {'id': 'gh', 'col': 2, 'row': 0, 'rows': 2, 'icon': 'github', 'label': 'GitHub', 'sub': ['api.github.com']},
             {'id': 'ghcr', 'col': 2, 'row': 2, 'rows': 2, 'icon': 'docker', 'label': 'ghcr.io',
              'sub': [{'fr': 'image du conteneur', 'en': 'container image'}]},
         ],
         'links': [
             {'from': 'nav', 'to': 'kyslog', 'port': '8080', 'proto': 'tcp', 'flow': 'ui-http'},
             {'from': 'equip', 'to': 'kyslog', 'port': '514', 'proto': 'udp', 'flow': 'syslog-udp'},
             {'from': 'equip', 'to': 'kyslog', 'port': '514', 'proto': 'tcp', 'flow': 'syslog-tcp'},
             {'from': 'kyslog', 'to': 'gh', 'port': '443', 'proto': 'tcp', 'flow': 'github'},
             {'from': 'kyslog', 'to': 'ghcr', 'port': '443', 'proto': 'tcp', 'flow': 'image'},
         ]},
    ],
}
