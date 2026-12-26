# SPDX-License-Identifier: AGPL-3.0-or-later
"""Socle commun d'administration des applis locales (docs/socle-administration-applis.md) : accès (comptes locaux
+ TOTP facultatif, Keycloak, Active Directory, jetons d'API, passerelle SSO), assistant de premier démarrage, journal
d'audit chaîné, configuration (export / import / révisions), alertes e-mail, système, mises à jour, À propos.

Écrit une fois dans kyslog, copié tel quel dans les autres applis (kisk, automation) : le dossier `socle/` (Python)
et `static/socle/` (interface) ne contiennent rien de propre à kyslog. Mode d'emploi : docs/socle.md.

    from .socle import Appli, Socle
    appli = Appli.depuis_env("kyslog", VERSION, base=DONNEES / "kyslog.sqlite")
    socle = Socle(appli)
    socle.installer(app)                 # middleware (CSRF, session, rôles, langue, en-têtes) + routes /api/v1/*
    socle.config.section("settings", lire, ecrire, schema)   # réglages propres à l'appli
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .acces import ROLES, Acces, Identite
from .alertes import Alertes
from .audit import Audit
from .config import Config
from .maj import Maj
from .messages import Refus
from .stockage import Stockage

__all__ = ["Appli", "Socle", "Refus", "Identite", "ROLES"]


@dataclass
class Appli:
    nom: str                       # nom court, minuscules (« kyslog ») : préfixe des cookies, en-têtes, jetons
    version: str
    donnees: Path                  # dossier des données (secrets/ y est créé, 0700)
    base: Path                     # base SQLite des tables du socle (celle de l'appli convient)
    hote: str = ""                 # <APPLI>_ADRESSE_ANNONCEE : nom affiché, libellé du QR code
    cle_passerelle: str = ""       # <APPLI>_CLE_PASSERELLE : en-tête secret X-<Appli>-Cle d'un reverse-proxy SSO
    sans_cle: bool = False         # <APPLI>_SANS_CLE=1 : développement local seulement (tout le monde admin)
    admin_user: str = ""           # <APPLI>_ADMIN_USER (défaut <appli>-admin)
    admin_password_file: str = ""  # <APPLI>_ADMIN_PASSWORD_FILE (secret Docker) ; vide = code d'enrôlement
    admin_totp: bool = False       # <APPLI>_ADMIN_TOTP : QR code à la première connexion du compte du fichier
    depot_maj: str = ""            # <APPLI>_DEPOT_MAJ : <propriétaire>/<dépôt> GitHub des releases
    langue_defaut: str = "en"      # langue des réponses quand le navigateur n'en donne aucune

    @property
    def cookie(self) -> str:
        return f"{self.nom}_session"

    @property
    def ou_code(self) -> str:
        return f"docker logs {self.nom}"

    @classmethod
    def depuis_env(cls, nom: str, version: str, base: Path | None = None) -> "Appli":
        e = lambda k, d="": os.environ.get(f"{nom.upper()}_{k}", d)  # noqa: E731
        donnees = Path(e("DONNEES", "/data"))
        hote = e("ADRESSE_ANNONCEE")
        return cls(nom=nom, version=version, donnees=donnees, base=base or donnees / f"{nom}.sqlite",
                   hote=hote.split("://", 1)[-1].split("/", 1)[0] if hote else "",
                   cle_passerelle=e("CLE_PASSERELLE").strip(), sans_cle=e("SANS_CLE") == "1",
                   admin_user=e("ADMIN_USER") or f"{nom}-admin", admin_password_file=e("ADMIN_PASSWORD_FILE"),
                   admin_totp=e("ADMIN_TOTP").lower() in ("1", "true", "yes", "oui"),
                   depot_maj=e("DEPOT_MAJ", ""), langue_defaut=e("LANGUE", "en") if e("LANGUE", "en") in ("fr", "en") else "en")


class Socle:
    def __init__(self, appli: Appli, titres_alertes: dict | None = None):
        self.appli = appli
        self.stock = Stockage(appli.base)
        self.migration = self.stock.migrer_v1()
        self.audit = Audit(self.stock)
        self.acces = Acces(appli, self.stock, self.audit)
        self.maj = Maj(appli.version, appli.depot_maj, appli.nom, self.stock)
        self.alertes = Alertes(appli.nom, self.stock, self.acces, self.audit, titres_alertes)
        self.config = Config(appli.nom, appli.version, self.stock, self.audit, self.acces)
        self.demarre = None
        self.regles: list[tuple[tuple[str, ...] | None, str, str]] = []
        self.publiques: set[str] = set()
        self.alias_1x: set[str] = set()     # chemins 1.x propres à l'appli (en-tête Deprecation)
        self.ports = None             # () -> dict : données de la page Ports (facultatif)
        self._sections_communes()

    def _sections_communes(self) -> None:
        a = self.acces
        cles_oidc = ("actif", "emetteur", "client_id", "portees", "claim_groupes", "claim_utilisateur",
                     "groupes_admin", "groupes_operateur", "groupes_lecture", "url_publique")
        cles_ad = ("actif", "serveurs", "starttls", "verifier_tls", "ca_pem", "base_dn", "compte_liaison",
                   "attribut_utilisateur", "groupes_admin", "groupes_operateur", "groupes_lecture")

        def lire_acces():
            o, d = a.oidc_cfg(), a.ad_cfg()
            return {"oidc": {k: o[k] for k in cles_oidc}, "ad": {k: d[k] for k in cles_ad}}

        def ecrire_acces(v):
            # secrets importés écrits avant (Config.appliquer) : l'activation trouve le secret du client / de liaison
            a.poser_oidc({k: x for k, x in (v.get("oidc") or {}).items() if k in cles_oidc})
            a.poser_ad({k: x for k, x in (v.get("ad") or {}).items() if k in cles_ad})

        groupes = {"type": "liste", "element": "texte"}
        self.config.section("access", lire_acces, ecrire_acces, {
            "oidc": {"actif": "booléen", "emetteur": "url", "client_id": "texte", "portees": "texte",
                     "claim_groupes": "texte", "claim_utilisateur": "texte", "groupes_admin": groupes,
                     "groupes_operateur": groupes, "groupes_lecture": groupes, "url_publique": "url"},
            "ad": {"actif": "booléen", "serveurs": {"type": "liste", "element": "ldaps://hôte:636"},
                   "starttls": "booléen", "verifier_tls": "booléen", "ca_pem": "PEM", "base_dn": "texte",
                   "compte_liaison": "texte", "attribut_utilisateur": "sAMAccountName|userPrincipalName|uid|mail",
                   "groupes_admin": groupes, "groupes_operateur": groupes, "groupes_lecture": groupes}},
            ("oidc-client-secret", "ad-liaison"))
        self.config.section("alerts", lambda: {k: v for k, v in self.alertes.cfg().items()},
                            lambda v: self.alertes.poser(v), {
                                "actif": "booléen", "fournisseur": "relais|gmail|microsoft365|outlook",
                                "serveur": "hôte", "port": "1-65535", "securite": "starttls|tls|aucune",
                                "auth": "aucune|login|xoauth2", "utilisateur": "texte", "expediteur": "e-mail",
                                "destinataires": {"type": "liste", "element": "e-mail"}, "langue": "fr|en",
                                "verifier_tls": "booléen", "oauth_tenant": "texte", "oauth_client_id": "texte",
                                "rapport": {"actif": "booléen", "heure": "HH:MM"}},
                            ("smtp-password", "oauth-refresh-token"))
        self.config.section("updates", self.maj.source, self.maj.poser_source,
                            {"type": "github|gitlab|http|aucune", "depot": "propriétaire/dépôt", "url": "url",
                             "projet": "groupe/projet"})

    def role_requis(self, methode: str, chemin: str) -> str:
        """Rôle minimum d'une route /api/ : règles de l'appli puis du socle, première qui correspond ; défaut :
        lecture pour GET/HEAD, administrateur pour une écriture."""
        for meths, prefixe, role in self.regles + REGLES_SOCLE:
            if (meths is None or methode in meths) and chemin.startswith(prefixe):
                return role
        return "reader" if methode in ("GET", "HEAD") else "admin"

    def installer(self, app) -> None:
        from .routes import installer
        installer(app, self)


ECR = ("POST", "PUT", "PATCH", "DELETE")
REGLES_SOCLE: list[tuple[tuple[str, ...] | None, str, str]] = [
    (None, "/api/v1/me", "reader"), (None, "/api/moi", "reader"),
    (ECR, "/api/v1/updates/check", "operator"), (ECR, "/api/maj/verifier", "operator"),
    (ECR, "/api/v1/alerts/problems", "operator"),
    (None, "/api/v1/access", "admin"), (None, "/api/acces/", "admin"),
    (None, "/api/v1/config", "admin"), (None, "/api/v1/alerts", "admin"),
]
