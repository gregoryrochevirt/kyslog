"""Accès à kyslog : qui entre, avec quel rôle.

Quatre façons d'entrer (rôles : `admin` = tout, `lecture` = consultation seule) :
- passerelle : un reverse-proxy SSO (Authelia, Authentik…) pose l'en-tête secret X-Kyslog-Cle (KYSLOG_CLE_PASSERELLE) -> admin ;
- compte local de secours : créé par l'assistant de premier démarrage (code d'installation affiché dans les journaux du
  conteneur), mot de passe scrypt + code TOTP -> admin ;
- Keycloak / OIDC : flux « authorization code » + PKCE, id_token vérifié (signature JWKS, audience, émetteur), rôle
  déduit des groupes du jeton ;
- Active Directory : LDAPS (ou StartTLS), compte de liaison pour chercher l'utilisateur, liaison avec son mot de passe,
  groupes imbriqués résolus par LDAP_MATCHING_RULE_IN_CHAIN.
OIDC et AD se paramètrent dans l'interface (Réglages › Accès) ; leurs secrets sont des fichiers 0600 de
<données>/secrets, jamais renvoyés par l'API. La session est un cookie signé (HMAC-SHA256, HttpOnly, SameSite=Strict).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
import struct
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

import httpx
import jwt

log = logging.getLogger("kyslog.acces")

COOKIE = "kyslog_session"
INACTIVITE = 8 * 3600
DUREE_MAX = 24 * 3600
ROLES = ("admin", "lecture")
LIBELLES = {"admin": "Administrateur", "lecture": "Lecture"}

OIDC_DEFAUT = {"actif": False, "emetteur": "", "client_id": "kyslog", "portees": "openid profile email",
               "claim_groupes": "groups", "claim_utilisateur": "preferred_username",
               "groupes_admin": [], "groupes_lecture": [], "url_publique": ""}
AD_DEFAUT = {"actif": False, "serveurs": [], "starttls": False, "verifier_tls": True, "ca_pem": "", "base_dn": "",
             "compte_liaison": "", "attribut_utilisateur": "sAMAccountName", "groupes_admin": [],
             "groupes_lecture": []}

_NOM_LOCAL = re.compile(r"^[a-z][a-z0-9_.-]{2,31}$")
_GROUPE = re.compile(r"^[^\x00-\x1f]{1,256}$")


class Refus(Exception):
    """Refus d'accès ou paramètre invalide : (code HTTP, message affichable)."""

    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class Identite:
    utilisateur: str
    role: str
    source: str                      # passerelle | local | oidc | ad | dev
    groupes: list[str] = field(default_factory=list)

    def dict(self) -> dict:
        return {"utilisateur": self.utilisateur, "role": self.role, "role_libelle": LIBELLES.get(self.role),
                "source": self.source}


# --------------------------------------------------------------------------------------------- mots de passe / TOTP
def hacher(mdp: str) -> str:
    sel = secrets.token_bytes(16)
    h = hashlib.scrypt(mdp.encode(), salt=sel, n=2 ** 15, r=8, p=1, maxmem=64 << 20, dklen=32)
    return f"scrypt$15$8$1${base64.b64encode(sel).decode()}${base64.b64encode(h).decode()}"


def verifier_mdp(mdp: str, stocke: str) -> bool:
    try:
        _, n, r, p, sel, h = stocke.split("$")
        calc = hashlib.scrypt(mdp.encode(), salt=base64.b64decode(sel), n=2 ** int(n), r=int(r), p=int(p),
                              maxmem=64 << 20, dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(h))
    except (ValueError, TypeError):
        return False


def totp_nouveau() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_a(secret: str, t: int) -> str:
    cle = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(cle, struct.pack(">Q", t // 30), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f'{(struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}'


def otpauth(secret: str, utilisateur: str) -> str:
    libelle = urllib.parse.quote(f"kyslog:{utilisateur}")
    return f"otpauth://totp/{libelle}?secret={secret}&issuer=kyslog&algorithm=SHA1&digits=6&period=30"


def qr_svg(donnee: str) -> str | None:
    try:
        import qrcode
        import qrcode.image.svg
    except ImportError:
        return None
    img = qrcode.make(donnee, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    b = io.BytesIO()
    img.save(b)
    return b.getvalue().decode()


def _groupes_norm(lst) -> list[str]:
    if not isinstance(lst, list) or len(lst) > 50:
        raise Refus(422, "groupes : liste de 50 noms au plus")
    sortie = []
    for g in lst:
        if not isinstance(g, str) or not _GROUPE.match(g.strip()):
            raise Refus(422, f"nom de groupe invalide : {g!r}")
        sortie.append(g.strip())
    return sortie


def role_des_groupes(groupes: list[str], cfg: dict) -> str | None:
    """Groupes Keycloak (« /dl-x » ou « dl-x ») ou AD (CN / sAMAccountName) -> rôle ; comparaison sans casse."""
    vus = set()
    for g in groupes:
        g = str(g).strip().lower()
        vus.add(g.lstrip("/"))
        vus.add(g.rsplit("/", 1)[-1])
    for role, cle in (("admin", "groupes_admin"), ("lecture", "groupes_lecture")):
        if any(x.lower().lstrip("/") in vus for x in cfg.get(cle, [])):
            return role
    return None


class Acces:
    def __init__(self, base, dossier: Path, cle_passerelle: str = "", sans_cle: bool = False):
        self.base = base
        self.dossier = dossier / "secrets"
        self.dossier.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dossier, 0o700)
        self.cle_passerelle = cle_passerelle
        self.sans_cle = sans_cle
        self._cle_session = hashlib.sha256(self._secret_ou_cree("session.key")).digest()
        self._etats: dict[str, tuple[float, str, str]] = {}
        self._installations: dict[str, dict] = {}
        self._codes_utilises: dict[str, float] = {}
        self._echecs: dict[str, list[float]] = {}
        self._verrou = threading.Lock()
        self._meta: dict = {}
        if not self.comptes_locaux():
            code = self.lire_secret("code-installation")
            if not code:
                code = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(10))
                self.ecrire_secret("code-installation", code)
            log.warning("premier démarrage : aucun compte local. Code d'installation : %s "
                        "(assistant sur la page d'accueil de kyslog)", code)

    # ----------------------------------------------------------------------------------------- secrets (fichiers 0600)
    def lire_secret(self, nom: str) -> str:
        f = self.dossier / nom
        return f.read_text().strip() if f.is_file() else ""

    def ecrire_secret(self, nom: str, valeur: str) -> None:
        f = self.dossier / nom
        tmp = f.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as h:
            h.write(valeur)
        os.replace(tmp, f)

    def effacer_secret(self, nom: str) -> None:
        (self.dossier / nom).unlink(missing_ok=True)

    def _secret_ou_cree(self, nom: str) -> bytes:
        v = self.lire_secret(nom)
        if not v:
            v = secrets.token_urlsafe(48)
            self.ecrire_secret(nom, v)
        return v.encode()

    # ----------------------------------------------------------------------------------------- configuration
    def _cfg(self, cle: str, defaut: dict) -> dict:
        c = dict(defaut)
        try:
            c.update(json.loads(self.base.reglage(cle, "{}")))
        except ValueError:
            pass
        return c

    def oidc_cfg(self) -> dict:
        return self._cfg("acces_oidc", OIDC_DEFAUT)

    def ad_cfg(self) -> dict:
        return self._cfg("acces_ad", AD_DEFAUT)

    def etat(self) -> dict:
        o, a = self.oidc_cfg(), self.ad_cfg()
        return {"installe": bool(self.comptes_locaux()), "local": bool(self.comptes_locaux()),
                "oidc": bool(o["actif"] and o["emetteur"]), "ad": bool(a["actif"] and a["serveurs"]),
                "passerelle": bool(self.cle_passerelle)}

    def config_publique(self) -> dict:
        o, a = self.oidc_cfg(), self.ad_cfg()
        return {"oidc": {**o, "secret_defini": bool(self.lire_secret("oidc-client-secret"))},
                "ad": {**a, "mot_de_passe_defini": bool(self.lire_secret("ad-liaison"))},
                "locaux": [{"utilisateur": u, "cree": c, "derniere_connexion": d} for u, c, d in
                           self.comptes_locaux(details=True)],
                "passerelle": bool(self.cle_passerelle)}

    def poser_oidc(self, corps: dict) -> None:
        c = self.oidc_cfg()
        for k in ("emetteur", "client_id", "portees", "claim_groupes", "claim_utilisateur", "url_publique"):
            if k in corps:
                v = corps[k]
                if not isinstance(v, str) or len(v) > 500 or any(ord(x) < 32 for x in v):
                    raise Refus(422, f"{k} : texte de 500 caractères au plus")
                c[k] = v.strip()
        for k in ("groupes_admin", "groupes_lecture"):
            if k in corps:
                c[k] = _groupes_norm(corps[k])
        if "actif" in corps:
            if not isinstance(corps["actif"], bool):
                raise Refus(422, "actif : booléen")
            c["actif"] = corps["actif"]
        for k in ("emetteur", "url_publique"):
            if c[k] and not re.match(r"^https?://[^\s/]+", c[k]):
                raise Refus(422, f"{k} : URL http(s) attendue")
        if c["actif"]:
            if not c["emetteur"] or not c["client_id"]:
                raise Refus(422, "émetteur et client_id obligatoires pour activer Keycloak")
            if not (c["groupes_admin"] or c["groupes_lecture"]):
                raise Refus(422, "au moins un groupe autorisé (admin ou lecture)")
        if "secret" in corps:
            s = corps["secret"]
            if not isinstance(s, str) or len(s) > 500:
                raise Refus(422, "secret : texte")
            if s:
                self.ecrire_secret("oidc-client-secret", s)
            else:
                self.effacer_secret("oidc-client-secret")
        if c["actif"] and not self.lire_secret("oidc-client-secret"):
            raise Refus(422, "secret du client Keycloak manquant")
        self.base.poser_reglage("acces_oidc", json.dumps(c))
        self._meta.clear()

    def poser_ad(self, corps: dict) -> None:
        c = self.ad_cfg()
        if "serveurs" in corps:
            s = corps["serveurs"]
            if not isinstance(s, list) or len(s) > 10:
                raise Refus(422, "serveurs : liste (10 au plus)")
            sv = []
            for u in s:
                if not isinstance(u, str) or not re.match(r"^ldaps?://[A-Za-z0-9.\-\[\]:]+(:\d{1,5})?/?$", u.strip()):
                    raise Refus(422, f"serveur invalide : {u!r} (ldaps://dc01.exemple.lan:636)")
                sv.append(u.strip().rstrip("/"))
            c["serveurs"] = sv
        for k in ("base_dn", "compte_liaison", "attribut_utilisateur", "ca_pem"):
            if k in corps:
                v = corps[k]
                lim = 20000 if k == "ca_pem" else 500
                if not isinstance(v, str) or len(v) > lim:
                    raise Refus(422, f"{k} : texte de {lim} caractères au plus")
                c[k] = v.strip()
        if c["attribut_utilisateur"] not in ("sAMAccountName", "userPrincipalName", "uid", "mail"):
            raise Refus(422, "attribut_utilisateur : sAMAccountName, userPrincipalName, uid ou mail")
        if c["ca_pem"] and "-----BEGIN CERTIFICATE-----" not in c["ca_pem"]:
            raise Refus(422, "ca_pem : certificat PEM attendu")
        for k in ("actif", "starttls", "verifier_tls"):
            if k in corps:
                if not isinstance(corps[k], bool):
                    raise Refus(422, f"{k} : booléen")
                c[k] = corps[k]
        for k in ("groupes_admin", "groupes_lecture"):
            if k in corps:
                c[k] = _groupes_norm(corps[k])
        if "mot_de_passe" in corps:
            m = corps["mot_de_passe"]
            if not isinstance(m, str) or len(m) > 500:
                raise Refus(422, "mot_de_passe : texte")
            if m:
                self.ecrire_secret("ad-liaison", m)
            else:
                self.effacer_secret("ad-liaison")
        if c["actif"]:
            if not c["serveurs"] or not c["base_dn"] or not c["compte_liaison"]:
                raise Refus(422, "serveur, base DN et compte de liaison obligatoires pour activer l'AD")
            if not self.lire_secret("ad-liaison"):
                raise Refus(422, "mot de passe du compte de liaison manquant")
            if not (c["groupes_admin"] or c["groupes_lecture"]):
                raise Refus(422, "au moins un groupe autorisé (admin ou lecture)")
        self.base.poser_reglage("acces_ad", json.dumps(c))

    # ----------------------------------------------------------------------------------------- anti-force brute
    def freiner(self, ip: str) -> None:
        with self._verrou:
            now = time.time()
            lst = [t for t in self._echecs.get(ip, []) if now - t < 300]
            self._echecs[ip] = lst
            if len(lst) >= 5:
                raise Refus(429, "trop d'échecs : réessayer dans 5 minutes")

    def echec(self, ip: str) -> None:
        with self._verrou:
            self._echecs.setdefault(ip, []).append(time.time())

    # ----------------------------------------------------------------------------------------- session
    def _signer(self, charge: dict) -> str:
        brut = base64.urlsafe_b64encode(json.dumps(charge, separators=(",", ":")).encode()).decode().rstrip("=")
        return brut + "." + hmac.new(self._cle_session, brut.encode(), hashlib.sha256).hexdigest()

    def _lire_jeton(self, jeton: str | None) -> dict | None:
        if not jeton or "." not in jeton:
            return None
        brut, sig = jeton.rsplit(".", 1)
        if not hmac.compare_digest(sig, hmac.new(self._cle_session, brut.encode(), hashlib.sha256).hexdigest()):
            return None
        try:
            return json.loads(base64.urlsafe_b64decode(brut + "=" * (-len(brut) % 4)))
        except ValueError:
            return None

    def cookie_session(self, ident: Identite) -> str:
        now = int(time.time())
        return self._signer({"u": ident.utilisateur, "s": ident.source, "g": ident.groupes[:100], "r": ident.role,
                             "iat": now, "vu": now})

    def identifier(self, entetes, cookies) -> tuple[Identite | None, str | None]:
        """-> (identité, cookie à reposer pour prolonger la session ou None)."""
        if self.sans_cle:
            return Identite("dev", "admin", "dev"), None
        if self.cle_passerelle and hmac.compare_digest(entetes.get("x-kyslog-cle", ""), self.cle_passerelle):
            qui = entetes.get("remote-user") or entetes.get("remote-email") or "passerelle"
            return Identite(qui, "admin", "passerelle"), None
        p = self._lire_jeton(cookies.get(COOKIE))
        now = int(time.time())
        if not p or now - p.get("vu", 0) > INACTIVITE or now - p.get("iat", 0) > DUREE_MAX:
            return None, None
        src = p.get("s")
        if src == "local":
            if p["u"] not in self.comptes_locaux():
                return None, None
            role = "admin"
        elif src == "oidc":
            cfg = self.oidc_cfg()
            role = role_des_groupes(p.get("g", []), cfg) if cfg["actif"] else None
        elif src == "ad":
            cfg = self.ad_cfg()
            role = role_des_groupes(p.get("g", []), cfg) if cfg["actif"] else None
        else:
            role = None
        if not role:
            return None, None
        nouveau = None
        if now - p.get("vu", 0) > 60:
            p["vu"] = now
            nouveau = self._signer(p)
        return Identite(p["u"], role, src, p.get("g", [])), nouveau

    # ----------------------------------------------------------------------------------------- comptes locaux
    def comptes_locaux(self, details: bool = False):
        con = self.base.lecteur()
        try:
            lignes = con.execute("SELECT utilisateur, cree, derniere FROM comptes_locaux ORDER BY utilisateur").fetchall()
        finally:
            con.close()
        return [tuple(r) for r in lignes] if details else [r[0] for r in lignes]

    def installation_debut(self, code: str | None, admin_connecte: bool, ip: str) -> dict:
        self.freiner(ip)
        if not admin_connecte:
            if self.comptes_locaux():
                raise Refus(409, "kyslog est déjà installé : se connecter")
            attendu = self.lire_secret("code-installation")
            if not attendu or not hmac.compare_digest(attendu, (code or "").strip().upper()):
                self.echec(ip)
                log.warning("installation : code refusé depuis %s", ip)
                raise Refus(401, "code d'installation invalide (journaux du conteneur : docker logs kyslog)")
        jeton = secrets.token_urlsafe(24)
        sec = totp_nouveau()
        with self._verrou:
            now = time.time()
            for k, v in list(self._installations.items()):
                if v["exp"] < now:
                    self._installations.pop(k, None)
            self._installations[jeton] = {"totp": sec, "exp": now + 900}
        uri = otpauth(sec, "admin")
        return {"jeton": jeton, "totp_secret": sec, "otpauth_uri": uri, "qr_svg": qr_svg(uri)}

    def installation_fin(self, jeton: str, utilisateur: str, mdp: str, code_totp: str) -> Identite:
        with self._verrou:
            s = self._installations.get(jeton or "")
        if not s or s["exp"] < time.time():
            raise Refus(400, "assistant expiré : recommencer")
        if not _NOM_LOCAL.match(utilisateur or ""):
            raise Refus(422, "identifiant : minuscules, chiffres, . _ -, 3 à 32 caractères, commence par une lettre")
        if not isinstance(mdp, str) or len(mdp) < 12:
            raise Refus(422, "mot de passe : 12 caractères minimum")
        if utilisateur in self.comptes_locaux():
            raise Refus(409, "ce compte local existe déjà")
        if not self._totp_ok(s["totp"], code_totp, utilisateur + ":installation"):
            raise Refus(400, "code TOTP incorrect : vérifier l'heure du téléphone")
        with self.base._verrou:
            self.base._ecr.execute("INSERT INTO comptes_locaux (utilisateur, hash, totp, cree) VALUES (?,?,?,?)",
                                   (utilisateur, hacher(mdp), s["totp"], time.time()))
        with self._verrou:
            self._installations.pop(jeton, None)
        self.effacer_secret("code-installation")
        log.info("compte local « %s » créé", utilisateur)
        return Identite(utilisateur, "admin", "local")

    def supprimer_local(self, utilisateur: str) -> None:
        if utilisateur not in self.comptes_locaux():
            raise Refus(404, "compte local inconnu")
        with self.base._verrou:
            self.base._ecr.execute("DELETE FROM comptes_locaux WHERE utilisateur=?", (utilisateur,))
        log.info("compte local « %s » supprimé", utilisateur)

    def _totp_ok(self, secret: str, code: str, cle: str) -> bool:
        code = (code or "").strip().replace(" ", "")
        if not code.isdigit() or len(code) != 6:
            return False
        now = int(time.time())
        for d in (-30, 0, 30):
            if hmac.compare_digest(totp_a(secret, now + d), code):
                k = f"{cle}:{(now + d) // 30}"
                with self._verrou:
                    if k in self._codes_utilises:
                        return False                    # rejeu
                    self._codes_utilises[k] = now
                    for kk, v in list(self._codes_utilises.items()):
                        if now - v > 120:
                            self._codes_utilises.pop(kk, None)
                return True
        return False

    def connexion(self, utilisateur: str, mdp: str, code_totp: str, ip: str) -> Identite:
        """Compte local si le nom en est un, sinon Active Directory (si activé)."""
        self.freiner(ip)
        utilisateur = (utilisateur or "").strip()
        if not utilisateur or not mdp or len(utilisateur) > 256 or len(mdp) > 1024:
            self.echec(ip)
            raise Refus(401, "identifiant et mot de passe requis")
        con = self.base.lecteur()
        try:
            r = con.execute("SELECT hash, totp FROM comptes_locaux WHERE utilisateur=?", (utilisateur,)).fetchone()
        finally:
            con.close()
        if r:
            if not verifier_mdp(mdp, r[0]) or not self._totp_ok(r[1], code_totp, utilisateur):
                self.echec(ip)
                log.warning("connexion locale refusée : %s depuis %s", utilisateur, ip)
                raise Refus(401, "identifiants ou code TOTP invalides")
            with self.base._verrou:
                self.base._ecr.execute("UPDATE comptes_locaux SET derniere=? WHERE utilisateur=?",
                                       (time.time(), utilisateur))
            log.info("connexion locale : %s depuis %s", utilisateur, ip)
            return Identite(utilisateur, "admin", "local")
        cfg = self.ad_cfg()
        if not (cfg["actif"] and cfg["serveurs"]):
            self.echec(ip)
            raise Refus(401, "identifiants invalides")
        try:
            nom, groupes = self.ad_authentifier(cfg, utilisateur, mdp)
        except Refus as e:
            if e.code == 401:
                self.echec(ip)
            log.warning("connexion AD refusée : %s depuis %s (%s)", utilisateur, ip, e.message)
            raise
        role = role_des_groupes(groupes, cfg)
        if not role:
            log.warning("connexion AD sans groupe autorisé : %s depuis %s", nom, ip)
            raise Refus(403, "aucun groupe AD autorisé pour kyslog (" +
                        ", ".join(cfg["groupes_admin"] + cfg["groupes_lecture"]) + ")")
        log.info("connexion AD : %s (%s) depuis %s", nom, role, ip)
        return Identite(nom, role, "ad", groupes)

    # ----------------------------------------------------------------------------------------- Active Directory
    def _ad_serveurs(self, cfg: dict):
        import ssl

        from ldap3 import FIRST, Server, ServerPool, Tls
        tls = None
        if cfg["verifier_tls"]:
            tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_data=cfg["ca_pem"] or None)
        else:
            tls = Tls(validate=ssl.CERT_NONE)
        serveurs = [Server(u, use_ssl=u.startswith("ldaps://"), tls=tls, connect_timeout=5) for u in cfg["serveurs"]]
        return ServerPool(serveurs, FIRST, active=1, exhaust=60)

    def _ad_lier(self, cfg: dict, pool, qui: str, mdp: str):
        from ldap3 import AUTO_BIND_NO_TLS, AUTO_BIND_TLS_BEFORE_BIND, Connection
        from ldap3.core.exceptions import LDAPBindError, LDAPException
        mode = AUTO_BIND_TLS_BEFORE_BIND if cfg["starttls"] else AUTO_BIND_NO_TLS
        try:
            return Connection(pool, user=qui, password=mdp, auto_bind=mode, receive_timeout=10, read_only=True)
        except LDAPBindError:
            return None
        except LDAPException as e:
            raise Refus(503, f"annuaire injoignable : {e}")

    def ad_authentifier(self, cfg: dict, utilisateur: str, mdp: str) -> tuple[str, list[str]]:
        from ldap3 import SUBTREE
        from ldap3.utils.conv import escape_filter_chars
        if not mdp:
            raise Refus(401, "mot de passe requis")       # une liaison sans mot de passe « réussit » (anonyme)
        liaison = self.lire_secret("ad-liaison")
        if not liaison:
            raise Refus(503, "mot de passe du compte de liaison AD absent")
        pool = self._ad_serveurs(cfg)
        svc = self._ad_lier(cfg, pool, cfg["compte_liaison"], liaison)
        if svc is None:
            raise Refus(503, "compte de liaison AD refusé par l'annuaire")
        try:
            nom = utilisateur.split("\\", 1)[-1]
            attr = "userPrincipalName" if "@" in nom and cfg["attribut_utilisateur"] == "sAMAccountName" \
                else cfg["attribut_utilisateur"]
            filtre = (f"(&(objectClass=user)(objectCategory=person)({attr}={escape_filter_chars(nom)})"
                      f"(!(userAccountControl:1.2.840.113556.1.4.803:=2)))")
            svc.search(cfg["base_dn"], filtre, SUBTREE, attributes=["sAMAccountName", "distinguishedName"],
                       size_limit=2)
            trouves = [e for e in svc.entries if e.entry_dn]
            if len(trouves) != 1:
                raise Refus(401, "identifiants invalides")
            dn = trouves[0].entry_dn
            sam = (trouves[0].entry_attributes_as_dict.get("sAMAccountName") or [nom])[0]
            moi = self._ad_lier(cfg, pool, dn, mdp)
            if moi is None:
                raise Refus(401, "identifiants invalides")
            moi.unbind()
            svc.search(cfg["base_dn"], f"(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={escape_filter_chars(dn)}))",
                       SUBTREE, attributes=["cn", "sAMAccountName"])
            groupes = set()
            for e in svc.entries:
                for a in ("cn", "sAMAccountName"):
                    for v in e.entry_attributes_as_dict.get(a) or []:
                        groupes.add(str(v))
            return str(sam).lower(), sorted(groupes)
        finally:
            svc.unbind()

    def ad_tester(self, utilisateur: str | None, mdp: str | None) -> dict:
        cfg = self.ad_cfg()
        if not cfg["serveurs"] or not cfg["base_dn"] or not cfg["compte_liaison"]:
            raise Refus(422, "renseigner serveur, base DN et compte de liaison puis enregistrer")
        liaison = self.lire_secret("ad-liaison")
        if not liaison:
            raise Refus(422, "mot de passe du compte de liaison non enregistré")
        t0 = time.time()
        pool = self._ad_serveurs(cfg)
        svc = self._ad_lier(cfg, pool, cfg["compte_liaison"], liaison)
        if svc is None:
            raise Refus(400, "compte de liaison refusé par l'annuaire (DN/UPN ou mot de passe)")
        serveur = str(svc.server.host) if svc.server else None
        svc.unbind()
        sortie = {"ok": True, "serveur": serveur, "liaison": cfg["compte_liaison"], "ms": round((time.time() - t0) * 1000)}
        if utilisateur:
            nom, groupes = self.ad_authentifier(cfg, utilisateur, mdp or "")
            sortie.update({"utilisateur": nom, "groupes": groupes, "role": role_des_groupes(groupes, cfg)})
        return sortie

    # ----------------------------------------------------------------------------------------- Keycloak / OIDC
    def _decouverte(self, cfg: dict) -> dict:
        em = cfg["emetteur"].rstrip("/")
        m = self._meta.get(em)
        if m and time.time() - m["_ts"] < 3600:
            return m
        try:
            with httpx.Client(timeout=10) as c:
                r = c.get(em + "/.well-known/openid-configuration")
                r.raise_for_status()
                m = r.json()
        except (httpx.HTTPError, ValueError) as e:
            raise Refus(503, f"Keycloak injoignable : {e}")
        if m.get("issuer", "").rstrip("/") != em:
            raise Refus(503, f"émetteur annoncé différent : {m.get('issuer')}")
        m["_ts"] = time.time()
        m["_jwks"] = jwt.PyJWKClient(m["jwks_uri"])
        self._meta[em] = m
        return m

    @staticmethod
    def base_publique(cfg: dict, entetes, url_requete: str) -> str:
        if cfg.get("url_publique"):
            return cfg["url_publique"].rstrip("/")
        proto = entetes.get("x-forwarded-proto") or url_requete.split(":", 1)[0]
        hote = entetes.get("x-forwarded-host") or entetes.get("host") or "localhost"
        return f"{proto}://{hote}"

    def oidc_tester(self) -> dict:
        cfg = self.oidc_cfg()
        if not cfg["emetteur"]:
            raise Refus(422, "renseigner l'émetteur puis enregistrer")
        self._meta.pop(cfg["emetteur"].rstrip("/"), None)
        m = self._decouverte(cfg)
        return {"ok": True, "emetteur": m["issuer"], "autorisation": m["authorization_endpoint"],
                "secret_defini": bool(self.lire_secret("oidc-client-secret"))}

    def oidc_url(self, base: str, suivant: str) -> str:
        cfg = self.oidc_cfg()
        if not cfg["actif"] or not cfg["emetteur"]:
            raise Refus(400, "Keycloak n'est pas activé")
        m = self._decouverte(cfg)
        etat = secrets.token_urlsafe(24)
        verif = secrets.token_urlsafe(48)
        defi = base64.urlsafe_b64encode(hashlib.sha256(verif.encode()).digest()).decode().rstrip("=")
        if not suivant.startswith("/") or suivant.startswith("//"):
            suivant = "/"
        with self._verrou:
            now = time.time()
            for k, v in list(self._etats.items()):
                if v[0] < now:
                    self._etats.pop(k, None)
            if len(self._etats) > 1000:
                raise Refus(429, "trop de connexions en cours")
            self._etats[etat] = (now + 600, suivant, verif)
        p = {"response_type": "code", "client_id": cfg["client_id"], "redirect_uri": base + "/auth/callback",
             "scope": cfg["portees"], "state": etat, "code_challenge": defi, "code_challenge_method": "S256"}
        return f"{m['authorization_endpoint']}?{urllib.parse.urlencode(p)}"

    def oidc_retour(self, base: str, code: str, etat: str, ip: str) -> tuple[Identite, str]:
        cfg = self.oidc_cfg()
        with self._verrou:
            e = self._etats.pop(etat or "", None)
        if not e or e[0] < time.time():
            raise Refus(400, "retour Keycloak invalide ou expiré : recommencer")
        sec = self.lire_secret("oidc-client-secret")
        if not sec:
            raise Refus(503, "secret du client Keycloak absent")
        m = self._decouverte(cfg)
        try:
            with httpx.Client(timeout=15) as c:
                r = c.post(m["token_endpoint"], data={
                    "grant_type": "authorization_code", "code": code, "redirect_uri": base + "/auth/callback",
                    "client_id": cfg["client_id"], "client_secret": sec, "code_verifier": e[2]})
        except httpx.HTTPError as x:
            raise Refus(503, f"Keycloak injoignable : {x}")
        if r.status_code != 200:
            raise Refus(401, f"échange du code refusé par Keycloak (HTTP {r.status_code})")
        idt = r.json().get("id_token") or ""
        try:
            cle = m["_jwks"].get_signing_key_from_jwt(idt)
            claims = jwt.decode(idt, cle.key, algorithms=["RS256", "ES256", "PS256"], audience=cfg["client_id"],
                                issuer=m["issuer"])
        except jwt.PyJWTError as x:
            raise Refus(401, f"id_token refusé : {x}")
        groupes = claims.get(cfg["claim_groupes"]) or []
        groupes = [groupes] if isinstance(groupes, str) else [str(g) for g in groupes]
        qui = str(claims.get(cfg["claim_utilisateur"]) or claims.get("email") or claims["sub"])
        role = role_des_groupes(groupes, cfg)
        if not role:
            log.warning("connexion Keycloak sans groupe autorisé : %s depuis %s", qui, ip)
            raise Refus(403, "aucun groupe Keycloak autorisé pour kyslog (" +
                        ", ".join(cfg["groupes_admin"] + cfg["groupes_lecture"]) + ")")
        log.info("connexion Keycloak : %s (%s) depuis %s", qui, role, ip)
        return Identite(qui, role, "oidc", groupes), e[1]

    def oidc_deconnexion(self, base: str) -> str:
        cfg = self.oidc_cfg()
        if not cfg["actif"] or not cfg["emetteur"]:
            return base + "/"
        try:
            fin = self._decouverte(cfg).get("end_session_endpoint")
        except Refus:
            return base + "/"
        if not fin:
            return base + "/"
        return f"{fin}?{urllib.parse.urlencode({'client_id': cfg['client_id'], 'post_logout_redirect_uri': base + '/'})}"
