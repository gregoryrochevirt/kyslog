# SPDX-License-Identifier: AGPL-3.0-or-later
"""Accès commun : qui entre, avec quel rôle (docs/socle-administration-applis.md § 2 et § 3, socle appliances § 2).

Rôles : `reader` (Lecture) ⊂ `operator` (Opérateur) ⊂ `admin` (Administrateur). Façons d'entrer :
- comptes locaux : mot de passe scrypt, double authentification (TOTP) **facultative** ; le premier compte
  administrateur est créé par l'assistant de premier démarrage (code d'enrôlement `XXXX-XXXX-XXXX-XXXX` écrit dans
  le journal du conteneur et dans <données>/secrets/enroll-code) ou par <APPLI>_ADMIN_PASSWORD_FILE (une seule fois) ;
- Keycloak / OIDC : « authorization code » + PKCE, id_token vérifié (JWKS, audience, émetteur), rôle selon les groupes ;
- Active Directory : LDAPS (ou StartTLS), compte de liaison, groupes imbriqués (LDAP_MATCHING_RULE_IN_CHAIN) ;
- jetons d'API : `Authorization: Bearer <appli>_…`, empreinte SHA-256 seule gardée, rôle et expiration ;
- passerelle : en-tête secret `X-<Appli>-Cle` posé par un reverse-proxy SSO -> admin.

Session : cookie signé HMAC-SHA256 (HttpOnly, SameSite=Strict, Secure en https), 8 h d'inactivité / 24 h au plus ;
rôle recalculé à chaque requête ; `reset-admin` ferme toutes les sessions (génération de session). Secrets (client
Keycloak, liaison AD, SMTP…) : fichiers 0600 de <données>/secrets, jamais renvoyés par l'API.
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

from .messages import Refus

log = logging.getLogger("socle.acces")

INACTIVITE = 8 * 3600
DUREE_MAX = 24 * 3600
ROLES = ("reader", "operator", "admin")
NIVEAU = {r: i for i, r in enumerate(ROLES)}
METHODES = ("local", "oidc", "ad", "jeton", "passerelle", "dev")
NOM_LOCAL = re.compile(r"^[a-z][a-z0-9_-]{2,31}$")
_GROUPE = re.compile(r"^[^\x00-\x1f]{1,256}$")
_CODE = re.compile(r"^[0-9A-F]{16}$")
_GROUPES = (("admin", "groupes_admin"), ("operator", "groupes_operateur"), ("reader", "groupes_lecture"))


def oidc_defaut(nom: str) -> dict:
    return {"actif": False, "emetteur": "", "client_id": nom, "portees": "openid profile email",
            "claim_groupes": "groups", "claim_utilisateur": "preferred_username",
            "groupes_admin": [], "groupes_operateur": [], "groupes_lecture": [], "url_publique": ""}


AD_DEFAUT = {"actif": False, "serveurs": [], "starttls": False, "verifier_tls": True, "ca_pem": "", "base_dn": "",
             "compte_liaison": "", "attribut_utilisateur": "sAMAccountName", "groupes_admin": [],
             "groupes_operateur": [], "groupes_lecture": []}


@dataclass
class Identite:
    utilisateur: str
    role: str
    methode: str
    groupes: list[str] = field(default_factory=list)
    jeton: str | None = None

    def au_moins(self, role: str) -> bool:
        return NIVEAU.get(self.role, -1) >= NIVEAU[role]

    def dict(self) -> dict:
        return {"utilisateur": self.utilisateur, "role": self.role, "methode": self.methode,
                # compatibilité 1.x (une version) : « source » = méthode
                "source": self.methode}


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


def qr_svg(donnee: str) -> str:
    """QR code SVG côté serveur (socle appliances § 2.1 : python qrcode, SvgPathImage, box_size 8, border 2)."""
    import qrcode
    import qrcode.image.svg
    img = qrcode.make(donnee, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    b = io.BytesIO()
    img.save(b)
    return b.getvalue().decode()


def code_enrolement_nouveau() -> str:
    h = secrets.token_hex(8).upper()
    return "-".join(h[i:i + 4] for i in range(0, 16, 4))


def _groupes_norm(lst) -> list[str]:
    if not isinstance(lst, list) or len(lst) > 50:
        raise Refus(422, "acces.groupes_liste")
    sortie = []
    for g in lst:
        if not isinstance(g, str) or not _GROUPE.match(g.strip()):
            raise Refus(422, "acces.groupe_invalide", g=repr(g))
        sortie.append(g.strip())
    return sortie


def role_des_groupes(groupes: list[str], cfg: dict) -> str | None:
    """Groupes Keycloak (« /dl-x » ou « dl-x ») ou AD (CN / sAMAccountName) -> rôle le plus haut ; sans casse."""
    vus = set()
    for g in groupes:
        g = str(g).strip().lower()
        vus.add(g.lstrip("/"))
        vus.add(g.rsplit("/", 1)[-1])
    for role, cle in _GROUPES:
        if any(x.lower().lstrip("/") in vus for x in cfg.get(cle, [])):
            return role
    return None


def _texte(corps: dict, k: str, lim: int = 500) -> str:
    v = corps[k]
    if not isinstance(v, str) or len(v) > lim or (lim <= 500 and any(ord(x) < 32 for x in v)):
        raise Refus(422, "champ.texte", champ=k, n=lim)
    return v.strip()


class Acces:
    def __init__(self, appli, stock, audit):
        self.appli = appli
        self.nom = appli.nom
        self.stock = stock
        self.audit = audit
        self.dossier = Path(appli.donnees) / "secrets"
        self.dossier.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dossier, 0o700)
        self.cle_session = hashlib.sha256(self._secret_ou_cree("session.key")).digest()
        self._etats: dict[str, tuple[float, str, str]] = {}
        self._tickets: dict[str, dict] = {}
        self._setup: dict[str, dict] = {}
        self._totp_attente: dict[str, tuple[float, str]] = {}
        self._codes_utilises: dict[str, float] = {}
        self._echecs: dict[str, list[float]] = {}
        self._verrou = threading.Lock()
        self._meta: dict = {}
        self._vus: dict[str, float] = {}
        self.effacer_secret("code-installation")          # code 1.x (10 caractères) : remplacé par enroll-code
        self._compte_depuis_fichier()
        if self.besoin_enrolement():
            code = self.code_enrolement()
            log.warning("Code d'enrôlement / Enrolment code : %s (assistant sur la page d'accueil de %s / wizard on "
                        "the %s home page)", code, self.nom, self.nom)

    # ----------------------------------------------------------------------------------------- secrets (fichiers 0600)
    def lire_secret(self, nom: str) -> str:
        f = self.dossier / nom
        return f.read_text().strip() if f.is_file() else ""

    def ecrire_secret(self, nom: str, valeur: str) -> None:
        f = self.dossier / nom
        tmp = f.with_name(f.name + ".tmp")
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

    # ----------------------------------------------------------------------------------------- enrôlement
    def admins_locaux(self) -> list[str]:
        return [r[0] for r in self.stock.lire("SELECT utilisateur FROM socle_comptes WHERE role='admin'")]

    def besoin_enrolement(self) -> bool:
        return not self.admins_locaux()

    def code_enrolement(self, nouveau: bool = False) -> str:
        code = self.lire_secret("enroll-code")
        if nouveau or not _CODE.match(code.replace("-", "")):
            code = code_enrolement_nouveau()
            self.ecrire_secret("enroll-code", code)
        return code

    def _compte_depuis_fichier(self) -> None:
        """<APPLI>_ADMIN_PASSWORD_FILE : compte administrateur créé au premier démarrage, une seule fois."""
        f = self.appli.admin_password_file
        if not f or self.lire_secret("admin-fichier.fait") or not self.besoin_enrolement():
            return
        try:
            mdp = Path(f).read_text().strip("\r\n")
        except OSError as e:
            log.warning("console.ovf_refuse : fichier %s illisible (%s)", f, e)
            return
        u = self.appli.admin_user
        raison = None if NOM_LOCAL.match(u) else "identifiant"
        if not raison and len(mdp) < 12:
            raison = "12 caractères minimum / at least 12 characters"
        self.ecrire_secret("admin-fichier.fait", time.strftime("%FT%T"))
        if raison:
            log.warning("Mot de passe du fichier refusé (%s) : code d'enrôlement affiché ci-dessous. / File password "
                        "rejected (%s): enrolment code shown below.", raison, raison)
            return
        self._inserer(u, mdp, "admin", "pending" if self.appli.admin_totp else "off", "fichier")
        self.audit.ecrire("systeme", "systeme", "account.create", u, {"origine": "fichier", "totp": self.appli.admin_totp})
        log.info("compte administrateur « %s » créé depuis %s", u, f)

    def _inserer(self, u: str, mdp: str, role: str, totp_etat: str, origine: str) -> None:
        self.stock.ecrire("INSERT INTO socle_comptes (utilisateur, hash, role, totp_secret, totp_etat, cree, origine) "
                          "VALUES (?,?,?,?,?,?,?)", (u, hacher(mdp), role, None, totp_etat, time.time(), origine))

    def otpauth(self, secret: str, utilisateur: str) -> str:
        hote = self.appli.hote or self.nom
        libelle = urllib.parse.quote(f"{self.nom} ({hote}):{utilisateur}")
        return f"otpauth://totp/{libelle}?secret={secret}&issuer={self.nom}&algorithm=SHA1&digits=6&period=30"

    def _bloc_totp(self, secret: str, u: str) -> dict:
        uri = self.otpauth(secret, u)
        return {"qr_svg": qr_svg(uri), "totp_secret": secret, "otpauth": uri}

    # ----------------------------------------------------------------------------------------- configuration
    def oidc_cfg(self) -> dict:
        c = oidc_defaut(self.nom)
        c.update(self.stock.reglage("oidc", {}) or {})
        return c

    def ad_cfg(self) -> dict:
        c = dict(AD_DEFAUT)
        c.update(self.stock.reglage("ad", {}) or {})
        return c

    def methodes(self) -> dict:
        o, a = self.oidc_cfg(), self.ad_cfg()
        locaux = bool(self.stock.lire("SELECT 1 FROM socle_comptes LIMIT 1"))
        return {"local": locaux, "oidc": bool(o["actif"] and o["emetteur"]), "ad": bool(a["actif"] and a["serveurs"]),
                "passerelle": bool(self.appli.cle_passerelle), "needs_enrollment": self.besoin_enrolement()}

    def config_publique(self) -> dict:
        o, a = self.oidc_cfg(), self.ad_cfg()
        return {"methodes": self.methodes(),
                "oidc": {**o, "secret_defini": bool(self.lire_secret("oidc-client-secret"))},
                "ad": {**a, "mot_de_passe_defini": bool(self.lire_secret("ad-liaison"))},
                "locaux": self.lister_locaux(), "jetons": self.lister_jetons(),
                "passerelle": bool(self.appli.cle_passerelle)}

    def poser_oidc(self, corps: dict) -> None:
        c = self.oidc_cfg()
        for k in ("emetteur", "client_id", "portees", "claim_groupes", "claim_utilisateur", "url_publique"):
            if k in corps:
                c[k] = _texte(corps, k)
        for _, k in _GROUPES:
            if k in corps:
                c[k] = _groupes_norm(corps[k])
        if "actif" in corps:
            if not isinstance(corps["actif"], bool):
                raise Refus(422, "champ.booleen", champ="actif")
            c["actif"] = corps["actif"]
        for k in ("emetteur", "url_publique"):
            if c[k] and not re.match(r"^https?://[^\s/]+", c[k]):
                raise Refus(422, "champ.url", champ=k)
        if c["actif"]:
            if not c["emetteur"] or not c["client_id"]:
                raise Refus(422, "acces.oidc_requis")
            if not any(c[k] for _, k in _GROUPES):
                raise Refus(422, "acces.un_groupe")
        if "secret" in corps:
            s = corps["secret"]
            if not isinstance(s, str) or len(s) > 500:
                raise Refus(422, "champ.texte", champ="secret", n=500)
            if s:
                self.ecrire_secret("oidc-client-secret", s)
            else:
                self.effacer_secret("oidc-client-secret")
        if c["actif"] and not self.lire_secret("oidc-client-secret"):
            raise Refus(422, "acces.oidc_secret")
        self.stock.poser("oidc", c)
        self._meta.clear()

    def poser_ad(self, corps: dict) -> None:
        c = self.ad_cfg()
        if "serveurs" in corps:
            s = corps["serveurs"]
            if not isinstance(s, list) or len(s) > 10:
                raise Refus(422, "acces.ad_serveurs")
            sv = []
            for u in s:
                if not isinstance(u, str) or not re.match(r"^ldaps?://[A-Za-z0-9.\-\[\]:]+(:\d{1,5})?/?$", u.strip()):
                    raise Refus(422, "acces.ad_serveur", s=repr(u))
                sv.append(u.strip().rstrip("/"))
            c["serveurs"] = sv
        for k in ("base_dn", "compte_liaison", "attribut_utilisateur"):
            if k in corps:
                c[k] = _texte(corps, k)
        if "ca_pem" in corps:
            c["ca_pem"] = _texte(corps, "ca_pem", 20000)
        if c["attribut_utilisateur"] not in ("sAMAccountName", "userPrincipalName", "uid", "mail"):
            raise Refus(422, "acces.ad_attribut")
        if c["ca_pem"] and "-----BEGIN CERTIFICATE-----" not in c["ca_pem"]:
            raise Refus(422, "acces.ad_pem")
        for k in ("actif", "starttls", "verifier_tls"):
            if k in corps:
                if not isinstance(corps[k], bool):
                    raise Refus(422, "champ.booleen", champ=k)
                c[k] = corps[k]
        for _, k in _GROUPES:
            if k in corps:
                c[k] = _groupes_norm(corps[k])
        if "mot_de_passe" in corps:
            m = corps["mot_de_passe"]
            if not isinstance(m, str) or len(m) > 500:
                raise Refus(422, "champ.texte", champ="mot_de_passe", n=500)
            if m:
                self.ecrire_secret("ad-liaison", m)
            else:
                self.effacer_secret("ad-liaison")
        if c["actif"]:
            if not c["serveurs"] or not c["base_dn"] or not c["compte_liaison"]:
                raise Refus(422, "acces.ad_requis")
            if not self.lire_secret("ad-liaison"):
                raise Refus(422, "acces.ad_mdp")
            if not any(c[k] for _, k in _GROUPES):
                raise Refus(422, "acces.un_groupe")
        self.stock.poser("ad", c)

    # ----------------------------------------------------------------------------------------- anti-force brute
    def freiner(self, ip: str) -> None:
        with self._verrou:
            now = time.time()
            lst = [t for t in self._echecs.get(ip, []) if now - t < 300]
            self._echecs[ip] = lst
            if len(lst) >= 5:
                raise Refus(429, "auth.trop_essais")

    def echec(self, ip: str, qui: str = "", methode: str = "local", motif: str = "") -> None:
        with self._verrou:
            self._echecs.setdefault(ip, []).append(time.time())
        self.audit.ecrire(qui or "?", methode, "auth.refus", qui, {"motif": motif} if motif else None, "echec", ip)

    # ----------------------------------------------------------------------------------------- session
    def generation(self) -> int:
        return int(self.stock.reglage("session_gen", 0) or 0)

    def _signer(self, charge: dict) -> str:
        brut = base64.urlsafe_b64encode(json.dumps(charge, separators=(",", ":")).encode()).decode().rstrip("=")
        return brut + "." + hmac.new(self.cle_session, brut.encode(), hashlib.sha256).hexdigest()

    def _lire_jeton(self, jeton: str | None) -> dict | None:
        if not jeton or "." not in jeton:
            return None
        brut, sig = jeton.rsplit(".", 1)
        if not hmac.compare_digest(sig, hmac.new(self.cle_session, brut.encode(), hashlib.sha256).hexdigest()):
            return None
        try:
            return json.loads(base64.urlsafe_b64decode(brut + "=" * (-len(brut) % 4)))
        except ValueError:
            return None

    def cookie_session(self, ident: Identite) -> str:
        now = int(time.time())
        return self._signer({"u": ident.utilisateur, "m": ident.methode, "g": ident.groupes[:100], "iat": now,
                             "vu": now, "gen": self.generation()})

    def identifier(self, entetes, cookies) -> tuple[Identite | None, str | None]:
        """-> (identité, cookie à reposer pour prolonger la session ou None)."""
        if self.appli.sans_cle:
            return Identite("dev", "admin", "dev"), None
        auth = entetes.get("authorization") or ""
        if auth[:7].lower() == "bearer ":
            return self._par_jeton(auth[7:].strip()), None
        cle = self.appli.cle_passerelle
        if cle and hmac.compare_digest(entetes.get(f"x-{self.nom}-cle", ""), cle):
            qui = entetes.get("remote-user") or entetes.get("remote-email") or "passerelle"
            return Identite(qui, "admin", "passerelle"), None
        p = self._lire_jeton(cookies.get(self.appli.cookie))
        now = int(time.time())
        if not p or now - p.get("vu", 0) > INACTIVITE or now - p.get("iat", 0) > DUREE_MAX \
                or p.get("gen", 0) != self.generation():
            return None, None
        m = p.get("m") or p.get("s")
        role = None
        if m == "local":
            r = self.stock.lire("SELECT role, totp_etat FROM socle_comptes WHERE utilisateur=?", (p["u"],))
            role = r[0]["role"] if r and r[0]["totp_etat"] != "pending" else None
        elif m == "oidc":
            cfg = self.oidc_cfg()
            role = role_des_groupes(p.get("g", []), cfg) if cfg["actif"] else None
        elif m == "ad":
            cfg = self.ad_cfg()
            role = role_des_groupes(p.get("g", []), cfg) if cfg["actif"] else None
        if not role:
            return None, None
        nouveau = None
        if now - p.get("vu", 0) > 60:
            p["vu"] = now
            nouveau = self._signer(p)
        return Identite(p["u"], role, m, p.get("g", [])), nouveau

    # ----------------------------------------------------------------------------------------- jetons d'API
    def _par_jeton(self, valeur: str) -> Identite | None:
        if not valeur.startswith(self.nom + "_") or len(valeur) > 200:
            return None
        emp = hashlib.sha256(valeur.encode()).hexdigest()
        r = self.stock.lire("SELECT id, nom, role, expire FROM socle_jetons WHERE empreinte=?", (emp,))
        if not r or (r[0]["expire"] and r[0]["expire"] < time.time()):
            return None
        j = r[0]
        now = time.time()
        if now - self._vus.get(j["id"], 0) > 60:
            self._vus[j["id"]] = now
            self.stock.ecrire("UPDATE socle_jetons SET dernier=? WHERE id=?", (now, j["id"]))
        return Identite(f"jeton:{j['nom']}", j["role"], "jeton", jeton=j["id"])

    def lister_jetons(self) -> list[dict]:
        return [dict(r) for r in self.stock.lire(
            "SELECT id, nom, role, cree, cree_par, expire, dernier FROM socle_jetons ORDER BY cree")]

    def creer_jeton(self, par: Identite, nom, role, jours) -> dict:
        if not isinstance(nom, str) or not 1 <= len(nom.strip()) <= 64 or any(ord(x) < 32 for x in nom):
            raise Refus(422, "jeton.nom")
        if role not in ROLES or not par.au_moins(role):
            raise Refus(422, "compte.role")
        if jours in (None, "", 0):
            expire = None
        elif isinstance(jours, int) and not isinstance(jours, bool) and 1 <= jours <= 3650:
            expire = time.time() + jours * 86400
        else:
            raise Refus(422, "jeton.expire")
        if len(self.lister_jetons()) >= 100:
            raise Refus(409, "jeton.trop")
        jid = secrets.token_hex(4)
        valeur = f"{self.nom}_{secrets.token_urlsafe(32)}"
        self.stock.ecrire("INSERT INTO socle_jetons (id, nom, role, empreinte, cree, cree_par, expire) "
                          "VALUES (?,?,?,?,?,?,?)", (jid, nom.strip(), role, hashlib.sha256(valeur.encode()).hexdigest(),
                                                     time.time(), par.utilisateur, expire))
        return {"id": jid, "nom": nom.strip(), "role": role, "expire": expire, "valeur": valeur}

    def revoquer_jeton(self, jid: str) -> None:
        if not self.stock.ecrire("DELETE FROM socle_jetons WHERE id=?", (jid,)):
            raise Refus(404, "jeton.inconnu")

    # ----------------------------------------------------------------------------------------- comptes locaux
    def lister_locaux(self) -> list[dict]:
        return [{"utilisateur": r["utilisateur"], "role": r["role"], "totp": r["totp_etat"] == "on",
                 "totp_etat": r["totp_etat"], "cree": r["cree"], "derniere_connexion": r["derniere"],
                 "origine": r["origine"]}
                for r in self.stock.lire("SELECT * FROM socle_comptes ORDER BY utilisateur")]

    def _valider(self, u, mdp, confirmation=None) -> None:
        if not isinstance(u, str) or not NOM_LOCAL.match(u):
            raise Refus(422, "compte.identifiant")
        if not isinstance(mdp, str) or len(mdp) < 12 or len(mdp) > 1024:
            raise Refus(422, "compte.mdp_court")
        if confirmation is not None and confirmation != mdp:
            raise Refus(422, "compte.mdp_differents")

    def creer_local(self, u, mdp, role, totp: bool, confirmation=None) -> None:
        self._valider(u, mdp, confirmation)
        if role not in ROLES:
            raise Refus(422, "compte.role")
        if self.stock.lire("SELECT 1 FROM socle_comptes WHERE utilisateur=?", (u,)):
            raise Refus(409, "compte.existe")
        self._inserer(u, mdp, role, "pending" if totp else "off", "web")

    def modifier_local(self, u: str, role) -> None:
        if role not in ROLES:
            raise Refus(422, "compte.role")
        if not self.stock.lire("SELECT 1 FROM socle_comptes WHERE utilisateur=?", (u,)):
            raise Refus(404, "compte.inconnu")
        if role != "admin" and self.admins_locaux() == [u]:
            raise Refus(409, "compte.dernier_admin")
        self.stock.ecrire("UPDATE socle_comptes SET role=? WHERE utilisateur=?", (role, u))

    def reinit_totp(self, u: str) -> None:
        """Le compte réenregistre son application à la prochaine connexion (QR code)."""
        if not self.stock.ecrire("UPDATE socle_comptes SET totp_secret=NULL, totp_etat='pending' WHERE utilisateur=?", (u,)):
            raise Refus(404, "compte.inconnu")

    def supprimer_local(self, u: str) -> None:
        if not self.stock.lire("SELECT 1 FROM socle_comptes WHERE utilisateur=?", (u,)):
            raise Refus(404, "compte.inconnu")
        if self.admins_locaux() == [u]:
            raise Refus(409, "compte.dernier_admin")
        self.stock.ecrire("DELETE FROM socle_comptes WHERE utilisateur=?", (u,))

    def _totp_ok(self, secret: str | None, code: str, cle: str) -> bool:
        code = (code or "").strip().replace(" ", "")
        if not secret or not code.isdigit() or len(code) != 6:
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

    # ----------------------------------------------------------------------------------------- connexion
    def _ticket(self, **d) -> str:
        t = secrets.token_urlsafe(24)
        with self._verrou:
            now = time.time()
            for k, v in list(self._tickets.items()):
                if v["exp"] < now:
                    self._tickets.pop(k, None)
            self._tickets[t] = {**d, "exp": now + 300}
        return t

    def _ouvrir_local(self, u: str, ip: str) -> Identite:
        self.stock.ecrire("UPDATE socle_comptes SET derniere=? WHERE utilisateur=?", (time.time(), u))
        r = self.stock.lire("SELECT role FROM socle_comptes WHERE utilisateur=?", (u,))
        self.audit.ecrire(u, "local", "auth.login", u, None, "ok", ip)
        return Identite(u, r[0]["role"], "local")

    def connexion(self, utilisateur: str, mdp: str, code_totp: str, ip: str) -> Identite | dict:
        """Compte local si le nom en est un, sinon Active Directory (si activé).
        -> Identite (session ouverte) ou {"etape": "totp" | "totp_enrolement", "ticket", …} (deuxième écran)."""
        self.freiner(ip)
        utilisateur = (utilisateur or "").strip()
        if not utilisateur or not mdp or len(utilisateur) > 256 or len(mdp) > 1024:
            self.echec(ip, utilisateur, motif="vide")
            raise Refus(401, "auth.refus")
        r = self.stock.lire("SELECT hash, totp_secret, totp_etat FROM socle_comptes WHERE utilisateur=?", (utilisateur,))
        if r:
            c = r[0]
            if not verifier_mdp(mdp, c["hash"]):
                self.echec(ip, utilisateur, motif="mot de passe")
                raise Refus(401, "auth.refus")
            if c["totp_etat"] == "on":
                if not code_totp:
                    return {"etape": "totp", "ticket": self._ticket(u=utilisateur, ip=ip, mode="code")}
                if not self._totp_ok(c["totp_secret"], code_totp, utilisateur):
                    self.echec(ip, utilisateur, motif="totp")
                    raise Refus(401, "auth.totp_faux")
            elif c["totp_etat"] == "pending":
                sec = totp_nouveau()
                return {"etape": "totp_enrolement", "ticket": self._ticket(u=utilisateur, ip=ip, mode="enrolement",
                                                                           secret=sec),
                        **self._bloc_totp(sec, utilisateur)}
            return self._ouvrir_local(utilisateur, ip)
        cfg = self.ad_cfg()
        if not (cfg["actif"] and cfg["serveurs"]):
            self.echec(ip, utilisateur, motif="inconnu")
            raise Refus(401, "auth.refus")
        try:
            nom, groupes = self.ad_authentifier(cfg, utilisateur, mdp)
        except Refus as e:
            if e.code == 401:
                self.echec(ip, utilisateur, "ad", e.cle)
            raise
        role = role_des_groupes(groupes, cfg)
        if not role:
            self.audit.ecrire(nom, "ad", "auth.refus", nom, {"motif": "groupe"}, "echec", ip)
            raise Refus(403, "auth.ad_groupe", nom=self.nom,
                        groupes=", ".join(cfg["groupes_admin"] + cfg["groupes_operateur"] + cfg["groupes_lecture"]))
        self.audit.ecrire(nom, "ad", "auth.login", nom, {"role": role}, "ok", ip)
        return Identite(nom, role, "ad", groupes)

    def connexion_totp(self, ticket: str, code: str, ip: str) -> Identite:
        self.freiner(ip)
        with self._verrou:
            t = self._tickets.get(ticket or "")
        if not t or t["exp"] < time.time():
            raise Refus(401, "auth.ticket")
        u = t["u"]
        if t["mode"] == "enrolement":
            if not self._totp_ok(t["secret"], code, u + ":enrolement"):
                self.echec(ip, u, motif="totp")
                raise Refus(401, "auth.totp_faux")
            self.stock.ecrire("UPDATE socle_comptes SET totp_secret=?, totp_etat='on' WHERE utilisateur=?", (t["secret"], u))
            self.audit.ecrire(u, "local", "account.totp_enable", u, None, "ok", ip)
        else:
            r = self.stock.lire("SELECT totp_secret FROM socle_comptes WHERE utilisateur=? AND totp_etat='on'", (u,))
            if not r or not self._totp_ok(r[0]["totp_secret"], code, u):
                self.echec(ip, u, motif="totp")
                raise Refus(401, "auth.totp_faux")
        with self._verrou:
            self._tickets.pop(ticket, None)
        return self._ouvrir_local(u, ip)

    # ----------------------------------------------------------------------------------------- mon compte
    def moi(self, ident: Identite) -> dict:
        d = ident.dict()
        if ident.methode == "local":
            r = self.stock.lire("SELECT totp_etat, origine, cree FROM socle_comptes WHERE utilisateur=?", (ident.utilisateur,))
            if r:
                d.update(totp=r[0]["totp_etat"] == "on", doit_changer_mdp=r[0]["origine"] == "fichier")
        return d

    def _local(self, ident: Identite):
        if ident.methode != "local":
            raise Refus(400, "compte.local_seul")
        r = self.stock.lire("SELECT * FROM socle_comptes WHERE utilisateur=?", (ident.utilisateur,))
        if not r:
            raise Refus(404, "compte.inconnu")
        return r[0]

    def changer_mdp(self, ident: Identite, actuel, nouveau, confirmation, ip: str) -> None:
        self.freiner(ip)
        c = self._local(ident)
        if not isinstance(actuel, str) or not verifier_mdp(actuel, c["hash"]):
            self.echec(ip, ident.utilisateur, motif="mot de passe actuel")
            raise Refus(401, "compte.mdp_actuel")
        self._valider(ident.utilisateur, nouveau, confirmation)
        self.stock.ecrire("UPDATE socle_comptes SET hash=?, origine='web' WHERE utilisateur=?",
                          (hacher(nouveau), ident.utilisateur))

    def totp_debut(self, ident: Identite) -> dict:
        c = self._local(ident)
        if c["totp_etat"] == "on":
            raise Refus(409, "totp.deja")
        sec = totp_nouveau()
        with self._verrou:
            self._totp_attente[ident.utilisateur] = (time.time() + 900, sec)
        return self._bloc_totp(sec, ident.utilisateur)

    def totp_activer(self, ident: Identite, code: str, ip: str) -> None:
        self.freiner(ip)
        self._local(ident)
        with self._verrou:
            a = self._totp_attente.get(ident.utilisateur)
        if not a or a[0] < time.time():
            raise Refus(400, "enrol.expire")
        if not self._totp_ok(a[1], code, ident.utilisateur + ":activation"):
            self.echec(ip, ident.utilisateur, motif="totp")
            raise Refus(401, "auth.totp_faux")
        self.stock.ecrire("UPDATE socle_comptes SET totp_secret=?, totp_etat='on' WHERE utilisateur=?",
                          (a[1], ident.utilisateur))
        with self._verrou:
            self._totp_attente.pop(ident.utilisateur, None)

    def totp_desactiver(self, ident: Identite, code: str, ip: str) -> None:
        self.freiner(ip)
        c = self._local(ident)
        if c["totp_etat"] != "on":
            raise Refus(409, "totp.absente")
        if not self._totp_ok(c["totp_secret"], code, ident.utilisateur):
            self.echec(ip, ident.utilisateur, motif="totp")
            raise Refus(401, "auth.totp_faux")
        self.stock.ecrire("UPDATE socle_comptes SET totp_secret=NULL, totp_etat='off' WHERE utilisateur=?",
                          (ident.utilisateur,))

    # ----------------------------------------------------------------------------------------- assistant
    def setup_status(self) -> dict:
        etapes = (["code"] if self.besoin_enrolement() else []) + ["account", "totp", "access", "done"]
        return {"needs_enrollment": self.besoin_enrolement(), "hostname": self.appli.hote or self.nom,
                "admin_user": self.appli.admin_user, "totp_default": True, "local": True, "steps": etapes,
                "enrolment_hint": self.appli.ou_code}

    def _session_setup(self, s: str) -> dict:
        with self._verrou:
            d = self._setup.get(s or "")
        if not d or d["exp"] < time.time():
            raise Refus(400, "enrol.expire")
        return d

    def setup_start(self, code: str, ip: str) -> dict:
        self.freiner(ip)
        if not self.besoin_enrolement():
            raise Refus(409, "enrol.deja_fait")
        attendu = self.code_enrolement().replace("-", "")
        recu = re.sub(r"[\s-]", "", code or "").upper()
        if not hmac.compare_digest(attendu, recu):
            self.echec(ip, "", "setup", "code d'enrôlement")
            raise Refus(401, "enrol.code_faux", ou=self.appli.ou_code)
        s = secrets.token_urlsafe(24)
        with self._verrou:
            now = time.time()
            for k, v in list(self._setup.items()):
                if v["exp"] < now:
                    self._setup.pop(k, None)
            self._setup[s] = {"exp": now + 900, "u": None, "ip": ip}
        return {"session": s}

    def setup_account(self, s: str, u, mdp, totp: bool, confirmation, ip: str) -> dict:
        d = self._session_setup(s)
        if d["u"]:
            raise Refus(409, "enrol.deja_fait")
        if not self.besoin_enrolement():
            raise Refus(409, "enrol.deja_fait")
        self._valider(u, mdp, confirmation)
        self._inserer(u, mdp, "admin", "off", "setup")
        self.effacer_secret("enroll-code")
        d["u"] = u
        self.audit.ecrire(u, "setup", "account.create", u, {"role": "admin", "totp": bool(totp)}, "ok", ip)
        log.info("compte administrateur « %s » créé par l'assistant", u)
        if not totp:
            return {}
        sec = totp_nouveau()
        d["secret"] = sec
        return self._bloc_totp(sec, u)

    def setup_totp(self, s: str, code: str, ip: str) -> None:
        self.freiner(ip)
        d = self._session_setup(s)
        if not d.get("u") or not d.get("secret"):
            raise Refus(400, "enrol.expire")
        if not self._totp_ok(d["secret"], code, d["u"] + ":setup"):
            self.echec(ip, d["u"], "setup", "totp")
            raise Refus(401, "auth.totp_faux")
        self.stock.ecrire("UPDATE socle_comptes SET totp_secret=?, totp_etat='on' WHERE utilisateur=?", (d["secret"], d["u"]))
        d["secret"] = None
        self.audit.ecrire(d["u"], "setup", "account.totp_enable", d["u"], None, "ok", ip)

    def setup_identite(self, s: str) -> Identite:
        d = self._session_setup(s)
        if not d.get("u"):
            raise Refus(400, "enrol.expire")
        if d.get("secret"):
            raise Refus(401, "auth.totp_requis")
        return Identite(d["u"], "admin", "local")

    def setup_finish(self, s: str, ip: str) -> Identite:
        ident = self.setup_identite(s)
        with self._verrou:
            self._setup.pop(s, None)
        return self._ouvrir_local(ident.utilisateur, ip)

    # ----------------------------------------------------------------------------------------- console (secours)
    def reset_admin(self) -> str:
        admins = self.admins_locaux()
        self.stock.transaction([("DELETE FROM socle_comptes WHERE role='admin'", ()),
                                ("INSERT INTO socle_reglages (cle, valeur) VALUES ('session_gen', ?) ON CONFLICT(cle) "
                                 "DO UPDATE SET valeur=excluded.valeur", (str(self.generation() + 1),))])
        code = self.code_enrolement(nouveau=True)
        self.audit.ecrire("console", "console", "admin.reset", ",".join(admins), {"comptes": admins})
        return code

    # ----------------------------------------------------------------------------------------- Active Directory
    def _ad_serveurs(self, cfg: dict):
        import ssl

        from ldap3 import FIRST, Server, ServerPool, Tls
        tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_data=cfg["ca_pem"] or None) if cfg["verifier_tls"] \
            else Tls(validate=ssl.CERT_NONE)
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
            raise Refus(503, "acces.ad_injoignable", e=str(e))

    def ad_authentifier(self, cfg: dict, utilisateur: str, mdp: str) -> tuple[str, list[str]]:
        from ldap3 import SUBTREE
        from ldap3.utils.conv import escape_filter_chars
        if not mdp:
            raise Refus(401, "auth.refus")       # une liaison sans mot de passe « réussit » (anonyme)
        liaison = self.lire_secret("ad-liaison")
        if not liaison:
            raise Refus(503, "acces.ad_mdp")
        pool = self._ad_serveurs(cfg)
        svc = self._ad_lier(cfg, pool, cfg["compte_liaison"], liaison)
        if svc is None:
            raise Refus(503, "acces.ad_liaison")
        try:
            nom = utilisateur.split("\\", 1)[-1]
            attr = "userPrincipalName" if "@" in nom and cfg["attribut_utilisateur"] == "sAMAccountName" \
                else cfg["attribut_utilisateur"]
            filtre = (f"(&(objectClass=user)(objectCategory=person)({attr}={escape_filter_chars(nom)})"
                      f"(!(userAccountControl:1.2.840.113556.1.4.803:=2)))")
            svc.search(cfg["base_dn"], filtre, SUBTREE, attributes=["sAMAccountName", "distinguishedName"], size_limit=2)
            trouves = [e for e in svc.entries if e.entry_dn]
            if len(trouves) != 1:
                raise Refus(401, "auth.refus")
            dn = trouves[0].entry_dn
            sam = (trouves[0].entry_attributes_as_dict.get("sAMAccountName") or [nom])[0]
            moi = self._ad_lier(cfg, pool, dn, mdp)
            if moi is None:
                raise Refus(401, "auth.refus")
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
            raise Refus(422, "acces.ad_renseigner")
        liaison = self.lire_secret("ad-liaison")
        if not liaison:
            raise Refus(422, "acces.ad_mdp")
        t0 = time.time()
        pool = self._ad_serveurs(cfg)
        svc = self._ad_lier(cfg, pool, cfg["compte_liaison"], liaison)
        if svc is None:
            raise Refus(400, "acces.ad_liaison")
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
            raise Refus(503, "acces.oidc_injoignable", e=str(e))
        if m.get("issuer", "").rstrip("/") != em:
            raise Refus(503, "acces.oidc_annonce", e=str(m.get("issuer")))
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
            raise Refus(422, "acces.oidc_emetteur")
        self._meta.pop(cfg["emetteur"].rstrip("/"), None)
        m = self._decouverte(cfg)
        return {"ok": True, "emetteur": m["issuer"], "autorisation": m["authorization_endpoint"],
                "secret_defini": bool(self.lire_secret("oidc-client-secret"))}

    def oidc_url(self, base: str, suivant: str) -> str:
        cfg = self.oidc_cfg()
        if not cfg["actif"] or not cfg["emetteur"]:
            raise Refus(400, "auth.oidc_inactif")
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
                raise Refus(429, "auth.trop_cnx")
            self._etats[etat] = (now + 600, suivant, verif)
        p = {"response_type": "code", "client_id": cfg["client_id"], "redirect_uri": base + "/auth/callback",
             "scope": cfg["portees"], "state": etat, "code_challenge": defi, "code_challenge_method": "S256"}
        return f"{m['authorization_endpoint']}?{urllib.parse.urlencode(p)}"

    def oidc_retour(self, base: str, code: str, etat: str, ip: str) -> tuple[Identite, str]:
        cfg = self.oidc_cfg()
        with self._verrou:
            e = self._etats.pop(etat or "", None)
        if not e or e[0] < time.time():
            raise Refus(400, "auth.oidc_retour")
        sec = self.lire_secret("oidc-client-secret")
        if not sec:
            raise Refus(503, "acces.oidc_secret")
        m = self._decouverte(cfg)
        try:
            with httpx.Client(timeout=15) as c:
                r = c.post(m["token_endpoint"], data={
                    "grant_type": "authorization_code", "code": code, "redirect_uri": base + "/auth/callback",
                    "client_id": cfg["client_id"], "client_secret": sec, "code_verifier": e[2]})
        except httpx.HTTPError as x:
            raise Refus(503, "acces.oidc_injoignable", e=str(x))
        if r.status_code != 200:
            raise Refus(401, "auth.oidc_echange", code=r.status_code)
        idt = r.json().get("id_token") or ""
        try:
            cle = m["_jwks"].get_signing_key_from_jwt(idt)
            claims = jwt.decode(idt, cle.key, algorithms=["RS256", "ES256", "PS256"], audience=cfg["client_id"],
                                issuer=m["issuer"])
        except jwt.PyJWTError as x:
            raise Refus(401, "auth.oidc_jeton", e=str(x))
        groupes = claims.get(cfg["claim_groupes"]) or []
        groupes = [groupes] if isinstance(groupes, str) else [str(g) for g in groupes]
        qui = str(claims.get(cfg["claim_utilisateur"]) or claims.get("email") or claims["sub"])
        role = role_des_groupes(groupes, cfg)
        if not role:
            self.audit.ecrire(qui, "oidc", "auth.refus", qui, {"motif": "groupe"}, "echec", ip)
            raise Refus(403, "auth.oidc_groupe", nom=self.nom,
                        groupes=", ".join(cfg["groupes_admin"] + cfg["groupes_operateur"] + cfg["groupes_lecture"]))
        self.audit.ecrire(qui, "oidc", "auth.login", qui, {"role": role}, "ok", ip)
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
