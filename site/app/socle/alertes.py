# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Alertes (socle § 3.3 point 6, modèle kstore agent/alertes.py) : problèmes en cours, serveur d'envoi,
destinataires, e-mail d'essai, rapport programmé.

Serveurs d'envoi :
- relais SMTP : hôte, port, STARTTLS / TLS / aucun chiffrement, authentification facultative ;
- Gmail : smtp.gmail.com 587 STARTTLS, compte avec validation en deux étapes et mot de passe d'application ;
- Microsoft 365 / Outlook.com : smtp.office365.com / smtp-mail.outlook.com 587 STARTTLS, OAuth 2.0 (SASL XOAUTH2),
  portée `https://outlook.office.com/SMTP.Send offline_access`, flux « code d'appareil » (aucune URI de redirection) :
  l'administrateur ouvre la page Microsoft, saisit le code, puis confirme dans l'interface ; le jeton de
  rafraîchissement est gardé dans <données>/secrets (0600).
Problèmes : l'appli fournit `verifier() -> [{cle, niveau, code, params}]` et les gabarits de titres FR/EN ; la boucle
(1 min) envoie un e-mail à l'apparition d'un problème (pas de rappel tant qu'il reste ouvert), l'acquittement est
noté avec son auteur. Rapport programmé : tous les jours à l'heure dite (heure du conteneur), texte fourni par l'appli.
"""
from __future__ import annotations

import asyncio
import base64
import json
import logging
import re
import smtplib
import ssl
import time
from datetime import datetime
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

import httpx

from .messages import Refus

log = logging.getLogger("socle.alertes")

FOURNISSEURS = {
    "relais": {"serveur": "", "port": 25, "securite": "starttls", "auth": "aucune"},
    "gmail": {"serveur": "smtp.gmail.com", "port": 587, "securite": "starttls", "auth": "login"},
    "microsoft365": {"serveur": "smtp.office365.com", "port": 587, "securite": "starttls", "auth": "xoauth2",
                     "tenant": "organizations"},
    "outlook": {"serveur": "smtp-mail.outlook.com", "port": 587, "securite": "starttls", "auth": "xoauth2",
                "tenant": "consumers"},
}
AUTORITE = "https://login.microsoftonline.com"
PORTEE = "https://outlook.office.com/SMTP.Send offline_access"
DEFAUT = {"actif": False, "fournisseur": "relais", "serveur": "", "port": 25, "securite": "starttls", "auth": "aucune",
          "utilisateur": "", "expediteur": "", "destinataires": [], "langue": "fr", "verifier_tls": True,
          "oauth_tenant": "", "oauth_client_id": "",
          "rapport": {"actif": False, "heure": "08:00"}}
_EMAIL = re.compile(r"^[^@\s<>,;]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}$")
_HOTE = re.compile(r"^[A-Za-z0-9.-]{1,253}$|^\[?[0-9a-fA-F:.]{2,45}\]?$")
SECRETS = ("smtp-password", "oauth-refresh-token")


class Alertes:
    def __init__(self, nom: str, stock, acces, audit, titres: dict | None = None):
        self.nom = nom
        self.stock = stock
        self.acces = acces
        self.audit = audit
        self.titres = titres or {}          # code -> (gabarit fr, gabarit en)
        self.verifier = None                # fourni par l'appli : () -> [problèmes]
        self.rapport_texte = None           # fourni par l'appli : (langue) -> (sujet, texte)
        self._appareil: dict | None = None
        self._jeton: tuple[float, str] | None = None

    # ------------------------------------------------------------------ réglages
    def cfg(self) -> dict:
        c = json.loads(json.dumps(DEFAUT))
        c.update(self.stock.reglage("alertes", {}) or {})
        return c

    def publique(self) -> dict:
        c = self.cfg()
        rt = self.acces.lire_secret("oauth-refresh-token")
        return {**c, "mot_de_passe_defini": bool(self.acces.lire_secret("smtp-password")),
                "oauth_connecte": bool(rt), "fournisseurs": FOURNISSEURS, "problemes": self.problemes(),
                "dernier_rapport": self.stock.reglage("alertes_dernier_rapport")}

    def poser(self, corps: dict, ecrire: bool = True) -> dict:
        c = self.cfg()
        if "fournisseur" in corps:
            f = corps["fournisseur"]
            if f not in FOURNISSEURS:
                raise Refus(422, "champ.choix", champ="fournisseur", choix=", ".join(FOURNISSEURS))
            if f != c["fournisseur"]:
                pre = FOURNISSEURS[f]
                c.update({k: v for k, v in pre.items() if k != "tenant"})
                if "tenant" in pre:
                    c["oauth_tenant"] = pre["tenant"]
            c["fournisseur"] = f
        for k in ("serveur", "utilisateur", "expediteur", "oauth_tenant", "oauth_client_id"):
            if k in corps:
                v = corps[k]
                if not isinstance(v, str) or len(v) > 255 or any(ord(x) < 32 for x in v):
                    raise Refus(422, "champ.texte", champ=k, n=255)
                c[k] = v.strip()
        if c["serveur"] and not _HOTE.match(c["serveur"]):
            raise Refus(422, "alertes.serveur")
        if "port" in corps:
            p = corps["port"]
            if not isinstance(p, int) or isinstance(p, bool) or not 1 <= p <= 65535:
                raise Refus(422, "alertes.port")
            c["port"] = p
        for k, choix in (("securite", ("starttls", "tls", "aucune")), ("auth", ("aucune", "login", "xoauth2")),
                         ("langue", ("fr", "en"))):
            if k in corps:
                if corps[k] not in choix:
                    raise Refus(422, "champ.choix", champ=k, choix=", ".join(choix))
                c[k] = corps[k]
        for k in ("actif", "verifier_tls"):
            if k in corps:
                if not isinstance(corps[k], bool):
                    raise Refus(422, "champ.booleen", champ=k)
                c[k] = corps[k]
        if "destinataires" in corps:
            d = corps["destinataires"]
            if not isinstance(d, list) or len(d) > 20:
                raise Refus(422, "alertes.dest")
            for a in d:
                if not isinstance(a, str) or not _EMAIL.match(a.strip()):
                    raise Refus(422, "champ.email", champ="destinataires", v=repr(a))
            c["destinataires"] = [a.strip() for a in d]
        if c["expediteur"] and not _EMAIL.match(c["expediteur"]):
            raise Refus(422, "champ.email", champ="expediteur", v=c["expediteur"])
        if "rapport" in corps:
            r = corps["rapport"]
            if not isinstance(r, dict):
                raise Refus(422, "champ.texte", champ="rapport", n=0)
            if "actif" in r:
                if not isinstance(r["actif"], bool):
                    raise Refus(422, "champ.booleen", champ="rapport.actif")
                c["rapport"]["actif"] = r["actif"]
            if "heure" in r:
                if not isinstance(r["heure"], str) or not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", r["heure"]):
                    raise Refus(422, "champ.choix", champ="rapport.heure", choix="HH:MM")
                c["rapport"]["heure"] = r["heure"]
        if c["actif"]:
            if not c["serveur"]:
                raise Refus(422, "alertes.serveur")
            if not c["destinataires"]:
                raise Refus(422, "alertes.dest")
        if ecrire:
            self.stock.poser("alertes", c)
            self._jeton = None
        return c

    def poser_secret(self, valeur) -> None:
        if not isinstance(valeur, str) or len(valeur) > 500:
            raise Refus(422, "champ.texte", champ="mot_de_passe", n=500)
        if valeur:
            self.acces.ecrire_secret("smtp-password", valeur)
        else:
            self.acces.effacer_secret("smtp-password")

    # ------------------------------------------------------------------ OAuth 2.0 (Microsoft, code d'appareil)
    def _oauth_cfg(self) -> dict:
        c = self.cfg()
        if c["auth"] != "xoauth2" or not c["oauth_tenant"] or not c["oauth_client_id"]:
            raise Refus(422, "alertes.oauth_cfg")
        return c

    def _post(self, quoi: str, c: dict, data: dict) -> tuple[int, dict]:
        url = f"{AUTORITE}/{c['oauth_tenant']}/oauth2/v2.0/{quoi}"
        try:
            with httpx.Client(timeout=20) as h:
                r = h.post(url, data=data)
            return r.status_code, r.json()
        except (httpx.HTTPError, ValueError) as e:
            raise Refus(503, "alertes.oauth_ko", e=str(e)[:200])

    def oauth_debut(self) -> dict:
        c = self._oauth_cfg()
        code, r = self._post("devicecode", c, {"client_id": c["oauth_client_id"], "scope": PORTEE})
        if code != 200:
            raise Refus(400, "alertes.oauth_ko", e=r.get("error_description") or r.get("error") or code)
        self._appareil = {"device_code": r["device_code"], "exp": time.time() + int(r.get("expires_in", 900))}
        return {"user_code": r["user_code"], "verification_uri": r["verification_uri"], "expire": r.get("expires_in")}

    def oauth_fin(self) -> dict:
        c = self._oauth_cfg()
        a = self._appareil
        if not a or a["exp"] < time.time():
            raise Refus(400, "enrol.expire")
        code, r = self._post("token", c, {"grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                                          "client_id": c["oauth_client_id"], "device_code": a["device_code"]})
        if code != 200:
            if r.get("error") in ("authorization_pending", "slow_down"):
                raise Refus(409, "alertes.oauth_attente")
            raise Refus(400, "alertes.oauth_ko", e=r.get("error_description") or r.get("error") or code)
        self.acces.ecrire_secret("oauth-refresh-token", r["refresh_token"])
        self._jeton = (time.time() + int(r.get("expires_in", 3600)) - 120, r["access_token"])
        self._appareil = None
        return {"ok": True}

    def oauth_oublier(self) -> None:
        self.acces.effacer_secret("oauth-refresh-token")
        self._jeton = None

    def _jeton_acces(self, c: dict) -> str:
        if self._jeton and self._jeton[0] > time.time():
            return self._jeton[1]
        rt = self.acces.lire_secret("oauth-refresh-token")
        if not rt:
            raise Refus(422, "alertes.oauth_cfg")
        code, r = self._post("token", c, {"grant_type": "refresh_token", "client_id": c["oauth_client_id"],
                                          "refresh_token": rt, "scope": PORTEE})
        if code != 200:
            raise Refus(400, "alertes.oauth_ko", e=r.get("error_description") or r.get("error") or code)
        if r.get("refresh_token"):
            self.acces.ecrire_secret("oauth-refresh-token", r["refresh_token"])
        self._jeton = (time.time() + int(r.get("expires_in", 3600)) - 120, r["access_token"])
        return r["access_token"]

    # ------------------------------------------------------------------ envoi
    def envoyer(self, sujet: str, texte: str, c: dict | None = None) -> None:
        c = c or self.cfg()
        if not c["serveur"] or not c["destinataires"]:
            raise Refus(422, "alertes.dest" if c["serveur"] else "alertes.serveur")
        m = EmailMessage()
        m["From"] = c["expediteur"] or c["utilisateur"] or f"{self.nom}@localhost"
        m["To"] = ", ".join(c["destinataires"])
        m["Subject"] = f"[{self.nom}] {sujet}"
        m["Date"] = formatdate(localtime=True)
        m["Message-ID"] = make_msgid(domain=self.nom)
        m.set_content(texte)
        ctx = ssl.create_default_context()
        if not c["verifier_tls"]:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            if c["securite"] == "tls":
                s = smtplib.SMTP_SSL(c["serveur"], c["port"], timeout=20, context=ctx)
            else:
                s = smtplib.SMTP(c["serveur"], c["port"], timeout=20)
            with s:
                s.ehlo()
                if c["securite"] == "starttls":
                    s.starttls(context=ctx)
                    s.ehlo()
                if c["auth"] == "login":
                    s.login(c["utilisateur"], self.acces.lire_secret("smtp-password"))
                elif c["auth"] == "xoauth2":
                    brut = f"user={c['utilisateur']}\x01auth=Bearer {self._jeton_acces(c)}\x01\x01"
                    code, rep = s.docmd("AUTH", "XOAUTH2 " + base64.b64encode(brut.encode()).decode())
                    if code != 235:
                        raise smtplib.SMTPAuthenticationError(code, rep)
                s.send_message(m)
        except (smtplib.SMTPException, OSError, ssl.SSLError) as e:
            raise Refus(502, "alertes.envoi", e=str(e)[:300] or e.__class__.__name__)

    def essai(self, ident) -> dict:
        c = self.cfg()
        fr = c["langue"] != "en"
        self.envoyer("E-mail d'essai" if fr else "Test e-mail",
                     (f"E-mail d'essai envoyé par {ident.utilisateur} depuis {self.nom}." if fr else
                      f"Test e-mail sent by {ident.utilisateur} from {self.nom}."), c)
        return {"ok": True, "destinataires": c["destinataires"]}

    # ------------------------------------------------------------------ problèmes
    def titre(self, code: str, params: dict, langue: str) -> str:
        g = self.titres.get(code)
        if not g:
            return code
        s = g[1] if langue == "en" else g[0]
        try:
            return s.format(**params)
        except (KeyError, IndexError):
            return s

    def problemes(self) -> list[dict]:
        sortie = []
        for r in self.stock.lire("SELECT * FROM socle_problemes ORDER BY depuis DESC"):
            d = dict(r)
            d["params"] = json.loads(d["params"] or "{}")
            d["titre_fr"] = self.titre(d["code"], d["params"], "fr")
            d["titre_en"] = self.titre(d["code"], d["params"], "en")
            sortie.append(d)
        return sortie

    def acquitter(self, cle: str, ident) -> None:
        self.stock.ecrire("UPDATE socle_problemes SET acquitte=? WHERE cle=?", (ident.utilisateur, cle))

    def tour(self) -> None:
        """Un passage : problèmes de l'appli -> table ; e-mail pour chaque nouveau ; rapport du jour."""
        if not self.verifier:
            return
        now = time.time()
        actuels = {p["cle"]: p for p in self.verifier()}
        connus = {r["cle"]: r for r in self.stock.lire("SELECT cle FROM socle_problemes")}
        for cle in connus.keys() - actuels.keys():
            self.stock.ecrire("DELETE FROM socle_problemes WHERE cle=?", (cle,))
        c = self.cfg()
        for cle, p in actuels.items():
            if cle in connus:
                self.stock.ecrire("UPDATE socle_problemes SET vu=?, params=? WHERE cle=?",
                                  (now, json.dumps(p.get("params", {})), cle))
                continue
            self.stock.ecrire("INSERT INTO socle_problemes (cle, niveau, code, params, depuis, vu) VALUES (?,?,?,?,?,?)",
                              (cle, p.get("niveau", "warn"), p["code"], json.dumps(p.get("params", {})), now, now))
            if c["actif"]:
                try:
                    self.envoyer(self.titre(p["code"], p.get("params", {}), c["langue"]),
                                 self.titre(p["code"], p.get("params", {}), c["langue"]) + "\n", c)
                    self.stock.ecrire("UPDATE socle_problemes SET envoye=? WHERE cle=?", (now, cle))
                except Refus as e:
                    log.warning("alerte non envoyée (%s) : %s", cle, e.message)
        self._rapport(c)

    def _rapport(self, c: dict) -> None:
        r = c["rapport"]
        if not (c["actif"] and r["actif"] and self.rapport_texte):
            return
        maint = datetime.now()
        jour = maint.strftime("%F")
        if maint.strftime("%H:%M") < r["heure"] or self.stock.reglage("alertes_dernier_rapport") == jour:
            return
        self.stock.poser("alertes_dernier_rapport", jour)
        sujet, texte = self.rapport_texte(c["langue"])
        try:
            self.envoyer(sujet, texte, c)
        except Refus as e:
            log.warning("rapport non envoyé : %s", e.message)

    async def boucle(self) -> None:
        while True:
            try:
                await asyncio.to_thread(self.tour)
            except Exception:
                log.exception("tour des alertes en échec")
            await asyncio.sleep(60)
