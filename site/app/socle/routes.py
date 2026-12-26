# SPDX-License-Identifier: AGPL-3.0-or-later
"""Routes communes /api/v1/* (socle § 2.3 et § 3.4) + alias des chemins 1.x (/api/acces/*, /api/moi, /api/a-propos,
/api/maj) servis une version, avec l'en-tête `Deprecation: true`. Middleware : CSRF (X-Requested-With: <appli> sur
toute écriture par cookie), identité, rôle minimum par route, langue de la requête, en-têtes de sécurité."""
from __future__ import annotations

import asyncio
import contextvars
import json
import secrets
import time
import urllib.parse
from pathlib import Path

from fastapi import Request
from fastapi.responses import JSONResponse, RedirectResponse, Response

from . import systeme
from .acces import DUREE_MAX, NIVEAU, ROLES, Identite, verifier_mdp
from .messages import Refus, langue_requete, texte

LANGUE: contextvars.ContextVar[str] = contextvars.ContextVar("langue", default="en")
LIBELLES_ROLE = {"reader": ("Lecture", "Read-only"), "operator": ("Opérateur", "Operator"),
                 "admin": ("Administrateur", "Administrator")}

PUBLIQUES_SOCLE = {
    "/api/v1/auth/methods", "/api/v1/auth/login", "/api/v1/auth/totp", "/api/v1/auth/logout", "/api/v1/about",
    "/api/v1/setup/status", "/api/v1/setup/start", "/api/v1/setup/account", "/api/v1/setup/totp",
    "/api/v1/setup/access", "/api/v1/setup/access/test", "/api/v1/setup/finish", "/auth/oidc", "/auth/callback",
    # alias 1.x
    "/api/acces/etat", "/api/acces/connexion", "/api/acces/deconnexion", "/api/acces/installation/debut",
    "/api/acces/installation/fin", "/api/a-propos",
}
ALIAS_1X = ("/api/acces/", "/api/moi", "/api/a-propos", "/api/maj")


def langue() -> str:
    return LANGUE.get()


def _ip(request: Request) -> str:
    return request.client.host if request.client else "?"


async def _corps(request: Request) -> dict:
    try:
        c = await request.json()
    except Exception:
        c = None
    if not isinstance(c, dict):
        raise Refus(400, "corps.json")
    return c


def installer(app, socle) -> None:
    nom = socle.appli.nom
    acc = socle.acces
    socle.demarre = socle.demarre or time.time()

    def https(request: Request) -> bool:
        return (request.headers.get("x-forwarded-proto") or request.url.scheme) == "https"

    def poser_cookie(rep: Response, request: Request, valeur: str) -> None:
        rep.set_cookie(socle.appli.cookie, valeur, httponly=True, secure=https(request), samesite="strict",
                       max_age=DUREE_MAX, path="/")

    async def th(f, *a):
        return await asyncio.to_thread(f, *a)

    def ident_de(request: Request) -> Identite:
        return request.state.identite

    def session(request: Request, ident: Identite) -> JSONResponse:
        rep = JSONResponse({"ok": True, **acc.moi(ident), "role_libelle": LIBELLES_ROLE[ident.role][langue() == "en"]})
        poser_cookie(rep, request, acc.cookie_session(ident))
        return rep

    def audit(request: Request, action: str, objet: str = "", detail=None, resultat: str = "ok"):
        i = getattr(request.state, "identite", None)
        socle.audit.ecrire(i.utilisateur if i else "?", i.methode if i else "", action, objet, detail, resultat, _ip(request))

    def reauth(ident: Identite, valeur) -> None:
        """Action destructive d'un compte local : mot de passe ou code TOTP (socle § 3.4, auth.reauth)."""
        if ident.methode != "local":
            return
        r = socle.stock.lire("SELECT hash, totp_secret, totp_etat FROM socle_comptes WHERE utilisateur=?",
                             (ident.utilisateur,))
        v = valeur if isinstance(valeur, str) else ""
        if r and v and (verifier_mdp(v, r[0]["hash"]) or
                        (r[0]["totp_etat"] == "on" and acc._totp_ok(r[0]["totp_secret"], v, ident.utilisateur))):
            return
        raise Refus(401, "auth.reauth")

    # ------------------------------------------------------------------ middleware et erreurs
    @app.exception_handler(Refus)
    async def refus(request: Request, e: Refus):
        return JSONResponse(e.corps(langue()), status_code=e.code)

    publiques = PUBLIQUES_SOCLE | socle.publiques

    @app.middleware("http")
    async def garde(request: Request, suite):
        LANGUE.set(langue_requete(request.headers, socle.appli.langue_defaut))
        chemin = request.url.path
        request.state.identite = None
        porteur = (request.headers.get("authorization") or "")[:7].lower() == "bearer "
        if request.method not in ("GET", "HEAD", "OPTIONS") and not porteur \
                and request.headers.get("x-requested-with") != nom:
            return JSONResponse(Refus(403, "auth.csrf", nom=nom).corps(langue()), status_code=403)
        renouveler = None
        if chemin.startswith("/api/") and chemin not in publiques:
            ident, renouveler = await th(acc.identifier, request.headers, request.cookies)
            if ident is None:
                return JSONResponse(Refus(401, "auth.requis").corps(langue()), status_code=401)
            requis = socle.role_requis(request.method, chemin)
            if not ident.au_moins(requis):
                lib = LIBELLES_ROLE[requis][langue() == "en"].lower()
                return JSONResponse(Refus(403, "auth.droit", role=lib).corps(langue()), status_code=403)
            request.state.identite = ident
        rep = await suite(request)
        if renouveler:
            poser_cookie(rep, request, renouveler)
        if chemin.startswith(ALIAS_1X) or chemin in socle.alias_1x:
            rep.headers["Deprecation"] = "true"
        rep.headers.setdefault("X-Content-Type-Options", "nosniff")
        rep.headers.setdefault("X-Frame-Options", "DENY")
        rep.headers.setdefault("Referrer-Policy", "same-origin")
        rep.headers.setdefault("Content-Security-Policy",
                               "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                               "script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
        return rep

    def route(methode: str, *chemins: str):
        def deco(f):
            for c in chemins:
                app.add_api_route(c, f, methods=[methode])
            return f
        return deco

    # ------------------------------------------------------------------ connexion
    @route("GET", "/api/v1/auth/methods")
    async def methodes(request: Request):
        ident, _ = await th(acc.identifier, request.headers, request.cookies)
        return {**await th(acc.methodes), "nom": nom, "hote": socle.appli.hote or request.url.hostname,
                "version": socle.appli.version, "connecte": acc.moi(ident) if ident else None}

    @route("POST", "/api/v1/auth/login")
    async def login(request: Request):
        c = await _corps(request)
        r = await th(acc.connexion, str(c.get("username") or c.get("utilisateur") or ""),
                     str(c.get("password") or c.get("mot_de_passe") or ""), str(c.get("totp") or ""), _ip(request))
        if isinstance(r, dict):
            return r
        return session(request, r)

    @route("POST", "/api/v1/auth/totp")
    async def login_totp(request: Request):
        c = await _corps(request)
        return session(request, await th(acc.connexion_totp, str(c.get("ticket", "")), str(c.get("code", "")), _ip(request)))

    @route("POST", "/api/v1/auth/logout", "/api/acces/deconnexion")
    async def logout(request: Request):
        ident, _ = await th(acc.identifier, request.headers, request.cookies)
        cfg = acc.oidc_cfg()
        base = acc.base_publique(cfg, request.headers, str(request.url))
        vers = await th(acc.oidc_deconnexion, base) if ident and ident.methode == "oidc" else base + "/"
        if ident:
            socle.audit.ecrire(ident.utilisateur, ident.methode, "auth.logout", ident.utilisateur, None, "ok", _ip(request))
        rep = JSONResponse({"ok": True, "redirection": vers})
        rep.delete_cookie(socle.appli.cookie, path="/")
        return rep

    @route("GET", "/auth/oidc")
    async def auth_oidc(request: Request, suivant: str = "/"):
        base = acc.base_publique(acc.oidc_cfg(), request.headers, str(request.url))
        return RedirectResponse(await th(acc.oidc_url, base, suivant), status_code=302)

    @route("GET", "/auth/callback")
    async def auth_callback(request: Request, code: str = "", state: str = "", error: str = ""):
        if error:
            return RedirectResponse("/?" + urllib.parse.urlencode(
                {"erreur": texte("auth.oidc_erreur", langue(), e=error[:200])}), status_code=302)
        base = acc.base_publique(acc.oidc_cfg(), request.headers, str(request.url))
        try:
            ident, suivant = await th(acc.oidc_retour, base, code, state, _ip(request))
        except Refus as e:      # retour navigateur : la page de connexion affiche le motif
            return RedirectResponse("/?" + urllib.parse.urlencode({"erreur": texte(e.cle, langue(), **e.params)}),
                                    status_code=302)
        rep = RedirectResponse(suivant, status_code=302)
        poser_cookie(rep, request, acc.cookie_session(ident))
        return rep

    # ------------------------------------------------------------------ mon compte
    @route("GET", "/api/v1/me", "/api/moi")
    async def moi(request: Request):
        i = ident_de(request)
        return {**await th(acc.moi, i), "role_libelle": LIBELLES_ROLE[i.role][langue() == "en"]}

    @route("POST", "/api/v1/me/password")
    async def me_mdp(request: Request):
        c = await _corps(request)
        i = ident_de(request)
        await th(acc.changer_mdp, i, c.get("current"), c.get("password"), c.get("confirmation"), _ip(request))
        audit(request, "account.password", i.utilisateur)
        return {"ok": True, "detail": texte("compte.mdp_change", langue()), "key": "compte.mdp_change"}

    @route("POST", "/api/v1/me/totp/start")
    async def me_totp_debut(request: Request):
        return await th(acc.totp_debut, ident_de(request))

    @route("POST", "/api/v1/me/totp/enable")
    async def me_totp_activer(request: Request):
        c = await _corps(request)
        i = ident_de(request)
        await th(acc.totp_activer, i, str(c.get("code", "")), _ip(request))
        audit(request, "account.totp_enable", i.utilisateur)
        return {"ok": True, "detail": texte("totp.active", langue()), "key": "totp.active"}

    @route("POST", "/api/v1/me/totp/disable")
    async def me_totp_desactiver(request: Request):
        c = await _corps(request)
        i = ident_de(request)
        await th(acc.totp_desactiver, i, str(c.get("code", "")), _ip(request))
        audit(request, "account.totp_disable", i.utilisateur)
        return {"ok": True, "detail": texte("totp.desactive", langue()), "key": "totp.desactive"}

    # ------------------------------------------------------------------ assistant de premier démarrage
    @route("GET", "/api/v1/setup/status")
    async def setup_status(request: Request):
        return {**await th(acc.setup_status), "hostname": socle.appli.hote or request.url.hostname}

    @route("POST", "/api/v1/setup/start")
    async def setup_start(request: Request):
        c = await _corps(request)
        return await th(acc.setup_start, str(c.get("code", "")), _ip(request))

    @route("POST", "/api/v1/setup/account")
    async def setup_account(request: Request):
        c = await _corps(request)
        return await th(acc.setup_account, str(c.get("session", "")), c.get("username"), c.get("password"),
                        bool(c.get("totp", True)), c.get("confirmation"), _ip(request))

    @route("POST", "/api/v1/setup/totp")
    async def setup_totp(request: Request):
        c = await _corps(request)
        await th(acc.setup_totp, str(c.get("session", "")), str(c.get("code", "")), _ip(request))
        return {"ok": True}

    @route("PUT", "/api/v1/setup/access")
    async def setup_access(request: Request):
        c = await _corps(request)
        i = await th(acc.setup_identite, str(c.get("session", "")))
        for quoi, f in (("oidc", acc.poser_oidc), ("ad", acc.poser_ad)):
            if isinstance(c.get(quoi), dict):
                await th(f, c[quoi])
                socle.audit.ecrire(i.utilisateur, "setup", f"access.{quoi}", quoi, _sans_secrets(c[quoi]), "ok", _ip(request))
        return {"ok": True, "access": await th(acc.config_publique)}

    @route("POST", "/api/v1/setup/access/test")
    async def setup_access_test(request: Request):
        c = await _corps(request)
        await th(acc.setup_identite, str(c.get("session", "")))
        if c.get("kind") == "oidc":
            return await th(acc.oidc_tester)
        u = c.get("username") or None
        return await th(acc.ad_tester, str(u) if u else None, str(c.get("password", "")))

    @route("POST", "/api/v1/setup/finish")
    async def setup_finish(request: Request):
        c = await _corps(request)
        return session(request, await th(acc.setup_finish, str(c.get("session", "")), _ip(request)))

    # ------------------------------------------------------------------ accès & sécurité
    @route("GET", "/api/v1/access", "/api/acces/config")
    async def access(request: Request):
        return await th(acc.config_publique)

    @route("PUT", "/api/v1/access/oidc", "/api/acces/oidc")
    async def access_oidc(request: Request):
        c = await _corps(request)
        await th(acc.poser_oidc, c)
        audit(request, "access.oidc", "oidc", _sans_secrets(c))
        return await th(acc.config_publique)

    @route("PUT", "/api/v1/access/ad", "/api/acces/ad")
    async def access_ad(request: Request):
        c = await _corps(request)
        await th(acc.poser_ad, c)
        audit(request, "access.ad", "ad", _sans_secrets(c))
        return await th(acc.config_publique)

    @route("POST", "/api/v1/access/oidc/test", "/api/acces/oidc/tester")
    async def access_oidc_test(request: Request):
        return await th(acc.oidc_tester)

    @route("POST", "/api/v1/access/ad/test", "/api/acces/ad/tester")
    async def access_ad_test(request: Request):
        c = await _corps(request)
        u = c.get("username") or c.get("utilisateur") or None
        return await th(acc.ad_tester, str(u) if u else None, str(c.get("password") or c.get("mot_de_passe") or ""))

    @route("GET", "/api/v1/access/local")
    async def locaux(request: Request):
        return await th(acc.lister_locaux)

    @route("POST", "/api/v1/access/local")
    async def local_creer(request: Request):
        c = await _corps(request)
        u = c.get("username")
        await th(acc.creer_local, u, c.get("password"), c.get("role", "reader"), bool(c.get("totp", False)),
                 c.get("confirmation"))
        audit(request, "account.create", u, {"role": c.get("role", "reader"), "totp": bool(c.get("totp", False))})
        return await th(acc.lister_locaux)

    @route("PATCH", "/api/v1/access/local/{utilisateur}")
    async def local_modifier(utilisateur: str, request: Request):
        c = await _corps(request)
        await th(acc.modifier_local, utilisateur, c.get("role"))
        audit(request, "account.role", utilisateur, {"role": c.get("role")})
        return await th(acc.lister_locaux)

    @route("POST", "/api/v1/access/local/{utilisateur}/totp/reset")
    async def local_totp(utilisateur: str, request: Request):
        await th(acc.reinit_totp, utilisateur)
        audit(request, "account.totp_reset", utilisateur)
        return await th(acc.lister_locaux)

    @route("DELETE", "/api/v1/access/local/{utilisateur}", "/api/acces/locaux/{utilisateur}")
    async def local_supprimer(utilisateur: str, request: Request):
        i = ident_de(request)
        try:
            c = await request.json()
        except Exception:
            c = {}
        if request.url.path.startswith("/api/v1/"):
            reauth(i, (c or {}).get("confirmation") if isinstance(c, dict) else None)
        m = await th(acc.methodes)
        if [x["utilisateur"] for x in await th(acc.lister_locaux)] == [utilisateur] \
                and not (m["oidc"] or m["ad"] or m["passerelle"]):
            raise Refus(409, "acces.dernier_moyen")
        await th(acc.supprimer_local, utilisateur)
        audit(request, "account.delete", utilisateur)
        return await th(acc.config_publique) if request.url.path.startswith("/api/acces/") else await th(acc.lister_locaux)

    @route("GET", "/api/v1/access/tokens")
    async def jetons(request: Request):
        return await th(acc.lister_jetons)

    @route("POST", "/api/v1/access/tokens")
    async def jeton_creer(request: Request):
        c = await _corps(request)
        j = await th(acc.creer_jeton, ident_de(request), c.get("name"), c.get("role", "reader"), c.get("days"))
        audit(request, "token.create", j["nom"], {"id": j["id"], "role": j["role"], "expire": j["expire"]})
        return j

    @route("DELETE", "/api/v1/access/tokens/{jid}")
    async def jeton_revoquer(jid: str, request: Request):
        await th(acc.revoquer_jeton, jid)
        audit(request, "token.revoke", jid)
        return await th(acc.lister_jetons)

    # ------------------------------------------------------------------ système, mises à jour, à propos, ports
    @route("GET", "/api/v1/system")
    async def system(request: Request):
        adr = socle.appli.hote
        return await th(systeme.info, nom, socle.appli.version, socle.demarre, adr, https(request))

    @route("GET", "/api/v1/updates", "/api/maj")
    async def updates(request: Request):
        return socle.maj.resume()

    @route("POST", "/api/v1/updates/check", "/api/maj/verifier")
    async def updates_check(request: Request):
        r = await socle.maj.verifier()
        audit(request, "update.check", r.get("derniere") or "", {"erreur": r.get("erreur")} if r.get("erreur") else None)
        return r

    @route("PUT", "/api/v1/updates/source")
    async def updates_source(request: Request):
        c = await _corps(request)
        s = await th(socle.maj.poser_source, c)
        audit(request, "update.source", s["type"], s)
        return socle.maj.resume()

    @route("GET", "/api/v1/about", "/api/a-propos")
    async def about(request: Request):
        return {**socle.maj.a_propos(), "maj": socle.maj.resume()}

    @route("GET", "/api/v1/ports")
    async def ports(request: Request):
        return await th(socle.ports) if socle.ports else {}

    # ------------------------------------------------------------------ audit
    @route("GET", "/api/v1/audit")
    async def audit_liste(request: Request, filtre: str = "", q: str = "", avant_id: int | None = None, limite: int = 200):
        return await th(socle.audit.lister, filtre, max(1, min(limite, 1000)), avant_id, q[:100])

    @route("GET", "/api/v1/audit/verify")
    async def audit_verif(request: Request):
        return await th(socle.audit.verifier)

    # ------------------------------------------------------------------ configuration
    @route("GET", "/api/v1/config/schema")
    async def config_schema(request: Request):
        return socle.config.schema()

    def fichier_yaml(contenu: str) -> Response:
        n = f"{nom}-config-{time.strftime('%Y%m%d-%H%M%S')}.yaml"
        return Response(contenu, media_type="application/yaml; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{n}"'})

    @route("GET", "/api/v1/config/export")
    async def config_export(request: Request):
        audit(request, "config.export", "", {"secrets": False})
        return fichier_yaml(await th(socle.config.exporter, None))

    @route("POST", "/api/v1/config/export")
    async def config_export_secrets(request: Request):
        c = await _corps(request)
        y = await th(socle.config.exporter, str(c.get("passphrase") or ""))
        audit(request, "config.export", "", {"secrets": True})
        return fichier_yaml(y)

    @route("POST", "/api/v1/config/preview")
    async def config_preview(request: Request):
        c = await _corps(request)
        return await th(socle.config.apercu, c.get("yaml"), c.get("passphrase") or None)

    @route("POST", "/api/v1/config/apply")
    async def config_apply(request: Request):
        c = await _corps(request)
        i = ident_de(request)
        reauth(i, c.get("confirmation"))
        return await th(socle.config.appliquer, str(c.get("id", "")), i, _ip(request))

    @route("GET", "/api/v1/config/revisions")
    async def config_revisions(request: Request):
        return await th(socle.config.revisions)

    @route("POST", "/api/v1/config/revisions/{rid}/revert")
    async def config_revert(rid: int, request: Request):
        c = await _corps(request)
        i = ident_de(request)
        reauth(i, c.get("confirmation"))
        return await th(socle.config.defaire, rid, i, _ip(request))

    # ------------------------------------------------------------------ alertes
    al = socle.alertes

    @route("GET", "/api/v1/alerts")
    async def alerts(request: Request):
        return await th(al.publique)

    @route("PUT", "/api/v1/alerts")
    async def alerts_poser(request: Request):
        c = await _corps(request)
        await th(al.poser, c)
        audit(request, "config.alerts", "alerts", c)
        return await th(al.publique)

    @route("PUT", "/api/v1/alerts/secret")
    async def alerts_secret(request: Request):
        c = await _corps(request)
        await th(al.poser_secret, c.get("password", ""))
        audit(request, "config.alerts_secret", "smtp-password", {"efface": not c.get("password")})
        return await th(al.publique)

    @route("POST", "/api/v1/alerts/test")
    async def alerts_test(request: Request):
        try:
            r = await th(al.essai, ident_de(request))
        except Refus as e:
            audit(request, "alerts.test", "", {"erreur": e.message}, "echec")
            raise
        audit(request, "alerts.test", ", ".join(r["destinataires"]))
        return r

    @route("POST", "/api/v1/alerts/oauth/start")
    async def alerts_oauth_debut(request: Request):
        return await th(al.oauth_debut)

    @route("POST", "/api/v1/alerts/oauth/finish")
    async def alerts_oauth_fin(request: Request):
        r = await th(al.oauth_fin)
        audit(request, "config.alerts_oauth", "microsoft")
        return r

    @route("DELETE", "/api/v1/alerts/oauth")
    async def alerts_oauth_oublier(request: Request):
        await th(al.oauth_oublier)
        audit(request, "config.alerts_oauth", "microsoft", {"efface": True})
        return await th(al.publique)

    @route("POST", "/api/v1/alerts/problems/{cle}/ack")
    async def alerts_ack(cle: str, request: Request):
        await th(al.acquitter, cle, ident_de(request))
        audit(request, "alerts.ack", cle)
        return await th(al.problemes)

    # ------------------------------------------------------------------ alias 1.x de l'assistant et de la connexion
    anciens: dict[str, dict] = {}

    @route("GET", "/api/acces/etat")
    async def ancien_etat(request: Request):
        ident, _ = await th(acc.identifier, request.headers, request.cookies)
        m = await th(acc.methodes)
        return {"installe": not m["needs_enrollment"], "local": m["local"], "oidc": m["oidc"], "ad": m["ad"],
                "passerelle": m["passerelle"], "connecte": acc.moi(ident) if ident else None, "langue": langue()}

    @route("POST", "/api/acces/connexion")
    async def ancienne_connexion(request: Request):
        c = await _corps(request)
        r = await th(acc.connexion, str(c.get("utilisateur", "")), str(c.get("mot_de_passe", "")),
                     str(c.get("totp", "")), _ip(request))
        if isinstance(r, dict):
            raise Refus(401, "auth.totp_requis")
        return session(request, r)

    @route("POST", "/api/acces/installation/debut")
    async def ancienne_install_debut(request: Request):
        """1.x : code d'installation (ou admin connecté) -> clé TOTP ; le compte est créé par /fin."""
        from .acces import totp_nouveau
        c = await _corps(request)
        ident, _ = await th(acc.identifier, request.headers, request.cookies)
        jeton = None
        if not (ident and ident.role == "admin"):
            jeton = (await th(acc.setup_start, str(c.get("code", "")), _ip(request)))["session"]
        sec = totp_nouveau()
        cle = jeton or secrets.token_urlsafe(24)
        anciens[cle] = {"totp": sec, "exp": time.time() + 900, "setup": bool(jeton)}
        b = acc._bloc_totp(sec, "admin")
        return {"jeton": cle, "totp_secret": sec, "otpauth_uri": b["otpauth"], "qr_svg": b["qr_svg"]}

    @route("POST", "/api/acces/installation/fin")
    async def ancienne_install_fin(request: Request):
        c = await _corps(request)
        s = anciens.get(str(c.get("jeton", "")))
        if not s or s["exp"] < time.time():
            raise Refus(400, "enrol.expire")
        u, mdp = c.get("utilisateur"), c.get("mot_de_passe")
        acc._valider(u, mdp)
        if not acc._totp_ok(s["totp"], str(c.get("totp", "")), f"{u}:installation"):
            raise Refus(400, "auth.totp_faux")
        if s["setup"]:
            await th(acc.setup_account, str(c.get("jeton")), u, mdp, False, None, _ip(request))
        else:
            await th(acc.creer_local, u, mdp, "admin", False)
        socle.stock.ecrire("UPDATE socle_comptes SET totp_secret=?, totp_etat='on' WHERE utilisateur=?", (s["totp"], u))
        anciens.pop(str(c.get("jeton")), None)
        ident = Identite(u, "admin", "local")
        if s["setup"]:
            return session(request, ident)
        return {"ok": True, **ident.dict()}


def _sans_secrets(c: dict) -> dict:
    return {k: ("***" if k in ("secret", "mot_de_passe", "password") else v) for k, v in c.items()}


def lire_ports_js(chemin: Path) -> dict:
    """ports-data.js (window.PORTS_DATA = {...};) -> dict, pour GET /api/v1/ports."""
    brut = chemin.read_text(encoding="utf-8")
    debut = brut.index("{")
    return json.loads(brut[debut:brut.rstrip().rstrip(";").rindex("}") + 1])


__all__ = ["installer", "langue", "LANGUE", "LIBELLES_ROLE", "NIVEAU", "ROLES", "lire_ports_js"]
