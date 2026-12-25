"""kyslog — serveur syslog maison : réception UDP/TCP, stockage SQLite/FTS5, API + SPA (contrat : docs/api.md).

Accès (module acces) : en-tête secret d'un reverse-proxy SSO, compte local de secours (assistant de premier
démarrage), Keycloak/OIDC ou Active Directory, paramétrables dans Réglages › Accès. Sans identité : 401 sur l'API
(les fichiers de l'interface, /api/sante et les routes de connexion restent publics). Rôles : admin / lecture.
"""
from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import os
import sqlite3
import time
import urllib.parse
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .acces import COOKIE, DUREE_MAX, Acces, Refus
from .analyse import FUSEAU, facilite_num
from .langue import LANGUES, traduire
from .maj import Maj
from .base import COLONNES, Base, Filtres, iso, ligne_vers_dict

VERSION = "1.4.0"
CLE = os.environ.get("KYSLOG_CLE_PASSERELLE", "")
SANS_CLE = os.environ.get("KYSLOG_SANS_CLE", "") == "1"          # développement local uniquement
DONNEES = Path(os.environ.get("KYSLOG_DONNEES", "/data"))
PORT_UDP = int(os.environ.get("KYSLOG_PORT_UDP", "5514"))
PORT_TCP = int(os.environ.get("KYSLOG_PORT_TCP", "5514"))
PORT_PUBLIE = os.environ.get("KYSLOG_PORT_PUBLIE", "514")          # port annoncé dans l'UI (côté hôte)
ADRESSE = os.environ.get("KYSLOG_ADRESSE_ANNONCEE", "")             # IP/nom à configurer sur les équipements (UI)
LANGUE_DEFAUT = os.environ.get("KYSLOG_LANGUE", "en") if os.environ.get("KYSLOG_LANGUE", "en") in LANGUES else "en"
DEPOT_MAJ = os.environ.get("KYSLOG_DEPOT_MAJ", "gregoryrochevirt/kyslog")   # vide = pas de vérification
RETENTION_DEFAUT = int(os.environ.get("KYSLOG_RETENTION_JOURS", "30"))
STATIQUE = Path(__file__).parent / "static"

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("kyslog")


async def _retention(app: FastAPI) -> None:
    while True:
        try:
            jours = int(app.state.base.reglage("retention_jours", str(RETENTION_DEFAUT)))
            n = await asyncio.to_thread(app.state.base.purger, time.time() - jours * 86400)
            if n:
                log.info("rétention %d j : %d messages supprimés", jours, n)
        except Exception:
            log.exception("purge de rétention en échec")
        await asyncio.sleep(3600)


@asynccontextmanager
async def cycle(app: FastAPI):
    app.state.base = Base(DONNEES / "kyslog.sqlite")
    app.state.acces = Acces(app.state.base, DONNEES, CLE, SANS_CLE)
    app.state.demarre = time.time()
    from .reception import Reception
    app.state.reception = Reception(app.state.base)
    await app.state.reception.demarrer("0.0.0.0", PORT_UDP, PORT_TCP)
    tache = asyncio.create_task(_retention(app))
    app.state.maj = Maj(VERSION, DEPOT_MAJ)
    tache_maj = asyncio.create_task(app.state.maj.boucle())
    yield
    tache.cancel()
    tache_maj.cancel()
    await app.state.reception.arreter()
    app.state.base.fermer()


app = FastAPI(title="kyslog", docs_url=None, redoc_url=None, openapi_url=None, lifespan=cycle)


def langue() -> str:
    try:
        v = app.state.base.reglage("langue", LANGUE_DEFAUT)
    except AttributeError:
        return LANGUE_DEFAUT
    return v if v in LANGUES else LANGUE_DEFAUT


def erreur(detail: str, code: int) -> JSONResponse:
    return JSONResponse({"detail": traduire(detail, langue())}, status_code=code)


@app.exception_handler(HTTPException)
async def erreur_http(request: Request, e: HTTPException):
    rep = erreur(e.detail, e.status_code) if isinstance(e.detail, str) else \
        JSONResponse({"detail": e.detail}, status_code=e.status_code)
    for k, v in (e.headers or {}).items():
        rep.headers[k] = v
    return rep


PUBLIQUES = {"/api/sante", "/api/acces/etat", "/api/acces/connexion", "/api/acces/installation/debut",
             "/api/acces/installation/fin", "/api/acces/deconnexion", "/auth/oidc", "/auth/callback"}


def _https(request: Request) -> bool:
    return (request.headers.get("x-forwarded-proto") or request.url.scheme) == "https"


def poser_cookie(rep: Response, request: Request, valeur: str) -> None:
    rep.set_cookie(COOKIE, valeur, httponly=True, secure=_https(request), samesite="strict", max_age=DUREE_MAX,
                   path="/")


@app.middleware("http")
async def garde(request: Request, suite):
    chemin = request.url.path
    request.state.identite = None
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get("x-requested-with") != "kyslog":
        return erreur("en-tête X-Requested-With: kyslog requis", 403)
    renouveler = None
    if chemin.startswith("/api/") and chemin not in PUBLIQUES:
        ident, renouveler = await asyncio.to_thread(app.state.acces.identifier, request.headers, request.cookies)
        if ident is None:
            return erreur("non authentifié", 401)
        if ident.role != "admin" and (request.method not in ("GET", "HEAD") or chemin.startswith("/api/acces/")):
            return erreur("droit insuffisant (rôle administrateur requis)", 403)
        request.state.identite = ident
    rep = await suite(request)
    if renouveler:
        poser_cookie(rep, request, renouveler)
    rep.headers.setdefault("X-Content-Type-Options", "nosniff")
    rep.headers.setdefault("X-Frame-Options", "DENY")
    rep.headers.setdefault("Referrer-Policy", "same-origin")
    rep.headers.setdefault("Content-Security-Policy",
                           "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                           "script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
    return rep


# --- paramètres communs ---
def _date(v: str | None, nom: str) -> float | None:
    if not v:
        return None
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(400, f"{nom} : date ISO 8601 attendue")
    return (d if d.tzinfo else d.replace(tzinfo=FUSEAU)).timestamp()


def filtres(q: str | None, hote: list[str], appli: list[str], ip: str | None, gravite_max: int | None,
            facilite: list[str], depuis: str | None, jusqua: str | None) -> Filtres:
    facs = []
    for f in facilite:
        n = facilite_num(f)
        if n is None:
            raise HTTPException(400, f"facilité inconnue : {f}")
        facs.append(n)
    if gravite_max is not None and not 0 <= gravite_max <= 7:
        raise HTTPException(400, "gravite_max : 0 à 7")
    if q and len(q) > 500:
        raise HTTPException(400, "recherche trop longue (500 caractères max)")
    return Filtres(q, hote, appli, ip, gravite_max, facs, _date(depuis, "depuis"), _date(jusqua, "jusqua"))


def _executer(sql: str, p: list) -> list:
    con = app.state.base.lecteur()
    try:
        return con.execute(sql, p).fetchall()
    except sqlite3.OperationalError as e:
        if "MATCH" in sql:   # seule la recherche plein texte vient de l'utilisateur : sa syntaxe FTS5 est invalide
            raise HTTPException(400, f"recherche plein texte invalide : {e}")
        raise
    finally:
        con.close()


async def lire(sql: str, p: list) -> list:
    return await asyncio.to_thread(_executer, sql, p)




# --- routes ---
@app.get("/api/sante")
async def sante():
    r = app.state.reception
    return {"ok": True, "version": VERSION, "demarre": iso(app.state.demarre), "recus": r.recus,
            "rejetes": r.rejetes, "ecoute": r.ecoute, "tampon_udp": r.tampon_udp}


@app.get("/api/moi")
async def moi(request: Request):
    return request.state.identite.dict()


# --- à propos, mises à jour ---
@app.get("/api/a-propos")
async def a_propos():
    return {**app.state.maj.a_propos(), "maj": app.state.maj.resume()}


@app.get("/api/maj")
async def maj():
    return app.state.maj.resume()


@app.post("/api/maj/verifier")
async def maj_verifier():
    return await app.state.maj.verifier()


# --- accès : connexion, premier démarrage, Keycloak, Active Directory ---
def _ip(request: Request) -> str:
    return request.client.host if request.client else "?"


async def _corps(request: Request) -> dict:
    try:
        c = await request.json()
    except Exception:
        raise HTTPException(400, "corps JSON attendu")
    if not isinstance(c, dict):
        raise HTTPException(400, "objet JSON attendu")
    return c


async def _acces(f, *a):
    try:
        return await asyncio.to_thread(f, *a)
    except Refus as e:
        raise HTTPException(e.code, e.message)


def _session(ident) -> JSONResponse:
    return JSONResponse({"ok": True, **ident.dict()})


@app.get("/api/acces/etat")
async def acces_etat(request: Request):
    ident, _ = await asyncio.to_thread(app.state.acces.identifier, request.headers, request.cookies)
    return {**await asyncio.to_thread(app.state.acces.etat), "connecte": ident.dict() if ident else None,
            "langue": langue()}


@app.post("/api/acces/connexion")
async def acces_connexion(request: Request):
    c = await _corps(request)
    ident = await _acces(app.state.acces.connexion, str(c.get("utilisateur", "")), str(c.get("mot_de_passe", "")),
                         str(c.get("totp", "")), _ip(request))
    rep = _session(ident)
    poser_cookie(rep, request, app.state.acces.cookie_session(ident))
    return rep


@app.post("/api/acces/deconnexion")
async def acces_deconnexion(request: Request):
    ident, _ = await asyncio.to_thread(app.state.acces.identifier, request.headers, request.cookies)
    cfg = app.state.acces.oidc_cfg()
    base = app.state.acces.base_publique(cfg, request.headers, str(request.url))
    vers = await asyncio.to_thread(app.state.acces.oidc_deconnexion, base) if ident and ident.source == "oidc" \
        else base + "/"
    rep = JSONResponse({"ok": True, "redirection": vers})
    rep.delete_cookie(COOKIE, path="/")
    return rep


@app.post("/api/acces/installation/debut")
async def installation_debut(request: Request):
    c = await _corps(request)
    ident, _ = await asyncio.to_thread(app.state.acces.identifier, request.headers, request.cookies)
    return await _acces(app.state.acces.installation_debut, str(c.get("code", "")),
                        bool(ident and ident.role == "admin"), _ip(request))


@app.post("/api/acces/installation/fin")
async def installation_fin(request: Request):
    c = await _corps(request)
    deja, _ = await asyncio.to_thread(app.state.acces.identifier, request.headers, request.cookies)
    ident = await _acces(app.state.acces.installation_fin, str(c.get("jeton", "")), str(c.get("utilisateur", "")),
                         str(c.get("mot_de_passe", "")), str(c.get("totp", "")))
    rep = _session(ident)
    if not deja:
        poser_cookie(rep, request, app.state.acces.cookie_session(ident))
    return rep


@app.get("/auth/oidc")
async def auth_oidc(request: Request, suivant: str = "/"):
    base = app.state.acces.base_publique(app.state.acces.oidc_cfg(), request.headers, str(request.url))
    return RedirectResponse(await _acces(app.state.acces.oidc_url, base, suivant), status_code=302)


@app.get("/auth/callback")
async def auth_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    if error:
        return RedirectResponse("/?" + urllib.parse.urlencode({"erreur": traduire(f"Keycloak : {error[:200]}", langue())}),
                                status_code=302)
    base = app.state.acces.base_publique(app.state.acces.oidc_cfg(), request.headers, str(request.url))
    try:
        ident, suivant = await asyncio.to_thread(app.state.acces.oidc_retour, base, code, state, _ip(request))
    except Refus as e:      # retour navigateur : la page de connexion affiche le motif
        return RedirectResponse("/?" + urllib.parse.urlencode({"erreur": traduire(e.message, langue())}), status_code=302)
    rep = RedirectResponse(suivant, status_code=302)
    poser_cookie(rep, request, app.state.acces.cookie_session(ident))
    return rep


@app.get("/api/acces/config")
async def acces_config():
    return await asyncio.to_thread(app.state.acces.config_publique)


@app.put("/api/acces/oidc")
async def acces_oidc(request: Request):
    c = await _corps(request)
    await _acces(app.state.acces.poser_oidc, c)
    log.info("accès Keycloak modifié par %s", request.state.identite.utilisateur)
    return await asyncio.to_thread(app.state.acces.config_publique)


@app.put("/api/acces/ad")
async def acces_ad(request: Request):
    c = await _corps(request)
    await _acces(app.state.acces.poser_ad, c)
    log.info("accès Active Directory modifié par %s", request.state.identite.utilisateur)
    return await asyncio.to_thread(app.state.acces.config_publique)


@app.post("/api/acces/oidc/tester")
async def acces_oidc_tester():
    return await _acces(app.state.acces.oidc_tester)


@app.post("/api/acces/ad/tester")
async def acces_ad_tester(request: Request):
    c = await _corps(request)
    u = c.get("utilisateur") or None
    return await _acces(app.state.acces.ad_tester, str(u) if u else None, str(c.get("mot_de_passe", "")))


@app.delete("/api/acces/locaux/{utilisateur}")
async def acces_supprimer_local(utilisateur: str, request: Request):
    acc = app.state.acces
    if acc.comptes_locaux() == [utilisateur] and not (acc.etat()["oidc"] or acc.etat()["ad"] or acc.etat()["passerelle"]):
        raise HTTPException(409, "dernier moyen d'accès : activer Keycloak ou l'AD avant de supprimer ce compte")
    await _acces(acc.supprimer_local, utilisateur)
    log.info("compte local %s supprimé par %s", utilisateur, request.state.identite.utilisateur)
    return await asyncio.to_thread(acc.config_publique)


@app.get("/api/messages")
async def messages(q: str | None = Query(None, max_length=500), hote: list[str] = Query([]), appli: list[str] = Query([]), ip: str | None = None,
                   gravite_max: int | None = None, facilite: list[str] = Query([]), depuis: str | None = None,
                   jusqua: str | None = None, avant_id: int | None = None, limite: int = Query(200, ge=1, le=1000)):
    w, p = filtres(q, hote, appli, ip, gravite_max, facilite, depuis, jusqua).sql()
    if avant_id is not None:
        w += " AND m.id < ?"
        p.append(avant_id)
    lignes = await lire(f"SELECT {COLONNES} FROM messages m WHERE {w} ORDER BY m.id DESC LIMIT ?", p + [limite + 1])
    plus = len(lignes) > limite
    msgs = [ligne_vers_dict(r) for r in lignes[:limite]]
    return {"messages": msgs, "suivant_avant_id": msgs[-1]["id"] if plus and msgs else None}


@app.get("/api/messages/{mid}")
async def message(mid: int):
    r = await lire(f"SELECT {COLONNES}, brut FROM messages m WHERE id = ?", [mid])
    if not r:
        raise HTTPException(404, "message introuvable (purgé par la rétention ?)")
    return ligne_vers_dict(r[0])


@app.get("/api/direct")
async def direct(request: Request, q: str | None = Query(None, max_length=500), hote: list[str] = Query([]), appli: list[str] = Query([]),
                 ip: str | None = None, gravite_max: int | None = None, facilite: list[str] = Query([])):
    f = filtres(q, hote, appli, ip, gravite_max, facilite, None, None)
    file: asyncio.Queue = asyncio.Queue(maxsize=5000)
    recep = app.state.reception

    async def flux():
        recep.abonnes.add(file)
        try:
            yield ": connecté\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    m = await asyncio.wait_for(file.get(), timeout=15)
                except asyncio.TimeoutError:
                    yield ": ping\n\n"
                    continue
                if f.accepte(m):
                    d = dict(m)
                    yield f"event: message\ndata: {json.dumps(ligne_vers_dict(d), ensure_ascii=False)}\n\n"
        finally:
            recep.abonnes.discard(file)

    return StreamingResponse(flux(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/stats")
async def stats(q: str | None = Query(None, max_length=500), hote: list[str] = Query([]), appli: list[str] = Query([]), ip: str | None = None,
                gravite_max: int | None = None, facilite: list[str] = Query([]), depuis: str | None = None,
                jusqua: str | None = None):
    f = filtres(q, hote, appli, ip, gravite_max, facilite, depuis, jusqua)
    maintenant = time.time()
    f.jusqua = f.jusqua if f.jusqua is not None else maintenant
    f.depuis = f.depuis if f.depuis is not None else f.jusqua - 86400
    if f.depuis >= f.jusqua:
        raise HTTPException(400, "depuis doit précéder jusqua")
    duree = f.jusqua - f.depuis
    pas = next((s for s in (60, 300, 900, 1800, 3600, 10800, 21600, 43200, 86400, 604800) if duree / s <= 120), 2592000)
    w, p = f.sql()
    debut = int(f.depuis // pas) * pas
    hist = await lire(f"SELECT CAST((m.recu - ?) / ? AS INTEGER) AS b, m.gravite, COUNT(*) FROM messages m "
                      f"WHERE {w} GROUP BY b, m.gravite", [debut, pas] + p)
    nb = int((f.jusqua - debut) // pas) + 1
    seaux = [{"t": iso(debut + i * pas), "total": 0, "g": [0] * 8} for i in range(nb)]
    par_g = [0] * 8
    for b, g, n in hist:
        if 0 <= b < nb:
            seaux[b]["g"][g] += n
            seaux[b]["total"] += n
        par_g[g] += n
    hotes = await lire(f"SELECT m.hote, COUNT(*) n FROM messages m WHERE {w} GROUP BY m.hote ORDER BY n DESC LIMIT 10", p)
    applis = await lire(f"SELECT m.appli, COUNT(*) n FROM messages m WHERE {w} AND m.appli IS NOT NULL "
                        f"GROUP BY m.appli ORDER BY n DESC LIMIT 10", p)
    w5, p5 = Filtres(f.q, f.hotes, f.applis, f.ip, f.gravite_max, f.facilites, maintenant - 300, maintenant).sql()
    cinq = (await lire(f"SELECT COUNT(*) FROM messages m WHERE {w5}", p5))[0][0]
    return {"depuis": iso(f.depuis), "jusqua": iso(f.jusqua), "pas_secondes": pas, "histogramme": seaux,
            "par_gravite": par_g, "top_hotes": [{"hote": h, "n": n} for h, n in hotes],
            "top_applis": [{"appli": a, "n": n} for a, n in applis], "total": sum(par_g),
            "debit_minute": round(cinq / 5, 1)}


@app.get("/api/sources")
async def sources():
    jour = time.time() - 86400
    lignes = await lire(
        "SELECT s.hote, s.ip_source, s.premier, s.dernier, s.total, "
        "(SELECT COUNT(*) FROM messages m WHERE m.hote = s.hote AND m.ip_source = s.ip_source AND m.recu >= ? "
        " AND m.gravite <= 3) AS erreurs_24h, "
        "(SELECT COUNT(*) FROM messages m WHERE m.hote = s.hote AND m.ip_source = s.ip_source AND m.recu >= ?) "
        " AS total_24h FROM sources s ORDER BY s.dernier DESC", [jour, jour])
    return [{"hote": r["hote"], "ip_source": r["ip_source"], "premier": iso(r["premier"]), "dernier": iso(r["dernier"]),
             "total": r["total"], "erreurs_24h": r["erreurs_24h"], "total_24h": r["total_24h"]} for r in lignes]


def _reglages_sync() -> dict:
    b = app.state.base
    con = b.lecteur()
    try:
        nb = con.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        vieux = con.execute("SELECT MIN(recu) FROM messages").fetchone()[0]
    finally:
        con.close()
    taille = sum(f.stat().st_size for f in b.chemin.parent.glob(b.chemin.name + "*") if f.is_file())
    return {"retention_jours": int(b.reglage("retention_jours", str(RETENTION_DEFAUT))), "nb_messages": nb,
            "taille_base_octets": taille, "plus_ancien": iso(vieux),
            "ecoute": {"udp": int(PORT_PUBLIE) if app.state.reception.ecoute["udp"] else None,
                       "tcp": int(PORT_PUBLIE) if app.state.reception.ecoute["tcp"] else None},
            "version": VERSION, "adresse_annoncee": ADRESSE or None, "langue": langue()}


@app.get("/api/reglages")
async def reglages():
    return await asyncio.to_thread(_reglages_sync)


@app.put("/api/reglages")
async def poser_reglages(request: Request):
    try:
        corps = await request.json()
    except Exception:
        corps = None
    if not isinstance(corps, dict) or not ({"retention_jours", "langue"} & corps.keys()):
        raise HTTPException(400, "corps JSON {retention_jours: entier, langue: fr|en} attendu")
    jours = corps.get("retention_jours")
    if jours is not None and (not isinstance(jours, int) or isinstance(jours, bool) or not 1 <= jours <= 3650):
        raise HTTPException(422, "retention_jours : entier de 1 à 3650")
    if "langue" in corps and corps["langue"] not in LANGUES:
        raise HTTPException(422, "langue : fr ou en")
    if "langue" in corps:
        app.state.base.poser_reglage("langue", corps["langue"])
        log.info("langue passée à %s par %s", corps["langue"], request.state.identite.utilisateur)
    if jours is not None:
        app.state.base.poser_reglage("retention_jours", str(jours))
        log.info("rétention passée à %d jours par %s", jours, request.state.identite.utilisateur)
        await asyncio.to_thread(app.state.base.purger, time.time() - jours * 86400)
    return await asyncio.to_thread(_reglages_sync)


@app.get("/api/export.csv")
async def export(q: str | None = Query(None, max_length=500), hote: list[str] = Query([]), appli: list[str] = Query([]), ip: str | None = None,
                 gravite_max: int | None = None, facilite: list[str] = Query([]), depuis: str | None = None,
                 jusqua: str | None = None, avant_id: int | None = None, limite: int = Query(10000, ge=1, le=100000)):
    w, p = filtres(q, hote, appli, ip, gravite_max, facilite, depuis, jusqua).sql()
    if avant_id is not None:
        w += " AND m.id < ?"
        p.append(avant_id)
    lignes = await lire(f"SELECT {COLONNES} FROM messages m WHERE {w} ORDER BY m.id DESC LIMIT ?", p + [limite])
    tampon = io.StringIO()
    tampon.write("\ufeff")
    ecr = csv.writer(tampon, delimiter=";")
    ecr.writerow(["id", "recu", "horodatage", "hote", "ip_source", "facilite", "gravite", "appli", "pid", "msgid",
                  "message", "protocole", "format"])
    for r in lignes:
        d = ligne_vers_dict(r)
        # neutralise l'injection de formule à l'ouverture dans un tableur (=, +, -, @ en tête de cellule)
        ecr.writerow(["'" + str(v) if isinstance(v, str) and v[:1] in "=+-@\t\r" else ("" if v is None else v)
                      for v in (d["id"], d["recu"], d["horodatage"], d["hote"], d["ip_source"], d["facilite_nom"],
                                d["gravite_nom"], d["appli"], d["pid"], d["msgid"], d["message"], d["protocole"],
                                d["format"])])
    nom = f"kyslog-{datetime.now(FUSEAU):%Y%m%d-%H%M%S}.csv"
    return Response(tampon.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{nom}"'})


@app.get("/")
async def accueil():
    return FileResponse(STATIQUE / "index.html", headers={"Cache-Control": "no-cache"})


app.mount("/static", StaticFiles(directory=STATIQUE), name="static")
