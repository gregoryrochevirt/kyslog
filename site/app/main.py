"""kyslog — serveur syslog maison : réception UDP/TCP, stockage SQLite/FTS5, API + SPA (contrat : docs/api.md).

Administration commune (package `socle`, docs/socle.md) : premier démarrage (code d'enrôlement, compte
administrateur, TOTP facultatif, accès centralisé), Accès & sécurité (Keycloak, Active Directory, comptes locaux,
jetons d'API, passerelle SSO), Système, Mises à jour, Configuration, Alertes, Journal d'audit, Ports, À propos.
API : /api/v1/* ; les chemins 1.x (/api/messages, /api/reglages, /api/acces/*…) restent servis en alias pendant
la version 1.5 (en-tête Deprecation). Sans identité : 401 sur l'API (les fichiers de l'interface, /api/v1/health et
les routes de connexion restent publics). Rôles : reader / operator / admin.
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
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .analyse import FUSEAU, GRAVITES, facilite_num
from .base import COLONNES, Base, Filtres, iso, ligne_vers_dict
from .langue import traduire
from .socle import Appli, Socle
from .socle.routes import langue, lire_ports_js

VERSION = "1.5.2"
DONNEES = Path(os.environ.get("KYSLOG_DONNEES", "/data"))
PORT_UDP = int(os.environ.get("KYSLOG_PORT_UDP", "5514"))
PORT_TCP = int(os.environ.get("KYSLOG_PORT_TCP", "5514"))
PORT_PUBLIE = os.environ.get("KYSLOG_PORT_PUBLIE", "514")          # port annoncé dans l'UI (côté hôte)
ADRESSE = os.environ.get("KYSLOG_ADRESSE_ANNONCEE", "")             # IP/nom à configurer sur les équipements (UI)
RETENTION_DEFAUT = int(os.environ.get("KYSLOG_RETENTION_JOURS", "30"))
os.environ.setdefault("KYSLOG_DEPOT_MAJ", "gregoryrochevirt/kyslog")    # vide = pas de vérification
STATIQUE = Path(__file__).parent / "static"

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("kyslog")

TITRES_ALERTES = {
    "graves": ("{n} message(s) de gravité ≤ {g} ({nom}) en 15 min : {hotes}",
               "{n} message(s) of severity ≤ {g} ({nom}) in 15 min: {hotes}"),
    "muette": ("Source muette depuis {h} h : {hote} ({ip})", "Source silent for {h} h: {hote} ({ip})"),
    "rejetes": ("{n} trame(s) rejetée(s) depuis le démarrage (file pleine ou trame trop longue)",
                "{n} frame(s) rejected since start (queue full or frame too long)"),
}
REGLAGES_DEFAUT = {"retention_jours": RETENTION_DEFAUT, "alerte_gravite_max": 2, "alerte_muette_heures": 0}


def _appli() -> Appli:
    return Appli.depuis_env("kyslog", VERSION, base=DONNEES / "kyslog.sqlite")


async def _retention(app: FastAPI) -> None:
    while True:
        try:
            jours = reglages_kyslog()["retention_jours"]
            n = await asyncio.to_thread(app.state.base.purger, time.time() - jours * 86400)
            if n:
                log.info("rétention %d j : %d messages supprimés", jours, n)
        except Exception:
            log.exception("purge de rétention en échec")
        await asyncio.sleep(3600)


@asynccontextmanager
async def cycle(app: FastAPI):
    app.state.base = base
    socle.demarre = app.state.demarre = time.time()
    if socle.migration:
        log.info("migration 1.x -> socle : %s", ", ".join(socle.migration))
    from .reception import Reception
    app.state.reception = Reception(app.state.base)
    await app.state.reception.demarrer("0.0.0.0", PORT_UDP, PORT_TCP)
    taches = [asyncio.create_task(_retention(app)), asyncio.create_task(socle.maj.boucle()),
              asyncio.create_task(socle.alertes.boucle())]
    yield
    for t in taches:
        t.cancel()
    await app.state.reception.arreter()
    app.state.base.fermer()


app = FastAPI(title="kyslog", docs_url=None, redoc_url=None, openapi_url=None, lifespan=cycle)
DONNEES.mkdir(parents=True, exist_ok=True)
base = Base(DONNEES / "kyslog.sqlite")          # avant le socle : auto_vacuum n'agit qu'à la création du fichier
socle = Socle(_appli(), TITRES_ALERTES)
socle.publiques |= {"/api/v1/health", "/api/sante"}
socle.alias_1x |= {"/api/sante", "/api/messages", "/api/direct", "/api/stats", "/api/sources", "/api/reglages",
                   "/api/export.csv"}
socle.regles.append((("GET",), "/api/v1/settings", "reader"))     # pied de colonne et Ports : lecture pour tous


@app.exception_handler(HTTPException)
async def erreur_http(request: Request, e: HTTPException):
    rep = JSONResponse({"detail": traduire(e.detail, langue())}, status_code=e.status_code) \
        if isinstance(e.detail, str) else JSONResponse({"detail": e.detail}, status_code=e.status_code)
    for k, v in (e.headers or {}).items():
        rep.headers[k] = v
    return rep


socle.installer(app)


def route(methode: str, *chemins: str):
    def deco(f):
        for c in chemins:
            app.add_api_route(c, f, methods=[methode])
        return f
    return deco


# --- réglages propres à kyslog (page Réglages) : rétention, règles d'alerte ---
def reglages_kyslog() -> dict:
    r = dict(REGLAGES_DEFAUT)
    r.update(socle.stock.reglage("kyslog", {}) or {})
    ancien = socle.stock.lire("SELECT valeur FROM reglages WHERE cle='retention_jours'") \
        if "retention_jours" not in (socle.stock.reglage("kyslog", {}) or {}) else []   # table créée par Base
    if ancien:                                   # 1.x : rétention dans la table reglages de kyslog
        r["retention_jours"] = int(ancien[0][0])
    return r


def poser_reglages_kyslog(corps: dict) -> dict:
    r = reglages_kyslog()
    for k, lo, hi in (("retention_jours", 1, 3650), ("alerte_gravite_max", -1, 7), ("alerte_muette_heures", 0, 8760)):
        if k in corps:
            v = corps[k]
            if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
                raise HTTPException(422, f"{k} : entier de {lo} à {hi}")
            r[k] = v
    socle.stock.poser("kyslog", r)
    return r


socle.config.section("settings", reglages_kyslog, poser_reglages_kyslog,
                     {"retention_jours": "1-3650", "alerte_gravite_max": "-1 (jamais) à 7",
                      "alerte_muette_heures": "0 (jamais) à 8760"})
socle.ports = lambda: {**lire_ports_js(STATIQUE / "ports-data.js"),
                       "ecoute": {"udp": int(PORT_PUBLIE), "tcp": int(PORT_PUBLIE)}}


# --- alertes : problèmes calculés sur les messages reçus, rapport du jour ---
def _problemes() -> list[dict]:
    r = reglages_kyslog()
    con = app.state.base.lecteur()
    sortie = []
    try:
        now = time.time()
        g = r["alerte_gravite_max"]
        if g >= 0:
            lignes = con.execute("SELECT hote, COUNT(*) FROM messages WHERE recu >= ? AND gravite <= ? GROUP BY hote "
                                 "ORDER BY 2 DESC", (now - 900, g)).fetchall()
            n = sum(x[1] for x in lignes)
            if n:
                sortie.append({"cle": "graves", "niveau": "danger" if g <= 2 else "warn", "code": "graves",
                               "params": {"n": n, "g": g, "nom": GRAVITES[g],
                                          "hotes": ", ".join(x[0] for x in lignes[:5]) + (" …" if len(lignes) > 5 else "")}})
        h = r["alerte_muette_heures"]
        if h > 0:
            for hote, ip, dernier in con.execute("SELECT hote, ip_source, dernier FROM sources WHERE dernier < ? AND "
                                                  "dernier >= ?", (now - h * 3600, now - 7 * 86400)).fetchall():
                sortie.append({"cle": f"muette:{hote}:{ip}", "niveau": "warn", "code": "muette",
                               "params": {"hote": hote, "ip": ip, "h": int((now - dernier) // 3600)}})
    finally:
        con.close()
    rej = app.state.reception.rejetes
    if rej:
        sortie.append({"cle": "rejetes", "niveau": "warn", "code": "rejetes", "params": {"n": rej}})
    return sortie


def _rapport(lang: str) -> tuple[str, str]:
    con = app.state.base.lecteur()
    try:
        jour = time.time() - 86400
        par_g = dict(con.execute("SELECT gravite, COUNT(*) FROM messages WHERE recu >= ? GROUP BY gravite", (jour,)).fetchall())
        hotes = con.execute("SELECT hote, COUNT(*) n FROM messages WHERE recu >= ? GROUP BY hote ORDER BY n DESC "
                            "LIMIT 10", (jour,)).fetchall()
        nsrc = con.execute("SELECT COUNT(*) FROM sources").fetchone()[0]
    finally:
        con.close()
    en = lang == "en"
    total = sum(par_g.values())
    li = [("Messages received in the last 24 h" if en else "Messages reçus ces dernières 24 h") + f" : {total}",
          ("Sources" if en else "Sources") + f" : {nsrc}", "",
          ("By severity" if en else "Par gravité") + " :"]
    li += [f"  {n} {GRAVITES[n]} : {par_g.get(n, 0)}" for n in range(8)]
    li += ["", ("Top hosts" if en else "Hôtes les plus bavards") + " :"] + [f"  {h} : {n}" for h, n in hotes]
    probs = socle.alertes.problemes()
    li += ["", ("Open problems" if en else "Problèmes en cours") + f" : {len(probs)}"]
    li += [f"  - {p['titre_en' if en else 'titre_fr']}" for p in probs]
    return ("Daily report" if en else "Rapport du jour"), "\n".join(li) + "\n"


socle.alertes.verifier = _problemes
socle.alertes.rapport_texte = _rapport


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
@route("GET", "/api/v1/health", "/api/sante")
async def sante():
    r = app.state.reception
    return {"ok": True, "version": VERSION, "demarre": iso(app.state.demarre), "recus": r.recus,
            "rejetes": r.rejetes, "ecoute": r.ecoute, "tampon_udp": r.tampon_udp}


@route("GET", "/api/v1/messages", "/api/messages")
async def messages(q: str | None = Query(None, max_length=500), hote: list[str] = Query([]), appli: list[str] = Query([]),
                   ip: str | None = None, gravite_max: int | None = None, facilite: list[str] = Query([]),
                   depuis: str | None = None, jusqua: str | None = None, avant_id: int | None = None,
                   limite: int = Query(200, ge=1, le=1000)):
    w, p = filtres(q, hote, appli, ip, gravite_max, facilite, depuis, jusqua).sql()
    if avant_id is not None:
        w += " AND m.id < ?"
        p.append(avant_id)
    lignes = await lire(f"SELECT {COLONNES} FROM messages m WHERE {w} ORDER BY m.id DESC LIMIT ?", p + [limite + 1])
    plus = len(lignes) > limite
    msgs = [ligne_vers_dict(r) for r in lignes[:limite]]
    return {"messages": msgs, "suivant_avant_id": msgs[-1]["id"] if plus and msgs else None}


@route("GET", "/api/v1/messages/{mid}", "/api/messages/{mid}")
async def message(mid: int):
    r = await lire(f"SELECT {COLONNES}, brut FROM messages m WHERE id = ?", [mid])
    if not r:
        raise HTTPException(404, "message introuvable (purgé par la rétention ?)")
    return ligne_vers_dict(r[0])


@route("GET", "/api/v1/live", "/api/direct")
async def direct(request: Request, q: str | None = Query(None, max_length=500), hote: list[str] = Query([]),
                 appli: list[str] = Query([]), ip: str | None = None, gravite_max: int | None = None,
                 facilite: list[str] = Query([])):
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
                    yield f"event: message\ndata: {json.dumps(ligne_vers_dict(dict(m)), ensure_ascii=False)}\n\n"
        finally:
            recep.abonnes.discard(file)

    return StreamingResponse(flux(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@route("GET", "/api/v1/stats", "/api/stats")
async def stats(q: str | None = Query(None, max_length=500), hote: list[str] = Query([]), appli: list[str] = Query([]),
                ip: str | None = None, gravite_max: int | None = None, facilite: list[str] = Query([]),
                depuis: str | None = None, jusqua: str | None = None):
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


@route("GET", "/api/v1/sources", "/api/sources")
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
    return {**reglages_kyslog(), "nb_messages": nb, "taille_base_octets": taille, "plus_ancien": iso(vieux),
            "ecoute": {"udp": int(PORT_PUBLIE) if app.state.reception.ecoute["udp"] else None,
                       "tcp": int(PORT_PUBLIE) if app.state.reception.ecoute["tcp"] else None},
            "version": VERSION, "adresse_annoncee": ADRESSE or None}


@route("GET", "/api/v1/settings", "/api/reglages")
async def reglages():
    return await asyncio.to_thread(_reglages_sync)


@route("PUT", "/api/v1/settings", "/api/reglages")
async def poser_reglages(request: Request):
    try:
        corps = await request.json()
    except Exception:
        corps = None
    cles = {"retention_jours", "alerte_gravite_max", "alerte_muette_heures"}
    if not isinstance(corps, dict) or not ((cles | {"langue"}) & corps.keys()):
        raise HTTPException(400, "corps JSON {retention_jours, alerte_gravite_max, alerte_muette_heures : entiers} attendu")
    avant = reglages_kyslog()
    apres = await asyncio.to_thread(poser_reglages_kyslog, {k: v for k, v in corps.items() if k in cles})
    ident = request.state.identite
    changes = {k: [avant[k], apres[k]] for k in cles if avant[k] != apres[k]}
    if changes:
        socle.audit.ecrire(ident.utilisateur, ident.methode, "config.settings", "settings", changes, "ok",
                           request.client.host if request.client else "")
    if "retention_jours" in changes:
        log.info("rétention passée à %d jours par %s", apres["retention_jours"], ident.utilisateur)
        await asyncio.to_thread(app.state.base.purger, time.time() - apres["retention_jours"] * 86400)
    return await asyncio.to_thread(_reglages_sync)


@route("GET", "/api/v1/export.csv", "/api/export.csv")
async def export(q: str | None = Query(None, max_length=500), hote: list[str] = Query([]), appli: list[str] = Query([]),
                 ip: str | None = None, gravite_max: int | None = None, facilite: list[str] = Query([]),
                 depuis: str | None = None, jusqua: str | None = None, avant_id: int | None = None,
                 limite: int = Query(10000, ge=1, le=100000)):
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
