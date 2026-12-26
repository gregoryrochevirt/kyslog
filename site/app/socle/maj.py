# SPDX-License-Identifier: AGPL-3.0-or-later
"""À propos + vérification des mises à jour (page Mises à jour, socle § 3.3 point 4).

Sources : `github` (dernière release de <propriétaire>/<dépôt>, défaut <APPLI>_DEPOT_MAJ), `gitlab` (URL de l'instance +
chemin du projet, release « permalink/latest »), `http` (URL d'un JSON {"version", "notes", "url"}), `aucune`.
Contrôle au démarrage puis toutes les 6 h, résultat gardé en mémoire ; un opérateur peut forcer un contrôle.
Une appli Docker ne se met pas à jour toute seule : la page donne `docker compose pull && docker compose up -d`.
La source choisie est un réglage (`maj_source`), modifiable par un administrateur.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
import urllib.parse

import httpx

from .messages import Refus

log = logging.getLogger("socle.maj")

AUTEURS = ["Gregory Roche", "Claude Code"]
LICENCE = "AGPL-3.0-or-later"
PERIODE = 6 * 3600
SOURCES = ("github", "gitlab", "http", "aucune")
_DEPOT = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_PROJET = re.compile(r"^[A-Za-z0-9_.-]{1,100}(/[A-Za-z0-9_.-]{1,100}){1,4}$")


def version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4]) or (0,)


class Maj:
    def __init__(self, version: str, depot: str, nom: str = "kyslog", stock=None, image: str = ""):
        self.nom = nom
        self.version = version
        self.depot = depot if _DEPOT.match(depot or "") else ""
        self.stock = stock
        self.image = image or (f"ghcr.io/{self.depot.split('/')[0].lower()}/{nom}" if self.depot else "")
        self.etat: dict = {"derniere": None, "maj_disponible": False, "url": None, "notes": None, "publiee": None,
                           "verifie": None, "erreur": None}
        self._verrou = asyncio.Lock()

    # ------------------------------------------------------------------ source
    def source(self) -> dict:
        defaut = {"type": "github" if self.depot else "aucune", "depot": self.depot, "url": "", "projet": ""}
        s = dict(defaut)
        if self.stock is not None:
            s.update(self.stock.reglage("maj_source", {}) or {})
        return s

    def poser_source(self, corps: dict) -> dict:
        s = self.source()
        typ = corps.get("type", s["type"])
        if typ not in SOURCES:
            raise Refus(422, "champ.choix", champ="type", choix=", ".join(SOURCES))
        s["type"] = typ
        for k in ("depot", "url", "projet"):
            if k in corps:
                v = corps[k]
                if not isinstance(v, str) or len(v) > 300:
                    raise Refus(422, "champ.texte", champ=k, n=300)
                s[k] = v.strip()
        if typ == "github" and not _DEPOT.match(s["depot"]):
            raise Refus(422, "champ.choix", champ="depot", choix="<propriétaire>/<dépôt>")
        if typ in ("gitlab", "http") and not re.match(r"^https?://[^\s/]+", s["url"]):
            raise Refus(422, "champ.url", champ="url")
        if typ == "gitlab" and not _PROJET.match(s["projet"]):
            raise Refus(422, "champ.choix", champ="projet", choix="<groupe>/<projet>")
        if s != self.source():
            # nouvelle source : l'état de la vérification précédente ne vaut plus
            self.stock.poser("maj_source", s)
            self.etat.update(derniere=None, maj_disponible=False, url=None, notes=None, publiee=None, erreur=None,
                             verifie=None)
        return s

    # ------------------------------------------------------------------ à propos
    def a_propos(self) -> dict:
        d = f"https://github.com/{self.depot}" if self.depot else None
        return {"nom": self.nom, "version": self.version, "auteurs": AUTEURS, "licence": LICENCE,
                "depot": self.depot or None, "url_depot": d, "url_releases": d + "/releases" if d else None,
                "url_licence": d + "/blob/main/LICENSE" if d else "https://www.gnu.org/licenses/agpl-3.0.html",
                "commande_maj": "docker compose pull && docker compose up -d", "image": self.image or None}

    def resume(self) -> dict:
        s = self.source()
        return {"actuelle": self.version, "active": s["type"] != "aucune", "source": s,
                "commande_maj": "docker compose pull && docker compose up -d", "image": self.image or None, **self.etat}

    # ------------------------------------------------------------------ contrôle
    async def _github(self, c: httpx.AsyncClient, s: dict) -> dict:
        r = await c.get(f"https://api.github.com/repos/{s['depot']}/releases/latest",
                        headers={"Accept": "application/vnd.github+json"})
        if r.status_code == 404:
            raise ValueError("aucune release publiée")
        r.raise_for_status()
        j = r.json()
        return {"tag": j.get("tag_name"), "url": j.get("html_url"), "notes": j.get("body"), "publiee": j.get("published_at")}

    async def _gitlab(self, c: httpx.AsyncClient, s: dict) -> dict:
        p = urllib.parse.quote(s["projet"], safe="")
        r = await c.get(f"{s['url'].rstrip('/')}/api/v4/projects/{p}/releases/permalink/latest")
        if r.status_code == 404:
            raise ValueError("aucune release publiée")
        r.raise_for_status()
        j = r.json()
        return {"tag": j.get("tag_name"), "url": (j.get("_links") or {}).get("self"), "notes": j.get("description"),
                "publiee": j.get("released_at")}

    async def _http(self, c: httpx.AsyncClient, s: dict) -> dict:
        r = await c.get(s["url"])
        r.raise_for_status()
        j = r.json()
        if not isinstance(j, dict) or not j.get("version"):
            raise ValueError("JSON {version, notes, url} attendu")
        return {"tag": str(j["version"]), "url": j.get("url"), "notes": j.get("notes"), "publiee": j.get("publiee")}

    async def verifier(self) -> dict:
        s = self.source()
        if s["type"] == "aucune":
            return self.resume()
        async with self._verrou:
            try:
                async with httpx.AsyncClient(timeout=8, headers={"User-Agent": f"{self.nom}/{self.version}"}) as c:
                    j = await {"github": self._github, "gitlab": self._gitlab, "http": self._http}[s["type"]](c, s)
                tag = str(j.get("tag") or "")
                self.etat.update(derniere=tag.lstrip("v") or None,
                                 maj_disponible=version_tuple(tag) > version_tuple(self.version),
                                 url=j.get("url"), notes=(j.get("notes") or "")[:4000], publiee=j.get("publiee"),
                                 erreur=None)
            except (httpx.HTTPError, ValueError, KeyError) as e:
                self.etat["erreur"] = str(e)[:300] or e.__class__.__name__
                log.info("vérification des mises à jour impossible : %s", self.etat["erreur"])
            self.etat["verifie"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            if self.etat["maj_disponible"]:
                log.info("mise à jour disponible : %s -> %s", self.version, self.etat["derniere"])
        return self.resume()

    async def boucle(self) -> None:
        while True:
            if self.source()["type"] != "aucune":
                await self.verifier()
            await asyncio.sleep(PERIODE)
