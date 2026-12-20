"""À propos + vérification des mises à jour : dernière release GitHub du dépôt KYSLOG_DEPOT_MAJ
(défaut gregoryrochevirt/kyslog ; vide = vérification désactivée). Contrôle au démarrage puis toutes les 6 h,
résultat gardé en mémoire ; un admin peut forcer un contrôle. kyslog ne se met pas à jour tout seul (conteneur) :
l'interface donne la commande (docker compose pull && docker compose up -d, image ghcr.io)."""
from __future__ import annotations

import asyncio
import logging
import re
import time

import httpx

log = logging.getLogger("kyslog.maj")

AUTEURS = ["Gregory Roche", "Claude Code"]
LICENCE = "AGPL-3.0-or-later"
PERIODE = 6 * 3600
_DEPOT = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")


def version_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4]) or (0,)


class Maj:
    def __init__(self, version: str, depot: str):
        self.version = version
        self.depot = depot if _DEPOT.match(depot or "") else ""
        self.etat: dict = {"derniere": None, "maj_disponible": False, "url": None, "notes": None, "publiee": None,
                           "verifie": None, "erreur": None}
        self._verrou = asyncio.Lock()

    def a_propos(self) -> dict:
        d = f"https://github.com/{self.depot}" if self.depot else None
        return {"nom": "kyslog", "version": self.version, "auteurs": AUTEURS, "licence": LICENCE, "depot": self.depot or None,
                "url_depot": d, "url_releases": d + "/releases" if d else None,
                "commande_maj": "docker compose pull && docker compose up -d" if d else None,
                "image": f"ghcr.io/{self.depot.split('/')[0].lower()}/kyslog" if d else None}

    def resume(self) -> dict:
        return {"actuelle": self.version, "active": bool(self.depot), **self.etat}

    async def verifier(self) -> dict:
        if not self.depot:
            return self.resume()
        async with self._verrou:
            try:
                async with httpx.AsyncClient(timeout=8, headers={
                        "Accept": "application/vnd.github+json", "User-Agent": f"kyslog/{self.version}"}) as c:
                    r = await c.get(f"https://api.github.com/repos/{self.depot}/releases/latest")
                if r.status_code == 404:
                    raise ValueError("aucune release publiée")
                r.raise_for_status()
                j = r.json()
                tag = str(j.get("tag_name") or "")
                self.etat.update(derniere=tag.lstrip("v") or None,
                                 maj_disponible=version_tuple(tag) > version_tuple(self.version),
                                 url=j.get("html_url"), notes=(j.get("body") or "")[:4000],
                                 publiee=j.get("published_at"), erreur=None)
            except (httpx.HTTPError, ValueError) as e:
                self.etat["erreur"] = str(e)[:300] or e.__class__.__name__
                log.info("vérification des mises à jour impossible : %s", self.etat["erreur"])
            self.etat["verifie"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            if self.etat["maj_disponible"]:
                log.info("mise à jour disponible : %s -> %s", self.version, self.etat["derniere"])
        return self.resume()

    async def boucle(self) -> None:
        while self.depot:
            await self.verifier()
            await asyncio.sleep(PERIODE)
