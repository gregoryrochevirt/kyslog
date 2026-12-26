# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Système (socle § 3.3 point 3) pour une appli Docker : carte « Machine » en lecture ; les cartes réservées aux
appliances (réglages de la machine, réseau, certificat, alimentation) sont remplacées par « Géré par l'hôte Docker »,
le certificat par « Certificat porté par le proxy » quand la requête arrive en https par un reverse-proxy."""
from __future__ import annotations

import os
import platform
import socket
import time
from datetime import datetime
from pathlib import Path


def _os_release() -> str:
    try:
        for li in Path("/etc/os-release").read_text().splitlines():
            if li.startswith("PRETTY_NAME="):
                return li.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.system()


def _memoire() -> dict:
    m = {}
    try:
        for li in Path("/proc/meminfo").read_text().splitlines():
            k, v = li.split(":", 1)
            if k in ("MemTotal", "MemAvailable"):
                m[k] = int(v.split()[0]) * 1024
    except (OSError, ValueError):
        pass
    sortie = {"hote_total": m.get("MemTotal"), "hote_disponible": m.get("MemAvailable")}
    for f, k in (("/sys/fs/cgroup/memory.max", "limite"), ("/sys/fs/cgroup/memory.current", "utilisee")):
        try:
            v = Path(f).read_text().strip()
            sortie[k] = None if v == "max" else int(v)
        except (OSError, ValueError):
            sortie[k] = None
    return sortie


def _uptime() -> float | None:
    try:
        return float(Path("/proc/uptime").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def docker() -> bool:
    return Path("/.dockerenv").exists() or os.environ.get("container") == "docker"


def info(nom: str, version: str, demarre: float, adresse: str, https_proxy: bool) -> dict:
    now = datetime.now().astimezone()
    try:
        charge = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        charge = None
    return {
        "machine": {"hote": socket.gethostname(), "adresse": adresse or None, "systeme": _os_release(),
                    "noyau": platform.release(), "python": platform.python_version(), "appli": nom, "version": version,
                    "en_service_depuis": demarre, "uptime_hote": _uptime(), "charge": charge, "memoire": _memoire(),
                    "heure": now.isoformat(timespec="seconds"), "fuseau": os.environ.get("TZ") or time.tzname[0],
                    "heure_synchro": None, "ntp": None},
        "docker": docker(),
        "gere_par_hote": ["machine_settings", "network", "power", "ntp"] if docker() else [],
        "certificat": {"mode": "proxy" if https_proxy else ("http" if docker() else "appliance")},
    }
