"""Stockage SQLite (WAL) des messages + index plein texte FTS5 (contenu externe, tenu à jour par déclencheurs).

Un seul écrivain (le fil d'insertion par lots) ; les lectures ouvrent leur propre connexion en lecture seule.
Toutes les requêtes sont paramétrées : les filtres utilisateur ne sont jamais concaténés dans le SQL.
"""
from __future__ import annotations

import re
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path

from .analyse import FACILITES, FUSEAU, GRAVITES, utc

SCHEMA = """
PRAGMA auto_vacuum=INCREMENTAL;
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY,
  recu REAL NOT NULL,
  horodatage REAL,
  hote TEXT NOT NULL,
  ip_source TEXT NOT NULL,
  facilite INTEGER NOT NULL,
  gravite INTEGER NOT NULL,
  appli TEXT,
  pid TEXT,
  msgid TEXT,
  message TEXT NOT NULL,
  protocole TEXT NOT NULL,
  format TEXT NOT NULL,
  brut TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_recu ON messages(recu);
CREATE INDEX IF NOT EXISTS ix_hote ON messages(hote, recu);
CREATE INDEX IF NOT EXISTS ix_gravite ON messages(gravite, recu);
CREATE INDEX IF NOT EXISTS ix_appli ON messages(appli, recu);
CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
  message, hote, appli, content='messages', content_rowid='id', tokenize='unicode61 remove_diacritics 2');
CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
  INSERT INTO messages_fts(rowid, message, hote, appli) VALUES (new.id, new.message, new.hote, new.appli);
END;
CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
  INSERT INTO messages_fts(messages_fts, rowid, message, hote, appli)
  VALUES ('delete', old.id, old.message, old.hote, old.appli);
END;
CREATE TABLE IF NOT EXISTS reglages (cle TEXT PRIMARY KEY, valeur TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS comptes_locaux (
  utilisateur TEXT PRIMARY KEY, hash TEXT NOT NULL, totp TEXT NOT NULL, cree REAL NOT NULL, derniere REAL);
CREATE TABLE IF NOT EXISTS sources (
  hote TEXT NOT NULL, ip_source TEXT NOT NULL, premier REAL NOT NULL, dernier REAL NOT NULL, total INTEGER NOT NULL,
  PRIMARY KEY (hote, ip_source));
"""

COLONNES = "id, recu, horodatage, hote, ip_source, facilite, gravite, appli, pid, msgid, message, protocole, format"


def iso(t: float | None) -> str | None:
    if t is None:
        return None
    return datetime.fromtimestamp(t, FUSEAU).isoformat(timespec="milliseconds")


def ligne_vers_dict(r: sqlite3.Row) -> dict:
    d = dict(r)
    d["recu"] = iso(d["recu"])
    d["horodatage"] = iso(d["horodatage"])
    d["facilite_nom"] = FACILITES[d["facilite"]] if 0 <= d["facilite"] < len(FACILITES) else str(d["facilite"])
    d["gravite_nom"] = GRAVITES[d["gravite"]]
    return d


_MOT_FTS = re.compile(r"^(?:\w+\*?|AND|OR|NOT|NEAR|\(|\))$")


def preparer_fts(q: str) -> str:
    """Rend utilisable une saisie libre : un mot contenant des caractères que FTS5 refuse hors guillemets (tiret,
    point, deux-points, barre, @… : adresses IP, noms d'hôte, chemins) est mis entre guillemets = recherche de phrase.
    Les "phrases", préfixes*, AND/OR/NOT/NEAR et parenthèses saisis par l'utilisateur sont gardés tels quels."""
    sortie = []
    for m in re.finditer(r'"[^"]*"|\S+', q):
        jeton = m.group(0)
        if jeton.startswith('"') and jeton.endswith('"') and len(jeton) > 1:
            sortie.append(jeton)
        elif _MOT_FTS.match(jeton):
            sortie.append(jeton)
        else:
            sortie.append('"' + jeton.replace('"', '""') + '"')
    return " ".join(sortie)


class Filtres:
    """Filtres communs à /api/messages, /api/direct, /api/stats et /api/export.csv."""

    def __init__(self, q: str | None = None, hotes: list[str] | None = None, applis: list[str] | None = None,
                 ip: str | None = None, gravite_max: int | None = None, facilites: list[int] | None = None,
                 depuis: float | None = None, jusqua: float | None = None):
        self.q = (q or "").strip() or None
        self.hotes = [h for h in (hotes or []) if h]
        self.applis = [a for a in (applis or []) if a]
        self.ip = ip or None
        self.gravite_max = gravite_max
        self.facilites = facilites or []
        self.depuis, self.jusqua = depuis, jusqua

    def sql(self) -> tuple[str, list]:
        c, p = [], []
        if self.q:
            c.append("m.id IN (SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?)")
            p.append(preparer_fts(self.q))
        if self.hotes:
            c.append(f"m.hote IN ({','.join('?' * len(self.hotes))})")
            p += self.hotes
        if self.applis:
            c.append(f"m.appli IN ({','.join('?' * len(self.applis))})")
            p += self.applis
        if self.ip:
            c.append("m.ip_source = ?")
            p.append(self.ip)
        if self.gravite_max is not None:
            c.append("m.gravite <= ?")
            p.append(self.gravite_max)
        if self.facilites:
            c.append(f"m.facilite IN ({','.join('?' * len(self.facilites))})")
            p += self.facilites
        if self.depuis is not None:
            c.append("m.recu >= ?")
            p.append(self.depuis)
        if self.jusqua is not None:
            c.append("m.recu <= ?")
            p.append(self.jusqua)
        return (" AND ".join(c) or "1"), p

    def accepte(self, m: dict) -> bool:
        """Même filtre en mémoire, pour le direct (le plein texte : tous les mots, sans opérateurs FTS)."""
        if self.hotes and m["hote"] not in self.hotes:
            return False
        if self.applis and m["appli"] not in self.applis:
            return False
        if self.ip and m["ip_source"] != self.ip:
            return False
        if self.gravite_max is not None and m["gravite"] > self.gravite_max:
            return False
        if self.facilites and m["facilite"] not in self.facilites:
            return False
        if self.q:
            texte = f"{m['message']} {m['hote']} {m['appli'] or ''}".lower()
            mots = [w.strip('"*').lower() for w in self.q.split() if w.upper() not in ("AND", "OR", "NOT")]
            if not all(w in texte for w in mots if w):
                return False
        return True


class Base:
    def __init__(self, chemin: Path):
        self.chemin = chemin
        chemin.parent.mkdir(parents=True, exist_ok=True)
        self._ecr = sqlite3.connect(chemin, check_same_thread=False, isolation_level=None)
        self._ecr.executescript(SCHEMA)
        self._ecr.execute("PRAGMA synchronous=NORMAL")
        self._verrou = threading.Lock()

    # --- lecture ---
    def lecteur(self) -> sqlite3.Connection:
        c = sqlite3.connect(f"file:{self.chemin}?mode=ro", uri=True, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA query_only=1")
        return c

    # --- écriture ---
    def inserer(self, lot: list[dict]) -> list[dict]:
        """Insère un lot dans une transaction, met à jour les sources ; renvoie les messages avec leur id."""
        sortie = []
        with self._verrou:
            cur = self._ecr.cursor()
            cur.execute("BEGIN")
            try:
                for m in lot:
                    recu = utc(m["recu"])
                    h = utc(m["horodatage"]) if m["horodatage"] else None
                    cur.execute(
                        "INSERT INTO messages (recu, horodatage, hote, ip_source, facilite, gravite, appli, pid, msgid,"
                        " message, protocole, format, brut) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (recu, h, m["hote"], m["ip_source"], m["facilite"], m["gravite"], m["appli"], m["pid"],
                         m["msgid"], m["message"], m["protocole"], m["format"], m["brut"]))
                    cur.execute(
                        "INSERT INTO sources (hote, ip_source, premier, dernier, total) VALUES (?,?,?,?,1) "
                        "ON CONFLICT(hote, ip_source) DO UPDATE SET dernier=excluded.dernier, total=total+1",
                        (m["hote"], m["ip_source"], recu, recu))
                    sortie.append({"id": cur.lastrowid, "recu": recu, "horodatage": h, "hote": m["hote"],
                                   "ip_source": m["ip_source"], "facilite": m["facilite"], "gravite": m["gravite"],
                                   "appli": m["appli"], "pid": m["pid"], "msgid": m["msgid"], "message": m["message"],
                                   "protocole": m["protocole"], "format": m["format"]})
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return sortie

    def reglage(self, cle: str, defaut: str) -> str:
        r = self._ecr.execute("SELECT valeur FROM reglages WHERE cle=?", (cle,)).fetchone()
        return r[0] if r else defaut

    def poser_reglage(self, cle: str, valeur: str) -> None:
        with self._verrou:
            self._ecr.execute("INSERT INTO reglages (cle, valeur) VALUES (?,?) "
                              "ON CONFLICT(cle) DO UPDATE SET valeur=excluded.valeur", (cle, valeur))

    def purger(self, avant: float, par_lot: int = 5000) -> int:
        """Supprime les messages reçus avant `avant` par petits lots (verrou rendu entre deux lots)."""
        total = 0
        while True:
            with self._verrou:
                n = self._ecr.execute(
                    "DELETE FROM messages WHERE id IN (SELECT id FROM messages WHERE recu < ? ORDER BY id LIMIT ?)",
                    (avant, par_lot)).rowcount
            total += n
            if n < par_lot:
                break
            time.sleep(0.05)
        if total:
            with self._verrou:
                self._ecr.execute("DELETE FROM sources WHERE dernier < ?", (avant,))
                self._ecr.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                self._ecr.execute("PRAGMA incremental_vacuum")
        return total

    def fermer(self) -> None:
        with self._verrou:
            self._ecr.close()
