# SPDX-License-Identifier: AGPL-3.0-or-later
"""Tables du socle commun dans une base SQLite (celle de l'appli ou une base à part) : réglages, comptes locaux,
jetons d'API, journal d'audit chaîné, révisions de configuration, problèmes (alertes).

Une connexion d'écriture protégée par un verrou ; chaque lecture ouvre sa connexion (WAL : lecteurs concurrents).
Toutes les requêtes sont paramétrées. Migration depuis le module d'accès 1.x de kyslog / kisk (tables
`comptes_locaux` et `reglages` clés acces_oidc / acces_ad) au premier démarrage, une seule fois.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

SCHEMA = """
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS socle_reglages (cle TEXT PRIMARY KEY, valeur TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS socle_comptes (
  utilisateur TEXT PRIMARY KEY, hash TEXT NOT NULL, role TEXT NOT NULL, totp_secret TEXT,
  totp_etat TEXT NOT NULL DEFAULT 'off', cree REAL NOT NULL, derniere REAL, origine TEXT NOT NULL DEFAULT 'web');
CREATE TABLE IF NOT EXISTS socle_jetons (
  id TEXT PRIMARY KEY, nom TEXT NOT NULL, role TEXT NOT NULL, empreinte TEXT NOT NULL UNIQUE, cree REAL NOT NULL,
  cree_par TEXT NOT NULL, expire REAL, dernier REAL);
CREATE TABLE IF NOT EXISTS socle_audit (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, acteur TEXT NOT NULL, methode TEXT NOT NULL, action TEXT NOT NULL,
  objet TEXT NOT NULL, detail TEXT NOT NULL, resultat TEXT NOT NULL, adresse TEXT NOT NULL, prec TEXT NOT NULL,
  empreinte TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_socle_audit_ts ON socle_audit(ts);
CREATE TABLE IF NOT EXISTS socle_revisions (
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, auteur TEXT NOT NULL, resume TEXT NOT NULL, avant TEXT NOT NULL,
  apres TEXT NOT NULL, etat TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS socle_problemes (
  cle TEXT PRIMARY KEY, niveau TEXT NOT NULL, code TEXT NOT NULL, params TEXT NOT NULL, depuis REAL NOT NULL,
  vu REAL NOT NULL, envoye REAL, acquitte TEXT);
"""


class Stockage:
    def __init__(self, chemin: Path):
        self.chemin = Path(chemin)
        self.chemin.parent.mkdir(parents=True, exist_ok=True)
        self._ecr = sqlite3.connect(self.chemin, check_same_thread=False, isolation_level=None, timeout=10)
        self._ecr.executescript(SCHEMA)
        self.verrou = threading.RLock()

    # ------------------------------------------------------------------ accès
    def lire(self, sql: str, p: tuple | list = ()) -> list[sqlite3.Row]:
        c = sqlite3.connect(f"file:{self.chemin}?mode=ro", uri=True, check_same_thread=False, timeout=10)
        c.row_factory = sqlite3.Row
        try:
            return c.execute(sql, p).fetchall()
        finally:
            c.close()

    def ecrire(self, sql: str, p: tuple | list = ()) -> int:
        with self.verrou:
            return self._ecr.execute(sql, p).rowcount

    def transaction(self, ordres: list[tuple[str, tuple]]) -> None:
        with self.verrou:
            self._ecr.execute("BEGIN IMMEDIATE")
            try:
                for sql, p in ordres:
                    self._ecr.execute(sql, p)
                self._ecr.execute("COMMIT")
            except Exception:
                self._ecr.execute("ROLLBACK")
                raise

    def reglage(self, cle: str, defaut=None):
        r = self.lire("SELECT valeur FROM socle_reglages WHERE cle=?", (cle,))
        if not r:
            return defaut
        try:
            return json.loads(r[0][0])
        except ValueError:
            return defaut

    def poser(self, cle: str, valeur) -> None:
        self.ecrire("INSERT INTO socle_reglages (cle, valeur) VALUES (?,?) "
                    "ON CONFLICT(cle) DO UPDATE SET valeur=excluded.valeur", (cle, json.dumps(valeur)))

    def fermer(self) -> None:
        with self.verrou:
            self._ecr.close()

    # ------------------------------------------------------------------ migration 1.x (kyslog / kisk)
    def migrer_v1(self) -> list[str]:
        """Comptes locaux (TOTP obligatoire en 1.x : état « on », rôle admin) et réglages Keycloak / AD (rôle
        « lecture » -> « reader »). Ne fait rien si les tables du socle sont déjà remplies."""
        faits = []
        tables = {r[0] for r in self.lire("SELECT name FROM sqlite_master WHERE type='table'")}
        if "comptes_locaux" in tables and not self.lire("SELECT 1 FROM socle_comptes LIMIT 1"):
            lignes = self.lire("SELECT utilisateur, hash, totp, cree, derniere FROM comptes_locaux")
            for r in lignes:
                self.ecrire("INSERT OR IGNORE INTO socle_comptes (utilisateur, hash, role, totp_secret, totp_etat, cree,"
                            " derniere, origine) VALUES (?,?,?,?,?,?,?,?)",
                            (r["utilisateur"], r["hash"], "admin", r["totp"], "on" if r["totp"] else "off", r["cree"],
                             r["derniere"], "v1"))
            if lignes:
                faits.append(f"{len(lignes)} compte(s) local(aux)")
        if "reglages" in tables:
            for ancien, nouveau in (("acces_oidc", "oidc"), ("acces_ad", "ad")):
                if self.reglage(nouveau) is not None:
                    continue
                r = self.lire("SELECT valeur FROM reglages WHERE cle=?", (ancien,))
                if r:
                    try:
                        cfg = json.loads(r[0][0])
                    except ValueError:
                        continue
                    cfg.setdefault("groupes_operateur", [])
                    self.poser(nouveau, cfg)
                    faits.append(f"réglages {nouveau}")
        return faits
