# SPDX-License-Identifier: AGPL-3.0-or-later
"""Journal d'audit à empreintes chaînées (modèle kstore api/db.py) : chaque entrée porte l'empreinte SHA-256 de
l'entrée précédente ; « Vérifier la chaîne » recalcule tout et signale la première entrée modifiée ou supprimée.

Méthodes : local | oidc | ad | jeton | passerelle | console | setup | systeme. Actions communes : auth.login,
auth.logout, auth.refus, admin.reset, account.*, token.*, access.*, config.*, update.*, system.*, settings.*.
"""
from __future__ import annotations

import hashlib
import json
import time

ZERO = "0" * 64
FILTRES = {"ok": "resultat = 'ok'", "echec": "resultat != 'ok'",
           "changements": "action NOT LIKE 'auth.%'", "connexions": "action LIKE 'auth.%'"}


def _empreinte(prec: str, r: dict) -> str:
    brut = json.dumps([prec, round(r["ts"], 6), r["acteur"], r["methode"], r["action"], r["objet"], r["detail"],
                       r["resultat"], r["adresse"]], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(brut.encode()).hexdigest()


class Audit:
    def __init__(self, stock):
        self.stock = stock

    def ecrire(self, acteur: str, methode: str, action: str, objet: str = "", detail=None, resultat: str = "ok",
               adresse: str = "") -> None:
        r = {"ts": time.time(), "acteur": str(acteur)[:200], "methode": methode, "action": action,
             "objet": str(objet)[:500], "detail": json.dumps(detail, ensure_ascii=False)[:4000] if detail else "",
             "resultat": resultat, "adresse": str(adresse)[:100]}
        with self.stock.verrou:
            der = self.stock.lire("SELECT empreinte FROM socle_audit ORDER BY id DESC LIMIT 1")
            prec = der[0][0] if der else ZERO
            self.stock.ecrire("INSERT INTO socle_audit (ts, acteur, methode, action, objet, detail, resultat, adresse,"
                              " prec, empreinte) VALUES (?,?,?,?,?,?,?,?,?,?)",
                              (r["ts"], r["acteur"], r["methode"], r["action"], r["objet"], r["detail"], r["resultat"],
                               r["adresse"], prec, _empreinte(prec, r)))

    def lister(self, filtre: str = "", limite: int = 200, avant_id: int | None = None, q: str = "") -> dict:
        w, p = ["1"], []
        if filtre in FILTRES:
            w.append(FILTRES[filtre])
        if avant_id:
            w.append("id < ?")
            p.append(avant_id)
        if q:
            w.append("(acteur LIKE ? OR action LIKE ? OR objet LIKE ?)")
            p += [f"%{q}%"] * 3
        lignes = self.stock.lire(f"SELECT id, ts, acteur, methode, action, objet, detail, resultat, adresse FROM "
                                 f"socle_audit WHERE {' AND '.join(w)} ORDER BY id DESC LIMIT ?", p + [limite + 1])
        ent = [dict(r) for r in lignes[:limite]]
        for e in ent:
            try:
                e["detail"] = json.loads(e["detail"]) if e["detail"] else None
            except ValueError:
                pass
        return {"entrees": ent, "suivant_avant_id": ent[-1]["id"] if len(lignes) > limite and ent else None}

    def verifier(self) -> dict:
        prec, n = ZERO, 0
        for r in self.stock.lire("SELECT * FROM socle_audit ORDER BY id"):
            d = dict(r)
            if d["prec"] != prec or _empreinte(prec, d) != d["empreinte"]:
                return {"ok": False, "entrees": n, "rupture": d["id"], "ts": d["ts"]}
            prec, n = d["empreinte"], n + 1
        return {"ok": True, "entrees": n, "rupture": None, "derniere": prec}
