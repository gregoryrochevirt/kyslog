# SPDX-License-Identifier: AGPL-3.0-or-later
"""Page Configuration (socle § 3.3 point 5) : export YAML, import avec aperçu des différences champ par champ,
révisions (date, auteur, appliquée / défaite), schéma publié par GET /api/v1/config/schema.

Sections communes : `access` (Keycloak, Active Directory : réglages sans secrets), `alerts` (serveur d'envoi,
destinataires, rapport) et `updates` (source) ; l'appli ajoute les siennes (`settings` pour kyslog) par
`Config.section(...)`. Secrets (secret du client Keycloak, mot de passe de liaison AD, mot de passe SMTP, jeton OAuth) :
exportés seulement avec une phrase de passe (12 caractères minimum), chiffrés AES-256-GCM, clé dérivée par scrypt ;
sans phrase de passe ils ne sont ni exportés ni modifiés à l'import. Les comptes locaux et les jetons d'API ne sont
jamais exportés (empreintes de mots de passe et de jetons : propres à chaque instance).
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass
from typing import Callable

import yaml
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .messages import Refus

FORMAT = 1


@dataclass
class Section:
    nom: str
    lire: Callable[[], dict]
    ecrire: Callable[[dict], None]
    schema: dict
    secrets: tuple[str, ...] = ()


def _cle(phrase: str, sel: bytes) -> bytes:
    return hashlib.scrypt(phrase.encode(), salt=sel, n=2 ** 15, r=8, p=1, maxmem=64 << 20, dklen=32)


def chiffrer(phrase: str, donnees: dict) -> dict:
    sel, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    brut = AESGCM(_cle(phrase, sel)).encrypt(nonce, json.dumps(donnees).encode(), b"socle-config")
    return {"chiffrement": "scrypt-aes256gcm", "sel": base64.b64encode(sel).decode(),
            "nonce": base64.b64encode(nonce).decode(), "donnees": base64.b64encode(brut).decode()}


def dechiffrer(phrase: str, bloc: dict) -> dict:
    try:
        sel, nonce = base64.b64decode(bloc["sel"]), base64.b64decode(bloc["nonce"])
        brut = AESGCM(_cle(phrase, sel)).decrypt(nonce, base64.b64decode(bloc["donnees"]), b"socle-config")
        return json.loads(brut)
    except (InvalidTag, KeyError, ValueError, TypeError):
        raise Refus(400, "config.phrase_fausse")


def _aplatir(d, prefixe="") -> dict:
    sortie = {}
    if isinstance(d, dict):
        for k, v in d.items():
            sortie.update(_aplatir(v, f"{prefixe}.{k}" if prefixe else str(k)))
    else:
        sortie[prefixe] = d
    return sortie


class Config:
    def __init__(self, nom: str, version: str, stock, audit, acces):
        self.nom = nom
        self.version = version
        self.stock = stock
        self.audit = audit
        self.acces = acces
        self.sections: dict[str, Section] = {}
        self._apercus: dict[str, dict] = {}

    def section(self, nom: str, lire, ecrire, schema: dict, secrets: tuple[str, ...] = ()) -> None:
        self.sections[nom] = Section(nom, lire, ecrire, schema, secrets)

    # ------------------------------------------------------------------ export
    def instantane(self) -> dict:
        return {n: s.lire() for n, s in self.sections.items()}

    def schema(self) -> dict:
        return {"format": FORMAT, "cle": f"{self.nom}_config", "sections": {n: s.schema for n, s in self.sections.items()},
                "secrets": sorted({x for s in self.sections.values() for x in s.secrets})}

    def exporter(self, phrase: str | None) -> str:
        doc = {f"{self.nom}_config": FORMAT, "version": self.version,
               "exporte": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **self.instantane()}
        if phrase:
            if len(phrase) < 12:
                raise Refus(422, "config.phrase")
            valeurs = {x: self.acces.lire_secret(x) for s in self.sections.values() for x in s.secrets}
            doc["secrets"] = chiffrer(phrase, {k: v for k, v in valeurs.items() if v})
        return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, default_flow_style=False)

    # ------------------------------------------------------------------ import
    def apercu(self, texte: str, phrase: str | None) -> dict:
        if not isinstance(texte, str) or len(texte) > 2_000_000:
            raise Refus(422, "champ.texte", champ="yaml", n=2_000_000)
        try:
            doc = yaml.safe_load(texte)
        except yaml.YAMLError as e:
            raise Refus(422, "config.yaml", e=str(e)[:300])
        if not isinstance(doc, dict) or f"{self.nom}_config" not in doc:
            raise Refus(422, "config.format", nom=self.nom)
        actuel = self.instantane()
        voulu, diffs = {}, []
        for k, v in doc.items():
            if k in (f"{self.nom}_config", "version", "exporte", "secrets"):
                continue
            if k not in self.sections:
                raise Refus(422, "config.section", s=k)
            if not isinstance(v, dict):
                raise Refus(422, "config.yaml", e=f"{k} : objet attendu")
            fusion = {**actuel[k], **v}
            voulu[k] = fusion
            a, b = _aplatir(actuel[k]), _aplatir(fusion)
            for champ in sorted(set(a) | set(b)):
                if a.get(champ) != b.get(champ):
                    diffs.append({"section": k, "champ": champ, "avant": a.get(champ), "apres": b.get(champ)})
        secs = {}
        if doc.get("secrets"):
            if not phrase:
                raise Refus(422, "config.phrase")
            secs = dechiffrer(phrase, doc["secrets"])
            permis = {x for s in self.sections.values() for x in s.secrets}
            secs = {k: v for k, v in secs.items() if k in permis and isinstance(v, str)}
        jeton = secrets.token_urlsafe(16)
        now = time.time()
        for k, v in list(self._apercus.items()):
            if v["exp"] < now:
                self._apercus.pop(k, None)
        self._apercus[jeton] = {"exp": now + 900, "voulu": voulu, "secrets": secs, "diffs": diffs}
        return {"id": jeton, "differences": diffs, "secrets": sorted(secs), "version_fichier": doc.get("version")}

    def _ecrire(self, cible: dict) -> None:
        for n, v in cible.items():
            self.sections[n].ecrire(v)

    def appliquer(self, jeton: str, ident, adresse: str) -> dict:
        auteur = ident.utilisateur
        a = self._apercus.pop(jeton or "", None)
        if not a or a["exp"] < time.time():
            raise Refus(400, "config.apercu")
        avant = self.instantane()
        anciens_secrets = {k: self.acces.lire_secret(k) for k in a["secrets"]}
        try:
            for k, v in a["secrets"].items():
                self.acces.ecrire_secret(k, v)
            self._ecrire(a["voulu"])
        except Exception:
            self._ecrire({n: avant[n] for n in a["voulu"]})          # retour à l'état d'avant, section par section
            for k, v in anciens_secrets.items():
                self.acces.ecrire_secret(k, v) if v else self.acces.effacer_secret(k)
            raise
        resume = f"{len(a['diffs'])} champ(s)" + (f", {len(a['secrets'])} secret(s)" if a["secrets"] else "")
        self.stock.ecrire("INSERT INTO socle_revisions (ts, auteur, resume, avant, apres, etat) VALUES (?,?,?,?,?,?)",
                          (time.time(), auteur, resume, json.dumps(avant), json.dumps(self.instantane()), "appliquee"))
        self.audit.ecrire(auteur, ident.methode, "config.apply", "", {"champs": [f"{d['section']}.{d['champ']}" for d in a["diffs"]],
                                                           "secrets": sorted(a["secrets"])}, "ok", adresse)
        return {"ok": True, "resume": resume}

    def revisions(self) -> list[dict]:
        return [dict(r) for r in self.stock.lire(
            "SELECT id, ts, auteur, resume, etat FROM socle_revisions ORDER BY id DESC LIMIT 100")]

    def defaire(self, rid: int, ident, adresse: str) -> dict:
        auteur = ident.utilisateur
        r = self.stock.lire("SELECT avant, etat FROM socle_revisions WHERE id=?", (rid,))
        if not r or r[0]["etat"] != "appliquee":
            raise Refus(404, "config.revision")
        avant = json.loads(r[0]["avant"])
        self._ecrire({n: v for n, v in avant.items() if n in self.sections})
        self.stock.ecrire("UPDATE socle_revisions SET etat='defaite' WHERE id=?", (rid,))
        self.audit.ecrire(auteur, ident.methode, "config.revert", str(rid), None, "ok", adresse)
        return {"ok": True}
