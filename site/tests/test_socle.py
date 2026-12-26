"""Socle commun : journal d'audit chaîné, configuration (export / aperçu / application / défaire, secrets chiffrés),
alertes e-mail (serveur SMTP simulé, problèmes, rapport), système, ports, source des mises à jour, console
(reset-admin, enroll-code), compte créé depuis <APPLI>_ADMIN_PASSWORD_FILE, migration 1.x."""
import json
import os
import socket
import sqlite3
import time
from datetime import datetime, timezone

import pytest

XRW = {"X-Requested-With": "kyslog"}
MDP = "un-long-mot-de-passe"


def libre(kind):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    d = tmp_path_factory.mktemp("socle")
    f = d / "admin-password"
    f.write_text(MDP + "\n")
    os.environ.update({"KYSLOG_DONNEES": str(d), "KYSLOG_CLE_PASSERELLE": "cle-test", "KYSLOG_DEPOT_MAJ": "",
                       "KYSLOG_ADMIN_PASSWORD_FILE": str(f), "KYSLOG_ADMIN_TOTP": "false",
                       "KYSLOG_PORT_UDP": str(libre(socket.SOCK_DGRAM)), "KYSLOG_PORT_TCP": str(libre(socket.SOCK_STREAM))})
    import importlib
    from app import main
    importlib.reload(main)
    from fastapi.testclient import TestClient
    try:
        with TestClient(main.app, base_url="https://kyslog.test") as c:
            yield c, main, d
    finally:
        for k in ("KYSLOG_ADMIN_PASSWORD_FILE", "KYSLOG_ADMIN_TOTP"):
            os.environ.pop(k, None)


def test_compte_depuis_fichier(env):
    c, main, d = env
    assert c.get("/api/v1/setup/status").json()["needs_enrollment"] is False
    assert not (d / "secrets" / "enroll-code").exists()
    r = c.post("/api/v1/auth/login", json={"username": "kyslog-admin", "password": MDP}, headers=XRW)
    assert r.status_code == 200 and r.json()["role"] == "admin"
    assert c.get("/api/v1/me").json()["doit_changer_mdp"] is True          # mot de passe venu d'un fichier


def test_audit_chaine(env):
    c, main, d = env
    c.put("/api/v1/settings", json={"retention_jours": 12}, headers=XRW)
    v = c.get("/api/v1/audit/verify").json()
    assert v["ok"] is True and v["entrees"] >= 2
    e = c.get("/api/v1/audit", params={"filtre": "changements"}).json()["entrees"]
    assert e[0]["action"] == "config.settings" and e[0]["detail"] == {"retention_jours": [30, 12]}
    con = sqlite3.connect(d / "kyslog.sqlite")
    con.execute("UPDATE socle_audit SET acteur='intrus' WHERE id=(SELECT MIN(id) FROM socle_audit)")
    con.commit()
    con.close()
    v = c.get("/api/v1/audit/verify").json()
    assert v["ok"] is False and v["rupture"] == 1


def test_configuration(env):
    c, main, d = env
    c.put("/api/v1/access/ad", json={"serveurs": ["ldaps://dc01.exemple.lan:636"], "base_dn": "DC=exemple,DC=lan",
                                     "compte_liaison": "svc@exemple.lan", "mot_de_passe": "secret-liaison"}, headers=XRW)
    sch = c.get("/api/v1/config/schema").json()
    assert set(sch["sections"]) == {"access", "alerts", "updates", "settings"} and "ad-liaison" in sch["secrets"]
    simple = c.get("/api/v1/config/export")
    assert simple.headers["content-disposition"].startswith('attachment; filename="kyslog-config-')
    assert "secret-liaison" not in simple.text and "secrets:" not in simple.text
    assert c.post("/api/v1/config/export", json={"passphrase": "court"}, headers=XRW).json()["key"] == "config.phrase"
    y = c.post("/api/v1/config/export", json={"passphrase": "phrase-de-passe-longue"}, headers=XRW).text
    assert "kyslog_config: 1" in y and "secret-liaison" not in y and "scrypt-aes256gcm" in y
    # import : rétention 45 j + mot de passe de liaison remplacé par celui du fichier (déchiffré)
    (d / "secrets" / "ad-liaison").write_text("autre")
    modif = y.replace("retention_jours: 12", "retention_jours: 45")
    assert c.post("/api/v1/config/preview", json={"yaml": modif}, headers=XRW).json()["key"] == "config.phrase"
    assert c.post("/api/v1/config/preview", json={"yaml": modif, "passphrase": "mauvaise-phrase-x"},
                  headers=XRW).json()["key"] == "config.phrase_fausse"
    assert c.post("/api/v1/config/preview", json={"yaml": "a: [1"}, headers=XRW).json()["key"] == "config.yaml"
    assert c.post("/api/v1/config/preview", json={"yaml": "x: 1"}, headers=XRW).json()["key"] == "config.format"
    a = c.post("/api/v1/config/preview", json={"yaml": modif, "passphrase": "phrase-de-passe-longue"}, headers=XRW).json()
    assert a["differences"] == [{"section": "settings", "champ": "retention_jours", "avant": 12, "apres": 45}]
    assert "ad-liaison" in a["secrets"]
    assert c.post("/api/v1/config/apply", json={"id": a["id"]}, headers=XRW).json()["key"] == "auth.reauth"
    a = c.post("/api/v1/config/preview", json={"yaml": modif, "passphrase": "phrase-de-passe-longue"}, headers=XRW).json()
    r = c.post("/api/v1/config/apply", json={"id": a["id"], "confirmation": MDP}, headers=XRW)
    assert r.status_code == 200, r.text
    assert c.get("/api/v1/settings").json()["retention_jours"] == 45
    assert (d / "secrets" / "ad-liaison").read_text() == "secret-liaison"
    rev = c.get("/api/v1/config/revisions").json()
    assert rev[0]["etat"] == "appliquee" and rev[0]["auteur"] == "kyslog-admin"
    r = c.post(f"/api/v1/config/revisions/{rev[0]['id']}/revert", json={"confirmation": MDP}, headers=XRW)
    assert r.status_code == 200 and c.get("/api/v1/settings").json()["retention_jours"] == 12
    assert c.get("/api/v1/config/revisions").json()[0]["etat"] == "defaite"
    # import invalide : rien n'est écrit (retour à l'état d'avant)
    bad = y.replace("retention_jours: 12", "retention_jours: 0")
    a = c.post("/api/v1/config/preview", json={"yaml": bad, "passphrase": "phrase-de-passe-longue"}, headers=XRW).json()
    assert c.post("/api/v1/config/apply", json={"id": a["id"], "confirmation": MDP}, headers=XRW).status_code == 422
    assert c.get("/api/v1/settings").json()["retention_jours"] == 12


class FauxSMTP:
    envoyes: list = []

    def __init__(self, hote, port, timeout=None, **k):
        self.hote, self.port = hote, port

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def ehlo(self):
        pass

    def starttls(self, context=None):
        self.tls = True

    def login(self, u, p):
        if p != "mdp-smtp":
            import smtplib
            raise smtplib.SMTPAuthenticationError(535, b"refus")

    def send_message(self, m):
        FauxSMTP.envoyes.append(m)


def test_alertes(env, monkeypatch):
    c, main, d = env
    from app.socle import alertes
    monkeypatch.setattr(alertes.smtplib, "SMTP", FauxSMTP)
    assert c.put("/api/v1/alerts", json={"actif": True, "fournisseur": "gmail"}, headers=XRW).json()["key"] in \
        ("alertes.dest", "alertes.serveur")
    r = c.put("/api/v1/alerts", json={"actif": True, "fournisseur": "gmail", "utilisateur": "alertes@example.com",
                                      "destinataires": ["admin@example.com"], "langue": "en"}, headers=XRW).json()
    assert r["serveur"] == "smtp.gmail.com" and r["port"] == 587 and r["auth"] == "login"
    assert c.put("/api/v1/alerts", json={"destinataires": ["pas une adresse"]}, headers=XRW).json()["key"] == "champ.email"
    e = c.post("/api/v1/alerts/test", headers=XRW)
    assert e.status_code == 502 and e.json()["key"] == "alertes.envoi"            # mot de passe SMTP absent
    c.put("/api/v1/alerts/secret", json={"password": "mdp-smtp"}, headers=XRW)
    assert "mdp-smtp" not in c.get("/api/v1/alerts").text
    assert c.post("/api/v1/alerts/test", headers=XRW).status_code == 200
    m = FauxSMTP.envoyes[-1]
    assert m["Subject"] == "[kyslog] Test e-mail" and m["To"] == "admin@example.com"
    # problème : messages graves des 15 dernières minutes -> un e-mail à l'apparition, pas de rappel
    main.app.state.base.inserer([{"recu": datetime.now(timezone.utc), "horodatage": None, "hote": "fw01.example.com",
                                  "ip_source": "192.0.2.1", "facilite": 4, "gravite": 2, "appli": "x", "pid": None,
                                  "msgid": None, "message": "panne", "protocole": "udp", "format": "rfc3164", "brut": "x"}])
    n = len(FauxSMTP.envoyes)
    main.socle.alertes.tour()
    main.socle.alertes.tour()
    assert len(FauxSMTP.envoyes) == n + 1 and "fw01.example.com" in FauxSMTP.envoyes[-1]["Subject"]
    p = c.get("/api/v1/alerts").json()["problemes"]
    assert p[0]["code"] == "graves" and p[0]["titre_fr"].startswith("1 message(s) de gravité ≤ 2 (crit)")
    assert c.post("/api/v1/alerts/problems/graves/ack", headers=XRW).json()[0]["acquitte"] == "kyslog-admin"
    # rapport du jour : envoyé une fois après l'heure dite
    c.put("/api/v1/alerts", json={"rapport": {"actif": True, "heure": "00:00"}}, headers=XRW)
    main.socle.alertes.tour()
    main.socle.alertes.tour()
    rapports = [x for x in FauxSMTP.envoyes if "Daily report" in x["Subject"]]
    assert len(rapports) == 1 and "Messages received in the last 24 h" in rapports[0].get_content()
    # OAuth 2.0 : réglages exigés avant le code d'appareil
    c.put("/api/v1/alerts", json={"fournisseur": "microsoft365"}, headers=XRW)
    assert c.post("/api/v1/alerts/oauth/start", headers=XRW).json()["key"] == "alertes.oauth_cfg"


def test_oauth_appareil(env, monkeypatch):
    c, main, d = env
    import httpx
    from app.socle import alertes

    def faux(req):
        corps = req.content.decode()
        if req.url.path.endswith("/devicecode"):
            return httpx.Response(200, json={"device_code": "dc", "user_code": "ABCD-EFGH", "expires_in": 900,
                                             "verification_uri": "https://microsoft.com/devicelogin"})
        if "device_code=dc" in corps and not faux.ok:
            return httpx.Response(400, json={"error": "authorization_pending"})
        return httpx.Response(200, json={"access_token": "at", "refresh_token": "rt", "expires_in": 3600})
    faux.ok = False
    vrai = httpx.Client
    monkeypatch.setattr(alertes.httpx, "Client", lambda **k: vrai(transport=httpx.MockTransport(faux), **k))
    c.put("/api/v1/alerts", json={"fournisseur": "microsoft365", "oauth_client_id": "00000000-0000-0000-0000-000000000000"},
          headers=XRW)
    r = c.post("/api/v1/alerts/oauth/start", headers=XRW).json()
    assert r["user_code"] == "ABCD-EFGH"
    assert c.post("/api/v1/alerts/oauth/finish", headers=XRW).json()["key"] == "alertes.oauth_attente"
    faux.ok = True
    assert c.post("/api/v1/alerts/oauth/finish", headers=XRW).json()["ok"] is True
    assert c.get("/api/v1/alerts").json()["oauth_connecte"] is True
    assert (d / "secrets" / "oauth-refresh-token").read_text() == "rt"


def test_systeme_ports_maj(env):
    c, main, d = env
    s = c.get("/api/v1/system").json()
    assert s["machine"]["appli"] == "kyslog" and s["machine"]["version"] == main.VERSION
    assert s["certificat"]["mode"] == "proxy"                              # requête https
    p = c.get("/api/v1/ports").json()
    assert set(p) >= {"fr", "en", "ecoute"} and p["en"]["lignes"]
    assert c.put("/api/v1/updates/source", json={"type": "github", "depot": "pas un dépôt"}, headers=XRW).status_code == 422
    r = c.put("/api/v1/updates/source", json={"type": "gitlab", "url": "https://gitlab.example.com", "projet": "g/kyslog"},
              headers=XRW).json()
    assert r["source"]["type"] == "gitlab" and r["active"] is True
    # même source réenregistrée (import de configuration) : le résultat de la dernière vérification est gardé
    main.socle.maj.etat.update(derniere="9.9.9", verifie="2026-12-26T04:00:00+0100")
    c.put("/api/v1/updates/source", json={"type": "gitlab", "url": "https://gitlab.example.com", "projet": "g/kyslog"},
          headers=XRW)
    assert c.get("/api/v1/updates").json()["derniere"] == "9.9.9"
    c.put("/api/v1/updates/source", json={"type": "aucune"}, headers=XRW)
    assert main.socle.maj.etat["verifie"] is None                            # nouvelle source : état remis à zéro
    assert c.get("/api/v1/updates").json()["active"] is False


def test_console_reset_admin(env, capsys):
    c, main, d = env
    from app.socle.ctl import main as ctl
    assert ctl(main._appli(), ["enroll-code"]) == 1                         # compte déjà là
    assert ctl(main._appli(), ["reset-admin"]) == 0
    sortie = capsys.readouterr().out
    assert "Compte administrateur réinitialisé ; nouveau code d'enrôlement :" in sortie
    code = (d / "secrets" / "enroll-code").read_text()
    assert code in sortie
    assert c.get("/api/v1/me").status_code == 401                          # sessions fermées
    assert c.get("/api/v1/setup/status").json()["needs_enrollment"] is True
    assert ctl(main._appli(), ["enroll-code"]) == 0 and code in capsys.readouterr().out
    assert ctl(main._appli(), ["enroll-code", "--new"]) == 0 and code not in capsys.readouterr().out
    assert c.get("/api/v1/audit", headers={"X-Kyslog-Cle": "cle-test"}).json()["entrees"][0]["action"] == "admin.reset"
    assert ctl(main._appli(), ["version"]) == 0 and main.VERSION in capsys.readouterr().out


def test_migration_v1(tmp_path):
    """Base 1.x : comptes_locaux (TOTP obligatoire) et réglages acces_oidc -> tables du socle."""
    from app.socle.stockage import Stockage
    con = sqlite3.connect(tmp_path / "k.sqlite")
    con.executescript("CREATE TABLE reglages (cle TEXT PRIMARY KEY, valeur TEXT NOT NULL);"
                      "CREATE TABLE comptes_locaux (utilisateur TEXT PRIMARY KEY, hash TEXT NOT NULL, totp TEXT NOT NULL,"
                      " cree REAL NOT NULL, derniere REAL);")
    con.execute("INSERT INTO comptes_locaux VALUES ('admin', 'scrypt$x', 'SECRET', 1, NULL)")
    con.execute("INSERT INTO reglages VALUES ('acces_oidc', ?)", (json.dumps({"actif": False, "groupes_lecture": ["g"]}),))
    con.commit()
    con.close()
    s = Stockage(tmp_path / "k.sqlite")
    assert s.migrer_v1() == ["1 compte(s) local(aux)", "réglages oidc"]
    r = s.lire("SELECT * FROM socle_comptes")[0]
    assert (r["utilisateur"], r["role"], r["totp_etat"], r["totp_secret"]) == ("admin", "admin", "on", "SECRET")
    assert s.reglage("oidc")["groupes_operateur"] == []
    assert s.migrer_v1() == []                                             # une seule fois
