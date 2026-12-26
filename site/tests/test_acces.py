"""Accès (socle commun) : assistant de premier démarrage (code -> compte -> TOTP -> accès centralisé -> fin), TOTP
facultatif, connexion en deux temps, mon compte, rôles reader / operator / admin, Keycloak (fournisseur simulé),
passerelle SSO, alias 1.x."""
import os
import re
import socket
import time
import urllib.parse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

os.environ["KYSLOG_CLE_PASSERELLE"] = "cle-test"
os.environ["KYSLOG_DEPOT_MAJ"] = ""
os.environ["KYSLOG_LANGUE"] = "fr"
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
    d = tmp_path_factory.mktemp("acces")
    os.environ["KYSLOG_DONNEES"] = str(d)
    os.environ["KYSLOG_PORT_UDP"], os.environ["KYSLOG_PORT_TCP"] = str(libre(socket.SOCK_DGRAM)), str(libre(socket.SOCK_STREAM))
    import importlib
    from app import main
    importlib.reload(main)
    from fastapi.testclient import TestClient
    with TestClient(main.app, base_url="https://kyslog.test") as c:
        yield c, main, d


@pytest.fixture(autouse=True)
def compteur_echecs(env):
    """Chaque test repart sans échec compté (5 échecs / 5 min / adresse = 429, vérifié par test_trop_essais)."""
    env[1].socle.acces._echecs.clear()


def totp(secret, decalage=0):
    from app.socle.acces import totp_a
    return totp_a(secret, int(time.time()) + decalage)


def test_premier_demarrage(env):
    c, main, d = env
    assert c.get("/api/v1/messages").status_code == 401
    assert c.get("/").status_code == 200                                      # l'interface reste publique
    st = c.get("/api/v1/setup/status").json()
    assert st["needs_enrollment"] is True and st["admin_user"] == "kyslog-admin" and st["totp_default"] is True
    assert st["steps"] == ["code", "account", "totp", "access", "done"]
    f = d / "secrets" / "enroll-code"
    code = f.read_text()
    assert re.fullmatch(r"[0-9A-F]{4}(-[0-9A-F]{4}){3}", code) and oct(f.stat().st_mode)[-3:] == "600"
    r = c.post("/api/v1/setup/start", json={"code": "0000-0000-0000-0000"}, headers=XRW)
    assert r.status_code == 401 and r.json()["key"] == "enrol.code_faux"
    assert c.post("/api/v1/setup/start", json={"code": code}).status_code == 403    # sans X-Requested-With
    s = c.post("/api/v1/setup/start", json={"code": code.lower().replace("-", "")}, headers=XRW).json()["session"]
    r = c.post("/api/v1/setup/account", json={"session": s, "username": "kyslog.admin", "password": MDP,
                                              "confirmation": MDP, "totp": True}, headers=XRW)
    assert r.status_code == 422 and r.json()["key"] == "compte.identifiant"            # le point n'est plus admis
    r = c.post("/api/v1/setup/account", json={"session": s, "username": "kyslog-admin", "password": "court",
                                              "totp": True}, headers=XRW)
    assert r.json()["key"] == "compte.mdp_court"
    r = c.post("/api/v1/setup/account", json={"session": s, "username": "kyslog-admin", "password": MDP,
                                              "confirmation": MDP + "x", "totp": True}, headers=XRW)
    assert r.json()["key"] == "compte.mdp_differents"
    r = c.post("/api/v1/setup/account", json={"session": s, "username": "kyslog-admin", "password": MDP,
                                              "confirmation": MDP, "totp": True}, headers=XRW).json()
    assert r["qr_svg"].startswith("<?xml") and r["otpauth"].startswith("otpauth://totp/kyslog%20%28")
    assert "issuer=kyslog" in r["otpauth"] and len(r["totp_secret"]) == 32
    assert not f.exists()                                                  # code effacé à la création du compte
    assert c.post("/api/v1/setup/finish", json={"session": s}, headers=XRW).json()["key"] == "auth.totp_requis"
    assert c.post("/api/v1/setup/totp", json={"session": s, "code": "000000"}, headers=XRW).status_code == 401
    assert c.post("/api/v1/setup/totp", json={"session": s, "code": totp(r["totp_secret"])}, headers=XRW).json()["ok"]
    a = c.put("/api/v1/setup/access", json={"session": s, "ad": {"serveurs": ["ldaps://dc01.exemple.lan:636"]}},
              headers=XRW)
    assert a.status_code == 200 and a.json()["access"]["ad"]["serveurs"] == ["ldaps://dc01.exemple.lan:636"]
    fin = c.post("/api/v1/setup/finish", json={"session": s}, headers=XRW)
    assert fin.status_code == 200 and fin.json()["role"] == "admin" and "kyslog_session=" in fin.headers["set-cookie"]
    me = c.get("/api/v1/me").json()
    assert me["utilisateur"] == "kyslog-admin" and me["methode"] == "local" and me["totp"] is True
    assert c.get("/api/v1/setup/status").json()["needs_enrollment"] is False
    assert c.post("/api/v1/setup/start", json={"code": code}, headers=XRW).json()["key"] == "enrol.deja_fait"
    d.joinpath("totp").write_text(r["totp_secret"])
    actions = [e["action"] for e in c.get("/api/v1/audit").json()["entrees"]]
    assert {"account.create", "account.totp_enable", "access.ad", "auth.login"} <= set(actions)


def test_connexion_deux_temps(env):
    c, main, d = env
    sec = d.joinpath("totp").read_text()
    c.post("/api/v1/auth/logout", headers=XRW)
    c.cookies.clear()
    assert c.get("/api/v1/messages").status_code == 401
    r = c.post("/api/v1/auth/login", json={"username": "kyslog-admin", "password": "mauvais-mot-de-passe"}, headers=XRW)
    assert r.status_code == 401 and r.json()["key"] == "auth.refus"
    assert r.json()["detail"] == "Identifiant, mot de passe ou code refusé."
    en = c.post("/api/v1/auth/login", json={"username": "x", "password": "y"}, headers={**XRW, "X-Langue": "en"})
    assert en.json()["detail"] == "Invalid user name, password or code."
    r = c.post("/api/v1/auth/login", json={"username": "kyslog-admin", "password": MDP}, headers=XRW).json()
    assert r["etape"] == "totp" and r["ticket"]
    assert c.post("/api/v1/auth/totp", json={"ticket": r["ticket"], "code": "000000"}, headers=XRW).json()["key"] == "auth.totp_faux"
    r2 = c.post("/api/v1/auth/totp", json={"ticket": r["ticket"], "code": totp(sec, 30)}, headers=XRW)
    assert r2.status_code == 200, r2.text
    assert "httponly" in r2.headers["set-cookie"].lower() and "samesite=strict" in r2.headers["set-cookie"].lower()
    assert c.get("/api/v1/messages").status_code == 200


def test_trop_essais(env):
    c, main, d = env
    from fastapi.testclient import TestClient
    t = TestClient(main.app, base_url="https://kyslog.test")
    for _ in range(5):
        t.post("/api/v1/auth/login", json={"username": "kyslog-admin", "password": "faux"}, headers=XRW)
    r = t.post("/api/v1/auth/login", json={"username": "kyslog-admin", "password": MDP}, headers=XRW)
    assert r.status_code == 429 and r.json()["key"] == "auth.trop_essais"
    assert sum(e["action"] == "auth.refus" for e in c.get("/api/v1/audit", params={"filtre": "echec"}).json()["entrees"]) >= 5


def test_mon_compte_totp_facultatif(env):
    c, main, d = env
    sec = d.joinpath("totp").read_text()
    # compte opérateur sans TOTP : connexion par mot de passe seul
    r = c.post("/api/v1/access/local", json={"username": "ops-1", "password": MDP, "confirmation": MDP,
                                             "role": "operator", "totp": False}, headers=XRW)
    assert r.status_code == 200, r.text
    from fastapi.testclient import TestClient
    t = TestClient(main.app, base_url="https://kyslog.test")
    r = t.post("/api/v1/auth/login", json={"username": "ops-1", "password": MDP}, headers=XRW).json()
    assert r["role"] == "operator" and t.get("/api/v1/me").json()["totp"] is False
    assert t.get("/api/v1/messages").status_code == 200
    assert t.post("/api/v1/updates/check", headers=XRW).status_code == 200          # opérateur
    assert t.put("/api/v1/settings", json={"retention_jours": 5}, headers=XRW).status_code == 403
    assert t.get("/api/v1/access").status_code == 403
    # activation depuis Mon compte, puis désactivation par un code valide
    b = t.post("/api/v1/me/totp/start", headers=XRW).json()
    assert b["qr_svg"].startswith("<?xml")
    assert t.post("/api/v1/me/totp/enable", json={"code": totp(b["totp_secret"])}, headers=XRW).json()["key"] == "totp.active"
    assert t.get("/api/v1/me").json()["totp"] is True
    r = t.post("/api/v1/me/totp/disable", json={"code": "000000"}, headers=XRW)
    assert r.status_code == 401
    assert t.post("/api/v1/me/totp/disable", json={"code": totp(b["totp_secret"], 30)}, headers=XRW).status_code == 200
    # changement de mot de passe
    assert t.post("/api/v1/me/password", json={"current": "faux", "password": MDP + "2", "confirmation": MDP + "2"},
                  headers=XRW).json()["key"] == "compte.mdp_actuel"
    assert t.post("/api/v1/me/password", json={"current": MDP, "password": MDP + "2", "confirmation": MDP + "2"},
                  headers=XRW).json()["key"] == "compte.mdp_change"
    # compte créé avec TOTP par l'admin : QR code à la première connexion
    c.post("/api/v1/access/local", json={"username": "lect-1", "password": MDP, "role": "reader", "totp": True},
           headers=XRW)
    t2 = TestClient(main.app, base_url="https://kyslog.test")
    r = t2.post("/api/v1/auth/login", json={"username": "lect-1", "password": MDP}, headers=XRW).json()
    assert r["etape"] == "totp_enrolement" and r["qr_svg"].startswith("<?xml")
    assert t2.get("/api/v1/me").status_code == 401
    r = t2.post("/api/v1/auth/totp", json={"ticket": r["ticket"], "code": totp(r["totp_secret"])}, headers=XRW).json()
    assert r["role"] == "reader"
    assert t2.post("/api/v1/updates/check", headers=XRW).status_code == 403
    # dernier administrateur : ni rétrogradé ni supprimé ; suppression = ré-authentification
    assert c.patch("/api/v1/access/local/kyslog-admin", json={"role": "reader"}, headers=XRW).json()["key"] == \
        "compte.dernier_admin"
    assert c.request("DELETE", "/api/v1/access/local/lect-1", json={}, headers=XRW).json()["key"] == "auth.reauth"
    r = c.request("DELETE", "/api/v1/access/local/lect-1", json={"confirmation": MDP}, headers=XRW)
    assert r.status_code == 200 and "lect-1" not in [x["utilisateur"] for x in r.json()]
    del sec


def test_jetons(env):
    c, main, d = env
    j = c.post("/api/v1/access/tokens", json={"name": "supervision", "role": "reader", "days": 30}, headers=XRW).json()
    assert j["valeur"].startswith("kyslog_") and j["valeur"] not in c.get("/api/v1/access/tokens").text
    from fastapi.testclient import TestClient
    t = TestClient(main.app, base_url="https://kyslog.test")
    h = {"Authorization": "Bearer " + j["valeur"]}
    assert t.get("/api/v1/messages", headers=h).status_code == 200
    assert t.get("/api/v1/me", headers=h).json()["methode"] == "jeton"
    assert t.put("/api/v1/settings", json={"retention_jours": 5}, headers=h).status_code == 403   # pas de CSRF, rôle
    assert t.get("/api/v1/messages", headers={"Authorization": "Bearer kyslog_faux"}).status_code == 401
    assert c.delete(f"/api/v1/access/tokens/{j['id']}", headers=XRW).status_code == 200
    assert t.get("/api/v1/messages", headers=h).status_code == 401
    assert c.post("/api/v1/access/tokens", json={"name": "x", "role": "admin", "days": 0}, headers=XRW).json()["expire"] is None


def test_cookie_falsifie(env):
    c, main, d = env
    from fastapi.testclient import TestClient
    t = TestClient(main.app, base_url="https://kyslog.test")
    t.cookies.set("kyslog_session", "eyJ1IjoiYWRtaW4iLCJzIjoibG9jYWwifQ.00")
    assert t.get("/api/v1/messages").status_code == 401


def test_validation_config(env):
    c, main, d = env
    r = c.put("/api/v1/access/oidc", json={"actif": True, "emetteur": "pas-une-url"}, headers=XRW)
    assert r.status_code == 422 and r.json()["key"] == "champ.url"
    assert c.put("/api/v1/access/ad", json={"serveurs": ["http://x"]}, headers=XRW).status_code == 422
    r = c.put("/api/v1/access/ad", json={"serveurs": ["ldaps://dc01.exemple.lan:636"], "base_dn": "DC=exemple,DC=lan",
                                         "compte_liaison": "svc@exemple.lan", "mot_de_passe": "secret-liaison",
                                         "groupes_admin": ["gg-admins"], "groupes_operateur": ["gg-ops"],
                                         "groupes_lecture": ["gg-lecteurs"]}, headers=XRW)
    assert r.status_code == 200 and r.json()["ad"]["mot_de_passe_defini"] is True
    assert "secret-liaison" not in r.text
    assert "secret-liaison" not in c.get("/api/v1/audit").text


@pytest.fixture()
def idp(env, monkeypatch):
    """Keycloak simulé : découverte, jeton signé RS256 par une clé de test."""
    c, main, d = env
    cle = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    em = "https://idp.test/realms/r"

    class Jwks:
        def get_signing_key_from_jwt(self, t):
            return type("K", (), {"key": cle.public_key()})()

    meta = {"issuer": em, "authorization_endpoint": em + "/auth", "token_endpoint": em + "/token",
            "end_session_endpoint": em + "/logout", "_ts": time.time() + 1e6, "_jwks": Jwks()}
    groupes = {"v": ["/dl-kyslog-fc"]}

    def jetons(req: httpx.Request):
        corps = urllib.parse.parse_qs(req.content.decode())
        assert corps["client_secret"] == ["s3cret"] and corps["code_verifier"][0]
        idt = jwt.encode({"iss": em, "aud": "kyslog", "sub": "u1", "preferred_username": "alice",
                          "groups": groupes["v"], "exp": time.time() + 60, "iat": time.time()}, cle, "RS256")
        return httpx.Response(200, json={"id_token": idt})

    vrai = httpx.Client
    monkeypatch.setattr(main.socle.acces, "_decouverte", lambda cfg: meta)
    monkeypatch.setattr("app.socle.acces.httpx.Client", lambda **k: vrai(transport=httpx.MockTransport(jetons)))
    r = c.put("/api/v1/access/oidc", json={"actif": True, "emetteur": em, "client_id": "kyslog", "secret": "s3cret",
                                           "groupes_admin": ["dl-kyslog-fc"], "groupes_operateur": ["dl-kyslog-rw"],
                                           "groupes_lecture": ["dl-kyslog-ro"]}, headers=XRW)
    assert r.status_code == 200, r.text
    return groupes


def _oidc(main, groupes):
    from fastapi.testclient import TestClient
    t = TestClient(main.app, base_url="https://kyslog.test", follow_redirects=False)
    q = urllib.parse.parse_qs(urllib.parse.urlparse(t.get("/auth/oidc").headers["location"]).query)
    return t, t.get("/auth/callback", params={"code": "abc", "state": q["state"][0]})


def test_keycloak(env, idp):
    c, main, d = env
    from fastapi.testclient import TestClient
    t = TestClient(main.app, base_url="https://kyslog.test", follow_redirects=False)
    assert t.get("/api/v1/auth/methods").json()["oidc"] is True
    r = t.get("/auth/oidc", params={"suivant": "/#/journaux"})
    q = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers["location"]).query)
    assert q["redirect_uri"] == ["https://kyslog.test/auth/callback"] and q["code_challenge_method"] == ["S256"]
    r = t.get("/auth/callback", params={"code": "abc", "state": q["state"][0]})
    assert r.status_code == 302 and r.headers["location"] == "/#/journaux"
    assert t.get("/api/v1/me").json()["methode"] == "oidc" and t.get("/api/v1/me").json()["role"] == "admin"
    r = t.get("/auth/callback", params={"code": "abc", "state": q["state"][0]})       # état rejoué
    assert r.headers["location"].startswith("/?erreur=")
    idp["v"] = ["/dl-kyslog-rw"]
    t2, _ = _oidc(main, idp)
    assert t2.get("/api/v1/me").json()["role"] == "operator"
    idp["v"] = ["/dl-kyslog-ro"]
    t3, _ = _oidc(main, idp)
    assert t3.get("/api/v1/me").json()["role"] == "reader" and t3.get("/api/v1/messages").status_code == 200
    assert t3.put("/api/v1/settings", json={"retention_jours": 5}, headers=XRW).status_code == 403
    assert t3.get("/api/v1/access").status_code == 403
    idp["v"] = ["/autre"]
    t4, r = _oidc(main, idp)
    assert "erreur=" in r.headers["location"] and t4.get("/api/v1/messages").status_code == 401


def test_passerelle_toujours_admin(env):
    c, main, d = env
    from fastapi.testclient import TestClient
    t = TestClient(main.app, headers={"X-Kyslog-Cle": "cle-test", "Remote-User": "alice"})
    m = t.get("/api/v1/me").json()
    assert m["utilisateur"] == "alice" and m["role"] == "admin" and m["methode"] == "passerelle"


def test_alias_1x(env):
    """Chemins 1.x servis une version, avec l'en-tête Deprecation."""
    c, main, d = env
    r = c.get("/api/moi")
    assert r.status_code == 200 and r.headers["deprecation"] == "true"
    e = c.get("/api/acces/etat").json()
    assert e["installe"] is True and e["connecte"]["utilisateur"] == "kyslog-admin"
    assert c.get("/api/acces/config").json()["locaux"]
    assert c.get("/api/messages").headers["deprecation"] == "true"
    assert c.get("/api/a-propos").json()["nom"] == "kyslog"
    # ancien assistant d'ajout (admin connecté) : clé TOTP puis compte
    r = c.post("/api/acces/installation/debut", json={}, headers=XRW).json()
    f = c.post("/api/acces/installation/fin", json={"jeton": r["jeton"], "utilisateur": "ancien-1", "mot_de_passe": MDP,
                                                    "totp": totp(r["totp_secret"])}, headers=XRW)
    assert f.status_code == 200, f.text
    comptes = {x["utilisateur"]: x for x in c.get("/api/v1/access/local").json()}
    assert comptes["ancien-1"]["totp"] is True and comptes["ancien-1"]["role"] == "admin"


def test_role_des_groupes():
    from app.socle.acces import role_des_groupes
    cfg = {"groupes_admin": ["DL-Kyslog-FC"], "groupes_operateur": ["dl-kyslog-rw"], "groupes_lecture": ["lecteurs"]}
    assert role_des_groupes(["/equipe/dl-kyslog-fc"], cfg) == "admin"
    assert role_des_groupes(["dl-kyslog-rw", "lecteurs"], cfg) == "operator"
    assert role_des_groupes(["Lecteurs"], cfg) == "reader"
    assert role_des_groupes(["x"], cfg) is None
