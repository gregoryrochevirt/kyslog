"""Accès : assistant de premier démarrage, compte local + TOTP, rôles, Keycloak (fournisseur simulé)."""
import os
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


def totp(secret, decalage=0):
    from app.acces import totp_a
    return totp_a(secret, int(time.time()) + decalage)


def test_premier_demarrage(env):
    c, main, d = env
    assert c.get("/api/messages").status_code == 401
    assert c.get("/").status_code == 200                                      # l'interface reste publique
    e = c.get("/api/acces/etat").json()
    assert e["installe"] is False and e["connecte"] is None
    code = (d / "secrets" / "code-installation").read_text()
    assert oct((d / "secrets" / "code-installation").stat().st_mode)[-3:] == "600"
    assert c.post("/api/acces/installation/debut", json={"code": "FAUX"}, headers=XRW).status_code == 401
    assert c.post("/api/acces/installation/debut", json={"code": code}).status_code == 403    # sans X-Requested-With
    r = c.post("/api/acces/installation/debut", json={"code": code.lower()}, headers=XRW).json()
    assert r["qr_svg"].startswith("<?xml") and r["otpauth_uri"].startswith("otpauth://totp/")
    mauvais = {"jeton": r["jeton"], "utilisateur": "admin", "mot_de_passe": "court", "totp": totp(r["totp_secret"])}
    assert c.post("/api/acces/installation/fin", json=mauvais, headers=XRW).status_code == 422
    ok = dict(mauvais, mot_de_passe="un-long-mot-de-passe")
    r2 = c.post("/api/acces/installation/fin", json=ok, headers=XRW)
    assert r2.status_code == 200 and r2.json()["role"] == "admin"
    assert not (d / "secrets" / "code-installation").exists()
    assert c.get("/api/moi").json() == {"utilisateur": "admin", "role": "admin", "role_libelle": "Administrateur",
                                        "source": "local"}
    assert c.post("/api/acces/installation/debut", json={"code": code}, headers=XRW).status_code in (401, 200)
    env[2].joinpath("totp").write_text(r["totp_secret"])


def test_connexion_locale(env):
    c, main, d = env
    sec = d.joinpath("totp").read_text()
    c.post("/api/acces/deconnexion", headers=XRW)
    c.cookies.clear()
    assert c.get("/api/messages").status_code == 401
    r = c.post("/api/acces/connexion", json={"utilisateur": "admin", "mot_de_passe": "un-long-mot-de-passe",
                                             "totp": "000000"}, headers=XRW)
    assert r.status_code == 401
    r = c.post("/api/acces/connexion", json={"utilisateur": "admin", "mot_de_passe": "un-long-mot-de-passe",
                                             "totp": totp(sec, 30)}, headers=XRW)
    assert r.status_code == 200, r.text
    assert "httponly" in r.headers["set-cookie"].lower() and "samesite=strict" in r.headers["set-cookie"].lower()
    assert c.get("/api/messages").status_code == 200
    assert c.get("/api/acces/config").json()["locaux"][0]["utilisateur"] == "admin"


def test_cookie_falsifie(env):
    c, main, d = env
    from fastapi.testclient import TestClient
    t = TestClient(main.app, base_url="https://kyslog.test")
    t.cookies.set("kyslog_session", "eyJ1IjoiYWRtaW4iLCJzIjoibG9jYWwifQ.00")
    assert t.get("/api/messages").status_code == 401


def test_validation_config(env):
    c, main, d = env
    assert c.put("/api/acces/oidc", json={"actif": True, "emetteur": "pas-une-url"}, headers=XRW).status_code == 422
    assert c.put("/api/acces/ad", json={"serveurs": ["http://x"]}, headers=XRW).status_code == 422
    r = c.put("/api/acces/ad", json={"serveurs": ["ldaps://dc01.exemple.lan:636"], "base_dn": "DC=exemple,DC=lan",
                                     "compte_liaison": "svc@exemple.lan", "mot_de_passe": "secret-liaison",
                                     "groupes_admin": ["gg-admins"], "groupes_lecture": ["gg-lecteurs"]}, headers=XRW)
    assert r.status_code == 200 and r.json()["ad"]["mot_de_passe_defini"] is True
    assert "secret-liaison" not in r.text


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
    groupes = {"v": ["/gg-syslog-admins"]}

    def jetons(req: httpx.Request):
        corps = urllib.parse.parse_qs(req.content.decode())
        assert corps["client_secret"] == ["s3cret"] and corps["code_verifier"][0]
        idt = jwt.encode({"iss": em, "aud": "kyslog", "sub": "u1", "preferred_username": "alice",
                          "groups": groupes["v"], "exp": time.time() + 60, "iat": time.time()}, cle, "RS256")
        return httpx.Response(200, json={"id_token": idt})

    vrai = httpx.Client
    monkeypatch.setattr(main.app.state.acces, "_decouverte", lambda cfg: meta)
    monkeypatch.setattr("app.acces.httpx.Client", lambda **k: vrai(transport=httpx.MockTransport(jetons)))
    r = c.put("/api/acces/oidc", json={"actif": True, "emetteur": em, "client_id": "kyslog", "secret": "s3cret",
                                       "groupes_admin": ["gg-syslog-admins"], "groupes_lecture": ["dl-lecture"]},
              headers=XRW)
    assert r.status_code == 200, r.text
    return groupes


def test_keycloak(env, idp):
    c, main, d = env
    from fastapi.testclient import TestClient
    t = TestClient(main.app, base_url="https://kyslog.test", follow_redirects=False)
    assert t.get("/api/acces/etat").json()["oidc"] is True
    r = t.get("/auth/oidc", params={"suivant": "/#/journaux"})
    q = urllib.parse.parse_qs(urllib.parse.urlparse(r.headers["location"]).query)
    assert q["redirect_uri"] == ["https://kyslog.test/auth/callback"] and q["code_challenge_method"] == ["S256"]
    r = t.get("/auth/callback", params={"code": "abc", "state": q["state"][0]})
    assert r.status_code == 302 and r.headers["location"] == "/#/journaux"
    assert t.get("/api/moi").json()["source"] == "oidc" and t.get("/api/moi").json()["role"] == "admin"
    # état rejoué : refusé, renvoyé à la page de connexion avec le motif
    r = t.get("/auth/callback", params={"code": "abc", "state": q["state"][0]})
    assert r.headers["location"].startswith("/?erreur=")
    # rôle lecture : consultation oui, écriture et réglages d'accès non
    idp["v"] = ["/dl-lecture"]
    t2 = TestClient(main.app, base_url="https://kyslog.test", follow_redirects=False)
    q = urllib.parse.parse_qs(urllib.parse.urlparse(t2.get("/auth/oidc").headers["location"]).query)
    t2.get("/auth/callback", params={"code": "abc", "state": q["state"][0]})
    assert t2.get("/api/moi").json()["role"] == "lecture"
    assert t2.get("/api/messages").status_code == 200
    assert t2.put("/api/reglages", json={"retention_jours": 5}, headers=XRW).status_code == 403
    assert t2.get("/api/acces/config").status_code == 403
    # aucun groupe autorisé : refus
    idp["v"] = ["/autre"]
    t3 = TestClient(main.app, base_url="https://kyslog.test", follow_redirects=False)
    q = urllib.parse.parse_qs(urllib.parse.urlparse(t3.get("/auth/oidc").headers["location"]).query)
    r = t3.get("/auth/callback", params={"code": "abc", "state": q["state"][0]})
    assert "aucun+groupe" in r.headers["location"] and t3.get("/api/messages").status_code == 401


def test_passerelle_toujours_admin(env):
    c, main, d = env
    from fastapi.testclient import TestClient
    t = TestClient(main.app, headers={"X-Kyslog-Cle": "cle-test", "Remote-User": "alice"})
    assert t.get("/api/moi").json() == {"utilisateur": "alice", "role": "admin", "role_libelle": "Administrateur",
                                        "source": "passerelle"}


def test_role_des_groupes():
    from app.acces import role_des_groupes
    cfg = {"groupes_admin": ["GG-Syslog-Admins"], "groupes_lecture": ["lecteurs"]}
    assert role_des_groupes(["/equipe/gg-syslog-admins"], cfg) == "admin"
    assert role_des_groupes(["Lecteurs"], cfg) == "lecture"
    assert role_des_groupes(["x"], cfg) is None
