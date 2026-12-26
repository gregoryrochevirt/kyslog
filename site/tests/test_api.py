import os
import socket
import time

import pytest

os.environ["KYSLOG_CLE_PASSERELLE"] = "cle-test"
os.environ["KYSLOG_DEPOT_MAJ"] = ""


def libre(kind):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    os.environ["KYSLOG_DONNEES"] = str(tmp_path_factory.mktemp("d"))
    pu, pt = libre(socket.SOCK_DGRAM), libre(socket.SOCK_STREAM)
    os.environ["KYSLOG_PORT_UDP"], os.environ["KYSLOG_PORT_TCP"] = str(pu), str(pt)
    import importlib
    from app import main
    importlib.reload(main)
    from fastapi.testclient import TestClient
    with TestClient(main.app, headers={"X-Kyslog-Cle": "cle-test"}) as c:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sendto(b"<38>Dec 20 13:59:58 srv01 sshd[42]: Accepted publickey for alice", ("127.0.0.1", pu))
        u.sendto(b"<11>Dec 20 13:59:59 srv02 nginx: disque plein /var", ("127.0.0.1", pu))
        t = socket.create_connection(("127.0.0.1", pt))
        t.sendall(b"<14>Dec 20 14:00:00 srv03 app: ligne une\n")
        trame = b"<13>1 - srv03 app2 7 - - comptage d'octets"
        t.sendall(str(len(trame)).encode() + b" " + trame)
        t.close()
        for _ in range(50):
            if c.get("/api/sante").json()["recus"] >= 4:
                break
            time.sleep(0.1)
        yield c


def test_sans_cle_401(client):
    from fastapi.testclient import TestClient
    from app import main
    r = TestClient(main.app).get("/api/messages")
    assert r.status_code == 401


def test_sante_publique(client):
    j = client.get("/api/sante", headers={"X-Kyslog-Cle": ""}).json()
    assert j["ok"] and j["recus"] == 4


def test_recherche(client):
    j = client.get("/api/messages").json()
    assert len(j["messages"]) == 4 and j["suivant_avant_id"] is None
    assert {m["protocole"] for m in j["messages"]} == {"udp", "tcp"}
    assert client.get("/api/messages", params={"q": "disque"}).json()["messages"][0]["hote"] == "srv02"
    assert len(client.get("/api/messages", params={"gravite_max": 3}).json()["messages"]) == 1
    assert len(client.get("/api/messages", params=[("hote", "srv01"), ("hote", "srv03")]).json()["messages"]) == 3
    assert len(client.get("/api/messages", params={"facilite": "auth"}).json()["messages"]) == 1
    p = client.get("/api/messages", params={"limite": 3}).json()
    assert len(p["messages"]) == 3 and p["suivant_avant_id"]
    assert len(client.get("/api/messages", params={"avant_id": p["suivant_avant_id"]}).json()["messages"]) == 1


def test_fts_mots_speciaux(client):
    assert client.get("/api/messages", params={"q": "127.0.0.1"}).status_code == 200
    assert client.get("/api/messages", params={"q": "srv01 /var"}).status_code == 200
    assert client.get("/api/messages", params={"q": "disque-plein"}).status_code == 200
    from app.base import preparer_fts
    assert preparer_fts('a-b "x y" pre* OR c:d') == '"a-b" "x y" pre* OR "c:d"'


def test_fts_invalide_400(client):
    assert client.get("/api/messages", params={"q": "disque AND"}).status_code == 400


def test_detail_et_404(client):
    mid = client.get("/api/messages").json()["messages"][0]["id"]
    assert "brut" in client.get(f"/api/messages/{mid}").json()
    assert client.get("/api/messages/999999").status_code == 404


def test_stats_sources(client):
    s = client.get("/api/stats").json()
    assert s["total"] == 4 and s["par_gravite"][3] == 1 and s["top_hotes"][0]["n"] >= 1
    src = client.get("/api/sources").json()
    assert {x["hote"] for x in src} == {"srv01", "srv02", "srv03"}
    assert next(x for x in src if x["hote"] == "srv02")["erreurs_24h"] == 1


def test_reglages(client):
    assert client.get("/api/v1/settings").json()["retention_jours"] == 30
    assert client.put("/api/v1/settings", json={"retention_jours": 7}).status_code == 403
    r = client.put("/api/v1/settings", json={"retention_jours": 7, "alerte_muette_heures": 12},
                   headers={"X-Requested-With": "kyslog"})
    assert r.json()["alerte_muette_heures"] == 12
    assert r.status_code == 200 and r.json()["retention_jours"] == 7 and r.json()["nb_messages"] == 4
    assert client.put("/api/reglages", json={"retention_jours": 0},
                      headers={"X-Requested-With": "kyslog"}).status_code == 422


def test_export(client):
    r = client.get("/api/export.csv")
    assert r.status_code == 200 and r.text.count("\n") == 5 and "srv02" in r.text


def test_langue_du_navigateur(client):
    """Langue choisie par le navigateur (en-tête X-Langue, sinon Accept-Language), plus de réglage serveur."""
    assert client.get("/api/v1/messages", params={"gravite_max": 9}, headers={"X-Langue": "en"}).json()["detail"] == \
        "gravite_max: 0 to 7"
    assert client.get("/api/v1/messages/999999", headers={"Accept-Language": "en-GB,en;q=0.8"}).json()["detail"] == \
        "message not found (purged by retention?)"
    assert client.get("/api/v1/messages", params={"gravite_max": 9}, headers={"X-Langue": "fr"}).json()["detail"] == \
        "gravite_max : 0 à 7"
    r = client.put("/api/v1/settings", json={"retention_jours": 0}, headers={"X-Requested-With": "kyslog", "X-Langue": "en"})
    assert r.json()["detail"] == "retention_jours: integer from 1 to 3650"
    assert "langue" not in client.get("/api/v1/settings").json()


def test_traductions_completes():
    """Chaque message d'erreur de kyslog a sa traduction anglaise ; chaque clé du socle existe en FR et EN."""
    import re
    from pathlib import Path
    from app.langue import traduire
    from app.socle.messages import MESSAGES
    app_dir = Path(__file__).parent.parent.joinpath("app")
    src = "".join(p.read_text() for p in app_dir.glob("*.py"))
    fixes = set(re.findall(r'HTTPException\(\d+, "([^"{]+)"', src))
    manquants = [m for m in fixes if not m.endswith("(") and traduire(m, "en") == m]
    assert not manquants, manquants
    socle = "".join(p.read_text() for p in app_dir.joinpath("socle").glob("*.py"))
    cles = set(re.findall(r'Refus\(\d+, "([a-z_]+\.[a-z_0-9]+)"', socle))
    assert cles and not (cles - MESSAGES.keys()), cles - MESSAGES.keys()
    assert all(fr and en and fr != en for fr, en in MESSAGES.values())


def test_a_propos(client):
    from fastapi.testclient import TestClient
    from app import main
    j = TestClient(main.app).get("/api/v1/about").json()                        # sans session
    assert j["nom"] == "kyslog" and j["auteurs"] == ["Gregory Roche", "Claude Code"] and j["maj"]["active"] is False
    assert j["licence"] == "AGPL-3.0-or-later"
    assert client.post("/api/v1/updates/check", headers={"X-Requested-With": "kyslog"}).json()["actuelle"] == j["version"]
    assert client.get("/api/a-propos").json()["version"] == j["version"]       # alias 1.x


def test_maj_github(monkeypatch):
    import asyncio
    import httpx
    from app.socle import maj

    def faux(req):
        assert req.url.path == "/repos/o/r/releases/latest"
        return httpx.Response(200, json={"tag_name": "v1.10.0", "html_url": "https://github.com/o/r/releases/tag/v1.10.0",
                                         "body": "notes", "published_at": "2026-12-20T12:00:00Z"})
    vrai = httpx.AsyncClient
    monkeypatch.setattr(maj.httpx, "AsyncClient", lambda **k: vrai(transport=httpx.MockTransport(faux), **k))
    m = maj.Maj("1.9.2", "o/r", "kyslog")
    r = asyncio.run(m.verifier())
    assert r["maj_disponible"] is True and r["derniere"] == "1.10.0" and r["erreur"] is None
    assert asyncio.run(maj.Maj("1.10.0", "o/r", "kyslog").verifier())["maj_disponible"] is False
    assert maj.Maj("1.0", "pas un dépôt", "kyslog").depot == ""
