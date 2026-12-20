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
    assert client.get("/api/reglages").json()["retention_jours"] == 30
    assert client.put("/api/reglages", json={"retention_jours": 7}).status_code == 403
    r = client.put("/api/reglages", json={"retention_jours": 7}, headers={"X-Requested-With": "kyslog"})
    assert r.status_code == 200 and r.json()["retention_jours"] == 7 and r.json()["nb_messages"] == 4
    assert client.put("/api/reglages", json={"retention_jours": 0},
                      headers={"X-Requested-With": "kyslog"}).status_code == 422


def test_export(client):
    r = client.get("/api/export.csv")
    assert r.status_code == 200 and r.text.count("\n") == 5 and "srv02" in r.text


def test_langue(client):
    x = {"X-Requested-With": "kyslog"}
    assert client.get("/api/reglages").json()["langue"] in ("fr", "en")
    assert client.put("/api/reglages", json={"langue": "de"}, headers=x).status_code == 422
    assert client.put("/api/reglages", json={"langue": "en"}, headers=x).json()["langue"] == "en"
    assert client.get("/api/messages", params={"gravite_max": 9}).json()["detail"] == "gravite_max: 0 to 7"
    assert client.get("/api/messages/999999").json()["detail"] == "message not found (purged by retention?)"
    assert client.put("/api/reglages", json={"langue": "fr"}, headers=x).json()["langue"] == "fr"
    assert client.get("/api/messages", params={"gravite_max": 9}).json()["detail"] == "gravite_max : 0 à 7"


def test_traductions_completes():
    """Chaque message d'erreur du serveur a sa traduction anglaise."""
    import re
    from pathlib import Path
    from app.langue import traduire
    src = "".join(p.read_text() for p in Path(__file__).parent.parent.joinpath("app").glob("*.py"))
    fixes = set(re.findall(r'(?:HTTPException\(\d+, |Refus\(\d+, |erreur\()"([^"{]+)"', src))
    manquants = [m for m in fixes if not m.endswith("(") and traduire(m, "en") == m]
    assert traduire("aucun groupe AD autorisé pour kyslog (gg-a, gg-b)", "en") == \
        "no Active Directory group allowed for kyslog (gg-a, gg-b)"
    assert not manquants, manquants


def test_a_propos(client):
    j = client.get("/api/a-propos").json()
    assert j["nom"] == "kyslog" and j["auteurs"] == ["Gregory Roche", "Claude Code"] and j["maj"]["active"] is False
    assert client.post("/api/maj/verifier", headers={"X-Requested-With": "kyslog"}).json()["actuelle"] == j["version"]


def test_maj_github(monkeypatch):
    import asyncio
    import httpx
    from app import maj

    def faux(req):
        assert req.url.path == "/repos/o/r/releases/latest"
        return httpx.Response(200, json={"tag_name": "v1.10.0", "html_url": "https://github.com/o/r/releases/tag/v1.10.0",
                                         "body": "notes", "published_at": "2026-12-20T12:00:00Z"})
    vrai = httpx.AsyncClient
    monkeypatch.setattr(maj.httpx, "AsyncClient", lambda **k: vrai(transport=httpx.MockTransport(faux), **k))
    m = maj.Maj("1.9.2", "o/r")
    r = asyncio.run(m.verifier())
    assert r["maj_disponible"] is True and r["derniere"] == "1.10.0" and r["erreur"] is None
    assert asyncio.run(maj.Maj("1.10.0", "o/r").verifier())["maj_disponible"] is False
    assert maj.Maj("1.0", "pas un dépôt").depot == ""
