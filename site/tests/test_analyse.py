from datetime import datetime

from app.analyse import FUSEAU, analyser

MAINTENANT = datetime(2026, 12, 20, 14, 0, 0, tzinfo=FUSEAU)


def a(t: bytes):
    return analyser(t, "192.0.2.10", "udp", MAINTENANT)


def test_rfc5424_complet():
    m = a(b'<165>1 2026-12-20T13:01:02.003Z mymachine.example.com evntslog 99 ID47 '
          b'[exampleSDID@32473 iut="3" eventSource="Application"] An application event')
    assert m["format"] == "rfc5424" and m["facilite"] == 20 and m["gravite"] == 5
    assert m["hote"] == "mymachine.example.com" and m["appli"] == "evntslog" and m["pid"] == "99"
    assert m["msgid"] == "ID47" and m["message"].endswith("An application event")
    assert m["horodatage"].isoformat() == "2026-12-20T13:01:02.003000+00:00"


def test_rfc5424_sans_sd_bom():
    m = a("<34>1 2026-12-20T14:00:00+01:00 h su - - - \ufeff'su root' failed".encode())
    assert m["message"] == "'su root' failed" and m["pid"] is None and m["gravite"] == 2 and m["facilite"] == 4


def test_rfc5424_sd_echappe():
    m = a(b'<13>1 - h app - - [x@1 a="b\\]c"] fin')
    assert m["message"] == '[x@1 a="b\\]c"] fin' and m["horodatage"] is None


def test_rfc3164_classique():
    m = a(b"<38>Dec 20 13:59:58 srv01 sshd[4242]: Accepted publickey for alice")
    assert m["format"] == "rfc3164" and m["hote"] == "srv01" and m["appli"] == "sshd" and m["pid"] == "4242"
    assert m["message"] == "Accepted publickey for alice" and m["gravite"] == 6 and m["facilite"] == 4
    assert m["horodatage"] == datetime(2026, 12, 20, 13, 59, 58, tzinfo=FUSEAU)


def test_rfc3164_jour_sur_un_chiffre_et_annee_precedente():
    m = a(b"<13>Dec 31 23:59:59 h cron: x")
    assert m["horodatage"].year == 2025


def test_rfc3164_sans_hote():
    m = a(b"<13>Dec  5 01:02:03 kernel: [  1.0] boot")
    assert m["hote"] == "192.0.2.10" and m["appli"] == "kernel" and m["message"] == "[  1.0] boot"


def test_esxi_iso():
    m = a(b"<166>2026-12-20T12:00:01.123Z esx01.exemple.lan Hostd[2099]: info hostd[2100] [Originator@6876] ok")
    assert m["hote"] == "esx01.exemple.lan" and m["appli"] == "Hostd" and m["pid"] == "2099"
    assert m["horodatage"].isoformat().startswith("2026-12-20T12:00:01.123")


def test_mikrotik_sans_horodatage():
    m = a(b"<30>firewall,info input: in:ether1 out:(unknown 0), proto TCP")
    assert m["gravite"] == 6 and "input" in m["message"] or m["appli"] == "firewall,info"


def test_brut_sans_pri():
    m = a(b"juste du texte\n")
    assert m["format"] == "brut" and m["message"] == "juste du texte" and m["gravite"] == 5


def test_pri_invalide():
    m = a(b"<999>x")
    assert m["format"] == "brut"


def test_utf8_invalide_conserve():
    m = a(b"<14>Dec 20 10:00:00 h app: caf\xe9")
    assert "caf" in m["message"]
