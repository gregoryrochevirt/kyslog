"""Demo data for kyslog screenshots: neutral host names (example.com) and documentation addresses (RFC 5737).

Usage (from site/): python ../tools/demo/seed.py <data folder>   — then start uvicorn with KYSLOG_DONNEES=<data folder>
"""
import random
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "site"))
from app.analyse import analyser  # noqa: E402
from app.base import Base  # noqa: E402

SOURCES = [  # (host, source IP, app, facility, templates)
    ("core-sw01.example.com", "192.0.2.10", "LINK", 23, ["Interface GigabitEthernet1/0/{n}, changed state to up",
                                                          "Interface GigabitEthernet1/0/{n}, changed state to down",
                                                          "Line protocol on Interface Vlan{v}, changed state to up"]),
    ("edge-fw01.example.com", "192.0.2.1", "filterlog", 16, ["block in on wan: 203.0.113.{n} -> 198.51.100.20 tcp/{p}",
                                                             "pass out on lan: 198.51.100.{n} -> 203.0.113.80 tcp/443"]),
    ("esx01.example.com", "198.51.100.11", "Hostd", 1, ["Task Created : haTask-ha-root-pool-vim.ResourcePool.updateConfig",
                                                         "Event {n} : Virtual machine web-{n:02d} powered on"]),
    ("esx02.example.com", "198.51.100.12", "vmkernel", 1, ["NMP: nmp_ThrottleLogForDevice: Cmd 0x2a to dev naa.600{n} failed",
                                                            "vmnic1: link up, 10000 Mbps, full duplex"]),
    ("web01.example.com", "198.51.100.21", "nginx", 3, ["203.0.113.{n} - - \"GET /api/v1/status HTTP/1.1\" 200 512",
                                                         "upstream timed out (110) while reading response header from upstream"]),
    ("db01.example.com", "198.51.100.31", "postgres", 3, ["checkpoint complete: wrote {n} buffers",
                                                          "FATAL: password authentication failed for user \"report\"", "connection authorized: user=app database=orders"]),
    ("nas01.example.com", "198.51.100.40", "smbd", 3, ["connect to service share{n} initially as user backup",
                                                        "disk sdb: SMART self-test completed without error"]),
    ("ap-floor2.example.com", "192.0.2.52", "hostapd", 1, ["wlan0: STA 02:00:5e:00:53:{n:02x} IEEE 802.11: associated",
                                                           "wlan0: STA 02:00:5e:00:53:{n:02x} IEEE 802.11: disassociated"]),
]


def main(dossier: Path) -> None:
    base = Base(dossier / "kyslog.sqlite")
    rnd = random.Random(42)
    now = datetime.now(timezone.utc)
    lot = []
    for _ in range(6000):
        hote, ip, appli, fac, modeles = rnd.choice(SOURCES)
        t = now - timedelta(seconds=rnd.random() * 86400)
        grav = rnd.choices([2, 3, 4, 5, 6, 7], [1, 4, 8, 14, 60, 13])[0]
        msg = rnd.choice(modeles).format(n=rnd.randint(1, 48), v=rnd.choice([10, 20, 30]), p=rnd.choice([22, 3389, 445]))
        pri = fac * 8 + grav
        brut = f"<{pri}>1 {t.isoformat(timespec='milliseconds').replace('+00:00', 'Z')} {hote} {appli} {rnd.randint(100, 9999)} - - {msg}"
        m = analyser(brut.encode(), ip, rnd.choice(["udp", "udp", "tcp"]), maintenant=t)
        lot.append(m)
    lot.sort(key=lambda m: m["recu"])   # sources: "last seen" = most recent message
    for i in range(0, len(lot), 500):
        base.inserer(lot[i:i + 500])
    base.fermer()


if __name__ == "__main__":
    main(Path(sys.argv[1]))
