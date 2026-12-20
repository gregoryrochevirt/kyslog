"""Réception syslog UDP (RFC 5426) et TCP (RFC 6587 : comptage d'octets ou fin de ligne), file d'attente bornée,
insertion par lots dans un fil dédié, diffusion aux clients du direct (SSE)."""
from __future__ import annotations

import asyncio
import logging
import socket

from .analyse import analyser
from .base import Base

log = logging.getLogger("kyslog.reception")

TAILLE_MAX = 65535            # trame plus longue : tronquée (UDP ne dépasse pas 64 Kio)
FILE_MAX = 50000              # au-delà, les trames sont rejetées et comptées (jamais de RAM sans borne)
LOT_MAX = 1000
TCP_CLIENTS_MAX = 512


class Reception:
    def __init__(self, base: Base):
        self.base = base
        self.file: asyncio.Queue = asyncio.Queue(maxsize=FILE_MAX)
        self.abonnes: set[asyncio.Queue] = set()
        self.recus = 0
        self.rejetes = 0
        self.ecoute = {"udp": None, "tcp": None}
        self._taches: list[asyncio.Task] = []
        self._transport = None
        self._serveur = None
        self._tcp_clients = 0
        self.tampon_udp = 0

    # --- entrée ---
    def deposer(self, trame: bytes, ip: str, protocole: str) -> None:
        if not trame.strip():
            return
        try:
            self.file.put_nowait((trame[:TAILLE_MAX], ip, protocole))
        except asyncio.QueueFull:
            self.rejetes += 1

    async def demarrer(self, hote: str, port_udp: int, port_tcp: int) -> None:
        boucle = asyncio.get_running_loop()
        recep = self

        class Udp(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                recep.deposer(data, addr[0], "udp")

        if port_udp:
            self._transport, _ = await boucle.create_datagram_endpoint(Udp, local_addr=(hote, port_udp))
            # tampon de réception agrandi (rafales) ; le noyau le plafonne à net.core.rmem_max de l'hôte
            sock = self._transport.get_extra_info("socket")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
            self.tampon_udp = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            self.ecoute["udp"] = port_udp
        if port_tcp:
            self._serveur = await asyncio.start_server(self._client_tcp, hote, port_tcp, limit=TAILLE_MAX + 16)
            self.ecoute["tcp"] = port_tcp
        self._taches.append(asyncio.create_task(self._ecrivain()))
        log.info("écoute udp=%s tcp=%s", port_udp, port_tcp)

    async def _client_tcp(self, lecteur: asyncio.StreamReader, ecrivain: asyncio.StreamWriter) -> None:
        ip = ecrivain.get_extra_info("peername")[0]
        if self._tcp_clients >= TCP_CLIENTS_MAX:
            ecrivain.close()
            return
        self._tcp_clients += 1
        try:
            while True:
                debut = await lecteur.read(1)
                if not debut:
                    break
                if debut.isdigit():
                    # RFC 6587 §3.4.1 « octet counting » : LONGUEUR SP TRAME
                    chiffres = debut + await lecteur.readuntil(b" ")
                    if chiffres[:-1].isdigit() and 0 < int(chiffres[:-1]) <= TAILLE_MAX:
                        trame = await lecteur.readexactly(int(chiffres[:-1]))
                    else:   # texte libre commençant par un chiffre : c'est une ligne
                        trame = chiffres + await lecteur.readuntil(b"\n")
                else:
                    # §3.4.2 « non-transparent framing » : fin de ligne (LF, ou NUL chez certains équipements)
                    trame = debut + await lecteur.readuntil(b"\n")
                self.deposer(trame, ip, "tcp")
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, ValueError):
            pass
        finally:
            self._tcp_clients -= 1
            ecrivain.close()

    # --- insertion par lots ---
    async def _ecrivain(self) -> None:
        while True:
            lot = [await self.file.get()]
            while len(lot) < LOT_MAX:
                try:
                    lot.append(self.file.get_nowait())
                except asyncio.QueueEmpty:
                    break
            try:   # analyse + insertion hors de la boucle : elle reste libre pour vider le tampon UDP du noyau
                inseres = await asyncio.to_thread(self._traiter, lot)
            except Exception:
                log.exception("insertion SQLite en échec : %d messages perdus", len(lot))
                self.rejetes += len(lot)
                await asyncio.sleep(1)
                continue
            self.recus += len(inseres)
            for q in list(self.abonnes):
                for m in inseres:
                    try:
                        q.put_nowait(m)
                    except asyncio.QueueFull:     # client du direct trop lent : on saute, il n'est pas bloquant
                        break

    def _traiter(self, lot: list) -> list[dict]:
        analyses = []
        for trame, ip, proto in lot:
            try:
                analyses.append(analyser(trame, ip, proto))
            except Exception:          # une trame pathologique ne doit pas bloquer les autres
                log.exception("analyse impossible (%s)", ip)
                self.rejetes += 1
        return self.base.inserer(analyses)

    async def arreter(self) -> None:
        if self._transport:
            self._transport.close()
        if self._serveur:
            self._serveur.close()
        # vider ce qui reste en file avant de fermer
        while not self.file.empty():
            await asyncio.sleep(0.05)
            if all(t.done() for t in self._taches):
                break
        for t in self._taches:
            t.cancel()
