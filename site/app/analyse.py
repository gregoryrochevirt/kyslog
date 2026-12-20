"""Analyse des trames syslog : RFC 5424, RFC 3164 (BSD) et variantes courantes (ESXi, MikroTik, Cisco, Windows/NXLog).

Une trame illisible n'est jamais perdue : elle est gardée au format « brut » (gravité/facilité du PRI si présent,
sinon user.notice, valeurs par défaut de la RFC 3164 §4.3.3).
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

FUSEAU = ZoneInfo("Europe/Paris")

GRAVITES = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]
FACILITES = ["kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp",
             "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6",
             "local7"]
MOIS = {m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}

_PRI = re.compile(rb"^\s*<(\d{1,3})>")
# RFC 5424 : VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP STRUCTURED-DATA [SP MSG]
_R5424 = re.compile(r"^(\d{1,2}) (\S+) (\S+) (\S+) (\S+) (\S+) ?(.*)$", re.S)
# RFC 3164 : « Mmm dd hh:mm:ss » (+ année / millisecondes / fuseau facultatifs, vus chez Cisco et MikroTik)
_TS3164 = re.compile(
    r"^(?:\*|\.)?([A-Z][a-z]{2}) +(\d{1,2}) (?:(\d{4}) )?(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,6}))?(?: [A-Z]{3,4}:?)?:? ")
# Horodatage ISO en tête de message 3164 (ESXi, rsyslog RFC3339)
_TSISO = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?) ")
# TAG[PID]: ou TAG:
_TAG = re.compile(r"^([A-Za-z0-9_\-./@()]{1,64}?)(?:\[([^\]\s]{1,32})\])?: ?(.*)$", re.S)
_HOTE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-:]{0,254}$")


def _iso(txt: str) -> datetime | None:
    try:   # Python >= 3.11 : accepte Z, +HH:MM, +HHMM et les fractions de 1 à 6 chiffres
        d = datetime.fromisoformat(txt.replace(" ", "T", 1))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=FUSEAU)


def _sd_fin(txt: str) -> int:
    """Position de fin du bloc STRUCTURED-DATA (RFC 5424 §6.3), en tenant compte des échappements \\] et des
    guillemets. Renvoie -1 si mal formé."""
    if txt.startswith("-"):
        return 1
    i, n = 0, len(txt)
    while i < n and txt[i] == "[":
        dans_val = False
        i += 1
        while i < n:
            c = txt[i]
            if dans_val:
                if c == "\\":
                    i += 2
                    continue
                if c == '"':
                    dans_val = False
            elif c == '"':
                dans_val = True
            elif c == "]":
                break
            i += 1
        if i >= n:
            return -1
        i += 1
    return i if i > 0 else -1


def _nul(v: str) -> str | None:
    return None if v in ("-", "") else v


def analyser(brut: bytes, ip: str, protocole: str, maintenant: datetime | None = None) -> dict:
    maintenant = maintenant or datetime.now(FUSEAU)
    res = {"recu": maintenant, "horodatage": None, "hote": ip, "ip_source": ip, "facilite": 1, "gravite": 5,
           "appli": None, "pid": None, "msgid": None, "message": "", "protocole": protocole, "format": "brut",
           "brut": brut.decode("utf-8", "replace")}
    donnees = brut.rstrip(b"\r\n\x00")
    m = _PRI.match(donnees)
    if not m or int(m.group(1)) > 191:
        res["message"] = donnees.decode("utf-8", "replace").strip()
        return res
    pri = int(m.group(1))
    res["facilite"], res["gravite"] = pri // 8, pri % 8
    reste = donnees[m.end():]
    if reste.startswith(b"\xef\xbb\xbf"):
        reste = reste[3:]
    txt = reste.decode("utf-8", "replace")

    m5 = _R5424.match(txt)
    if m5 and m5.group(1) == "1":
        ts, hote, appli, pid, msgid, suite = m5.group(2, 3, 4, 5, 6, 7)
        fin = _sd_fin(suite)
        if fin >= 0:
            msg = suite[fin:]
            if msg.startswith(" "):
                msg = msg[1:]
            if msg.startswith("\ufeff"):
                msg = msg[1:]
            sd = suite[:fin]
            res.update(format="rfc5424", horodatage=None if ts == "-" else _iso(ts),
                       hote=_nul(hote) or ip, appli=_nul(appli), pid=_nul(pid), msgid=_nul(msgid),
                       message=(msg if sd == "-" else (sd + " " + msg).strip()).strip())
            return res

    # RFC 3164 et variantes
    corps = txt
    mt = _TS3164.match(corps)
    if mt:
        mois = MOIS.get(mt.group(1).lower())
        if mois:
            annee = int(mt.group(3)) if mt.group(3) else maintenant.year
            try:
                d = datetime(annee, mois, int(mt.group(2)), int(mt.group(4)), int(mt.group(5)), int(mt.group(6)),
                             int((mt.group(7) or "0").ljust(6, "0")), tzinfo=FUSEAU)
                # pas d'année dans la trame : une date « dans le futur » > 1 jour = année précédente (fin décembre)
                if not mt.group(3) and d - maintenant > timedelta(days=1):
                    d = d.replace(year=annee - 1)
                res["horodatage"] = d
            except ValueError:
                pass
            corps = corps[mt.end():]
            res["format"] = "rfc3164"
    else:
        mi = _TSISO.match(corps)
        if mi:
            res["horodatage"] = _iso(mi.group(1))
            corps = corps[mi.end():]
            res["format"] = "rfc3164"

    # HOSTNAME : présent si le premier mot n'est pas déjà un TAG (« sshd[12]: », « kernel: »)
    if res["format"] == "rfc3164":
        mot, _, apres = corps.partition(" ")
        if mot and _HOTE.match(mot) and not mot.endswith(":") and "[" not in mot and apres:
            res["hote"] = mot
            corps = apres
    mtag = _TAG.match(corps)
    if mtag and (res["format"] == "rfc3164" or mtag.group(2) is not None):
        res["appli"], res["pid"], corps = mtag.group(1), mtag.group(2), mtag.group(3)
        if res["format"] == "brut":
            res["format"] = "rfc3164"
    res["message"] = corps.strip()
    return res


def facilite_num(v: str) -> int | None:
    v = v.strip().lower()
    if v.isdigit() and 0 <= int(v) <= 23:
        return int(v)
    return FACILITES.index(v) if v in FACILITES else None


def utc(d: datetime) -> float:
    return d.astimezone(timezone.utc).timestamp()
