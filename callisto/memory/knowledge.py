"""Base d'apprentissage — mémoire inter-missions.

À chaque mission terminée, on enregistre les services rencontrés et les
*chemins d'exploitation* qui ont fonctionné. Les missions suivantes
interrogent cette base : « j'ai déjà vu `samba 3.0`, quel chemin a marché ? »

C'est une base d'apprentissage (pas un cache de scans) : elle stocke le
*savoir réutilisable* (technique + référence + étapes résumées + succès),
pas les sorties brutes des outils.

`service_key(service, version)` normalise un service en une clé stable
(`apache 1.3`, `samba 3.0`, `openssh 7.2`) pour relier les missions entre elles.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def service_key(service: str, version: str = "") -> str:
    """Normalise service+version en clé produit stable `nom major.minor`.

    On privilégie le PRODUIT présent dans la version (ex. 'Apache httpd 2.4.49')
    plutôt que le nom de service nmap (ex. 'http'), car c'est le produit qui
    relie les missions aux CVE. Exemples :
      ('http', 'Apache httpd 2.4.49')   -> 'apache 2.4'
      ('microsoft-ds', 'Samba smbd 3.0')-> 'samba 3.0'
      ('ssh', 'OpenSSH 7.2p2')          -> 'openssh 7.2'
    """
    blob = f"{version} {service}".strip().lower()
    blob = re.sub(r"\b(httpd|smbd|server|daemon|service|unix|linux)\b", " ", blob)
    m_name = re.search(r"[a-z][a-z\-]{2,}", blob)
    name = m_name.group(0) if m_name else ((service or "inconnu").strip().lower() or "inconnu")
    m_ver = re.search(r"(\d+)(?:\.(\d+))?", version or "")
    if m_ver:
        ver = m_ver.group(1) + (f".{m_ver.group(2)}" if m_ver.group(2) else "")
        return f"{name} {ver}".strip()
    return name


@dataclass
class ExploitPath:
    service_key: str
    technique: str
    cve: str = ""
    steps: list[str] = field(default_factory=list)   # étapes résumées, réutilisables
    worked: bool = True
    mission_id: str = ""
    host: str = ""
    evidence_count: int = 0
    notes: str = ""
    ts: float = field(default_factory=time.time)
    id: int = 0


_SCHEMA = """
CREATE TABLE IF NOT EXISTS missions(
    mission_id TEXT PRIMARY KEY, started REAL, finished REAL,
    outcome TEXT, objectives TEXT, notes TEXT);
CREATE TABLE IF NOT EXISTS seen_services(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT, host TEXT, skey TEXT, raw_service TEXT, raw_version TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS exploit_paths(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    skey TEXT, technique TEXT, cve TEXT, steps TEXT, worked INTEGER,
    mission_id TEXT, host TEXT, evidence_count INTEGER, notes TEXT, ts REAL);
CREATE INDEX IF NOT EXISTS idx_paths_skey ON exploit_paths(skey);
CREATE INDEX IF NOT EXISTS idx_seen_skey ON seen_services(skey);
"""


class KnowledgeBase:
    def __init__(self, db_path: str | Path = "callisto_knowledge.db"):
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    # ---------------------------------------------------------------- missions
    def record_mission(self, mission_id: str, *, outcome: str = "",
                       objectives: list[str] | None = None, notes: str = "",
                       started: float | None = None) -> None:
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT INTO missions(mission_id,started,finished,outcome,objectives,notes) "
                "VALUES(?,?,?,?,?,?) ON CONFLICT(mission_id) DO UPDATE SET "
                "finished=excluded.finished, outcome=excluded.outcome, notes=excluded.notes",
                (mission_id, started or now, now, outcome,
                 json.dumps(objectives or [], ensure_ascii=False), notes))
            self._conn.commit()

    def record_service(self, mission_id: str, host: str, service: str, version: str) -> str:
        skey = service_key(service, version)
        with self._lock:
            self._conn.execute(
                "INSERT INTO seen_services(mission_id,host,skey,raw_service,raw_version,ts) "
                "VALUES(?,?,?,?,?,?)", (mission_id, host, skey, service, version, time.time()))
            self._conn.commit()
        return skey

    # ---------------------------------------------------------------- chemins d'exploit
    def record_path(self, path: ExploitPath) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO exploit_paths(skey,technique,cve,steps,worked,mission_id,"
                "host,evidence_count,notes,ts) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (path.service_key, path.technique, path.cve,
                 json.dumps(path.steps, ensure_ascii=False), int(path.worked),
                 path.mission_id, path.host, path.evidence_count, path.notes, path.ts))
            self._conn.commit()
            path.id = int(cur.lastrowid)
        return path.id

    def paths_for(self, skey: str, *, only_worked: bool = True) -> list[ExploitPath]:
        """Chemins connus pour une clé de service exacte, meilleurs d'abord."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id,skey,technique,cve,steps,worked,mission_id,host,evidence_count,notes,ts "
                "FROM exploit_paths WHERE skey=? ORDER BY worked DESC, evidence_count DESC, ts DESC",
                (skey,)).fetchall()
        out = []
        for r in rows:
            if only_worked and not r[5]:
                continue
            out.append(ExploitPath(id=r[0], service_key=r[1], technique=r[2], cve=r[3],
                                   steps=json.loads(r[4] or "[]"), worked=bool(r[5]),
                                   mission_id=r[6], host=r[7], evidence_count=r[8],
                                   notes=r[9], ts=r[10]))
        return out

    def suggest(self, service: str, version: str = "", *, limit: int = 5) -> list[dict]:
        """Suggestions pour un service observé : correspondance exacte puis par préfixe.

        Renvoie une liste de dicts {service_key, technique, cve, steps, confidence,
        times_worked} classés par pertinence — le point d'entrée de l'apprentissage.
        """
        skey = service_key(service, version)
        name = skey.split(" ")[0]
        with self._lock:
            rows = self._conn.execute(
                "SELECT skey,technique,cve,steps,worked,evidence_count FROM exploit_paths "
                "WHERE skey=? OR skey LIKE ?", (skey, name + "%")).fetchall()
        # agrégation par (technique, cve)
        agg: dict[tuple, dict] = {}
        for sk, tech, cve, steps, worked, evc in rows:
            exact = (sk == skey)
            k = (sk, tech, cve)
            a = agg.setdefault(k, {"service_key": sk, "technique": tech, "cve": cve,
                                   "steps": json.loads(steps or "[]"),
                                   "times_worked": 0, "exact": exact, "evidence": 0})
            if worked:
                a["times_worked"] += 1
            a["evidence"] += evc or 0
        scored = []
        for a in agg.values():
            conf = (2 if a["exact"] else 1) * (1 + a["times_worked"]) + 0.1 * a["evidence"]
            a["confidence"] = round(conf, 2)
            scored.append(a)
        scored.sort(key=lambda x: x["confidence"], reverse=True)
        return scored[:limit]

    def learn_from_blackboard(self, bb, *, mission_id: str, outcome: str = "",
                              objectives: list[str] | None = None) -> int:
        """Ingestion d'une mission terminée : services vus + findings exploités -> KB.

        Un finding est retenu comme chemin d'exploit s'il porte un CVE ou une
        sévérité >= high et au moins une preuve. Retourne le nb de chemins appris.
        """
        self.record_mission(mission_id, outcome=outcome, objectives=objectives)
        for s in bb.services():
            if s["service"]:
                self.record_service(mission_id, s["host"], s["service"], s["version"])
        learned = 0
        sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        for f in bb.findings():
            exploited = bool(f.cve) or sev_rank.get(f.severity, 0) >= 3
            if not exploited:
                continue
            svc_version = f.data.get("version", "")
            skey = service_key(f.service or f.data.get("service", ""), svc_version)
            steps = f.data.get("steps") or [f.detail] if f.detail else []
            self.record_path(ExploitPath(
                service_key=skey, technique=f.data.get("technique", f.title),
                cve=f.cve, steps=steps, worked=True, mission_id=mission_id,
                host=f.host, evidence_count=len(f.evidence), notes=f.title))
            learned += 1
        return learned

    def stats(self) -> dict:
        with self._lock:
            m = self._conn.execute("SELECT COUNT(*) FROM missions").fetchone()[0]
            p = self._conn.execute("SELECT COUNT(*) FROM exploit_paths").fetchone()[0]
            s = self._conn.execute("SELECT COUNT(DISTINCT skey) FROM seen_services").fetchone()[0]
        return {"missions": m, "exploit_paths": p, "distinct_services": s}

    def close(self) -> None:
        with self._lock:
            self._conn.close()
