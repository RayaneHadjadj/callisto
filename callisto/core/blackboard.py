"""Blackboard — la mémoire partagée RÉELLE entre les agents.

Tous les agents lisent et écrivent dans le même tableau (SQLite, mode WAL) :
  - KV partagé           : put / get / keys
  - inventaire hôtes     : add_host / hosts
  - inventaire services  : add_service / services  (host, port, proto, service, version)
  - findings structurés  : add_finding / findings  (preuves, CVE, etc.)

Concurrence :
  - inter-threads : RLock + connexion partagée ;
  - inter-process : SQLite en WAL (plusieurs agents/process peuvent écrire).
Chaque écriture notable émet un Event (pour le dashboard) si un EventBus est fourni.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .events import Event, EventBus


@dataclass
class Finding:
    agent: str
    phase: str
    title: str
    severity: str = "info"          # info|low|medium|high|critical
    host: str = ""
    service: str = ""
    cve: str = ""
    detail: str = ""
    evidence: list[str] = field(default_factory=list)   # chemins vers preuves (captures, logs)
    data: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)
    id: int = 0


_SCHEMA = """
CREATE TABLE IF NOT EXISTS kv(
    key TEXT PRIMARY KEY, value TEXT, updated REAL);
CREATE TABLE IF NOT EXISTS hosts(
    host TEXT PRIMARY KEY, alive INTEGER DEFAULT 1, os TEXT, first_seen REAL);
CREATE TABLE IF NOT EXISTS services(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT, port INTEGER, proto TEXT, service TEXT, version TEXT,
    UNIQUE(host, port, proto));
CREATE TABLE IF NOT EXISTS findings(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent TEXT, phase TEXT, title TEXT, severity TEXT,
    host TEXT, service TEXT, cve TEXT, detail TEXT,
    evidence TEXT, data TEXT, ts REAL);
"""


class Blackboard:
    def __init__(self, db_path: str | Path = ":memory:", *,
                 mission_id: str = "", bus: EventBus | None = None):
        self.mission_id = mission_id
        self.bus = bus
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        if str(db_path) != ":memory:":
            try:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA synchronous=NORMAL")
            except sqlite3.OperationalError:  # pragma: no cover
                pass
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    # ---------------------------------------------------------------- événements
    def _emit(self, kind: str, message: str, **data) -> None:
        if self.bus is not None:
            self.bus.emit(Event(mission_id=self.mission_id, kind=kind,
                                message=message, agent=data.pop("agent", ""),
                                phase=data.pop("phase", ""), data=data))

    # ---------------------------------------------------------------- KV partagé
    def put(self, key: str, value: Any) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO kv(key,value,updated) VALUES(?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated",
                (key, json.dumps(value, ensure_ascii=False), time.time()))
            self._conn.commit()
        self._emit("kv.set", f"{key} mis à jour", key=key)

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def keys(self) -> list[str]:
        with self._lock:
            return [r[0] for r in self._conn.execute("SELECT key FROM kv ORDER BY key")]

    # ---------------------------------------------------------------- hôtes
    def add_host(self, host: str, *, alive: bool = True, os: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO hosts(host,alive,os,first_seen) VALUES(?,?,?,?) "
                "ON CONFLICT(host) DO UPDATE SET alive=excluded.alive, "
                "os=CASE WHEN excluded.os!='' THEN excluded.os ELSE hosts.os END",
                (host, int(alive), os, time.time()))
            self._conn.commit()
        self._emit("host.new", f"hôte {host}", host=host)

    def hosts(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT host,alive,os FROM hosts ORDER BY host").fetchall()
        return [{"host": r[0], "alive": bool(r[1]), "os": r[2]} for r in rows]

    # ---------------------------------------------------------------- services
    def add_service(self, host: str, port: int, service: str = "", *,
                    proto: str = "tcp", version: str = "") -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO services(host,port,proto,service,version) VALUES(?,?,?,?,?) "
                "ON CONFLICT(host,port,proto) DO UPDATE SET "
                "service=excluded.service, version=excluded.version",
                (host, int(port), proto, service, version))
            self._conn.commit()
        self._emit("service.new", f"{host}:{port} {service} {version}".strip(),
                   host=host, port=port, service=service, version=version)

    def services(self, host: str | None = None) -> list[dict]:
        with self._lock:
            if host:
                rows = self._conn.execute(
                    "SELECT host,port,proto,service,version FROM services WHERE host=? "
                    "ORDER BY port", (host,)).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT host,port,proto,service,version FROM services "
                    "ORDER BY host,port").fetchall()
        return [{"host": r[0], "port": r[1], "proto": r[2], "service": r[3], "version": r[4]}
                for r in rows]

    # ---------------------------------------------------------------- findings
    def add_finding(self, f: Finding) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO findings(agent,phase,title,severity,host,service,cve,"
                "detail,evidence,data,ts) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (f.agent, f.phase, f.title, f.severity, f.host, f.service, f.cve,
                 f.detail, json.dumps(f.evidence, ensure_ascii=False),
                 json.dumps(f.data, ensure_ascii=False), f.ts))
            self._conn.commit()
            f.id = int(cur.lastrowid)
        self._emit("finding.new", f.title, agent=f.agent, phase=f.phase,
                   severity=f.severity, host=f.host, cve=f.cve, finding_id=f.id)
        return f.id

    def findings(self, *, phase: str | None = None, host: str | None = None,
                 min_severity: str | None = None) -> list[Finding]:
        order = ["info", "low", "medium", "high", "critical"]
        with self._lock:
            rows = self._conn.execute(
                "SELECT id,agent,phase,title,severity,host,service,cve,detail,evidence,data,ts "
                "FROM findings ORDER BY id").fetchall()
        out = []
        for r in rows:
            if phase and r[2] != phase:
                continue
            if host and r[5] != host:
                continue
            if min_severity and order.index(r[4]) < order.index(min_severity):
                continue
            out.append(Finding(id=r[0], agent=r[1], phase=r[2], title=r[3], severity=r[4],
                               host=r[5], service=r[6], cve=r[7], detail=r[8],
                               evidence=json.loads(r[9] or "[]"),
                               data=json.loads(r[10] or "{}"), ts=r[11]))
        return out

    # ---------------------------------------------------------------- divers
    def summary(self) -> dict:
        return {
            "hosts": len(self.hosts()),
            "services": len(self.services()),
            "findings": len(self.findings()),
            "critical": len(self.findings(min_severity="high")),
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
