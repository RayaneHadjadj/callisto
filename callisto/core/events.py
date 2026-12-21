"""Bus d'événements — alimente le tableau de bord temps réel et la traçabilité.

Chaque action notable d'un agent/outil émet un Event. Les events sont :
  - persistés en SQLite (rejouables par le dashboard au chargement) ;
  - diffusés aux abonnés en direct (callbacks synchrones + files asyncio).
"""
from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable


@dataclass
class Event:
    mission_id: str
    kind: str                     # ex: agent.start, tool.run, finding.new, job.update, phase.enter
    agent: str = ""
    phase: str = ""
    message: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)
    seq: int = 0

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)


class EventBus:
    """Pub/sub thread-safe + persistance SQLite."""

    def __init__(self, db_path: str | Path = ":memory:"):
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        self._seq = 0
        self._subscribers: list[Callable[[Event], None]] = []
        self._async_queues: list[asyncio.Queue] = []
        self._loop: asyncio.AbstractEventLoop | None = None
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.execute(
            """CREATE TABLE IF NOT EXISTS events(
                 seq INTEGER PRIMARY KEY,
                 mission_id TEXT, kind TEXT, agent TEXT, phase TEXT,
                 message TEXT, data TEXT, ts REAL)"""
        )
        self._conn.commit()

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Associe la boucle asyncio du dashboard pour pousser dans les queues."""
        self._loop = loop

    # ---------------------------------------------------------------- publication
    def emit(self, event: Event) -> Event:
        with self._lock:
            self._seq += 1
            event.seq = self._seq
            self._conn.execute(
                "INSERT INTO events(seq,mission_id,kind,agent,phase,message,data,ts) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (event.seq, event.mission_id, event.kind, event.agent, event.phase,
                 event.message, json.dumps(event.data, ensure_ascii=False), event.ts),
            )
            self._conn.commit()
            subs = list(self._subscribers)
            queues = list(self._async_queues)

        for cb in subs:
            try:
                cb(event)
            except Exception:  # un abonné défaillant ne doit pas casser l'émission
                pass
        for q in queues:
            if self._loop is not None:
                self._loop.call_soon_threadsafe(q.put_nowait, event)
            else:  # pragma: no cover
                try:
                    q.put_nowait(event)
                except Exception:
                    pass
        return event

    def log(self, mission_id: str, kind: str, message: str = "", **kw) -> Event:
        """Raccourci pratique."""
        return self.emit(Event(mission_id=mission_id, kind=kind, message=message,
                               agent=kw.pop("agent", ""), phase=kw.pop("phase", ""),
                               data=kw))

    # ---------------------------------------------------------------- abonnements
    def subscribe(self, cb: Callable[[Event], None]) -> None:
        with self._lock:
            self._subscribers.append(cb)

    def new_async_queue(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue()
        with self._lock:
            self._async_queues.append(q)
        return q

    def drop_async_queue(self, q: asyncio.Queue) -> None:
        with self._lock:
            if q in self._async_queues:
                self._async_queues.remove(q)

    # ---------------------------------------------------------------- relecture
    def history(self, mission_id: str | None = None, after_seq: int = 0) -> list[Event]:
        with self._lock:
            if mission_id:
                rows = self._conn.execute(
                    "SELECT seq,mission_id,kind,agent,phase,message,data,ts FROM events "
                    "WHERE seq>? AND mission_id=? ORDER BY seq", (after_seq, mission_id)).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT seq,mission_id,kind,agent,phase,message,data,ts FROM events "
                    "WHERE seq>? ORDER BY seq", (after_seq,)).fetchall()
        out = []
        for r in rows:
            out.append(Event(seq=r[0], mission_id=r[1], kind=r[2], agent=r[3], phase=r[4],
                             message=r[5], data=json.loads(r[6] or "{}"), ts=r[7]))
        return out

    def close(self) -> None:
        with self._lock:
            self._conn.close()
