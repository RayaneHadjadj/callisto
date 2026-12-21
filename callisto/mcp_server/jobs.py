"""Gestionnaire de jobs — pour les scans LONGS, sans bloquer l'agent.

L'agent lance un job (`submit`) et reçoit un `job_id` immédiatement, puis
récupère l'état/résultat plus tard (`status`/`result`). Indispensable pour
nmap -p-, nuclei, etc. qui dépasseraient le timeout d'un appel synchrone.
"""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from ..core.events import Event, EventBus


@dataclass
class Job:
    id: str
    name: str
    state: str = "queued"            # queued|running|done|failed
    result: Any = None
    error: str = ""
    submitted: float = field(default_factory=time.time)
    started: float = 0.0
    finished: float = 0.0

    def snapshot(self) -> dict:
        dur = (self.finished or time.time()) - (self.started or self.submitted)
        return {"id": self.id, "name": self.name, "state": self.state,
                "error": self.error, "duration": round(dur, 2),
                "has_result": self.result is not None}


class JobManager:
    def __init__(self, *, bus: EventBus | None = None, mission_id: str = "",
                 max_workers: int = 4):
        self.bus = bus
        self.mission_id = mission_id
        self._jobs: dict[str, Job] = {}
        self._lock = threading.RLock()
        self._sem = threading.Semaphore(max_workers)

    def _emit(self, job: Job) -> None:
        if self.bus is not None:
            self.bus.emit(Event(mission_id=self.mission_id, kind="job.update",
                                message=f"{job.name} -> {job.state}", data=job.snapshot()))

    def submit(self, name: str, fn: Callable[..., Any], *args, **kwargs) -> str:
        job = Job(id=uuid.uuid4().hex[:12], name=name)
        with self._lock:
            self._jobs[job.id] = job
        self._emit(job)

        def _worker():
            with self._sem:
                with self._lock:
                    job.state = "running"
                    job.started = time.time()
                self._emit(job)
                try:
                    res = fn(*args, **kwargs)
                    with self._lock:
                        job.result = res
                        job.state = "done"
                        job.finished = time.time()
                except Exception as e:
                    with self._lock:
                        job.error = repr(e)
                        job.state = "failed"
                        job.finished = time.time()
                self._emit(job)

        threading.Thread(target=_worker, name=f"job-{job.id}", daemon=True).start()
        return job.id

    def status(self, job_id: str) -> dict | None:
        with self._lock:
            j = self._jobs.get(job_id)
            return j.snapshot() if j else None

    def result(self, job_id: str) -> Any:
        with self._lock:
            j = self._jobs.get(job_id)
            if not j:
                return None
            if j.state in ("done", "failed"):
                return j.result if j.state == "done" else {"error": j.error}
            return {"state": j.state}

    def wait(self, job_id: str, timeout: float = 30.0, poll: float = 0.05) -> dict | None:
        """Attend la fin d'un job (utilitaire pour les tests/synchro)."""
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            with self._lock:
                j = self._jobs.get(job_id)
                if j and j.state in ("done", "failed"):
                    return j.snapshot()
            time.sleep(poll)
        return self.status(job_id)

    def list(self) -> list[dict]:
        with self._lock:
            return [j.snapshot() for j in self._jobs.values()]
