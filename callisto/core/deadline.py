"""Bornage temporel — pour que les missions NE DURENT PAS.

Une Deadline globale protège toute la mission ; chaque phase reçoit en plus un
sous-budget de temps. `check()` lève DeadlineError dès que le temps imparti est
écoulé, ce qui permet à l'orchestrateur d'arrêter proprement.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field


class DeadlineError(Exception):
    """Temps imparti écoulé."""


@dataclass
class Deadline:
    budget_seconds: float
    started: float = field(default_factory=time.monotonic)
    label: str = "mission"

    @classmethod
    def from_minutes(cls, minutes: float, label: str = "mission") -> "Deadline":
        return cls(budget_seconds=max(0.0, minutes * 60.0), label=label)

    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def remaining(self) -> float:
        if self.budget_seconds <= 0:
            return float("inf")
        return self.budget_seconds - self.elapsed()

    def expired(self) -> bool:
        return self.remaining() <= 0

    def check(self) -> None:
        if self.expired():
            raise DeadlineError(
                f"deadline '{self.label}' dépassée ({self.elapsed():.1f}s "
                f"> {self.budget_seconds:.1f}s)")

    def subtimeout(self, requested: float) -> float:
        """Ne jamais laisser un sous-appel dépasser le temps restant global."""
        rem = self.remaining()
        if rem == float("inf"):
            return requested
        return max(0.0, min(requested, rem))

    def child(self, seconds: float, label: str) -> "Deadline":
        """Sous-deadline de phase, plafonnée par le temps global restant."""
        return Deadline(budget_seconds=self.subtimeout(seconds),
                        started=time.monotonic(), label=label)
