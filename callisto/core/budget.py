"""Budget de tokens — suit la consommation par agent/phase et arbitre le tiering."""
from __future__ import annotations

import threading
from dataclasses import dataclass, field


class BudgetError(Exception):
    """Budget dépassé."""


@dataclass
class Budget:
    cap: int = 0                       # 0 = illimité
    spent: int = 0
    by_agent: dict[str, int] = field(default_factory=dict)
    by_phase: dict[str, int] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def charge(self, tokens: int, *, agent: str = "", phase: str = "") -> None:
        with self._lock:
            self.spent += tokens
            if agent:
                self.by_agent[agent] = self.by_agent.get(agent, 0) + tokens
            if phase:
                self.by_phase[phase] = self.by_phase.get(phase, 0) + tokens
            if self.cap and self.spent > self.cap:
                raise BudgetError(
                    f"budget tokens dépassé : {self.spent}/{self.cap}")

    def remaining(self) -> int:
        if not self.cap:
            return 2**31
        return max(0, self.cap - self.spent)

    def tier_for(self, default_tier: str = "swarm-intermediaire") -> str:
        """Au-delà de 80 % du budget, on force un modèle plus léger."""
        if self.cap and self.spent > 0.8 * self.cap:
            return "swarm-leger"
        return default_tier

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "cap": self.cap, "spent": self.spent,
                "remaining": self.remaining(),
                "by_agent": dict(self.by_agent), "by_phase": dict(self.by_phase),
            }
