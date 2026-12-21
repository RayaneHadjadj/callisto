"""Classe de base des agents.

Un agent a un rôle, un niveau de modèle (tier), des skills attachables et un
accès à la mémoire partagée (blackboard) + aux outils (via le ToolHost).
Il émet des événements pour le tableau de bord et impute ses tokens au budget.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..core.budget import Budget
from ..core.deadline import Deadline
from ..core.events import Event, EventBus
from .llm import LLMClient, StubLLM


@dataclass
class AgentResult:
    agent: str
    phase: str
    ok: bool
    summary: str = ""
    findings_added: int = 0
    tokens: int = 0
    data: dict[str, Any] = field(default_factory=dict)


class Agent:
    name: str = "agent"
    role: str = ""
    phase: str = "generic"
    tier: str = "swarm-intermediaire"

    def __init__(self, host, *, llm: LLMClient | None = None,
                 bus: EventBus | None = None, budget: Budget | None = None,
                 skills: dict | None = None):
        self.host = host
        self.llm = llm or StubLLM()
        self.bus = bus or host.bus
        self.budget = budget
        self.skills = dict(skills or {})

    # ------------------------------------------------------------------ utilitaires
    def emit(self, kind: str, message: str = "", **data) -> None:
        self.bus.emit(Event(mission_id=self.host.scope.mission_id, kind=kind,
                            message=message, agent=self.name, phase=self.phase, data=data))

    def think(self, system: str, user: str) -> str:
        """Appel LLM avec imputation au budget (tiering automatique si budget)."""
        tier = self.tier
        if self.budget is not None:
            tier = self.budget.tier_for(self.tier)
        resp = self.llm.complete(system, user, tier=tier)
        if self.budget is not None:
            self.budget.charge(resp.tokens, agent=self.name, phase=self.phase)
        return resp.text

    def use_skill(self, name: str, ctx: dict):
        skill = self.skills.get(name)
        if skill is None:
            return None
        if not skill.applies(ctx):
            return None
        self.emit("skill.run", f"{self.name} utilise le skill {name}", skill=name)
        return skill.run(self, ctx)

    # ------------------------------------------------------------------ à implémenter
    def run(self, task: dict | None = None, deadline: Deadline | None = None) -> AgentResult:
        raise NotImplementedError
