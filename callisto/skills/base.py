"""Système de skills attachables aux agents.

Un skill est une capacité réutilisable et autonome (capturer une preuve,
générer un rapport, corréler des CVE…) qu'on « colle » à un ou plusieurs
agents sans réécrire l'agent. Les agents déclarent les skills qu'ils portent ;
l'orchestrateur peut aussi en injecter.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class SkillResult:
    skill: str
    ok: bool
    data: dict[str, Any] = field(default_factory=dict)
    message: str = ""


class Skill:
    name: str = "skill"
    description: str = ""

    def applies(self, ctx: dict) -> bool:
        """True si le skill est pertinent dans ce contexte."""
        return True

    def run(self, agent, ctx: dict) -> SkillResult:   # noqa: ANN001
        raise NotImplementedError


class SkillRegistry:
    def __init__(self):
        self._skills: dict[str, Skill] = {}

    def register(self, skill: Skill) -> None:
        self._skills[skill.name] = skill

    def get(self, name: str) -> Skill | None:
        return self._skills.get(name)

    def names(self) -> list[str]:
        return sorted(self._skills)

    def attach_to(self, agent) -> None:   # noqa: ANN001
        for s in self._skills.values():
            agent.skills[s.name] = s
