"""Agent Garde-fou / Rules of Engagement (doc 08 §8.1) — première barrière.

Valide le scope au démarrage (cibles, autorisation, actions interdites) et
reste disponible en contrôle continu via le Guardrail du ToolHost. Aucun outil
offensif. C'est ce qui distingue un outil d'audit LÉGAL d'un outil d'attaque.
"""
from __future__ import annotations

from ..core.deadline import Deadline
from .base import Agent, AgentResult


class GardeFouAgent(Agent):
    name = "garde-fou"
    role = "Rules of Engagement / périmètre"
    phase = "intake"
    tier = "swarm-intermediaire"

    def run(self, task: dict | None = None, deadline: Deadline | None = None) -> AgentResult:
        s = self.host.scope
        self.emit("phase.enter", "validation du périmètre (RoE)")
        problems = []
        if not s.targets:
            problems.append("aucune cible autorisée")
        if not s.authorization:
            problems.append("autorisation écrite absente")
        if not s.within_time_window():
            problems.append("hors fenêtre d'intervention")
        authorized = not problems
        self.host.bb.put("roe", {"authorized": authorized, "problems": problems,
                                 "targets": s.targets, "forbidden": s.forbidden_actions,
                                 "hitl": s.hitl})
        if authorized:
            self.emit("roe.ok", f"périmètre validé : {', '.join(s.targets)}")
        else:
            self.emit("roe.blocked", "; ".join(problems))
        return AgentResult(self.name, self.phase, authorized,
                           summary=("périmètre validé" if authorized
                                    else "BLOQUÉ : " + "; ".join(problems)),
                           data={"authorized": authorized, "problems": problems})
