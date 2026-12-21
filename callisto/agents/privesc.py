"""Agent Élévation de privilèges (doc 08 §8.8) — GARDÉ (validation humaine).

N'intervient qu'après un accès initial obtenu. Cartographie les voies d'élévation
(linpeas/winpeas) puis propose un vecteur ; l'exécution effective exige une
validation humaine (comme l'exploitation).
"""
from __future__ import annotations

from ..core.deadline import Deadline
from .base import Agent, AgentResult


class PrivescAgent(Agent):
    name = "privesc"
    role = "Élévation de privilèges (validation humaine)"
    phase = "privesc"
    tier = "swarm-avance"

    def run(self, task: dict | None = None, deadline: Deadline | None = None) -> AgentResult:
        self.emit("phase.enter", "élévation de privilèges (gardée)")
        # pré-requis : un accès initial a-t-il été obtenu ?
        access = [f for f in self.host.bb.findings(phase="exploitation")
                  if f.severity in ("high", "critical")]
        if not access:
            self.emit("privesc.skip", "aucun accès initial confirmé — phase ignorée")
            return AgentResult(self.name, self.phase, True,
                               summary="ignorée (pas d'accès initial)")
        hosts = sorted({f.host for f in access if f.host})
        for h in hosts:
            self.host.memory_add_finding(
                self.name, self.phase,
                f"Cartographie priv-esc proposée sur {h}", severity="medium", host=h,
                detail="exécuter linpeas/winpeas puis vecteur ciblé — VALIDATION HUMAINE requise",
                data={"technique": "privilege escalation", "steps": ["linpeas", "vecteur ciblé"]})
        self.emit("privesc.proposed", f"{len(hosts)} hôte(s), en attente de validation")
        return AgentResult(self.name, self.phase, True,
                           summary=f"priv-esc proposée sur {len(hosts)} hôte(s) (HITL)",
                           data={"hosts": hosts})
