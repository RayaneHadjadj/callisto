"""Agent Pré-configuration (doc 08 §8.4) — prépare la VM Kali et le dossier mission."""
from __future__ import annotations

import shutil

from ..core.deadline import Deadline
from .base import Agent, AgentResult


class PreconfigAgent(Agent):
    name = "preconfig"
    role = "Préparation VM & dossier de mission"
    phase = "preconfig"
    tier = "swarm-intermediaire"

    def run(self, task: dict | None = None, deadline: Deadline | None = None) -> AgentResult:
        self.emit("phase.enter", "pré-configuration")
        info = self.host.prepare_mission()
        present, missing = [], []
        for name in self.host.registry.names():
            prof = self.host.registry.get(name)
            (present if shutil.which(prof.binary) else missing).append(name)
        self.host.bb.put("preconfig", {"present": present, "missing": missing, **info})
        self.emit("preconfig.done",
                  f"{len(present)} outils présents, {len(missing)} manquants",
                  missing=missing)
        return AgentResult(self.name, self.phase, True,
                           summary=f"dossier prêt ; outils manquants : "
                                   f"{', '.join(missing) or 'aucun'}",
                           data={"present": present, "missing": missing})
