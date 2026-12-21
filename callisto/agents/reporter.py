"""Agent Rédacteur — produit le rapport (skill Artex) et alimente la base d'apprentissage."""
from __future__ import annotations

from ..core.deadline import Deadline
from ..memory.knowledge import service_key
from .base import Agent, AgentResult


class ReporterAgent(Agent):
    name = "reporter"
    role = "Rédaction du rapport & capitalisation"
    phase = "postexploit"
    tier = "swarm-intermediaire"

    def run(self, task: dict | None = None, deadline: Deadline | None = None) -> AgentResult:
        self.emit("phase.enter", "rédaction du rapport")
        # pistes KB par service (pour la section "chemins d'exploitation")
        paths = []
        for s in self.host.bb.services():
            for sug in self.host.kb_suggest(s["service"], s["version"]):
                paths.append(sug)

        skres = self.use_skill("artex", {"exploit_paths": paths})
        report_path = skres.data.get("path") if skres and skres.ok else ""

        # Capitalisation : la mission terminée enrichit la base d'apprentissage.
        learned = self.host.kb.learn_from_blackboard(
            self.host.bb, mission_id=self.host.scope.mission_id,
            outcome=task.get("outcome", "terminé") if task else "terminé",
            objectives=self.host.scope.objectives)
        self.emit("report.done", f"rapport généré, {learned} chemins appris",
                  report=report_path, learned=learned)
        return AgentResult(self.name, self.phase, bool(report_path),
                           summary=f"rapport -> {report_path} ; {learned} chemins appris",
                           data={"report": report_path, "learned": learned})
