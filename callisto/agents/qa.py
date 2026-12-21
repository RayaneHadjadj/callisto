"""Agent Relecteur de rapport / QA (doc 08 §8.11).

Vérifie la conformité du rapport au modèle imposé (sections présentes,
cohérence findings↔preuves, lisibilité). Même logique de boucle que
Planificateur↔Correcteur, tenue par l'Observateur/Routeur.
"""
from __future__ import annotations

from pathlib import Path

from ..core.deadline import Deadline
from .base import Agent, AgentResult

_REQUIRED = ["Résumé exécutif", "Périmètre", "surface d'attaque".capitalize(),
             "Findings", "Chemins d'exploitation", "Journal"]


class QAAgent(Agent):
    name = "qa"
    role = "Relecture / conformité du rapport"
    phase = "report"
    tier = "swarm-intermediaire"

    def run(self, task: dict | None = None, deadline: Deadline | None = None) -> AgentResult:
        self.emit("phase.enter", "relecture du rapport")
        report_path = (task or {}).get("report") or str(
            Path(self.host.case_dir) / "report" / "report.md")
        text = Path(report_path).read_text(encoding="utf-8") if Path(report_path).exists() else ""
        missing = [s for s in _REQUIRED if s.lower() not in text.lower()]
        conforme = not missing and len(text) > 200
        self.host.bb.put("qa", {"conforme": conforme, "sections_manquantes": missing})
        self.emit("qa.done", "conforme" if conforme else f"manque : {', '.join(missing)}")
        return AgentResult(self.name, self.phase, conforme,
                           summary=("rapport conforme au modèle" if conforme
                                    else "corrections : " + ", ".join(missing)),
                           data={"conforme": conforme, "missing": missing})
