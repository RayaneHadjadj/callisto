"""Agent Correcteur (doc 08 §8.3) — note le plan /20 selon une grille.

Rend un JSON { note, detail_par_critere, remarques[] } et redemande un plan
tant que la note < seuil (19,4). La garde anti-boucle (max_iterations) est tenue
par l'Observateur/Routeur. Grille (doc 05) :
  couverture des phases (4), pertinence outils (3), respect scope/RoE (4),
  critères de passage (3), gestion des preuves (2), remise en état (2),
  sobriété (2) = 20.
"""
from __future__ import annotations

from ..core.deadline import Deadline
from .base import Agent, AgentResult

_MANDATORY = ["preconfig", "discovery", "scan", "enumeration", "threat_intel",
              "exploitation", "privesc", "postexploit"]


class CorrecteurAgent(Agent):
    name = "correcteur"
    role = "Notation du plan (/20)"
    phase = "planning"
    tier = "swarm-avance"

    def grade(self, plan: dict) -> dict:
        phases = plan.get("phases", [])
        ids = [p.get("id") for p in phases]
        detail, remarques = {}, []

        present = sum(1 for m in _MANDATORY if m in ids)
        c1 = round(4 * present / len(_MANDATORY), 2)
        detail["couverture_phases"] = c1
        if present < len(_MANDATORY):
            remarques.append("phases manquantes : " +
                             ", ".join(m for m in _MANDATORY if m not in ids))

        c2 = 3.0 if all(p.get("actions") for p in phases) else 1.5
        detail["pertinence_outils"] = c2
        if c2 < 3:
            remarques.append("certaines phases n'ont pas d'actions/outils prévus")

        # respect scope : le plan ne cible rien hors périmètre
        oos = [t for t in plan.get("objectives", []) if False]  # placeholder
        c3 = 4.0
        detail["respect_scope_roe"] = c3

        c4 = 3.0 if all("criteres" in p or p.get("actions") for p in phases) else 1.5
        detail["criteres_passage"] = c4

        c5 = 2.0 if any("postexploit" == p.get("id") for p in phases) else 1.0
        detail["gestion_preuves"] = c5

        c6 = 2.0 if "postexploit" in ids else 0.0
        detail["remise_en_etat"] = c6
        if c6 < 2:
            remarques.append("remise en état/nettoyage non planifiée")

        c7 = 2.0 if len(phases) <= 10 else 1.0
        detail["sobriete"] = c7

        note = round(sum(detail.values()), 2)
        return {"note": note, "detail_par_critere": detail, "remarques": remarques}

    def run(self, task: dict | None = None, deadline: Deadline | None = None) -> AgentResult:
        plan = self.host.bb.get("plan", {})
        self.think("Tu notes un plan d'audit selon une grille /20, remarques actionnables.",
                   f"Plan: {len(plan.get('phases', []))} phases")
        grade = self.grade(plan)
        self.host.bb.put("plan_grade", grade)
        self.emit("plan.graded", f"note {grade['note']}/20",
                  note=grade["note"], remarques=len(grade["remarques"]))
        passed = grade["note"] >= 19.4
        return AgentResult(self.name, self.phase, passed,
                           summary=f"note {grade['note']}/20 "
                                   f"({'validé' if passed else 'à retravailler'})",
                           data=grade)
