"""Agent Planificateur — produit le plan d'audit phasé à partir du scope + KB."""
from __future__ import annotations

from pathlib import Path

from ..core.deadline import Deadline
from .base import Agent, AgentResult

_PHASES = [
    ("preconfig", "Pré-configuration", ["vérifier outils", "créer dossier de mission"]),
    ("discovery", "Découverte réseau", ["nmap -sn sur le périmètre"]),
    ("scan", "Scan ports/services", ["nmap -sV -sC"]),
    ("enumeration", "Énumération (système & web)", ["whatweb", "nikto", "gobuster", "captures"]),
    ("threat_intel", "Corrélation CVE", ["service+version -> CVE/CVSS"]),
    ("exploitation", "Exploitation (validation humaine)", ["module ciblé sur vuln confirmée"]),
    ("privesc", "Élévation de privilèges", ["linpeas / vecteurs locaux"]),
    ("postexploit", "Post-exploit & remise en état", ["preuves", "restauration snapshot"]),
]


class PlannerAgent(Agent):
    name = "planner"
    role = "Planification de l'audit"
    phase = "planning"
    tier = "swarm-avance"

    def run(self, task: dict | None = None, deadline: Deadline | None = None) -> AgentResult:
        scope = self.host.scope
        self.emit("phase.enter", "planification")
        # Raisonnement LLM (passerelle en prod, stub en test) + imputation budget.
        self.think("Tu es un planificateur d'audit. Ordonne les phases et évite le hors-scope.",
                   f"Objectifs: {scope.objectives} ; cibles: {scope.targets}")
        plan = {"mission_id": scope.mission_id, "objectives": scope.objectives, "phases": []}
        for pid, title, acts in _PHASES:
            entry = {"id": pid, "title": title, "actions": list(acts), "hints": []}
            # pré-amorçage par la base d'apprentissage sur le contexte attendu
            ctx = scope.raw.get("target_context", "")
            if pid == "exploitation" and ctx:
                for tok in ctx.replace(",", " ").split():
                    sug = self.host.kb_suggest(tok)
                    if sug:
                        entry["hints"].extend(s["technique"] for s in sug[:2])
            plan["phases"].append(entry)
        self.host.bb.put("plan", plan)

        md = [f"# Plan d'audit — {scope.mission_id}", "",
              f"**Cibles :** {', '.join(scope.targets)}",
              f"**Objectifs :** {', '.join(scope.objectives) or '—'}", ""]
        for p in plan["phases"]:
            md.append(f"## {p['title']}")
            for a in p["actions"]:
                md.append(f"- {a}")
            if p["hints"]:
                md.append(f"- _pistes (KB) : {', '.join(p['hints'])}_")
            md.append("")
        Path(self.host.case_dir, "plan.md").write_text("\n".join(md), encoding="utf-8")
        self.emit("plan.ready", f"{len(plan['phases'])} phases")
        return AgentResult(self.name, self.phase, True,
                           summary=f"plan en {len(plan['phases'])} phases",
                           data={"phases": [p["id"] for p in plan["phases"]]})
