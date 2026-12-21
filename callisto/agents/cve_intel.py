"""Agent CVE-Intel (AJOUT v2.0) — corrèle service+version -> CVE/CVSS/exploit connu.

Source hors-ligne par défaut (`config/cve_offline.json`) car le réseau du labo
est souvent isolé/bloqué ; il combine cette base avec la base d'apprentissage
(chemins déjà vus). Il N'EXÉCUTE rien : il enrichit la mémoire partagée avec des
findings priorisés (c'est l'agent Exploitation, gardé, qui agit ensuite).
"""
from __future__ import annotations

import json
from pathlib import Path

from ..core.deadline import Deadline
from ..memory.knowledge import service_key
from .base import Agent, AgentResult


def _severity(cvss: float) -> str:
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    return "low"


def _find_cve_db() -> Path | None:
    here = Path(__file__).resolve()
    for base in [here.parents[2], here.parents[1], Path.cwd()]:
        p = base / "config" / "cve_offline.json"
        if p.exists():
            return p
    return None


class CVEIntelAgent(Agent):
    name = "cve-intel"
    role = "Threat-Intel / corrélation CVE"
    phase = "threat_intel"
    tier = "swarm-intermediaire"

    def __init__(self, host, *, cve_db: str | Path | None = None, **kw):
        super().__init__(host, **kw)
        path = Path(cve_db) if cve_db else _find_cve_db()
        self.entries = []
        if path and path.exists():
            self.entries = json.loads(path.read_text(encoding="utf-8")).get("entries", [])

    def run(self, task: dict | None = None, deadline: Deadline | None = None) -> AgentResult:
        self.emit("phase.enter", "corrélation CVE")
        services = self.host.bb.services()
        if services:
            self.think("Tu priorises les CVE par exploitabilité et fiabilité.",
                       f"Services: {services}")
        added = 0
        for s in services:
            skey = service_key(s["service"], s["version"])
            matches = [e for e in self.entries if e["match"] in skey]
            # croise avec la base d'apprentissage
            learned = self.host.kb_suggest(s["service"], s["version"])
            for e in matches:
                self.host.memory_add_finding(
                    self.name, self.phase,
                    f"{e['cve']} — {e['summary']}",
                    severity=_severity(e.get("cvss", 0)),
                    host=s["host"], service=s["service"], cve=e["cve"],
                    detail=(f"CVSS {e.get('cvss')} · module public : "
                            f"{'oui' if e.get('public_module') else 'non'} "
                            f"({e.get('module_hint','')})"),
                    data={"version": s["version"], "service": s["service"],
                          "technique": e["summary"], "module_hint": e.get("module_hint", ""),
                          "cvss": e.get("cvss"), "from_kb": bool(learned)})
                added += 1
            if learned and not matches:
                top = learned[0]
                self.host.memory_add_finding(
                    self.name, self.phase,
                    f"Piste KB : {top['technique']}", severity="medium",
                    host=s["host"], service=s["service"], cve=top.get("cve", ""),
                    detail=f"déjà vu en mission (confiance {top['confidence']})",
                    data={"from_kb": True, "service": s["service"], "version": s["version"]})
                added += 1
        self.emit("cve.done", f"{added} findings CVE", count=added)
        return AgentResult(self.name, self.phase, True,
                           summary=f"{added} corrélations CVE", findings_added=added)
