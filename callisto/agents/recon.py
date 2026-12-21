"""Agent Reconnaissance — scan de ports/services, alimente la mémoire partagée."""
from __future__ import annotations

from ..core.deadline import Deadline
from .base import Agent, AgentResult


class ReconAgent(Agent):
    name = "recon"
    role = "Découverte & scan"
    phase = "scan"
    tier = "swarm-intermediaire"

    def run(self, task: dict | None = None, deadline: Deadline | None = None) -> AgentResult:
        task = task or {}
        target = task.get("target") or (self.host.scope.targets[0] if self.host.scope.targets else "")
        if not target:
            return AgentResult(self.name, self.phase, False, summary="aucune cible")
        self.emit("phase.enter", f"scan de {target}", target=target)
        args = task.get("args", "-sV -oX -")
        res = self.host.run_tool("nmap", args, target)
        if res["status"] != "ok":
            self.emit("tool.fail", f"nmap {res['status']}", reason=res["reason"])
            return AgentResult(self.name, self.phase, False, summary=res["reason"])
        services = res["parsed"] or []
        for s in services:
            self.host.memory_add_finding(
                self.name, self.phase,
                f"Service ouvert {s['port']}/{s['proto']} {s['service']}".strip(),
                severity="info", host=s["host"], service=s["service"],
                detail=f"version: {s['version']}",
                data={"service": s["service"], "version": s["version"], "port": s["port"]})
        self.emit("recon.done", f"{len(services)} services", count=len(services))
        return AgentResult(self.name, self.phase, True,
                           summary=f"{len(services)} services identifiés",
                           findings_added=len(services),
                           data={"services": services})
