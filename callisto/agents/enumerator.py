"""Agent Énumérateur (doc 08 §8.6) — énumération système (SMB, partages, utilisateurs).

L'énumération WEB est portée par l'agent Web (whatweb + captures) ; cet agent
couvre le volet système (enum4linux-ng sur SMB/NetBIOS). Les deux tournent en
parallèle dans la phase d'énumération.
"""
from __future__ import annotations

from ..core.deadline import Deadline
from .base import Agent, AgentResult

_SMB = {"microsoft-ds", "netbios-ssn", "smb"}


class EnumAgent(Agent):
    name = "enumerateur"
    role = "Énumération système (SMB)"
    phase = "enumeration"
    tier = "swarm-intermediaire"

    def run(self, task: dict | None = None, deadline: Deadline | None = None) -> AgentResult:
        self.emit("phase.enter", "énumération système")
        smb = [s for s in self.host.bb.services() if s["service"] in _SMB]
        added = 0
        for s in smb:
            r = self.host.run_tool("enum4linux-ng", "-A", s["host"])
            if r["status"] == "ok":
                self.host.memory_add_finding(
                    self.name, self.phase, f"Énumération SMB {s['host']}",
                    severity="low", host=s["host"], service="smb",
                    detail=r["brief"][:300], data={"version": s["version"]})
                added += 1
        self.emit("enum.done", f"{added} hôtes SMB énumérés")
        return AgentResult(self.name, self.phase, True,
                           summary=f"énumération système : {added} hôte(s) SMB",
                           findings_added=added)
