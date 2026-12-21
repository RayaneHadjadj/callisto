"""Agent Web — empreinte + captures RÉELLES des services HTTP(S) découverts."""
from __future__ import annotations

from ..core.deadline import Deadline
from .base import Agent, AgentResult

_WEB_SERVICES = {"http", "https", "http-proxy", "http-alt", "ssl/http"}


class WebAgent(Agent):
    name = "web"
    role = "Énumération web & preuves visuelles"
    phase = "enumeration"
    tier = "swarm-intermediaire"

    def run(self, task: dict | None = None, deadline: Deadline | None = None) -> AgentResult:
        self.emit("phase.enter", "énumération web")
        services = [s for s in self.host.bb.services() if s["service"] in _WEB_SERVICES]
        if task and task.get("url"):  # mode direct (ex. tests)
            services = [{"host": task.get("host", ""), "port": task.get("port", 80),
                         "service": "http", "proto": "tcp", "version": ""}]
        added = 0
        for s in services:
            scheme = "https" if "https" in s["service"] or s["port"] == 443 else "http"
            url = task.get("url") if task and task.get("url") else f"{scheme}://{s['host']}:{s['port']}/"
            # empreinte
            wr = self.host.run_tool("whatweb", "", s["host"])
            if wr["status"] == "ok":
                self.host.memory_add_finding(self.name, self.phase,
                    f"Empreinte web {url}", severity="info", host=s["host"],
                    service="http", detail=wr["brief"][:300])
                added += 1
            # capture réelle via skill
            sr = self.use_skill("screenshot", {"url": url, "host": s["host"], "phase": self.phase})
            if sr and sr.ok:
                added += 1
        self.emit("web.done", f"{added} éléments web")
        return AgentResult(self.name, self.phase, added > 0,
                           summary=f"web : {added} éléments collectés", findings_added=added)
