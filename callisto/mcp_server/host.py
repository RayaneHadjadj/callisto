"""ToolHost — logique métier derrière les outils MCP.

On sépare la logique (testable directement) de l'enveloppe MCP (server.py).
ToolHost réunit : scope+garde-fou, runner gardé, jobs, captures, mémoire
partagée (blackboard) et base d'apprentissage (knowledge base).
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import json
from pathlib import Path as _Path

from ..core.blackboard import Blackboard, Finding
from ..core.deadline import Deadline
from ..core.events import EventBus
from ..core.scope import Guardrail, Scope
from ..memory.knowledge import KnowledgeBase, ExploitPath, service_key
from ..memory.rag import RagCorpus
from .jobs import JobManager
from .registry import ToolRegistry
from .runner import Runner
from .screenshot import ScreenshotError, capture_screenshot


def _load_cve_entries() -> list[dict]:
    here = _Path(__file__).resolve()
    for base in [here.parents[2], here.parents[1], _Path.cwd()]:
        p = base / "config" / "cve_offline.json"
        if p.exists():
            return json.loads(p.read_text(encoding="utf-8")).get("entries", [])
    return []


class ToolHost:
    def __init__(self, scope: Scope, *, cases_root: str | Path = "cases",
                 registry: ToolRegistry | None = None, bus: EventBus | None = None,
                 blackboard: Blackboard | None = None,
                 kb: KnowledgeBase | None = None, deadline: Deadline | None = None):
        self.scope = scope
        self.guardrail = Guardrail(scope)
        self.registry = registry or ToolRegistry()
        self.bus = bus or EventBus()
        self.case_dir = Path(cases_root) / scope.mission_id
        self.case_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir = self.case_dir / "evidence"
        self.evidence_dir.mkdir(exist_ok=True)
        self.deadline = deadline
        self.runner = Runner(self.registry, self.guardrail, case_dir=self.case_dir,
                             deadline=deadline, bus=self.bus, mission_id=scope.mission_id)
        self.jobs = JobManager(bus=self.bus, mission_id=scope.mission_id)
        self.bb = blackboard or Blackboard(self.case_dir / "blackboard.db",
                                           mission_id=scope.mission_id, bus=self.bus)
        self.kb = kb or KnowledgeBase(Path(cases_root) / "knowledge.db")
        self.rag = RagCorpus()
        self._cve_entries = _load_cve_entries()

    # ------------------------------------------------------------- Pré-config
    def prepare_mission(self) -> dict:
        for sub in ("logs", "evidence", "report"):
            (self.case_dir / sub).mkdir(exist_ok=True)
        (self.case_dir / "scope.json").write_text(
            json.dumps(self.scope.raw, ensure_ascii=False, indent=2), encoding="utf-8")
        self.bus.log(self.scope.mission_id, "mission.prepared",
                     f"dossier de mission prêt : {self.case_dir}")
        return {"case_dir": str(self.case_dir), "mission_id": self.scope.mission_id,
                "targets": self.scope.targets}

    def list_tools(self) -> list[dict]:
        return self.registry.as_list()

    # ------------------------------------------------------------- exécution
    def run_tool(self, tool: str, arguments: str = "", target: str = "",
                 approval: str = "") -> dict:
        res = self.runner.run(tool, arguments, target or None, approval or None)
        # ingestion automatique des services nmap dans la mémoire partagée
        if res.ok and res.parsed and tool == "nmap":
            for s in res.parsed:
                if s.get("host"):
                    self.bb.add_host(s["host"])
                    self.bb.add_service(s["host"], s["port"], s.get("service", ""),
                                        proto=s.get("proto", "tcp"),
                                        version=s.get("version", ""))
        return {"status": res.status, "brief": res.brief(), "rc": res.rc,
                "duration": round(res.duration, 2), "parsed": res.parsed,
                "log": res.log_path, "reason": res.reason}

    def run_offensive(self, target: str, tool: str, arguments: str = "",
                      approval: str = "") -> dict:
        """Exécuteur offensif gardé : exige une validation humaine (sauf labo auto)."""
        prof = self.registry.get(tool)
        if prof is None or not prof.offensive:
            return {"status": "refused",
                    "reason": f"'{tool}' n'est pas un outil offensif enregistré"}
        return self.run_tool(tool, arguments, target, approval)

    # ------------------------------------------------------------- jobs longs
    def submit_job(self, tool: str, arguments: str = "", target: str = "",
                   approval: str = "") -> dict:
        jid = self.jobs.submit(f"{tool} {target}".strip(),
                               self.runner.run, tool, arguments, target or None,
                               approval or None)
        return {"job_id": jid}

    def job_status(self, job_id: str) -> dict:
        return self.jobs.status(job_id) or {"error": "job inconnu"}

    def job_result(self, job_id: str) -> dict:
        r = self.jobs.result(job_id)
        if hasattr(r, "brief"):           # RunResult
            return {"status": r.status, "brief": r.brief(), "parsed": r.parsed}
        return r if isinstance(r, dict) else {"result": r}

    # ------------------------------------------------------------- captures réelles
    def screenshot(self, url: str, full_page: bool = True) -> dict:
        try:
            shot = capture_screenshot(url, self.evidence_dir, full_page=full_page,
                                      bus=self.bus, mission_id=self.scope.mission_id)
        except ScreenshotError as e:
            return {"status": "error", "reason": str(e)}
        return {"status": "ok", **shot.as_dict()}

    # ------------------------------------------------------------- mémoire partagée
    def memory_put(self, key: str, value: Any) -> dict:
        self.bb.put(key, value)
        return {"ok": True}

    def memory_get(self, key: str) -> Any:
        return self.bb.get(key)

    def memory_add_finding(self, agent: str, phase: str, title: str, *,
                           severity: str = "info", host: str = "", service: str = "",
                           cve: str = "", detail: str = "",
                           evidence: list[str] | None = None,
                           data: dict | None = None) -> dict:
        fid = self.bb.add_finding(Finding(agent=agent, phase=phase, title=title,
                                          severity=severity, host=host, service=service,
                                          cve=cve, detail=detail,
                                          evidence=evidence or [], data=data or {}))
        return {"finding_id": fid}

    def memory_findings(self, phase: str = "", host: str = "") -> list[dict]:
        fs = self.bb.findings(phase=phase or None, host=host or None)
        return [{"id": f.id, "agent": f.agent, "phase": f.phase, "title": f.title,
                 "severity": f.severity, "host": f.host, "cve": f.cve,
                 "evidence": f.evidence} for f in fs]

    def memory_summary(self) -> dict:
        return self.bb.summary()

    # ------------------------------------------------------------- apprentissage
    def kb_suggest(self, service: str, version: str = "") -> list[dict]:
        return self.kb.suggest(service, version)

    def kb_record_path(self, service: str, version: str, technique: str, *,
                       cve: str = "", steps: list[str] | None = None,
                       host: str = "", worked: bool = True) -> dict:
        pid = self.kb.record_path(ExploitPath(
            service_key=service_key(service, version), technique=technique, cve=cve,
            steps=steps or [], worked=worked, mission_id=self.scope.mission_id, host=host))
        return {"path_id": pid}

    # ------------------------------------------------------------- CVE (hors-ligne)
    def cve_lookup(self, service: str, version: str = "") -> list[dict]:
        skey = service_key(service, version)
        return [e for e in self._cve_entries if e["match"] in skey]

    # ------------------------------------------------------------- RAG
    def rag_query(self, topic: str) -> list[str]:
        return self.rag.query(topic)

    # ------------------------------------------------------------- preuves
    def journal(self) -> str:
        f = self.case_dir / "journal.log"
        return f.read_text(encoding="utf-8") if f.exists() else "(journal vide)"
