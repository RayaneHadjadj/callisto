"""Observateur / Routeur — la couche d'état qui pilote le pipeline.

Fidèle à l'archi V1 (Buzz + Goose + couche d'état maison) : cet orchestrateur
EST le « routeur » de la couche d'état. Il n'exécute pas les agents lui-même, il
les INVOQUE via un `AgentRunner` (Goose en production, Local en test), vérifie
chaque sortie, met à jour le blackboard, impute le budget et borne le temps.

Pipeline (doc 08) :
  garde-fou → [planner ↔ correcteur] → préconfig → scan∥ →
  [web ∥ énumérateur ∥ cve-intel] → exploitation(HITL) → priv-esc(HITL) →
  post-exploit → [rédacteur ↔ QA]
"""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any, Callable

from ..core.budget import Budget, BudgetError
from ..core.deadline import Deadline, DeadlineError
from ..core.events import Event, EventBus
from ..agents.base import Agent, AgentResult
from ..agents import (CVEIntelAgent, CorrecteurAgent, EnumAgent, ExploitAgent,
                      GardeFouAgent, PlannerAgent, PostExploitAgent, PreconfigAgent,
                      PrivescAgent, QAAgent, ReconAgent, ReporterAgent, StubLLM,
                      WebAgent)
from ..skills import ArtexReportSkill, ScreenshotSkill
from .runner import AgentRunner, LocalRunner


@dataclass
class MissionReport:
    mission_id: str
    phases: list[dict] = field(default_factory=list)
    stopped_by_deadline: bool = False
    blocked_by_roe: bool = False
    duration: float = 0.0
    budget: dict = field(default_factory=dict)
    summary: dict = field(default_factory=dict)
    plan_iterations: int = 0
    plan_note: float = 0.0


def build_default_agents(host, *, llm=None, bus: EventBus | None = None,
                         budget: Budget | None = None) -> dict[str, Agent]:
    """Construit le roster complet (doc 08) et attache les skills."""
    llm = llm or StubLLM()
    kw = {"llm": llm, "bus": bus or host.bus, "budget": budget}
    agents = {
        "garde-fou": GardeFouAgent(host, **kw),
        "planner": PlannerAgent(host, **kw),
        "correcteur": CorrecteurAgent(host, **kw),
        "preconfig": PreconfigAgent(host, **kw),
        "recon": ReconAgent(host, **kw),
        "web": WebAgent(host, **kw),
        "enumerateur": EnumAgent(host, **kw),
        "cve-intel": CVEIntelAgent(host, **kw),
        "exploit": ExploitAgent(host, **kw),
        "privesc": PrivescAgent(host, **kw),
        "postexploit": PostExploitAgent(host, **kw),
        "reporter": ReporterAgent(host, **kw),
        "qa": QAAgent(host, **kw),
    }
    agents["web"].skills["screenshot"] = ScreenshotSkill()
    agents["reporter"].skills["artex"] = ArtexReportSkill()
    return agents


class Orchestrator:
    def __init__(self, host, *, runner: AgentRunner | None = None,
                 agents: dict[str, Agent] | None = None, budget: Budget | None = None,
                 max_parallel: int = 4, phase_minutes: float = 6.0,
                 max_plan_iters: int = 5, plan_threshold: float = 19.4,
                 max_qa_iters: int = 3):
        self.host = host
        self.bus = host.bus
        self.budget = budget or Budget(cap=host.scope.token_budget)
        self.agents = agents or build_default_agents(host, bus=self.bus, budget=self.budget)
        self.runner = runner or LocalRunner(self.agents)
        self.max_parallel = max_parallel
        self.phase_minutes = phase_minutes
        self.max_plan_iters = max_plan_iters
        self.plan_threshold = plan_threshold
        self.max_qa_iters = max_qa_iters
        mins = host.scope.time_budget_minutes or 0
        self.deadline = Deadline.from_minutes(mins, f"mission:{host.scope.mission_id}") \
            if mins else Deadline(budget_seconds=0, label="illimité")

    def _emit(self, kind: str, msg: str, **data) -> None:
        self.bus.emit(Event(mission_id=self.host.scope.mission_id, kind=kind,
                            message=msg, data=data))

    def run_agent(self, name: str, task: dict | None = None) -> AgentResult:
        return self.runner.run_agent(name, task, self.deadline)

    # ------------------------------------------------------------- parallélisme
    def run_parallel(self, name: str, tasks: list[Callable[[], Any]], *,
                     deadline: Deadline | None = None) -> list[Any]:
        if not tasks:
            return []
        dl = deadline or self.deadline
        self._emit("parallel.start", f"{name} : {len(tasks)} tâches en parallèle",
                   tasks=len(tasks))
        results: list[Any] = []
        with ThreadPoolExecutor(max_workers=self.max_parallel) as ex:
            futures = {ex.submit(t): i for i, t in enumerate(tasks)}
            timeout = dl.remaining() if dl.budget_seconds else None
            try:
                for fut in as_completed(futures, timeout=timeout):
                    try:
                        results.append(fut.result())
                    except Exception as e:
                        results.append(e)
                        self._emit("task.error", f"{name} : tâche en échec", error=repr(e))
            except TimeoutError:
                self._emit("parallel.timeout", f"{name} : deadline atteinte")
                for f in futures:
                    f.cancel()
        return results

    # ------------------------------------------------------------- pipeline
    def run_mission(self, approval: str = "") -> MissionReport:
        s = self.host.scope
        rep = MissionReport(mission_id=s.mission_id)
        t0 = time.monotonic()
        self.host.prepare_mission()
        self._emit("mission.start", f"démarrage {s.mission_id}",
                   runner=type(self.runner).__name__,
                   deadline_s=round(self.deadline.remaining(), 1))

        def record(pid: str, out) -> None:
            res = []
            for r in (out if isinstance(out, list) else [out]):
                if isinstance(r, AgentResult):
                    res.append({"agent": r.agent, "ok": r.ok, "summary": r.summary,
                                "findings": r.findings_added})
            rep.phases.append({"phase": pid, "results": res})

        def over() -> bool:
            if self.deadline.expired():
                rep.stopped_by_deadline = True
                self._emit("mission.deadline", "deadline atteinte")
                return True
            return False

        try:
            # 0) Garde-fou : périmètre autorisé ?
            self._emit("phase.enter", "intake", phase="intake")
            gf = self.run_agent("garde-fou")
            record("intake", gf)
            if not gf.ok:
                rep.blocked_by_roe = True
                self._emit("mission.blocked", "périmètre refusé par le garde-fou")
                return self._finish(rep, t0, report=False)

            # 1) Planification ↔ Correcteur (boucle bornée)
            if over():
                return self._finish(rep, t0)
            self._emit("phase.enter", "planning", phase="planning")
            note = 0.0
            for i in range(self.max_plan_iters):
                self.run_agent("planner")
                grade = self.run_agent("correcteur")
                note = grade.data.get("note", 0.0)
                rep.plan_iterations = i + 1
                self._emit("plan.iteration", f"itération {i+1} : note {note}/20", note=note)
                if note >= self.plan_threshold:
                    break
            rep.plan_note = note
            record("planning", [grade])

            # 2) Pré-configuration
            if over():
                return self._finish(rep, t0)
            record("preconfig", self.run_agent("preconfig"))

            # 3) Scan — parallèle sur les cibles concrètes
            if over():
                return self._finish(rep, t0)
            targets = [t for t in s.targets if "*" not in t and "/" not in t] or s.targets
            scan = self.run_parallel("scan",
                [self._bind("recon", {"target": t}) for t in targets])
            record("scan", scan)

            # 4) Énumération — web ∥ système ∥ CVE-Intel
            if over():
                return self._finish(rep, t0)
            enum = self.run_parallel("enumeration", [
                self._bind("web"), self._bind("enumerateur"), self._bind("cve-intel")])
            record("enumeration", enum)

            # 5) Exploitation (gardée)
            if over():
                return self._finish(rep, t0)
            record("exploitation", self.run_agent("exploit", {"approval": approval}))

            # 6) Élévation de privilèges (gardée)
            if over():
                return self._finish(rep, t0)
            record("privesc", self.run_agent("privesc", {"approval": approval}))

            # 7) Post-exploitation & remise en état
            if over():
                return self._finish(rep, t0)
            record("postexploit", self.run_agent("postexploit"))

            # 8) Rédacteur ↔ QA (boucle bornée)
            report_res = None
            for i in range(self.max_qa_iters):
                report_res = self.run_agent("reporter")
                qa = self.run_agent("qa", {"report": report_res.data.get("report")})
                self._emit("qa.iteration", f"relecture {i+1}", conforme=qa.ok)
                if qa.ok:
                    break
            record("report", [report_res, qa])

        except (DeadlineError, BudgetError) as e:
            rep.stopped_by_deadline = isinstance(e, DeadlineError)
            self._emit("mission.abort", f"arrêt : {e}")
        return self._finish(rep, t0)

    def _bind(self, name: str, task: dict | None = None) -> Callable[[], AgentResult]:
        return lambda: self.run_agent(name, task)

    def _finish(self, rep: MissionReport, t0: float, report: bool = True) -> MissionReport:
        if report and not any(p["phase"] == "report" for p in rep.phases):
            try:
                self.run_agent("reporter")
                rep.phases.append({"phase": "report",
                                   "results": [{"agent": "reporter", "ok": True,
                                                "summary": "rapport de repli (arrêt anticipé)"}]})
            except Exception:
                pass
        rep.duration = round(time.monotonic() - t0, 2)
        rep.budget = self.budget.snapshot()
        rep.summary = self.host.bb.summary()
        self._emit("mission.end", f"fin {rep.mission_id}", duration=rep.duration,
                   stopped=rep.stopped_by_deadline, blocked=rep.blocked_by_roe, **rep.summary)
        return rep
