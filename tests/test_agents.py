"""Tests des agents : intervieweur (15 questions), chaîne recon/CVE/exploit/rapport."""
from callisto.core.scope import Scope, ScopeError
from callisto.mcp_server import ToolHost
from callisto.skills import ArtexReportSkill, ScreenshotSkill
from callisto.agents import (CVEIntelAgent, ExploitAgent, InterviewerAgent,
                             PlannerAgent, QUESTIONS, ReconAgent, ReporterAgent)


def _host(scope, tmp_path):
    return ToolHost(scope, cases_root=tmp_path)


def test_interviewer_has_15_questions():
    assert len(QUESTIONS) == 15
    assert QUESTIONS[0].field == "mission_id"
    assert any(q.field == "authorization" and q.required for q in QUESTIONS)


def test_interviewer_builds_scope(tmp_path):
    boot = Scope.from_dict({"mission_id": "b", "targets": ["127.0.0.1"], "authorization": "x"})
    iv = InterviewerAgent(_host(boot, tmp_path))
    answers = {
        "mission_id": "m-iv", "authorization": "AUTH-1",
        "targets": "192.168.56.101, *.lab.local", "out_of_scope": "192.168.56.1",
        "objectives": "root", "forbidden_actions": "dos,ddos",
        "tw_start": "", "tw_end": "", "time_budget_minutes": "20",
        "token_budget": "250000", "hitl": "exploit,msf", "lab_auto_approve": "oui",
        "aggressiveness": "normal", "target_context": "apache", "operator_contact": "r",
    }
    scope = iv.run_interview(lambda q: answers[q.field])
    assert scope.mission_id == "m-iv"
    assert "192.168.56.101" in scope.targets
    assert scope.lab_auto_approve is True
    assert scope.time_budget_minutes == 20


def test_interviewer_rejects_missing_authorization(tmp_path):
    boot = Scope.from_dict({"mission_id": "b", "targets": ["127.0.0.1"], "authorization": "x"})
    iv = InterviewerAgent(_host(boot, tmp_path))
    try:
        iv.build_scope({"mission_id": "x", "targets": "1.2.3.4", "authorization": ""})
        assert False
    except ScopeError:
        pass


def test_recon_populates_shared_memory(scope_dict, tmp_path):
    h = _host(Scope.from_dict(scope_dict), tmp_path)
    res = ReconAgent(h).run({"target": "127.0.0.1"})
    assert res.ok and res.findings_added == 3
    assert len(h.bb.services()) == 3


def test_cve_intel_correlates(scope_dict, tmp_path):
    h = _host(Scope.from_dict(scope_dict), tmp_path)
    ReconAgent(h).run({"target": "127.0.0.1"})
    res = CVEIntelAgent(h).run()
    assert res.findings_added >= 1
    cves = [f.cve for f in h.bb.findings() if f.cve]
    assert "CVE-2021-41773" in cves           # apache 2.4.49


def test_exploit_is_gated_without_approval(scope_dict, tmp_path):
    d = dict(scope_dict, lab_auto_approve=False)
    h = _host(Scope.from_dict(d), tmp_path)
    ReconAgent(h).run({"target": "127.0.0.1"})
    CVEIntelAgent(h).run()
    res = ExploitAgent(h).run()               # pas d'approbation
    assert res.data["pending"] >= 1           # au moins une action en attente
    assert any("ATTENTE" in f.title.upper() for f in h.bb.findings())


def test_reporter_generates_report_and_learns(scope_dict, tmp_path):
    h = _host(Scope.from_dict(scope_dict), tmp_path)
    ReconAgent(h).run({"target": "127.0.0.1"})
    CVEIntelAgent(h).run()
    rep = ReporterAgent(h)
    rep.skills["artex"] = ArtexReportSkill()
    res = rep.run()
    assert res.ok
    from pathlib import Path
    assert Path(res.data["report"]).exists()
    assert res.data["learned"] >= 1           # KB enrichie
    assert h.kb.stats()["exploit_paths"] >= 1


def test_screenshot_skill_attaches_evidence(scope_dict, tmp_path, http_server):
    h = _host(Scope.from_dict(scope_dict), tmp_path)
    web = ReconAgent(h)   # réutilise un agent quelconque comme porteur
    web.skills["screenshot"] = ScreenshotSkill()
    r = web.use_skill("screenshot", {"url": http_server, "host": "127.0.0.1"})
    assert r.ok
    ev = [f for f in h.bb.findings() if f.evidence]
    assert ev and ev[0].evidence[0].endswith(".png")
