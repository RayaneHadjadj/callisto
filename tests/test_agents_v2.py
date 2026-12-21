"""Tests des agents ajoutés au roster V1 : garde-fou, correcteur, préconfig,
énumérateur, priv-esc, post-exploit, QA, RAG."""
from callisto.core.scope import Scope
from callisto.mcp_server import ToolHost
from callisto.memory import RagCorpus
from callisto.agents import (CorrecteurAgent, EnumAgent, GardeFouAgent,
                             PlannerAgent, PostExploitAgent, PreconfigAgent,
                             PrivescAgent, QAAgent, ReconAgent, CVEIntelAgent,
                             ExploitAgent, ReporterAgent)
from callisto.skills import ArtexReportSkill


def _host(scope_dict, tmp_path, **over):
    return ToolHost(Scope.from_dict(dict(scope_dict, **over)), cases_root=tmp_path)


def test_gardefou_authorizes_valid_scope(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    res = GardeFouAgent(h).run()
    assert res.ok and res.data["authorized"]
    assert h.bb.get("roe")["authorized"]


def test_gardefou_blocks_out_of_window(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path,
              time_window={"start": "2000-01-01T00:00:00", "end": "2000-01-02T00:00:00"})
    res = GardeFouAgent(h).run()
    assert not res.ok
    assert "fenêtre" in " ".join(res.data["problems"])


def test_correcteur_grades_complete_plan(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    PlannerAgent(h).run()
    res = CorrecteurAgent(h).run()
    assert res.data["note"] >= 19.4 and res.ok


def test_correcteur_penalises_missing_cleanup(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    # plan incomplet (sans postexploit)
    h.bb.put("plan", {"objectives": [], "phases": [
        {"id": "scan", "actions": ["nmap"]}, {"id": "exploitation", "actions": ["msf"]}]})
    res = CorrecteurAgent(h).run()
    assert res.data["note"] < 19.4
    assert any("remise en état" in r for r in res.data["remarques"])


def test_preconfig_reports_tools(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    res = PreconfigAgent(h).run()
    assert res.ok
    assert "nmap" in res.data["present"]      # faux nmap sur le PATH


def test_enumerator_runs_on_smb(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    ReconAgent(h).run({"target": "127.0.0.1"})   # ingère un service SMB (445)
    res = EnumAgent(h).run()
    assert res.findings_added >= 1


def test_privesc_skips_without_access(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    res = PrivescAgent(h).run()
    assert res.ok and "ignorée" in res.summary


def test_postexploit_plans_restoration(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    res = PostExploitAgent(h).run()
    assert res.ok
    assert h.bb.get("remise_en_etat")["recommandation"]


def test_qa_validates_generated_report(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    ReconAgent(h).run({"target": "127.0.0.1"})
    CVEIntelAgent(h).run()
    rep = ReporterAgent(h)
    rep.skills["artex"] = ArtexReportSkill()
    r = rep.run()
    qa = QAAgent(h).run({"report": r.data["report"]})
    assert qa.ok and qa.data["conforme"]


def test_rag_corpus_queries():
    rag = RagCorpus()
    assert rag.query("smb") and "Samba" in rag.query("smb")[0]
    assert rag.query("http")
