"""Tests de l'orchestrateur : parallélisme, mission complète, bornage temps."""
import time

from callisto.core.scope import Scope
from callisto.mcp_server import ToolHost
from callisto.orchestrator import Orchestrator


def _orch(scope_dict, tmp_path, **kw):
    h = ToolHost(Scope.from_dict(scope_dict), cases_root=tmp_path)
    return Orchestrator(h, **kw)


def test_parallel_execution_is_concurrent(scope_dict, tmp_path):
    orch = _orch(scope_dict, tmp_path, max_parallel=4)

    def slow(i):
        def f():
            time.sleep(0.4)
            return i
        return f

    t0 = time.monotonic()
    res = orch.run_parallel("demo", [slow(i) for i in range(4)])
    dt = time.monotonic() - t0
    assert sorted(r for r in res if isinstance(r, int)) == [0, 1, 2, 3]
    assert dt < 1.0          # 4*0.4 s en série = 1.6 s ; en parallèle < 1 s


def test_full_mission_pipeline(scope_dict, tmp_path):
    d = dict(scope_dict, targets=["127.0.0.1"])
    orch = _orch(d, tmp_path, max_parallel=4)
    rep = orch.run_mission()
    phases = [p["phase"] for p in rep.phases]
    # pipeline complet V1 : intake -> planning -> preconfig -> scan ->
    #                       enumeration -> exploitation -> privesc -> postexploit -> report
    for expected in ("intake", "planning", "preconfig", "scan", "enumeration",
                     "exploitation", "privesc", "postexploit", "report"):
        assert expected in phases, f"phase manquante : {expected}"
    assert not rep.stopped_by_deadline and not rep.blocked_by_roe
    assert rep.summary["services"] == 3
    assert rep.plan_note >= 19.4            # plan validé par le correcteur
    assert rep.budget["spent"] > 0          # le LLM (stub) a consommé des tokens


def test_mission_blocked_by_roe(scope_dict, tmp_path):
    """Hors fenêtre d'intervention -> le garde-fou bloque toute la mission."""
    d = dict(scope_dict, targets=["127.0.0.1"],
             time_window={"start": "2000-01-01T00:00:00", "end": "2000-01-02T00:00:00"})
    rep = _orch(d, tmp_path).run_mission()
    assert rep.blocked_by_roe
    assert [p["phase"] for p in rep.phases] == ["intake"] or "intake" in [p["phase"] for p in rep.phases]


def test_mission_respects_deadline(scope_dict, tmp_path):
    d = dict(scope_dict, targets=["127.0.0.1"], time_budget_minutes=0.002)  # 0.12 s
    orch = _orch(d, tmp_path)
    time.sleep(0.15)                        # laisse la deadline expirer
    rep = orch.run_mission()
    assert rep.stopped_by_deadline
    # un rapport de repli est tout de même produit
    assert any(p["phase"] == "report" for p in rep.phases)
