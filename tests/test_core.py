"""Tests du noyau : scope/RoE, budget, deadline, blackboard (mémoire partagée), events."""
import time

import pytest

from callisto.core import (Blackboard, Budget, BudgetError, Deadline, DeadlineError,
                           EventBus, Finding, Guardrail, Scope)
from callisto.core.scope import Decision, ScopeError


def test_scope_requires_authorization_and_targets():
    with pytest.raises(ScopeError):
        Scope.from_dict({"mission_id": "x", "targets": ["1.2.3.4"]})  # pas d'autorisation
    with pytest.raises(ScopeError):
        Scope.from_dict({"mission_id": "x", "authorization": "a"})     # pas de cible


def test_scope_in_scope_cidr_and_wildcard(scope_dict):
    s = Scope.from_dict(scope_dict)
    assert s.in_scope("192.168.56.101")       # dans le CIDR
    assert not s.in_scope("192.168.56.1")     # explicitement hors-scope
    assert s.in_scope("web.lab.local")        # wildcard hostname
    assert not s.in_scope("8.8.8.8")          # hors périmètre


def test_guardrail_decisions(scope_dict):
    g = Guardrail(Scope.from_dict(scope_dict))
    assert g.evaluate(host="192.168.56.101", action="nmap").decision is Decision.ALLOW
    assert g.evaluate(host="8.8.8.8", action="nmap").decision is Decision.DENY
    assert g.evaluate(host="192.168.56.101", action="dos flood").decision is Decision.DENY
    # hitl exploit mais lab_auto_approve=True -> ALLOW
    assert g.evaluate(host="192.168.56.101", action="msf", offensive=True).decision is Decision.ALLOW


def test_guardrail_escalates_without_lab_auto(scope_dict):
    d = dict(scope_dict, lab_auto_approve=False)
    g = Guardrail(Scope.from_dict(d))
    assert g.evaluate(host="192.168.56.101", action="msf exploit",
                      offensive=True).decision is Decision.ESCALATE


def test_budget_charges_and_cap():
    b = Budget(cap=1000)
    b.charge(400, agent="recon", phase="scan")
    assert b.remaining() == 600
    with pytest.raises(BudgetError):
        b.charge(700)
    assert b.snapshot()["by_agent"]["recon"] == 400


def test_budget_tiering():
    b = Budget(cap=1000)
    b.charge(850)
    assert b.tier_for("swarm-intermediaire") == "swarm-leger"   # > 80 % -> tier léger


def test_deadline_expires_and_subtimeout():
    d = Deadline.from_minutes(0.01)       # 0.6 s
    assert not d.expired()
    assert d.subtimeout(100) <= 0.6
    d2 = Deadline(budget_seconds=0.02)
    time.sleep(0.05)
    assert d2.expired()
    with pytest.raises(DeadlineError):
        d2.check()


def test_blackboard_shared_memory():
    bb = Blackboard(":memory:", mission_id="m")
    bb.put("plan", {"phases": 8})
    assert bb.get("plan") == {"phases": 8}
    bb.add_host("127.0.0.1")
    bb.add_service("127.0.0.1", 80, "http", version="Apache 2.4.49")
    assert bb.services()[0]["service"] == "http"
    fid = bb.add_finding(Finding(agent="recon", phase="scan", title="port 80",
                                 severity="info", host="127.0.0.1"))
    assert fid == 1
    assert len(bb.findings(host="127.0.0.1")) == 1
    assert bb.summary()["services"] == 1


def test_blackboard_concurrent_writes():
    """Plusieurs threads écrivent dans la même mémoire partagée sans corruption."""
    import threading
    bb = Blackboard(":memory:", mission_id="m")

    def writer(n):
        for i in range(50):
            bb.add_finding(Finding(agent=f"a{n}", phase="scan", title=f"f{n}-{i}"))

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(bb.findings()) == 200   # 4 threads * 50, aucune perte


def test_eventbus_history_and_subscribe():
    bus = EventBus()
    seen = []
    bus.subscribe(lambda e: seen.append(e.kind))
    bus.log("m", "phase.enter", "scan")
    bus.log("m", "finding.new", "cve")
    assert seen == ["phase.enter", "finding.new"]
    assert len(bus.history("m")) == 2
    assert bus.history("m", after_seq=1)[0].kind == "finding.new"
