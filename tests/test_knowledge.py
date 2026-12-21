"""Tests de la base d'apprentissage (mémoire inter-missions)."""
from callisto.memory import ExploitPath, KnowledgeBase, service_key


def test_service_key_normalisation():
    assert service_key("http", "Apache httpd 2.4.49") == "apache 2.4"
    assert service_key("microsoft-ds", "Samba smbd 3.0.20") == "samba 3.0"
    assert service_key("ssh", "OpenSSH 7.2p2") == "openssh 7.2"
    assert service_key("vsftpd", "2.3.4") == "vsftpd 2.3"


def test_record_and_query_paths(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.db")
    kb.record_path(ExploitPath(service_key="samba 3.0", technique="usermap script",
                               cve="CVE-2007-2447", steps=["use exploit", "run"],
                               worked=True, mission_id="m1", evidence_count=2))
    paths = kb.paths_for("samba 3.0")
    assert len(paths) == 1 and paths[0].cve == "CVE-2007-2447"


def test_suggest_ranks_by_confidence(tmp_path):
    kb = KnowledgeBase(tmp_path / "kb.db")
    for _ in range(3):
        kb.record_path(ExploitPath(service_key="apache 2.4", technique="path traversal",
                                   cve="CVE-2021-41773", worked=True, evidence_count=1))
    kb.record_path(ExploitPath(service_key="apache 1.3", technique="mod_ssl",
                               worked=True, evidence_count=1))
    sug = kb.suggest("http", "Apache httpd 2.4.49")
    assert sug and sug[0]["technique"] == "path traversal"
    assert sug[0]["times_worked"] == 3


def test_learn_from_blackboard_roundtrip(tmp_path):
    """Une mission qui exploite un service enrichit la base ; la suivante en profite."""
    from callisto.core.blackboard import Blackboard, Finding
    bb = Blackboard(":memory:", mission_id="m1")
    bb.add_service("10.0.0.5", 445, "microsoft-ds", version="Samba smbd 3.0.20")
    bb.add_finding(Finding(agent="exploit", phase="exploitation",
                           title="RCE Samba", severity="critical", host="10.0.0.5",
                           service="microsoft-ds", cve="CVE-2007-2447",
                           evidence=["/e/shot.png"],
                           data={"version": "Samba smbd 3.0.20",
                                 "technique": "usermap script"}))
    kb = KnowledgeBase(tmp_path / "kb.db")
    learned = kb.learn_from_blackboard(bb, mission_id="m1", outcome="root")
    assert learned == 1
    # mission suivante : la KB propose le chemin déjà vu
    sug = kb.suggest("microsoft-ds", "Samba smbd 3.0.20")
    assert sug and sug[0]["cve"] == "CVE-2007-2447"
    assert kb.stats()["exploit_paths"] == 1
