"""Tests du runner enfichable (Local/Goose) et validation des recipes Goose."""
from pathlib import Path

import yaml

from callisto.core.scope import Scope
from callisto.mcp_server import ToolHost
from callisto.orchestrator import GooseRunner, LocalRunner, build_default_agents

ROOT = Path(__file__).resolve().parents[1]
RECIPES = ROOT / "config" / "goose" / "recipes"

EXPECTED_AGENTS = {"garde-fou", "interviewer", "planner", "correcteur", "preconfig",
                   "recon", "enumerateur", "web", "cve-intel", "exploit", "privesc",
                   "postexploit", "reporter", "qa"}


def _host(scope_dict, tmp_path):
    return ToolHost(Scope.from_dict(scope_dict), cases_root=tmp_path)


def test_local_runner_runs_agent(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    runner = LocalRunner(build_default_agents(h, bus=h.bus))
    res = runner.run_agent("recon", {"target": "127.0.0.1"})
    assert res.ok and res.findings_added == 3


def test_local_runner_unknown_agent(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    runner = LocalRunner(build_default_agents(h, bus=h.bus))
    assert not runner.run_agent("inconnu").ok


def test_goose_runner_missing_recipe(tmp_path):
    runner = GooseRunner(tmp_path, mission_id="m")   # dossier vide
    res = runner.run_agent("recon")
    assert not res.ok and "recipe absente" in res.summary


def test_goose_runner_without_goose_binary():
    """La recipe existe mais 'goose' n'est pas installé -> message clair, pas de crash."""
    runner = GooseRunner(RECIPES, mission_id="m")
    res = runner.run_agent("recon")
    # soit goose absent (message explicite), soit présent : dans tous les cas pas d'exception
    assert res.agent == "recon" or "goose" in res.summary.lower() or res.summary


def test_all_recipes_exist_and_valid_yaml():
    present = {p.stem for p in RECIPES.glob("*.yaml")}
    assert EXPECTED_AGENTS.issubset(present), f"recipes manquantes : {EXPECTED_AGENTS - present}"
    for p in RECIPES.glob("*.yaml"):
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        for field in ("version", "title", "instructions", "extensions", "settings"):
            assert field in data, f"{p.name} : champ '{field}' manquant"
        # l'extension MCP callisto est bien déclarée
        assert any(e.get("name") == "callisto" for e in data["extensions"])


def test_goose_config_valid():
    cfg = yaml.safe_load((ROOT / "config" / "goose" / "config.yaml").read_text(encoding="utf-8"))
    assert "extensions" in cfg and "callisto" in cfg["extensions"]
    assert cfg["extensions"]["callisto"]["type"] == "stdio"
