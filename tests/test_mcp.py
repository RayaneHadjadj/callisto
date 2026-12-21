"""Tests du serveur MCP : registre, runner gardé, sanitize, captures réelles, jobs."""
import asyncio
import time

from callisto.core.scope import Scope
from callisto.mcp_server import ToolHost, ToolRegistry
from callisto.mcp_server.runner import sanitize, SanitizeError
from callisto.mcp_server.screenshot import capture_screenshot
from callisto.mcp_server.server import build_server


def _host(scope_dict, tmp_path):
    return ToolHost(Scope.from_dict(scope_dict), cases_root=tmp_path)


def test_registry_allowlist():
    reg = ToolRegistry()
    assert reg.allowed("nmap")
    assert not reg.allowed("rm")
    assert reg.get("msfconsole").offensive


def test_sanitize_blocks_shell_metachars():
    assert sanitize("-sV -p 80") == ["-sV", "-p", "80"]
    for bad in ["a; rm -rf /", "x | nc", "$(whoami)", "a && b", "x > /etc/passwd"]:
        try:
            sanitize(bad)
            assert False, f"non bloqué: {bad}"
        except SanitizeError:
            pass


def test_runner_runs_allowed_tool_and_parses(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    r = h.run_tool("nmap", "-sV -oX -", "127.0.0.1")
    assert r["status"] == "ok"
    assert len(r["parsed"]) == 3            # faux nmap -> 3 services
    assert h.bb.services()                  # ingérés dans la mémoire partagée


def test_runner_refuses_out_of_scope(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    assert h.run_tool("nmap", "-sV", "8.8.8.8")["status"] == "refused"


def test_runner_refuses_unknown_tool(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    assert h.run_tool("rm", "-rf /", "127.0.0.1")["status"] == "refused"


def test_offensive_requires_approval_without_lab_auto(scope_dict, tmp_path):
    d = dict(scope_dict, lab_auto_approve=False)
    h = _host(d, tmp_path)
    r = h.run_tool("msfconsole", "use exploit/x", "127.0.0.1")
    assert r["status"] == "pending"          # validation humaine requise


def test_real_screenshot_saved(scope_dict, tmp_path, http_server):
    h = _host(scope_dict, tmp_path)
    r = h.screenshot(http_server, full_page=True)
    assert r["status"] == "ok"
    assert r["bytes"] > 0 and len(r["sha256"]) == 64
    from pathlib import Path
    data = Path(r["path"]).read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"    # vrai PNG, pas une fabrication


def test_background_job(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    jid = h.submit_job("nmap", "-sV -oX -", "127.0.0.1")["job_id"]
    snap = h.jobs.wait(jid, timeout=10)
    assert snap["state"] == "done"
    assert h.job_result(jid)["status"] == "ok"


def test_mcp_server_exposes_typed_tools(scope_dict, tmp_path):
    h = _host(scope_dict, tmp_path)
    srv = build_server(h)
    names = {t.name for t in asyncio.run(srv.list_tools())}
    for expected in ("preparer_mission", "lancer_outil", "capture_ecran",
                     "lancer_job", "memoire_ajouter_finding", "apprentissage_suggerer"):
        assert expected in names
