"""Fixtures de test : faux binaires sur le PATH + serveur HTTP local éphémère."""
import os
import sys
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FAKEBIN = Path(__file__).resolve().parent / "fakebin"
sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def _fakebin_path(monkeypatch):
    """Rend nmap/whatweb factices prioritaires sur le PATH pour tous les tests."""
    monkeypatch.setenv("PATH", f"{FAKEBIN}{os.pathsep}{os.environ.get('PATH','')}")


@pytest.fixture
def http_server(tmp_path):
    """Sert un petit site sur 127.0.0.1:<port libre> et renvoie l'URL de base."""
    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text(
        "<!doctype html><title>LAB</title><h1>Cible de laboratoire</h1>", encoding="utf-8")
    handler = partial(SimpleHTTPRequestHandler, directory=str(web))
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}/"
    srv.shutdown()


@pytest.fixture
def scope_dict():
    return {
        "mission_id": "test-mission", "authorization": "AUTH-TEST-001",
        "targets": ["192.168.56.0/24", "127.0.0.1", "*.lab.local"],
        "out_of_scope": ["192.168.56.1"],
        "forbidden_actions": ["dos", "ddos"],
        "objectives": ["acces"], "hitl": ["exploit", "msf"],
        "token_budget": 300000, "time_budget_minutes": 25,
        "lab_auto_approve": True, "target_context": "apache samba",
    }
