#!/usr/bin/env python3
"""Démo : lance le dashboard, joue une mission, et CAPTURE le tableau de bord en direct.

Sert aussi de preuve : la capture est un vrai PNG du dashboard réel.
Usage : PATH=tests/fakebin:$PATH python3 scripts/capture_dashboard.py [port] [out.png]
"""
import sys, time, threading, tempfile, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from callisto.core.scope import Scope
from callisto.core.events import EventBus
from callisto.core.budget import Budget
from callisto.mcp_server.host import ToolHost
from callisto.orchestrator import Orchestrator
from callisto.dashboard.app import create_app

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8790
OUT = sys.argv[2] if len(sys.argv) > 2 else "/tmp/callisto_dashboard.png"


def main():
    bus = EventBus()
    scope = Scope.from_dict({"mission_id": "2026-12-16_demo-dashboard",
                             "targets": ["127.0.0.1"], "authorization": "AUTH-LAB-001",
                             "lab_auto_approve": True, "time_budget_minutes": 25,
                             "objectives": ["acces root"], "target_context": "apache samba"})
    host = ToolHost(scope, cases_root=tempfile.mkdtemp(), bus=bus)
    budget = Budget(cap=scope.token_budget)
    orch = Orchestrator(host, budget=budget, max_parallel=4)
    app = create_app(bus, state_provider=lambda: {
        "mission_id": scope.mission_id, "summary": host.bb.summary(),
        "budget": budget.snapshot()})

    import uvicorn
    cfg = uvicorn.Config(app, host="127.0.0.1", port=PORT, log_level="error")
    server = uvicorn.Server(cfg)
    threading.Thread(target=server.run, daemon=True).start()

    # attendre que le serveur réponde
    for _ in range(50):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{PORT}/", timeout=1); break
        except Exception:
            time.sleep(0.1)

    # jouer la mission (émet les événements dans le bus)
    rep = orch.run_mission()
    print(f"mission jouée : {rep.summary}, tokens={budget.snapshot()['spent']}")
    time.sleep(0.4)

    # capturer le dashboard en direct (le WS rejoue l'historique)
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        b = p.chromium.launch(channel="chrome", headless=True,
                              args=["--no-sandbox", "--disable-gpu"])
        pg = b.new_page(viewport={"width": 1366, "height": 900})
        pg.goto(f"http://127.0.0.1:{PORT}/", wait_until="load")
        pg.wait_for_timeout(2000)  # laisse le WS peupler la page
        pg.screenshot(path=OUT, full_page=True)
        b.close()
    size = Path(OUT).stat().st_size
    ok = Path(OUT).read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    print(f"capture dashboard -> {OUT} ({size} octets, PNG valide={ok})")
    return 0 if ok and size > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
