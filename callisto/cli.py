"""Interface en ligne de commande de Callisto.

Sous-commandes :
  interview   mène les 15 questions (agent) et écrit un scope YAML
  mission     joue une mission complète à partir d'un scope
  dashboard   joue une mission ET sert le tableau de bord temps réel
  mcp         lance le serveur MCP (stdio) pour un client d'agents
"""
from __future__ import annotations

import argparse
import sys
import tempfile
import threading
import time
from pathlib import Path


def _interview(args) -> int:
    from .core.scope import Scope
    from .mcp_server import ToolHost
    from .agents import InterviewerAgent

    boot = Scope.from_dict({"mission_id": "bootstrap", "targets": ["127.0.0.1"],
                            "authorization": "n/a"})
    host = ToolHost(boot, cases_root=tempfile.mkdtemp())
    iv = InterviewerAgent(host)

    def ask(q):
        hint = f" [{q.help}]" if q.help else ""
        dft = f" (défaut: {q.default})" if q.default else ""
        return input(f"  {q.id:>2}. {q.text}{hint}{dft}\n  > ")

    print("== Entretien de cadrage (15 questions) ==")
    scope = iv.run_interview(ask, out_path=args.out)
    print(f"\nScope écrit dans {args.out} (mission {scope.mission_id}).")
    return 0


def _build(scope_path: str, *, runner: str = "local",
           recipes: str = "config/goose/recipes"):
    from .core.scope import Scope
    from .core.budget import Budget
    from .core.events import EventBus
    from .mcp_server import ToolHost
    from .orchestrator import Orchestrator, GooseRunner
    scope = Scope.load(scope_path)
    bus = EventBus()
    host = ToolHost(scope, bus=bus)
    budget = Budget(cap=scope.token_budget)
    run = None
    if runner == "goose":
        run = GooseRunner(recipes, mission_id=scope.mission_id, scope_path=scope_path)
    orch = Orchestrator(host, runner=run, budget=budget)
    return scope, bus, host, budget, orch


def _mission(args) -> int:
    scope, bus, host, budget, orch = _build(args.scope, runner=args.runner)
    print(f"Mission {scope.mission_id} — cibles {scope.targets} "
          f"(runner: {type(orch.runner).__name__})")
    rep = orch.run_mission(approval=args.approval)
    print(f"\nTerminé en {rep.duration}s (arrêt deadline: {rep.stopped_by_deadline})")
    print(f"Résumé: {rep.summary} | tokens: {budget.snapshot()['spent']}")
    for p in rep.phases:
        print(f"  - {p['phase']}: {p['duration']}s")
    print(f"Dossier de mission: {host.case_dir}")
    return 0


def _dashboard(args) -> int:
    import uvicorn
    from .dashboard.app import create_app
    scope, bus, host, budget, orch = _build(args.scope, runner=args.runner)
    app = create_app(bus, state_provider=lambda: {
        "mission_id": scope.mission_id, "summary": host.bb.summary(),
        "budget": budget.snapshot()})
    cfg = uvicorn.Config(app, host=args.host, port=args.port, log_level="warning")
    server = uvicorn.Server(cfg)
    threading.Thread(target=server.run, daemon=True).start()
    time.sleep(0.8)
    print(f"Tableau de bord : http://{args.host}:{args.port}/  (Ctrl-C pour quitter)")
    orch.run_mission(approval=args.approval)
    print("Mission terminée. Le tableau de bord reste disponible.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        return 0


def _mcp(args) -> int:
    import os
    os.environ.setdefault("CALLISTO_SCOPE", args.scope)
    from .mcp_server.server import main as mcp_main
    mcp_main()
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="callisto",
                                description="Orchestration multi-agents pour pentest de labo")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("interview", help="15 questions -> scope YAML")
    pi.add_argument("--out", default="scope.yaml")
    pi.set_defaults(fn=_interview)

    pm = sub.add_parser("mission", help="joue une mission")
    pm.add_argument("--scope", required=True)
    pm.add_argument("--approval", default="")
    pm.add_argument("--runner", choices=["local", "goose"], default="local",
                    help="local = agents Python de référence ; goose = recipes Goose")
    pm.set_defaults(fn=_mission)

    pd = sub.add_parser("dashboard", help="mission + tableau de bord temps réel")
    pd.add_argument("--scope", required=True)
    pd.add_argument("--host", default="127.0.0.1")
    pd.add_argument("--port", type=int, default=8787)
    pd.add_argument("--approval", default="")
    pd.add_argument("--runner", choices=["local", "goose"], default="local")
    pd.set_defaults(fn=_dashboard)

    pc = sub.add_parser("mcp", help="lance le serveur MCP (stdio)")
    pc.add_argument("--scope", required=True)
    pc.set_defaults(fn=_mcp)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
