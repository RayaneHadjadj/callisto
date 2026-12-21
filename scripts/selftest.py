#!/usr/bin/env python3
"""Auto-test de bout en bout -> écrit REPORT.md avec les résultats RÉELS.

Lance la suite pytest, puis rejoue une mission complète en collectant des
preuves concrètes (captures PNG réelles, rapport généré, base d'apprentissage
enrichie). Aucun résultat n'est inventé : tout est mesuré pendant l'exécution.

Usage : PATH=tests/fakebin:$PATH python3 scripts/selftest.py
"""
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def run_pytest() -> tuple[str, bool]:
    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
                       cwd=ROOT, capture_output=True, text=True)
    return (p.stdout + p.stderr), (p.returncode == 0)


def _serve_port80() -> object | None:
    """Sert une page locale sur 127.0.0.1:80 (le port annoncé par le faux nmap),
    pour que la capture web de la mission ait une vraie cible. None si impossible."""
    import threading
    from functools import partial
    from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
    d = tempfile.mkdtemp()
    Path(d, "index.html").write_text("<title>LAB 80</title><h1>cible labo</h1>", "utf-8")
    try:
        srv = ThreadingHTTPServer(("127.0.0.1", 80), partial(SimpleHTTPRequestHandler, directory=d))
    except (PermissionError, OSError):
        return None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def functional_evidence() -> dict:
    from callisto.core.scope import Scope
    from callisto.core.budget import Budget
    from callisto.mcp_server import ToolHost
    from callisto.orchestrator import Orchestrator

    web80 = _serve_port80()
    scope = Scope.from_dict({"mission_id": "selftest", "targets": ["127.0.0.1"],
                             "authorization": "AUTH-LAB-001", "lab_auto_approve": True,
                             "time_budget_minutes": 25, "objectives": ["acces root"],
                             "target_context": "apache samba"})
    host = ToolHost(scope, cases_root=tempfile.mkdtemp())
    budget = Budget(cap=scope.token_budget)
    t0 = time.monotonic()
    rep = Orchestrator(host, budget=budget).run_mission()
    dt = time.monotonic() - t0

    pngs = list(Path(host.evidence_dir).glob("*.png"))
    png_ok = all(p.read_bytes()[:8] == b"\x89PNG\r\n\x1a\n" for p in pngs) if pngs else False
    if web80 is not None:
        web80.shutdown()
    report = Path(host.case_dir) / "report" / "report.md"
    return {
        "mission_duration_s": round(dt, 2),
        "stopped_by_deadline": rep.stopped_by_deadline,
        "blocked_by_roe": rep.blocked_by_roe,
        "phases": [p["phase"] for p in rep.phases],
        "agents_roster": len(host and __import__("callisto.orchestrator",
                             fromlist=["build_default_agents"]).build_default_agents(host)),
        "plan_note": rep.plan_note,
        "plan_iterations": rep.plan_iterations,
        "summary": rep.summary,
        "tokens_spent": budget.snapshot()["spent"],
        "screenshots": len(pngs),
        "screenshots_valid_png": png_ok,
        "report_generated": report.exists(),
        "report_bytes": report.stat().st_size if report.exists() else 0,
        "kb_exploit_paths": host.kb.stats()["exploit_paths"],
    }


def main() -> int:
    print("== pytest ==")
    out, ok = run_pytest()
    tail = out.strip().splitlines()[-1] if out.strip() else "(vide)"
    print(tail)
    print("== mission de démonstration ==")
    ev = functional_evidence()
    print(json.dumps(ev, ensure_ascii=False, indent=2))

    md = []
    md.append("# Rapport d'auto-test — Callisto v2.0\n")
    md.append(f"_Généré le {time.strftime('%Y-%m-%d %H:%M:%S')} — "
              "résultats mesurés, non simulés._\n")
    md.append("## 1. Suite de tests unitaires/intégration (pytest)\n")
    md.append("```\n" + out.strip() + "\n```\n")
    md.append(f"**Statut global : {'✅ TOUT PASSE' if ok else '❌ ÉCHECS'}**\n")
    md.append("## 2. Mission de démonstration (bout en bout)\n")
    md.append("Preuves collectées pendant une mission complète jouée par "
              "l'orchestrateur (faux binaires d'outils, serveur local) :\n")
    md.append("| Mesure | Valeur |")
    md.append("|--------|--------|")
    md.append(f"| Durée de la mission | {ev['mission_duration_s']} s |")
    md.append(f"| Roster d'agents | {ev['agents_roster']} agents |")
    md.append(f"| Plan validé (correcteur) | {ev['plan_note']}/20 en {ev['plan_iterations']} itération(s) |")
    md.append(f"| Phases exécutées | {', '.join(ev['phases'])} |")
    md.append(f"| Hôtes / services / findings | {ev['summary']['hosts']} / "
              f"{ev['summary']['services']} / {ev['summary']['findings']} |")
    md.append(f"| Findings élevés/critiques | {ev['summary']['critical']} |")
    md.append(f"| Captures d'écran RÉELLES enregistrées | {ev['screenshots']} "
              f"(PNG valides : {ev['screenshots_valid_png']}) |")
    md.append(f"| Rapport généré | {ev['report_generated']} ({ev['report_bytes']} o) |")
    md.append(f"| Tokens consommés (budget) | {ev['tokens_spent']} |")
    md.append(f"| Chemins d'exploit appris (KB) | {ev['kb_exploit_paths']} |")
    md.append(f"| Arrêt par deadline | {ev['stopped_by_deadline']} |")
    md.append("")
    (ROOT / "REPORT.md").write_text("\n".join(md), encoding="utf-8")
    print("\nREPORT.md écrit.")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
