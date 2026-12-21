"""AgentRunner — abstraction du runtime d'agent (enfichable).

- `GooseRunner` (PRODUCTION) : invoque un agent en lançant sa **recipe Goose**
  (`goose run --recipe <agent>.yaml`). Chaque recipe se connecte au serveur MCP
  (extension) pour accéder aux outils et à la mémoire partagée. C'est le chemin
  fidèle au socle Buzz/Goose.
- `LocalRunner` (TEST/HORS-LIGNE) : exécute les agents Python de référence
  (`callisto.agents.*`). Permet de dérouler et de tester tout le pipeline sans
  Goose ni réseau ni clé API.

Les deux renvoient un `AgentResult`, donc l'Observateur/Routeur est identique
quel que soit le runtime.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from ..agents.base import Agent, AgentResult
from ..core.deadline import Deadline


class AgentRunner:
    def run_agent(self, name: str, task: dict | None = None,
                  deadline: Deadline | None = None) -> AgentResult:
        raise NotImplementedError

    def available(self) -> list[str]:
        return []


class LocalRunner(AgentRunner):
    """Exécute les agents Python de référence (chemin hors-ligne / tests)."""

    def __init__(self, agents: dict[str, Agent]):
        self.agents = agents

    def run_agent(self, name, task=None, deadline=None) -> AgentResult:
        ag = self.agents.get(name)
        if ag is None:
            return AgentResult(name, "?", False, summary=f"agent inconnu : {name}")
        return ag.run(task, deadline)

    def available(self) -> list[str]:
        return sorted(self.agents)


class GooseRunner(AgentRunner):
    """Lance chaque agent via sa recipe Goose (chemin de production).

    Chaque recipe lit ses paramètres (scope, cible, phase) et utilise l'extension
    MCP Callisto pour les outils + la mémoire partagée. La sortie attendue est un
    JSON `{agent, ok, summary, findings_added, data}` sur stdout.
    """

    def __init__(self, recipes_dir: str | Path, *, mission_id: str,
                 goose_bin: str = "goose", scope_path: str = "config/scope.yaml"):
        self.recipes_dir = Path(recipes_dir)
        self.mission_id = mission_id
        self.goose_bin = goose_bin
        self.scope_path = scope_path

    def run_agent(self, name, task=None, deadline=None) -> AgentResult:
        recipe = self.recipes_dir / f"{name}.yaml"
        if not recipe.exists():
            return AgentResult(name, "?", False, summary=f"recipe absente : {recipe}")
        if not shutil.which(self.goose_bin):
            return AgentResult(name, "?", False,
                               summary="binaire 'goose' introuvable (installer Goose "
                                       "pour le chemin de production)")
        params = json.dumps({"mission_id": self.mission_id, "scope": self.scope_path,
                             **(task or {})}, ensure_ascii=False)
        timeout = deadline.subtimeout(600) if deadline and deadline.budget_seconds else 600
        try:
            proc = subprocess.run(
                [self.goose_bin, "run", "--recipe", str(recipe), "--params", params],
                capture_output=True, text=True, timeout=timeout, shell=False)
        except subprocess.TimeoutExpired:
            return AgentResult(name, "?", False, summary="timeout recipe Goose")
        out = proc.stdout.strip().splitlines()
        for line in reversed(out):            # dernier JSON émis par la recipe
            line = line.strip()
            if line.startswith("{"):
                try:
                    d = json.loads(line)
                    return AgentResult(d.get("agent", name), d.get("phase", "?"),
                                       bool(d.get("ok", True)), summary=d.get("summary", ""),
                                       findings_added=int(d.get("findings_added", 0)),
                                       data=d.get("data", {}))
                except json.JSONDecodeError:
                    continue
        return AgentResult(name, "?", proc.returncode == 0,
                           summary=(proc.stdout or proc.stderr)[:200])

    def available(self) -> list[str]:
        return sorted(p.stem for p in self.recipes_dir.glob("*.yaml"))
