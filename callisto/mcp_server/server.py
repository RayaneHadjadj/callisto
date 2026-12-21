"""Serveur MCP Callisto — expose les outils Kali comme fonctions TYPÉES.

Transport recommandé : stdio via SSH (voir docs). L'IA ne voit que ces
fonctions ; elle ne dispose jamais d'un shell libre.

Compat : fonctionne avec mcp 2.x (MCPServer) et mcp 1.x (FastMCP).
Lancement :  CALLISTO_SCOPE=config/scope.yaml python -m callisto.mcp_server.server
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from ..core.scope import Scope
from .host import ToolHost

try:  # mcp 2.x
    from mcp.server.mcpserver import MCPServer as _MCP
    _FLAVOR = "mcpserver"
except ImportError:  # pragma: no cover - mcp 1.x
    from mcp.server.fastmcp import FastMCP as _MCP
    _FLAVOR = "fastmcp"


def build_server(host: ToolHost, name: str = "callisto"):
    """Construit le serveur MCP et enregistre les outils autour d'un ToolHost."""
    mcp = _MCP(name)

    @mcp.tool()
    def preparer_mission() -> dict:
        """Prépare le dossier de mission (logs/evidence/report) et fige le scope."""
        return host.prepare_mission()

    @mcp.tool()
    def outils_disponibles() -> list[dict]:
        """Liste l'allowlist des outils autorisés et leur profil."""
        return host.list_tools()

    @mcp.tool()
    def lancer_outil(outil: str, arguments: str = "", cible: str = "",
                     approbation: str = "") -> dict:
        """Exécute un outil de l'allowlist (gardé : scope + assainissement + journal)."""
        return host.run_tool(outil, arguments, cible, approbation)

    @mcp.tool()
    def executer_action_offensive(cible: str, outil: str, arguments: str = "",
                                  approbation: str = "") -> dict:
        """Action offensive (msfconsole/sqlmap/hydra) — EXIGE une validation humaine."""
        return host.run_offensive(cible, outil, arguments, approbation)

    @mcp.tool()
    def lancer_job(outil: str, arguments: str = "", cible: str = "",
                   approbation: str = "") -> dict:
        """Lance un scan LONG en arrière-plan et renvoie un job_id (non bloquant)."""
        return host.submit_job(outil, arguments, cible, approbation)

    @mcp.tool()
    def etat_job(job_id: str) -> dict:
        """État d'un job d'arrière-plan."""
        return host.job_status(job_id)

    @mcp.tool()
    def resultat_job(job_id: str) -> dict:
        """Résultat d'un job terminé."""
        return host.job_result(job_id)

    @mcp.tool()
    def capture_ecran(url: str, pleine_page: bool = True) -> dict:
        """Capture d'écran RÉELLE d'une URL via navigateur sans tête (PNG + SHA-256)."""
        return host.screenshot(url, pleine_page)

    @mcp.tool()
    def memoire_ecrire(cle: str, valeur: Any) -> dict:
        """Écrit dans la mémoire partagée entre agents (blackboard)."""
        return host.memory_put(cle, valeur)

    @mcp.tool()
    def memoire_lire(cle: str) -> Any:
        """Lit une valeur de la mémoire partagée."""
        return host.memory_get(cle)

    @mcp.tool()
    def memoire_ajouter_finding(agent: str, phase: str, titre: str, severite: str = "info",
                                hote: str = "", service: str = "", cve: str = "",
                                detail: str = "", preuves: list[str] | None = None) -> dict:
        """Ajoute un finding structuré (avec preuves) à la mémoire partagée."""
        return host.memory_add_finding(agent, phase, titre, severity=severite, host=hote,
                                       service=service, cve=cve, detail=detail,
                                       evidence=preuves or [])

    @mcp.tool()
    def memoire_findings(phase: str = "", hote: str = "") -> list[dict]:
        """Liste les findings de la mémoire partagée (filtrables)."""
        return host.memory_findings(phase, hote)

    @mcp.tool()
    def apprentissage_suggerer(service: str, version: str = "") -> list[dict]:
        """Interroge la base d'apprentissage : chemins d'exploit déjà vus pour ce service."""
        return host.kb_suggest(service, version)

    @mcp.tool()
    def apprentissage_enregistrer(service: str, version: str, technique: str,
                                  cve: str = "", hote: str = "") -> dict:
        """Enregistre un chemin d'exploit réussi dans la base d'apprentissage."""
        return host.kb_record_path(service, version, technique, cve=cve, host=hote)

    @mcp.tool()
    def cve_lookup(service: str, version: str = "") -> list[dict]:
        """Corrélation hors-ligne service+version -> CVE/CVSS/module public connu."""
        return host.cve_lookup(service, version)

    @mcp.tool()
    def rag_query(sujet: str) -> list[str]:
        """Interroge la base de connaissance (méthodologies ATT&CK/OWASP/PTES)."""
        return host.rag_query(sujet)

    @mcp.tool()
    def journal_mission() -> str:
        """Renvoie le journal complet des actions (preuves pour le rapport)."""
        return host.journal()

    return mcp


def main() -> None:  # pragma: no cover - point d'entrée réseau
    scope_path = os.environ.get("CALLISTO_SCOPE", "config/scope.yaml")
    scope = Scope.load(scope_path)
    cases_root = os.environ.get("CALLISTO_CASES", "cases")
    host = ToolHost(scope, cases_root=cases_root)
    server = build_server(host)
    print(f"[callisto-mcp/{_FLAVOR}] mission={scope.mission_id} "
          f"cibles={scope.targets} outils={len(host.registry.names())}")
    server.run()


if __name__ == "__main__":  # pragma: no cover
    main()
