"""Registre d'outils (allowlist). Principe de moindre privilège.

L'IA ne peut invoquer QUE les outils listés ici. Ajouter un outil = une entrée
dans `tools.yaml` (ou un appel `register()`), sans toucher au code du serveur.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


@dataclass
class ToolProfile:
    name: str
    binary: str                      # exécutable réel (ex: nmap)
    offensive: bool = False          # exige validation humaine / HITL
    target_required: bool = True
    timeout: int = 120               # secondes
    long_running: bool = False       # à lancer en job d'arrière-plan de préférence
    parser: str = ""                 # ex: "nmap_xml" pour sortie structurée
    base_args: list[str] = field(default_factory=list)
    description: str = ""


# Outils sûrs par défaut (non offensifs), fournis si aucun tools.yaml.
_DEFAULTS = [
    ToolProfile("nmap", "nmap", offensive=False, timeout=300, long_running=True,
                parser="nmap_xml", description="Scan de ports/services"),
    ToolProfile("whatweb", "whatweb", offensive=False, timeout=120,
                description="Empreinte technologique web"),
    ToolProfile("nikto", "nikto", offensive=False, timeout=600, long_running=True,
                description="Scan de vulnérabilités web"),
    ToolProfile("gobuster", "gobuster", offensive=False, timeout=600, long_running=True,
                description="Brute-force de répertoires/vhosts"),
    ToolProfile("ffuf", "ffuf", offensive=False, timeout=600, long_running=True,
                description="Fuzzing web"),
    ToolProfile("nuclei", "nuclei", offensive=False, timeout=900, long_running=True,
                parser="nuclei_jsonl", description="Templates de détection de vulns"),
    ToolProfile("enum4linux-ng", "enum4linux-ng", offensive=False, timeout=300,
                description="Énumération SMB/SAMBA"),
    ToolProfile("searchsploit", "searchsploit", offensive=False, timeout=60,
                target_required=False, description="Recherche Exploit-DB locale"),
    # Offensif -> HITL / validation humaine obligatoire
    ToolProfile("msfconsole", "msfconsole", offensive=True, timeout=600, long_running=True,
                base_args=["-q", "-x"], description="Metasploit (exploitation) — GARDÉ"),
    ToolProfile("sqlmap", "sqlmap", offensive=True, timeout=900, long_running=True,
                base_args=["--batch"], description="Injection SQL — GARDÉ"),
    ToolProfile("hydra", "hydra", offensive=True, timeout=900, long_running=True,
                description="Brute-force d'authentification — GARDÉ"),
]


class ToolRegistry:
    def __init__(self, profiles: list[ToolProfile] | None = None):
        self._tools: dict[str, ToolProfile] = {}
        for p in (profiles if profiles is not None else _DEFAULTS):
            self._tools[p.name] = p

    @classmethod
    def load(cls, path: str | Path) -> "ToolRegistry":
        if yaml is None:  # pragma: no cover
            raise RuntimeError("PyYAML requis")
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        profiles = []
        for name, cfg in (data.get("tools") or {}).items():
            cfg = cfg or {}
            profiles.append(ToolProfile(
                name=name, binary=cfg.get("binary", name),
                offensive=bool(cfg.get("offensive", False)),
                target_required=bool(cfg.get("target_required", True)),
                timeout=int(cfg.get("timeout", 120)),
                long_running=bool(cfg.get("long_running", False)),
                parser=cfg.get("parser", ""),
                base_args=list(cfg.get("base_args", [])),
                description=cfg.get("description", "")))
        return cls(profiles)

    def register(self, profile: ToolProfile) -> None:
        self._tools[profile.name] = profile

    def get(self, name: str) -> ToolProfile | None:
        return self._tools.get(name)

    def allowed(self, name: str) -> bool:
        return name in self._tools

    def names(self) -> list[str]:
        return sorted(self._tools)

    def as_list(self) -> list[dict]:
        out = []
        for p in self._tools.values():
            out.append({"name": p.name, "offensive": p.offensive,
                        "target_required": p.target_required, "timeout": p.timeout,
                        "long_running": p.long_running, "description": p.description})
        return out
