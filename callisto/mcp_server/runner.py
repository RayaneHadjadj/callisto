"""Runner — point d'exécution unique et GARDÉ pour les outils de l'allowlist.

Barrières appliquées à chaque exécution :
  1. l'outil doit être dans le registre (allowlist) ;
  2. la cible doit passer le Garde-fou (scope/RoE) ;
  3. les arguments sont assainis (pas de métacaractères shell) ;
  4. jamais shell=True — on exécute une liste d'arguments ;
  5. timeout borné par la deadline de mission ;
  6. chaque exécution est journalisée (preuve).
"""
from __future__ import annotations

import shlex
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.scope import Decision, Guardrail
from ..core.deadline import Deadline
from ..core.events import Event, EventBus
from .registry import ToolProfile, ToolRegistry

# Métacaractères shell interdits dans les arguments (défense en profondeur).
_FORBIDDEN = set(";|&$`\n\r<>")
_FORBIDDEN_SEQ = ("$(", "${", "&&", "||", ">>", "`")


class SanitizeError(Exception):
    pass


@dataclass
class RunResult:
    tool: str
    status: str                       # ok|refused|pending|timeout|error
    cmd: list[str] = field(default_factory=list)
    rc: int | None = None
    stdout: str = ""
    stderr: str = ""
    duration: float = 0.0
    reason: str = ""
    parsed: Any = None
    log_path: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def brief(self, limit: int = 1500) -> str:
        """Sortie compacte pour l'agent (économie de tokens)."""
        if self.status != "ok":
            return f"[{self.status}] {self.tool}: {self.reason}"
        body = self.stdout.strip()
        if len(body) > limit:
            body = body[:limit] + f"\n…(+{len(body) - limit} car. tronqués, voir {self.log_path})"
        return body


def sanitize(arguments: str) -> list[str]:
    """Découpe des arguments en liste sûre ; rejette tout métacaractère shell."""
    if any(c in _FORBIDDEN for c in arguments):
        raise SanitizeError("métacaractère shell interdit dans les arguments")
    for seq in _FORBIDDEN_SEQ:
        if seq in arguments:
            raise SanitizeError(f"séquence interdite '{seq}' dans les arguments")
    try:
        return shlex.split(arguments)
    except ValueError as e:
        raise SanitizeError(f"arguments non analysables : {e}")


class Runner:
    def __init__(self, registry: ToolRegistry, guardrail: Guardrail, *,
                 case_dir: str | Path = ".", deadline: Deadline | None = None,
                 bus: EventBus | None = None, mission_id: str = ""):
        self.registry = registry
        self.guardrail = guardrail
        self.case_dir = Path(case_dir)
        self.deadline = deadline
        self.bus = bus
        self.mission_id = mission_id
        self._seq = 0
        (self.case_dir / "logs").mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ journal
    def _journal(self, res: RunResult) -> None:
        self._seq += 1
        logf = self.case_dir / "logs" / f"{self._seq:04d}_{res.tool}.log"
        logf.write_text(
            f"# cmd: {' '.join(res.cmd)}\n# status: {res.status} rc={res.rc} "
            f"dur={res.duration:.2f}s\n\n{res.stdout}\n--- stderr ---\n{res.stderr}\n",
            encoding="utf-8")
        res.log_path = str(logf)
        with (self.case_dir / "journal.log").open("a", encoding="utf-8") as j:
            j.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} {res.status} {res.tool} "
                    f"rc={res.rc} :: {' '.join(res.cmd)}\n")
        if self.bus is not None:
            self.bus.emit(Event(mission_id=self.mission_id, kind="tool.run",
                                message=f"{res.tool} [{res.status}]",
                                data={"tool": res.tool, "status": res.status,
                                      "rc": res.rc, "duration": round(res.duration, 2),
                                      "log": res.log_path}))

    # ------------------------------------------------------------------ exécution
    def run(self, tool: str, arguments: str = "", target: str | None = None,
            approval: str | None = None) -> RunResult:
        prof = self.registry.get(tool)
        if prof is None:
            return RunResult(tool, "refused",
                             reason=f"outil '{tool}' absent de l'allowlist (refusé par conception)")

        if prof.target_required and not target:
            return RunResult(tool, "error", reason="cible requise mais absente")

        # Garde-fou
        verdict = self.guardrail.evaluate(host=target, action=tool, offensive=prof.offensive)
        if verdict.decision is Decision.DENY:
            r = RunResult(tool, "refused", reason=verdict.reason)
            self._journal(r)
            return r
        if verdict.decision is Decision.ESCALATE and not approval:
            r = RunResult(tool, "pending",
                          reason=f"validation humaine requise : {verdict.reason}")
            self._journal(r)
            return r

        # Assainissement
        try:
            args = sanitize(arguments)
        except SanitizeError as e:
            r = RunResult(tool, "refused", reason=str(e))
            self._journal(r)
            return r

        cmd = [prof.binary, *prof.base_args, *args]
        if target and prof.target_required:
            cmd.append(target)

        # Timeout borné par la deadline
        timeout = prof.timeout
        if self.deadline is not None:
            timeout = self.deadline.subtimeout(timeout)
            if timeout <= 0:
                r = RunResult(tool, "timeout", cmd=cmd, reason="deadline de mission dépassée")
                self._journal(r)
                return r

        t0 = time.monotonic()
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout, shell=False)  # jamais shell=True
            res = RunResult(tool, "ok", cmd=cmd, rc=proc.returncode,
                            stdout=proc.stdout, stderr=proc.stderr,
                            duration=time.monotonic() - t0)
            if proc.returncode != 0 and not proc.stdout:
                res.status = "error"
                res.reason = f"code retour {proc.returncode}"
        except subprocess.TimeoutExpired:
            res = RunResult(tool, "timeout", cmd=cmd, duration=time.monotonic() - t0,
                            reason=f"timeout après {timeout:.0f}s")
        except FileNotFoundError:
            res = RunResult(tool, "error", cmd=cmd,
                            reason=f"binaire introuvable : {prof.binary}")
        except Exception as e:  # pragma: no cover
            res = RunResult(tool, "error", cmd=cmd, reason=str(e))

        if res.status == "ok" and prof.parser:
            res.parsed = self._parse(prof.parser, res.stdout)
        self._journal(res)
        return res

    # ------------------------------------------------------------------ parsers
    @staticmethod
    def _parse(parser: str, text: str) -> Any:
        try:
            if parser == "nmap_xml":
                return Runner._parse_nmap_xml(text)
            if parser == "nuclei_jsonl":
                import json
                out = []
                for line in text.splitlines():
                    line = line.strip()
                    if line.startswith("{"):
                        out.append(json.loads(line))
                return out
        except Exception:
            return None
        return None

    @staticmethod
    def _parse_nmap_xml(text: str) -> list[dict]:
        services = []
        root = ET.fromstring(text)
        for host in root.iter("host"):
            addr = ""
            ael = host.find("address")
            if ael is not None:
                addr = ael.get("addr", "")
            for port in host.iter("port"):
                state = port.find("state")
                if state is not None and state.get("state") != "open":
                    continue
                svc = port.find("service")
                services.append({
                    "host": addr,
                    "port": int(port.get("portid", 0)),
                    "proto": port.get("protocol", "tcp"),
                    "service": (svc.get("name") if svc is not None else "") or "",
                    "version": " ".join(filter(None, [
                        svc.get("product") if svc is not None else "",
                        svc.get("version") if svc is not None else ""])).strip(),
                })
        return services
