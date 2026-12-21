"""Scope / Rules of Engagement — la première barrière de sécurité.

Le Garde-fou fonctionne en mode « conseil + escalade » :
  - ALLOW    : clairement dans le périmètre -> on laisse passer
  - ESCALATE : cas limite -> décision humaine demandée
  - DENY     : hors-périmètre manifeste OU action interdite -> refus d'office

Toute cible est vérifiée contre `targets` (IP, CIDR, hostname) et `out_of_scope`.
Les actions offensives peuvent exiger une validation humaine (HITL).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterable

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


class ScopeError(Exception):
    """Scope invalide ou non chargeable."""


class Decision(str, Enum):
    ALLOW = "allow"
    ESCALATE = "escalate"
    DENY = "deny"


@dataclass
class Verdict:
    decision: Decision
    reason: str

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return f"{self.decision.value.upper()} : {self.reason}"


def _norm(host: str) -> str:
    return host.strip().lower()


@dataclass
class Scope:
    """Périmètre et règles d'engagement d'une mission, chargés depuis un YAML."""

    mission_id: str
    targets: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    forbidden_actions: list[str] = field(default_factory=list)
    authorization: str = ""
    time_window: dict[str, Any] = field(default_factory=dict)
    objectives: list[str] = field(default_factory=list)
    token_budget: int = 0
    time_budget_minutes: float = 0.0
    hitl: list[str] = field(default_factory=list)
    lab_auto_approve: bool = False  # labo isolé : auto-approbation des actions offensives
    raw: dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------ chargement
    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Scope":
        if not d.get("mission_id"):
            raise ScopeError("champ obligatoire manquant : mission_id")
        if not d.get("targets"):
            raise ScopeError("champ obligatoire manquant : targets (aucune cible autorisée)")
        if not d.get("authorization"):
            raise ScopeError("champ obligatoire manquant : authorization (référence d'autorisation écrite)")
        return cls(
            mission_id=str(d["mission_id"]),
            targets=[str(x) for x in d.get("targets", [])],
            out_of_scope=[str(x) for x in d.get("out_of_scope", [])],
            forbidden_actions=[_norm(x) for x in d.get("forbidden_actions", [])],
            authorization=str(d.get("authorization", "")),
            time_window=dict(d.get("time_window", {}) or {}),
            objectives=[str(x) for x in d.get("objectives", [])],
            token_budget=int(d.get("token_budget", 0) or 0),
            time_budget_minutes=float(d.get("time_budget_minutes", 0) or 0),
            hitl=[_norm(x) for x in d.get("hitl", [])],
            lab_auto_approve=bool(d.get("lab_auto_approve", False)),
            raw=d,
        )

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        if yaml is None:  # pragma: no cover
            raise ScopeError("PyYAML requis pour charger un scope YAML")
        p = Path(path)
        if not p.exists():
            raise ScopeError(f"fichier de scope introuvable : {p}")
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ScopeError("le scope YAML doit être un mapping clé/valeur")
        return cls.from_dict(data)

    # ------------------------------------------------------------------ périmètre
    @staticmethod
    def _match_host(host: str, pattern: str) -> bool:
        """True si `host` correspond à `pattern` (IP exacte, CIDR, ou hostname)."""
        host = _norm(host)
        pattern = _norm(pattern)
        if host == pattern:
            return True
        # CIDR / plage IP
        try:
            net = ipaddress.ip_network(pattern, strict=False)
            try:
                return ipaddress.ip_address(host) in net
            except ValueError:
                return False
        except ValueError:
            pass
        # wildcard hostname : *.exemple.lan
        if pattern.startswith("*."):
            return host.endswith(pattern[1:])
        return False

    def in_scope(self, host: str) -> bool:
        if any(self._match_host(host, p) for p in self.out_of_scope):
            return False
        return any(self._match_host(host, p) for p in self.targets)

    def is_forbidden(self, action: str) -> bool:
        a = _norm(action)
        return any(tok and tok in a for tok in self.forbidden_actions)

    def requires_human(self, action: str) -> bool:
        a = _norm(action)
        return any(tok and tok in a for tok in self.hitl)

    # ------------------------------------------------------------------ fenêtre temporelle
    @staticmethod
    def _aware(dt: datetime) -> datetime:
        """Normalise en UTC : un horodatage ISO sans fuseau est supposé UTC."""
        return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt

    def within_time_window(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        start = self.time_window.get("start")
        end = self.time_window.get("end")
        if not start and not end:
            return True
        try:
            if start and now < self._aware(datetime.fromisoformat(str(start))):
                return False
            if end and now > self._aware(datetime.fromisoformat(str(end))):
                return False
        except ValueError:
            return True  # fenêtre mal formée -> on ne bloque pas là-dessus
        return True


class Guardrail:
    """Évalue chaque action (outil + cible) contre le scope. Barrière continue."""

    def __init__(self, scope: Scope):
        self.scope = scope

    def evaluate(self, *, host: str | None, action: str, offensive: bool = False) -> Verdict:
        s = self.scope

        # 1) Action formellement interdite -> DENY d'office
        if s.is_forbidden(action):
            return Verdict(Decision.DENY, f"action interdite par les RoE : '{action}'")

        # 2) Hors fenêtre temporelle -> ESCALATE (le labo peut déborder, mais on prévient)
        if not s.within_time_window():
            return Verdict(Decision.ESCALATE, "hors de la fenêtre d'intervention autorisée")

        # 3) Cible hors périmètre manifeste -> DENY d'office
        if host is not None:
            if any(s._match_host(host, p) for p in s.out_of_scope):
                return Verdict(Decision.DENY, f"cible '{host}' explicitement hors-périmètre")
            if not s.in_scope(host):
                return Verdict(Decision.DENY, f"cible '{host}' absente du périmètre autorisé")

        # 4) Action offensive nécessitant une validation humaine
        if offensive or s.requires_human(action):
            if s.lab_auto_approve:
                return Verdict(Decision.ALLOW, "action offensive auto-approuvée (labo isolé)")
            return Verdict(Decision.ESCALATE, f"action sensible '{action}' : validation humaine requise")

        # 5) Sinon : dans le périmètre, non offensive -> ALLOW
        return Verdict(Decision.ALLOW, "dans le périmètre, action non sensible")
