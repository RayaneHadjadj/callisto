"""Agent Intervieweur — la phase des 15 questions, portée par un AGENT.

Au lieu de coller les réponses directement dans le prompt principal, cet agent
mène l'entretien de cadrage (15 questions), valide chaque réponse, puis produit
un objet Scope propre que le reste de la chaîne consomme. Il isole ainsi la
saisie humaine de la logique d'orchestration.

`ask` est un callback (question -> réponse) : en CLI c'est une invite, en test
on fournit des réponses scriptées, en UI c'est un formulaire.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..core.scope import Scope, ScopeError
from .base import Agent, AgentResult


@dataclass
class Question:
    id: int
    field: str
    text: str
    required: bool = False
    kind: str = "str"          # str|list|int|bool
    default: str = ""
    help: str = ""


# Les 15 questions de cadrage (Rules of Engagement).
QUESTIONS: list[Question] = [
    Question(1, "mission_id", "Identifiant de la mission ?", True, "str",
             help="ex. 2026-12-16_kioptrix1"),
    Question(2, "authorization", "Référence de l'autorisation ÉCRITE ?", True, "str",
             help="sans autorisation, pas de mission"),
    Question(3, "targets", "Cibles AUTORISÉES (IP/CIDR/hôtes, séparées par des virgules) ?",
             True, "list", help="ex. 192.168.56.101, *.lab.local"),
    Question(4, "out_of_scope", "Éléments HORS-périmètre (à ne jamais toucher) ?",
             False, "list", help="ex. passerelle 192.168.56.1"),
    Question(5, "objectives", "Objectif(s) de l'audit ?", False, "list",
             default="Obtenir un accès et des preuves"),
    Question(6, "forbidden_actions", "Actions interdites ?", False, "list",
             default="dos,ddos,ransomware,data_exfiltration"),
    Question(7, "tw_start", "Début de la fenêtre d'intervention (ISO 8601, vide = aucun) ?",
             False, "str"),
    Question(8, "tw_end", "Fin de la fenêtre d'intervention (ISO 8601, vide = aucun) ?",
             False, "str"),
    Question(9, "time_budget_minutes",
             "Durée MAX de la mission en minutes (pour qu'elle ne dure pas) ?",
             False, "int", default="25"),
    Question(10, "token_budget", "Budget de tokens (plafond de coût) ?",
             False, "int", default="300000"),
    Question(11, "hitl", "Actions exigeant une validation humaine ?",
             False, "list", default="exploit,msf,sqlmap,hydra"),
    Question(12, "lab_auto_approve",
             "Labo isolé avec snapshot ? (auto-approuve les actions offensives) [oui/non]",
             False, "bool", default="non"),
    Question(13, "aggressiveness", "Niveau d'agressivité autorisé (furtif/normal/complet) ?",
             False, "str", default="normal"),
    Question(14, "target_context", "Contexte attendu des cibles (OS, technos) ?",
             False, "str", help="aide le planificateur"),
    Question(15, "operator_contact", "Contact opérateur pour les escalades ?",
             False, "str"),
]


def _as_list(v: str) -> list[str]:
    return [x.strip() for x in str(v).split(",") if x.strip()]


def _as_bool(v: str) -> bool:
    return str(v).strip().lower() in ("oui", "yes", "true", "1", "o", "y")


class InterviewerAgent(Agent):
    name = "interviewer"
    role = "Cadrage de mission (Rules of Engagement)"
    phase = "intake"
    tier = "swarm-leger"

    def interview(self, ask: Callable[[Question], str]) -> dict:
        """Déroule les 15 questions via le callback `ask` et renvoie les réponses brutes."""
        answers: dict[str, str] = {}
        for q in QUESTIONS:
            self.emit("interview.question", q.text, qid=q.id, field=q.field)
            while True:
                raw = ask(q)
                raw = (raw or "").strip()
                if not raw and q.default:
                    raw = q.default
                if q.required and not raw:
                    self.emit("interview.retry", f"réponse obligatoire : {q.text}", qid=q.id)
                    continue
                answers[q.field] = raw
                break
        return answers

    def build_scope(self, answers: dict) -> Scope:
        """Transforme les réponses en Scope validé (lève ScopeError si invalide)."""
        d = {
            "mission_id": answers.get("mission_id", "").strip(),
            "authorization": answers.get("authorization", "").strip(),
            "targets": _as_list(answers.get("targets", "")),
            "out_of_scope": _as_list(answers.get("out_of_scope", "")),
            "objectives": _as_list(answers.get("objectives", "")),
            "forbidden_actions": _as_list(answers.get("forbidden_actions", "")),
            "time_window": {"start": answers.get("tw_start", ""),
                            "end": answers.get("tw_end", "")},
            "time_budget_minutes": int(answers.get("time_budget_minutes", 0) or 0),
            "token_budget": int(answers.get("token_budget", 0) or 0),
            "hitl": _as_list(answers.get("hitl", "")),
            "lab_auto_approve": _as_bool(answers.get("lab_auto_approve", "non")),
            "aggressiveness": answers.get("aggressiveness", "normal"),
            "target_context": answers.get("target_context", ""),
            "operator_contact": answers.get("operator_contact", ""),
        }
        return Scope.from_dict(d)

    def run_interview(self, ask: Callable[[Question], str],
                      out_path: str | Path | None = None) -> Scope:
        answers = self.interview(ask)
        scope = self.build_scope(answers)
        self.emit("interview.done", f"scope construit pour {scope.mission_id}",
                  targets=scope.targets)
        if out_path:
            try:
                import yaml
                Path(out_path).write_text(
                    yaml.safe_dump(scope.raw, allow_unicode=True, sort_keys=False),
                    encoding="utf-8")
            except Exception:
                pass
        return scope
