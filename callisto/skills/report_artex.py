"""Skill « Artex » (ARTifact EXport) — génération du rapport d'audit.

« Artex » (ARTifact EXport) produit le rapport d'audit par export Markdown
structuré des preuves de la mémoire partagée. L'interface Skill permet de
rebrancher la génération sur un autre moteur de rapport sans toucher au reste.

Le rapport est bâti à partir de la MÉMOIRE PARTAGÉE (hôtes, services, findings,
preuves) — donc à partir de faits réellement collectés, pas d'un texte inventé.
"""
from __future__ import annotations

import time
from pathlib import Path

from .base import Skill, SkillResult

_SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_SEV_LABEL = {"critical": "Critique", "high": "Élevé", "medium": "Moyen",
              "low": "Faible", "info": "Info"}


class ArtexReportSkill(Skill):
    name = "artex"
    description = "Génère le rapport d'audit (Markdown) à partir des preuves collectées"

    def run(self, agent, ctx: dict) -> SkillResult:   # noqa: ANN001
        bb = agent.host.bb
        scope = agent.host.scope
        hosts = bb.hosts()
        services = bb.services()
        findings = bb.findings()

        lines: list[str] = []
        lines.append(f"# Rapport d'audit — {scope.mission_id}")
        lines.append("")
        lines.append(f"*Généré le {time.strftime('%Y-%m-%d %H:%M:%S')} par le skill Artex.*")
        lines.append("")
        lines.append("## 1. Résumé exécutif")
        crit = [f for f in findings if f.severity in ("critical", "high")]
        lines.append(f"- Hôtes vivants : **{len(hosts)}**")
        lines.append(f"- Services identifiés : **{len(services)}**")
        lines.append(f"- Findings : **{len(findings)}** (dont **{len(crit)}** élevés/critiques)")
        lines.append(f"- Objectifs : {', '.join(scope.objectives) or '—'}")
        lines.append("")

        lines.append("## 2. Périmètre et autorisation")
        lines.append(f"- Autorisation : `{scope.authorization}`")
        lines.append(f"- Cibles : {', '.join(scope.targets)}")
        lines.append(f"- Hors-périmètre : {', '.join(scope.out_of_scope) or '—'}")
        lines.append(f"- Actions interdites : {', '.join(scope.forbidden_actions) or '—'}")
        lines.append("")

        lines.append("## 3. Surface d'attaque (services)")
        if services:
            lines.append("| Hôte | Port | Service | Version |")
            lines.append("|------|------|---------|---------|")
            for s in services:
                lines.append(f"| {s['host']} | {s['port']}/{s['proto']} | "
                             f"{s['service']} | {s['version']} |")
        else:
            lines.append("_Aucun service enregistré._")
        lines.append("")

        lines.append("## 4. Findings (par sévérité)")
        by_sev: dict[str, list] = {k: [] for k in _SEV_ORDER}
        for f in findings:
            by_sev.get(f.severity, by_sev["info"]).append(f)
        for sev in _SEV_ORDER:
            group = by_sev[sev]
            if not group:
                continue
            lines.append(f"### {_SEV_LABEL[sev]} ({len(group)})")
            for f in group:
                head = f"- **{f.title}**"
                if f.host:
                    head += f" — `{f.host}`"
                if f.cve:
                    head += f" — {f.cve}"
                lines.append(head)
                if f.detail:
                    lines.append(f"  - {f.detail}")
                for ev in f.evidence:
                    lines.append(f"  - preuve : `{ev}`")
            lines.append("")

        lines.append("## 5. Chemins d'exploitation (base d'apprentissage)")
        paths = ctx.get("exploit_paths") or []
        if paths:
            for p in paths:
                lines.append(f"- `{p.get('service_key','')}` → {p.get('technique','')} "
                             f"({p.get('cve','')}) — confiance {p.get('confidence','')}")
        else:
            lines.append("_Aucun chemin réutilisé depuis la base._")
        lines.append("")

        lines.append("## 6. Journal des actions")
        lines.append("Voir `journal.log` et `logs/` dans le dossier de mission "
                     "(toutes les commandes sont horodatées et tracées).")
        lines.append("")

        md = "\n".join(lines)
        report_dir = Path(agent.host.case_dir) / "report"
        report_dir.mkdir(parents=True, exist_ok=True)
        out = report_dir / "report.md"
        out.write_text(md, encoding="utf-8")
        return SkillResult(self.name, True, data={"path": str(out), "bytes": len(md)},
                           message=f"rapport {len(md)} o -> {out}")
