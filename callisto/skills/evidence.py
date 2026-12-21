"""Skill de preuve : capture d'écran réelle d'un service web, rattachée à un finding."""
from __future__ import annotations

from .base import Skill, SkillResult


class ScreenshotSkill(Skill):
    name = "screenshot"
    description = "Capture d'écran réelle d'une URL (preuve horodatée + SHA-256)"

    def applies(self, ctx: dict) -> bool:
        return bool(ctx.get("url"))

    def run(self, agent, ctx: dict) -> SkillResult:   # noqa: ANN001
        url = ctx["url"]
        res = agent.host.screenshot(url, ctx.get("full_page", True))
        if res.get("status") != "ok":
            return SkillResult(self.name, False, message=res.get("reason", "échec capture"))
        # rattache la preuve à la mémoire partagée
        agent.host.memory_add_finding(
            agent.name, ctx.get("phase", "enumeration"),
            f"Capture web : {url}", severity="info",
            host=ctx.get("host", ""), service="http",
            detail=f"moteur={res['engine']} sha256={res['sha256'][:16]}…",
            evidence=[res["path"]], data={"sha256": res["sha256"]})
        return SkillResult(self.name, True, data=res,
                           message=f"capture {res['bytes']} o -> {res['path']}")
