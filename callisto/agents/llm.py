"""Couche modèle — abstraction de la passerelle multi-modèles.

En PRODUCTION : GatewayLLM parle à OpenRouter / LiteLLM / Portkey (clé lue
dans l'environnement, jamais dans le dépôt), avec un *tiering* léger /
intermédiaire / avancé indépendant du fournisseur.

En TEST (hors-ligne) : StubLLM renvoie des réponses déterministes, ce qui
permet de tester toute l'orchestration sans réseau ni clé API.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass


@dataclass
class LLMResponse:
    text: str
    tokens: int = 0
    model: str = ""


class LLMClient:
    def complete(self, system: str, user: str, *, tier: str = "swarm-intermediaire") -> LLMResponse:
        raise NotImplementedError


class StubLLM(LLMClient):
    """Modèle factice déterministe pour les tests (aucun réseau)."""

    def __init__(self, scripted: dict[str, str] | None = None):
        self.scripted = scripted or {}
        self.calls: list[tuple[str, str, str]] = []

    def complete(self, system: str, user: str, *, tier: str = "swarm-intermediaire") -> LLMResponse:
        self.calls.append((tier, system, user))
        # réponse scriptée par mot-clé si fournie
        for key, val in self.scripted.items():
            if key in user or key in system:
                return LLMResponse(val, tokens=len(user) // 4 + len(val) // 4, model=f"stub-{tier}")
        # défaut : écho structuré
        return LLMResponse(json.dumps({"note": "stub", "echo": user[:120]}),
                           tokens=len(user) // 4 + 20, model=f"stub-{tier}")


class GatewayLLM(LLMClient):  # pragma: no cover - nécessite réseau + clé
    """Client passerelle LiteLLM (auto-hébergée, compatible OpenAI).

    LiteLLM tient TES clés et route selon disponibilité : chaque tier swarm est
    un *model group* LiteLLM (`swarm-avance`, `swarm-intermediaire`, `swarm-leger`)
    avec fallback automatique. Ici on ne connaît que le nom du groupe ; la bascule
    clé/modèle se fait dans LiteLLM (cf. config/litellm/config.yaml).
    """

    def __init__(self, tiers: dict[str, str] | None = None, *, base_url: str | None = None,
                 api_key_env: str = "LITELLM_MASTER_KEY"):
        # tier -> nom de groupe LiteLLM (identité par défaut)
        self.tiers = tiers or {t: t for t in
                               ("swarm-leger", "swarm-intermediaire", "swarm-avance")}
        self.base_url = base_url or "http://127.0.0.1:4000/v1/chat/completions"
        self.api_key = os.environ.get(api_key_env, "")

    def complete(self, system: str, user: str, *, tier: str = "swarm-intermediaire") -> LLMResponse:
        import httpx  # import tardif : la prod seulement
        model = self.tiers.get(tier, self.tiers.get("swarm-intermediaire", tier))
        if not self.api_key:
            raise RuntimeError("clé API passerelle absente (variable d'environnement)")
        payload = {"model": model, "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user}]}
        r = httpx.post(self.base_url, json=payload,
                       headers={"Authorization": f"Bearer {self.api_key}"}, timeout=120)
        r.raise_for_status()
        data = r.json()
        text = data["choices"][0]["message"]["content"]
        usage = data.get("usage", {})
        return LLMResponse(text, tokens=usage.get("total_tokens", 0), model=model)
