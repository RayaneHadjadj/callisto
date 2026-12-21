# 09 — Évolutions v2 et choix d'architecture

La v1 était une **conception documentée** (Buzz + Goose + couche d'état). La v2
**implémente et teste** cette couche d'état et le serveur MCP, puis fournit les
**recipes Goose** et la configuration **Buzz**. Le socle reste identique : les
agents sont des agents Goose dans des salons Buzz.

## Composants implémentés en v2

| Composant | État | Emplacement |
|-----------|------|-------------|
| Serveur MCP (outils typés) | codé + testé | `callisto/mcp_server/` |
| Fonctions MCP (captures, mémoire, jobs, CVE, RAG, apprentissage) | 14 outils | doc 06 |
| Captures d'écran réelles | navigateur sans tête, PNG + SHA-256 | `mcp_server/screenshot.py` |
| Mémoire partagée | blackboard SQLite concurrent, exposé en `memoire_*` | `core/blackboard.py` |
| Parallélisme | agents concurrents + jobs MCP pour scans longs | `orchestrator/`, `mcp_server/jobs.py` |
| Agent CVE-Intel | corrélation hors-ligne service→CVE | `agents/cve_intel.py` |
| Base d'apprentissage | missions passées → chemins réutilisables (`suggest`) | `memory/knowledge.py` |
| Skills attachables | `screenshot`, `artex` (rapport) | `skills/` |
| Bornage temporel | deadline globale + sous-budget par phase | `core/deadline.py` |
| Tableau de bord temps réel | FastAPI + WebSocket | `dashboard/` |
| Passerelle LiteLLM | niveaux swarm + fallback par disponibilité | `config/litellm/` |

## Choix d'architecture

1. **MCP en stdio/SSH + commande forcée** (plutôt que SSE) : pas d'écoute réseau
   non authentifiée (voir docs 04 et 07).
2. **Couche d'état** : de concept à implémentation codée et testée (blackboard,
   routeur, budget, deadline, apprentissage, dashboard).
3. **Runner enfichable** : `GooseRunner` (production, invoque les recipes) ou
   `LocalRunner` (hors-ligne, agents Python de référence) — même Observateur.
4. Les agents Python de référence sont un **miroir testable** des recipes : le
   pipeline complet se déroule sans Goose, pour la CI et la démonstration.
5. **Passerelle LiteLLM** : les clés fournisseurs sont routées par niveau swarm
   (`swarm-leger/intermediaire/avance`) avec fallback sur disponibilité
   (`config/litellm/config.yaml`). Goose et Callisto ne manipulent qu'un
   endpoint et un nom de groupe ; les clés restent hors du code.

## Correspondance v1 → v2

| Brique v1 | v2 |
|-----------|----|
| Buzz (salons/UI) | inchangé — `config/buzz/` |
| Goose (runtime) | un agent = une recipe — `config/goose/recipes/` |
| Couche d'état (blackboard + routeur + budget) | codée — `callisto/core/` + `orchestrator/` |
| Serveur MCP (outils Kali) | codé et étendu — `callisto/mcp_server/` |
| RAG, Threat-Intel, Correcteur, QA… | agents présents (recipes + runners) |

## Portée des tests

- Couche d'état, serveur MCP et pipeline complet via `LocalRunner` : tests réels
  (voir `REPORT.md`).
- Captures d'écran réelles, parallélisme, deadline, apprentissage : mesurés.
- Recipes Goose : YAML validé ; l'exécution de bout en bout requiert Goose et des
  clés API.
