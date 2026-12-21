# Changelog

## v2.0.0 — implémentation codée et testée

Passage de la **conception documentée** (v1) à une **version fonctionnelle**,
fidèle au socle **Buzz + Goose + couche d'état maison**.

### Ajouté
- **Couche d'état codée** : blackboard (mémoire partagée SQLite concurrente),
  bus d'événements, budget de tokens, **deadline** (bornage temps), base
  d'**apprentissage** inter-missions, journal.
- **Serveur MCP** : 14 outils typés (compat `mcp` 1.x/2.x) — dont **captures
  d'écran réelles** (PNG + SHA-256), **jobs** d'arrière-plan, `memoire_*`,
  `cve_lookup`, `apprentissage_*`, `rag_query`.
- **Roster d'agents complet** (doc 08) : garde-fou, **intervieweur (15 Q)**,
  planificateur, correcteur (/20), pré-config, scanneur, énumérateur, web,
  **cve-intel**, exploitation, priv-esc, post-exploit, rédacteur, QA.
- Chaque agent en **recipe Goose** (`config/goose/recipes/`) + **runner Python
  de référence** (hors-ligne/CI).
- **Observateur/Routeur** à runner enfichable (`GooseRunner` / `LocalRunner`),
  parallélisme des phases.
- **Tableau de bord temps réel** (FastAPI + WebSocket).
- **Passerelle LiteLLM** : tiers **swarm** (`leger/intermediaire/avance`) =
  model groups, fallback par disponibilité (`config/litellm/`).
- Outils d'exploitation : `Makefile`, `Dockerfile`, `docker-compose.yml`,
  `scripts/start-mcp.sh` (commande forcée SSH), suite de tests (54) + `REPORT.md`.

### Modifié (architecture)
- MCP exposé en **stdio/SSH + commande forcée** au lieu de **SSE** (sécurité).
- Couche d'état : de concept → implémentation réelle.

### Sécurité
- Garde-fou RoE (allow/escalate/deny), allowlist d'outils, assainissement des
  arguments, validation humaine (HITL) sur l'offensif, clés hors dépôt.
