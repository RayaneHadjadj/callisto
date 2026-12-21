# Callisto

**Plateforme d'orchestration multi-agents IA pour le pentest de laboratoire.**
À partir d'un périmètre (*scope*), Callisto conduit un audit de bout en bout —
reconnaissance, énumération, corrélation de vulnérabilités, exploitation sous
contrôle, puis rapport — en environnement **isolé**, avec garde-fous, preuves
horodatées et suivi temps réel.

> ⚠️ Usage réservé à des systèmes possédés ou couverts par une **autorisation
> écrite**, en laboratoire isolé. Voir [`LICENSE`](LICENSE) et
> [`docs/07-securite-roe.md`](docs/07-securite-roe.md).

![Tableau de bord temps réel](docs/images/dashboard.png)

## Architecture

Trois couches complémentaires :

```
Opérateur ─► Buzz (salons, validation) ─► Agents Goose (recipes) ─► Serveur MCP (Kali)
                     │                          │                          │
                     └─────────── Couche d'état (blackboard + routeur + budget) ─────────┘
                                          │
                                   Tableau de bord temps réel
```

- **Buzz** — salons multi-agents, supervision humaine, validation des actions sensibles.
- **Goose** — runtime d'agent ; un agent = une *recipe* (`config/goose/recipes/`).
- **Couche d'état** — mémoire partagée (blackboard), routeur/observateur, budget
  de tokens, deadline, base d'apprentissage et journal. Elle rend la mission
  **déterministe, rejouable et auditable**.
- **Serveur MCP** — expose les outils Kali comme fonctions typées (allowlist),
  via SSH en stdio.

## Agents

Essaim de spécialistes (fiche complète : [`docs/08`](docs/08-specification-agents.md)) :
garde-fou (RoE), intervieweur de cadrage, planificateur, correcteur de plan,
pré-configuration, scanneur, énumérateur, énumération web, corrélation CVE,
exploitation, élévation de privilèges, post-exploitation, rédacteur et relecteur
qualité ; connaissance/RAG et supervision des coûts en services.

Chaque agent existe sous deux formes : une **recipe Goose** (exécution de
production) et un **runner Python de référence** (`callisto/agents/`), qui permet
de dérouler l'intégralité du pipeline hors-ligne, pour la CI et la démonstration.

## Capacités principales

- Garde-fou RoE (`allow` / `escalate` / `deny`) sur chaque action, allowlist
  d'outils, assainissement des arguments, validation humaine sur l'offensif.
- Mémoire partagée entre agents et **base d'apprentissage** inter-missions
  (les chemins d'exploitation réussis alimentent les missions suivantes).
- **Captures d'écran réelles** (navigateur sans tête, PNG + SHA-256) et scans
  longs en tâches d'arrière-plan.
- Orchestration parallèle et **bornage temporel** (la mission ne dépasse pas son
  budget de temps).
- Tableau de bord temps réel (FastAPI + WebSocket).
- Routage multi-modèles par niveau (*swarm*) via **LiteLLM**.

## Installation

```bash
pip install -e .
playwright install chromium          # ou Chrome système (channel="chrome")
pip install "litellm[proxy]"
litellm --config config/litellm/config.yaml   # passerelle, 127.0.0.1:4000 (clés via env)
```

Les niveaux **swarm** (`swarm-leger / swarm-intermediaire / swarm-avance`) sont
des *model groups* LiteLLM, avec bascule automatique selon la disponibilité —
voir [`config/litellm/`](config/litellm/config.yaml).

### Démarrage rapide

```bash
make install          # paquet + navigateur des captures
make test             # suite de tests
make recipes          # (re)génère les recipes Goose

# Tout-en-un (passerelle + conteneur applicatif) :
cp .env.example .env  # renseigner les clés
docker compose up -d litellm
docker compose run --rm --service-ports callisto callisto dashboard --scope config/scope.yaml
```

## Utilisation

```bash
callisto interview --out config/scope.yaml      # cadrage (15 questions) -> scope
callisto dashboard --scope config/scope.yaml    # mission + tableau de bord temps réel
callisto mission   --scope config/scope.yaml    # mission seule
callisto mcp       --scope config/scope.yaml    # serveur MCP (stdio) pour Goose
```

Déploiement (serveur MCP sur Kali via SSH + commande forcée) :
[`docs/04-deploiement.md`](docs/04-deploiement.md).

## Tests

```bash
pytest -q                                              # suite complète
PATH=tests/fakebin:$PATH python3 scripts/selftest.py   # régénère REPORT.md (mesuré)
```

Les tests n'attaquent aucune cible réelle : faux binaires d'outils
(`tests/fakebin/`), serveur HTTP local pour les captures, cibles `127.0.0.1`.

## Documentation

`docs/01` à `docs/09` : vue d'ensemble, contrat d'échange, solutions adoptées,
déploiement, génération du plan, outils, sécurité & RoE, spécification des
agents, évolutions v2. Historique : [`CHANGELOG.md`](CHANGELOG.md).

## Licence

Usage académique et de recherche — [`LICENSE`](LICENSE).
