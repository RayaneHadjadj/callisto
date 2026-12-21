# 01 — Vue d'ensemble

**Callisto** est une plateforme d'orchestration **multi-agents IA** qui réalise
un pentest de bout en bout **à partir d'un scope**, en **laboratoire isolé**,
avec garde-fous, preuves et rapport.

## Principe

Un **essaim de spécialistes** (un agent = un rôle, un contrat, des outils
restreints) coordonné par une **couche d'état** déterministe. Les agents
tournent sur **Goose** (runtime), communiquent/visualisent via **Buzz**
(salons), et agissent sur une **VM Kali** à travers un **serveur MCP** qui
expose les outils comme fonctions typées.

```
Opérateur ─► Buzz (salons, HITL) ─► Agents Goose ─► Serveur MCP (Kali)
                     │                     │                 │
                     └──────── Couche d'état (blackboard + routeur + budget) ────┘
                                        │
                                 Tableau de bord temps réel
```

## Trois couches

1. **Buzz** — salons multi-agents, supervision humaine, validation des actions sensibles.
2. **Goose** — runtime d'agent : modèles via API (tiering), historique, appels d'outils.
3. **Couche d'état maison** — blackboard (mémoire partagée), routeur/observateur,
   superviseur de tokens, deadline, base d'apprentissage, journal, tableau de bord.
   C'est elle qui rend la mission **déterministe, rejouable et auditable**.

## Ce que Callisto garantit

- **Légalité/éthique** : garde-fou (RoE) + validation humaine avant les actions à impact.
- **Auditabilité** : tout est tracé dans `cases/<id>/` (plan, journal horodaté, preuves, rapport).
- **Maîtrise du coût** : tiering de modèles, routage par résumés, RAG, budget par mission.
- **Capitalisation** : chaque mission enrichit une base d'apprentissage réutilisable.

## Documents

- [02 — Contrat d'échange](02-contrat-echange.md)
- [03 — Solutions adoptées](03-solutions-adoptees.md)
- [04 — Déploiement](04-deploiement.md)
- [05 — Génération du plan](05-generation-du-plan.md)
- [06 — Outils (allowlist)](06-outils.md)
- [07 — Sécurité & RoE](07-securite-roe.md)
- [08 — Spécification des agents](08-specification-agents.md)
- [09 — Nouveautés V2](09-nouveautes-v2.md)
