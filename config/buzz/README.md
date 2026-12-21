# Buzz — couche salons / visualisation / supervision humaine

Dans l'architecture Callisto (Buzz + Goose + couche d'état), **Buzz** fournit les
**salons multi-agents** et la **vitrine collaborative** : c'est là que l'opérateur
**observe** la mission, **valide** les actions sensibles (HITL) et **échange**
avec les agents. Buzz n'est **pas** la source de vérité de la mission — celle-ci
réside dans la couche d'état (blackboard + journal). Ce découplage évite de
dépendre de la livraison des messages de salon pour le routage automatique, qui
n'est pas déterministe.

## Salons recommandés

| Salon | Rôle | Agents présents |
|-------|------|-----------------|
| `#cadrage` | scope & RoE | Intervieweur, Garde-fou |
| `#planification` | plan ↔ correcteur | Planificateur, Correcteur |
| `#recon` | découverte/scan/énumération | Préconfig, Scanneur, Énumérateur, Web |
| `#intel` | corrélation CVE | CVE-Intel (RAG en service) |
| `#exploitation` | actions offensives (HITL) | Exploitation, Priv-esc |
| `#rapport` | rédaction & QA | Rédacteur, Relecteur QA |
| `#supervision` | humain | Observateur (résumés), Superviseur de coûts |

## Points de validation humaine (HITL)

Les agents **Exploitation** et **Priv-esc** postent dans `#exploitation` une
demande d'approbation **avant toute action à impact**. L'opérateur répond par un
jeton d'approbation ; sans jeton (et hors labo auto-approuvé), l'action reste en
`pending`. Le garde-fou bloque d'office le hors-périmètre et les actions interdites.

## Mise en place (résumé)

1. Démarrer le relay Buzz et créer les salons ci-dessus.
2. Enregistrer chaque agent Goose (une recipe = un agent) dans son salon.
3. Pointer tous les agents vers l'extension MCP `callisto` (cf. `../goose/config.yaml`).
4. Lancer en parallèle le **tableau de bord Callisto** pour le suivi temps réel
   déterministe : `callisto dashboard --scope config/scope.yaml`.

> La vérité de la mission réside dans `cases/<id>/` (blackboard, journal, preuves),
> pas dans les fils de salon. Buzz sert à **voir** et à **décider**, la couche
> d'état à **tracer**.
