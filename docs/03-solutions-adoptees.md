# 03 — Solutions adoptées

Justification des choix techniques : **modèles IA**, **agents**, **orchestrateur**,
**frameworks**. Fil conducteur : **fiabilité, auditabilité, maîtrise du coût**.

## 3.1 Modèles IA : le *tiering* (pas de local)

Les modèles sont consommés **via API hébergées** (aucun agent local), routés par
**niveau** selon l'exigence de la tâche :

| Niveau | Type | Agents | Rationale |
|--------|------|--------|-----------|
| **Léger** | petit modèle rapide | Scanneur (parsing), mise en forme JSON | sorties structurées : inutile d'y mettre le modèle le plus cher |
| **Intermédiaire** | polyvalent | Énumérateur, CVE-Intel, Observateur/compression | bon raisonnement à coût contenu |
| **Avancé** | raisonnement | Planificateur, Correcteur, Exploitation, Rédacteur | tâches critiques exigeant de la rigueur |

**Passerelle : LiteLLM auto-hébergée.** Elle détient les clés fournisseurs et
route par **disponibilité** (retries + fallback). Chaque niveau swarm est un
*model group* LiteLLM — `swarm-leger`, `swarm-intermediaire`, `swarm-avance` —
regroupant plusieurs déploiements (clés/modèles), avec bascule automatique sur
indisponibilité ou quota. Goose et Callisto ne manipulent qu'un endpoint et un
nom de groupe par niveau ; le mapping réel réside dans `config/litellm/config.yaml`.

### Optimisation de tokens
1. **Routage par résumés** — le routeur ne propage jamais une sortie brute (doc 02).
2. **Sorties structurées (JSON)** — bornées, parsables, compactes.
3. **RAG** — le savoir (ATT&CK, OWASP, CVE, man-pages) est récupéré à la demande (`rag_query`).
4. **Prompt caching** — les parties figées des prompts sont mises en cache côté fournisseur.
5. **Budget par mission** — le superviseur de coûts coupe ou alerte au dépassement.

## 3.2 Les agents

Essaim de spécialistes coordonnés (fiche complète : [`08`](08-specification-agents.md)).
Chaque agent a un rôle, un contrat d'entrée/sortie, un jeu d'outils restreint et
un critère d'arrêt. Roster : garde-fou, intervieweur, planificateur, correcteur,
pré-configuration, scanneur, énumérateur, web, CVE-Intel, exploitation,
élévation de privilèges, post-exploitation, rédacteur, relecteur QA ;
connaissance/RAG et superviseur de coûts en services.

## 3.3 L'orchestrateur : Buzz + Goose + couche d'état

- **Buzz** : salons multi-agents et vitrine collaborative (supervision humaine).
- **Goose** : runtime d'agent (modèles via API, historique, appels d'outils).
  Un agent correspond à une *recipe*.
- **Couche d'état** : blackboard, routeur, superviseur de tokens et deadline.
  C'est l'ajout qui transforme un simple échange multi-agents en **pipeline
  déterministe et auditable**.

### Pourquoi ne pas tout confier aux salons de messagerie
S'appuyer uniquement sur la messagerie « salon » pour **router** automatiquement
les sorties est fragile : la livraison d'un message n'y est pas garantie de
façon déterministe. La couche d'état résout ce point : **la vérité de la mission
réside dans `cases/<id>/` (blackboard + journal), pas dans un fil de salon.**
Buzz sert à observer et à décider ; l'état sert à tracer.

### Implémentation
La couche d'état est codée et testée : `blackboard` (SQLite concurrent), `events`
(bus temps réel), `budget`, `deadline`, `knowledge` (apprentissage), `dashboard`.
Le **routeur** est l'`Orchestrator`, doté d'un **runner enfichable** :
`GooseRunner` (production, invoque les recipes) ou `LocalRunner`
(hors-ligne/tests, agents Python de référence).
