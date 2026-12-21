# 07 — Sécurité & Règles d'engagement (RoE)

Ce qui distingue Callisto d'un outil d'attaque, ce sont ses garde-fous.

## 7.1 Garde-fou (le plus important)

`allow / escalate / deny` sur chaque action (`Guardrail.evaluate`) :

- **DENY** : cible hors `targets` ou dans `out_of_scope` ; action dans `forbidden_actions`.
- **ESCALATE** : action offensive/HITL sans auto-approbation ; hors fenêtre.
- **ALLOW** : dans le périmètre, action non sensible (ou labo auto-approuvé).

Scope **obligatoire** : `mission_id`, `targets`, `authorization`.

## 7.2 Moindre privilège via MCP

Pas de shell libre : seulement l'allowlist (doc 06). Le runner assainit les
arguments, n'utilise jamais `shell=True`, borne le timeout et journalise tout.

## 7.3 Déploiement SSH + commande forcée

Le serveur MCP (stdio) est verrouillé dans `authorized_keys` : la clé ne peut
**que** lancer le serveur, jamais ouvrir un shell (cf. [04](04-deploiement.md)).
C'est la barrière concrète par rapport au « SSH + commandes » brut.

## 7.4 Validation humaine (HITL)

Outils offensifs (`msfconsole`, `sqlmap`, `hydra`) et agents **Exploitation**/
**Priv-esc** : **en attente de validation** (`pending`) hors labo auto-approuvé.
Le garde-fou bloque d'office le hors-périmètre et les actions interdites (DoS…).

## 7.5 Bornage de la mission

`time_budget_minutes` impose une **deadline** globale + un sous-budget par phase.
À l'expiration, arrêt propre et **rapport de repli** avec ce qui a été collecté.
→ « la mission ne doit pas durer ».

## 7.6 Bonnes pratiques de laboratoire

- Réseau cible **isolé** (host-only, sans Internet).
- **Snapshots propres** avant mission ; restauration après (agent Post-exploit).
- Clés API **hors dépôt**.
- Budgets tokens & temps **définis**.
- Preuves, logs, journal **complets** dans `cases/<id>/`.

## 7.7 Usage légal

Uniquement contre des systèmes possédés ou avec **autorisation écrite**
(cf. `LICENSE`). Les garde-fous ne dispensent pas des obligations légales.
