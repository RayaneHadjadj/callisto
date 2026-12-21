# 05 — Génération du plan (boucle Planificateur ↔ Correcteur)

Le plan d'audit est produit par le **Planificateur**, puis **noté** par le
**Correcteur** selon une grille /20. Tant que la note reste sous le seuil, un
nouveau plan est demandé — avec une **garde anti-boucle**.

## 5.1 Le scope en entrée

Normalement produit par l'agent **Intervieweur** (15 questions). Format YAML :

| Champ | Rôle |
|-------|------|
| `mission_id` | identifiant unique |
| `targets` | hôtes/plages **autorisés** |
| `out_of_scope` | ce qui est **interdit** de toucher |
| `forbidden_actions` | actions proscrites (ex. DoS) |
| `authorization` | référence de l'autorisation écrite (**obligatoire**) |
| `time_window` | fenêtre d'intervention |
| `objectives` | objectif de l'audit |
| `token_budget` | plafond de coût |
| `time_budget_minutes` | **deadline** (la mission ne doit pas durer) |
| `hitl` | actions exigeant une validation humaine |

## 5.2 Grille de notation /20 (Correcteur)

| Critère | Points | Vérifie que… |
|---------|:------:|--------------|
| Couverture des phases | 4 | toutes les phases obligatoires présentes et ordonnées |
| Pertinence des outils | 3 | outils adaptés aux services attendus |
| Respect du scope & RoE | 4 | aucune étape hors périmètre/actions autorisées |
| Critères de passage | 3 | chaque phase a une condition de succès/échec |
| Gestion des preuves | 2 | chaque étape prévoit la capture de preuve |
| Remise en état | 2 | nettoyage/restauration planifié |
| Sobriété (tokens) | 2 | pas d'étapes redondantes |
| **Total** | **20** | **seuil de démarrage : 19,4** |

Le Correcteur rend un **JSON** : `{ note, detail_par_critere, remarques[] }` —
des remarques **actionnables**, pas seulement un chiffre.

## 5.3 Garde anti-boucle

Un seuil strict peut entraîner une **boucle infinie**. L'Observateur borne à
`max_iterations = 5` : au-delà, il retient le **meilleur plan obtenu** et
**consigne l'écart**. Le plan validé est sauvegardé en `cases/<id>/plan.md`.

## 5.4 Propriétés

- **Reproductible** : mêmes entrées + même base → plans comparables.
- **Auditable** : plan et notes successives tracés.
- **Sûr** : le garde-fou filtre en amont ; le critère « Respect du scope » recale tout plan hors périmètre.
- **Sobre** : le critère « Sobriété » pénalise les plans inutilement coûteux.
