# 08 — Spécification des agents

Chaque agent correspond à **une recipe Goose** (`config/goose/recipes/<nom>.yaml`)
et à un **runner Python de référence** (`callisto/agents/<nom>.py`, pour le
chemin hors-ligne et les tests). Fiche : rôle, déclencheur, entrée, sortie,
niveau, outils, garde-fous, critère d'arrêt.

## 8.0 Observateur / Routeur (couche d'état)
Appelle les agents selon la phase, **vérifie** chaque sortie, la **compresse**,
route vers le suivant, tient le blackboard, le budget et la **deadline**.
Runner enfichable : Goose (production) ou Local (tests).

## 8.1 Garde-fou / Rules of Engagement
Première barrière. Valide le scope (cibles, autorisation, actions interdites) et
assure un contrôle continu. Aucun outil offensif. **Sortie** : `roe` (autorisé/
refusé + motifs). C'est l'agent qui distingue un outil d'audit légal d'un outil
d'attaque.

## 8.2 Intervieweur (cadrage)
Mène les **15 questions** de cadrage et produit un scope validé — plutôt que de
saisir les réponses directement dans le prompt principal. **Niveau** : léger.

## 8.3 Planificateur
Produit le **plan** par phases (préconfig, découverte, scan, énumération,
threat-intel, exploitation, priv-esc, post-exploit). Appuis : RAG, base
d'apprentissage. **Niveau** : avancé.

## 8.4 Correcteur
**Note** le plan /20 (grille, doc 05), remarques actionnables, redemande un plan
tant que la note < 19,4. **Garde** : `max_iterations = 5`. **Sortie** :
`{note, detail_par_critere, remarques}`.

## 8.5 Pré-configuration
Prépare la VM (vérifie/installe les outils), crée `cases/<id>/`. Outils : SSH, apt.

## 8.6 Scanneur
Découverte réseau + scan de ports/services (nmap/masscan/ping). **Niveau** :
léger. **Sortie** : `host/port/service/version` + preuves → mémoire partagée.

## 8.7 Énumérateur
Énumération système (enum4linux-ng : partages, utilisateurs, OS). Appuis : RAG.
L'énumération **web** est portée par l'agent Web, en parallèle.

## 8.8 Web
Empreinte web (whatweb) et **captures d'écran réelles** (preuves horodatées).

## 8.9 Exploitation & prise d'accès *(validation humaine)*
Confirme puis exploite une vulnérabilité retenue (Metasploit, exploits ciblés).
**Garde-fou** : validation humaine obligatoire ; respect des actions interdites
(pas de DoS).

## 8.10 Élévation de privilèges *(validation humaine)*
À partir de l'accès initial, cartographie (linpeas/winpeas) puis élève.
**Garde-fou** : validation humaine avant l'élévation effective.

## 8.11 Post-exploitation & remise en état
Inventorie les modifications, planifie la remise en état ; en dernier recours,
restauration du snapshot.

## 8.12 Rédacteur
Rapport **multi-audience** (synthèse décideur, partie technique, recommandations
priorisées, preuves). **Capitalise** : enregistre les chemins réussis dans la
base d'apprentissage.

## 8.13 Relecteur de rapport (QA)
Vérifie la **conformité au modèle** (sections, cohérence findings↔preuves).
Même logique de boucle que Planificateur↔Correcteur.

## 8.14 Connaissance / RAG (service)
Corpus méthodologique (ATT&CK/OWASP/PTES/man-pages) interrogé via `rag_query` —
évite de charger le savoir dans chaque prompt.

## 8.15 Threat-Intel / CVE
Corrèle `service+version → CVE/CVSS/module public` (`cve_lookup`, hors-ligne) et
la base d'apprentissage. N'exécute rien : enrichit et priorise.

## 8.16 Superviseur de coûts (service)
Compte les tokens par agent/phase, alerte et arbitre (bascule vers un modèle
plus léger au-delà de 80 % du budget).

## Récapitulatif

| Agent | Niveau | Entrée | Sortie | Outils |
|-------|--------|--------|--------|--------|
| Garde-fou | intermédiaire | scope | périmètre validé/refus | (aucun offensif) |
| Intervieweur | léger | réponses | scope | — |
| Planificateur | avancé | scope | plan | RAG, apprentissage |
| Correcteur | avancé | plan | note/20 + corrections | — |
| Pré-config | intermédiaire | plan | VM + dossier | SSH, apt |
| Scanneur | léger | cibles | ports/services | nmap, masscan |
| Énumérateur | intermédiaire | services | énumération | enum4linux-ng |
| Web | intermédiaire | services web | empreinte + captures | whatweb, capture_ecran |
| CVE-Intel | intermédiaire | service+version | CVE/CVSS | cve_lookup |
| Exploitation | avancé | vulns confirmées | accès | metasploit, ciblés |
| Priv-esc | avancé | accès initial | privilège | linpeas |
| Post-exploit | intermédiaire | journal | système restauré | nettoyage |
| Rédacteur | intermédiaire | findings | rapport | apprentissage_enregistrer |
| QA | intermédiaire | rapport | conforme/corrections | — |
| RAG (service) | — | requête | extraits | moteur de recherche |
| Superviseur coûts (service) | — | compteurs | alertes | — |
