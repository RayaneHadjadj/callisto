# 06 — Outils (allowlist) & fonctions MCP

L'IA **ne tape pas de commandes libres**. Elle n'invoque que les **outils de
l'allowlist** (`config/tools.yaml`), exposés en **fonctions MCP typées**. Tout
outil absent est **refusé par conception** (moindre privilège).

## 6.1 Allowlist d'outils (`config/tools.yaml`)

| Outil | Offensif | Long | Rôle |
|-------|:--------:|:----:|------|
| nmap | non | oui | scan ports/services (parser XML→JSON) |
| whatweb | non | — | empreinte web |
| nikto | non | oui | vulnérabilités web |
| gobuster / ffuf | non | oui | découverte de contenu / fuzzing |
| nuclei | non | oui | détection par templates |
| enum4linux-ng | non | — | énumération SMB |
| searchsploit | non | — | recherche Exploit-DB locale |
| **msfconsole** | **oui** | oui | Metasploit — **gardé (HITL)** |
| **sqlmap** | **oui** | oui | injection SQL — **gardé (HITL)** |
| **hydra** | **oui** | oui | brute-force auth — **gardé (HITL)** |

**Ajouter un outil = une entrée** dans `tools.yaml` (nom, binaire, offensif ?,
cible requise ?, timeout, parser). Aucun code à toucher.

## 6.2 Fonctions MCP exposées (V2)

| Fonction MCP | Rôle |
|--------------|------|
| `preparer_mission()` | prépare `cases/<id>/` |
| `outils_disponibles()` | liste l'allowlist |
| `lancer_outil(outil, arguments, cible, approbation)` | exécute un outil (gardé) |
| `executer_action_offensive(cible, outil, arguments, approbation)` | offensif (HITL) |
| `lancer_job / etat_job / resultat_job` | **scans longs en arrière-plan** |
| `capture_ecran(url)` | **capture d'écran réelle** (PNG + SHA-256) |
| `memoire_ecrire / memoire_lire` | mémoire partagée (KV) |
| `memoire_ajouter_finding / memoire_findings` | findings partagés |
| `cve_lookup(service, version)` | corrélation CVE hors-ligne |
| `apprentissage_suggerer / apprentissage_enregistrer` | base d'apprentissage |
| `rag_query(sujet)` | connaissance (ATT&CK/OWASP/PTES) |
| `journal_mission()` | journal des actions (preuves) |

## 6.3 Garde-fou du runner

Chaque exécution : (1) outil dans l'allowlist ? (2) cible dans le scope ?
(3) arguments **assainis** (rejet de `; | & $ \` \n < >` et `$(`, `&&`…) ?
(4) jamais `shell=True` ; (5) timeout borné par la deadline ; (6) journalisé.
