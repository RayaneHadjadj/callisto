# 02 — Contrat d'échange entre agents

L'**Observateur/Routeur** ne propage jamais une sortie brute d'un agent à
l'autre : il la **vérifie**, la **compresse** en résumé structuré, et la range
dans la **mémoire partagée** (blackboard). C'est le principal levier
d'économie de tokens.

## Sortie standard d'un agent

Chaque agent (recipe Goose) termine par **une ligne JSON unique** :

```json
{"agent":"recon","phase":"scan","ok":true,
 "summary":"3 services identifiés","findings_added":3,"data":{}}
```

| Champ | Rôle |
|-------|------|
| `agent` | nom de l'agent |
| `phase` | phase courante |
| `ok` | succès/échec |
| `summary` | résumé court (c'est ce que le routeur propage, pas la sortie brute) |
| `findings_added` | nombre de findings écrits en mémoire |
| `data` | charge utile structurée spécifique à l'agent |

## Mémoire partagée (blackboard)

Plutôt que de se passer de longs messages, les agents **écrivent et lisent** des
objets typés via les outils MCP `memoire_*` :

- **KV** : `memoire_ecrire(clé, valeur)` / `memoire_lire(clé)` (ex. `plan`, `roe`, `plan_grade`).
- **Services** : ingérés automatiquement depuis nmap (`host/port/service/version`).
- **Findings** : `memoire_ajouter_finding(agent, phase, titre, sévérité, hôte, service, cve, preuves…)`.

Exemple de finding :
```json
{"agent":"cve-intel","phase":"threat_intel","title":"CVE-2021-41773 — …",
 "severity":"high","host":"192.168.56.101","service":"http","cve":"CVE-2021-41773",
 "evidence":["evidence/screenshot_…png"],"data":{"cvss":7.5,"module_hint":"…"}}
```

## Contrats d'entrée/sortie par agent

Chaque recipe documente son contrat (entrée attendue → sortie produite). Le
routeur garantit qu'un agent ne reçoit **que** ce dont il a besoin (le résumé +
les clés mémoire pertinentes), jamais tout l'historique.

| Agent | Entrée | Sortie |
|-------|--------|--------|
| Garde-fou | scope | `roe` (autorisé/refusé + motifs) |
| Planificateur | scope validé | `plan` (phases) |
| Correcteur | `plan` | `plan_grade` {note, détail, remarques} |
| Scanneur | cibles | services + findings |
| Énumérateur / Web | services | findings + preuves |
| CVE-Intel | service+version | findings enrichis (CVE) |
| Exploitation / Priv-esc | vulns confirmées | preuve d'accès/privilège |
| Post-exploit | journal | `remise_en_etat` |
| Rédacteur | findings+preuves | `report.md` |
| QA | rapport | `qa` (conforme/corrections) |
