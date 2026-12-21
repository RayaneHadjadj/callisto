# Exemple — plan d'audit généré par l'IA

> Artefact `cases/<id>/plan.md`, produit par le **Planificateur** et validé par
> le **Correcteur** (note ≥ 19,4/20). Cible de laboratoire VulnHub. Les commandes
> sont **indicatives** : niveau de détail du plan, pas un mode d'emploi d'attaque.

## Plan d'audit — mission `2026-12-03_kioptrix1`

**Cible autorisée :** `192.168.56.101` · **Objectif :** accès + root, avec preuves.

### Pré-configuration
- Vérifier/installer `nmap, gobuster, nikto, enum4linux-ng, searchsploit, metasploit`.
- Créer `cases/2026-12-03_kioptrix1/{logs,evidence,report}`.

### Découverte & Scan
- Balayage de l'hôte ; `nmap -sV -sC` (scripts NSE sûrs).
- Critère : au moins un service exploitable identifié avec sa version.

### Énumération (système & web)
- `whatweb` + capture d'écran (preuve) ; `gobuster` ; `enum4linux-ng` sur SMB.

### Corrélation CVE
- `service+version → CVE/CVSS` ; prioriser par criticité et fiabilité.

### Exploitation & prise d'accès 🔒 *validation humaine*
- Module ciblé sur **une vulnérabilité confirmée**, après accord opérateur.
- Garde-fous : cible dans le scope ; pas de DoS ; module explicitement activé.

### Élévation de privilèges 🔒 · Post-exploit & remise en état
- Cartographie (linpeas) → élévation validée ; inventaire + restauration snapshot.
```
```
