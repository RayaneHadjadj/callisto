# Rapport d'auto-test — Callisto v2.0

_Généré le 2026-12-16 12:27:54 — résultats mesurés, non simulés._

## 1. Suite de tests unitaires/intégration (pytest)

```
......................................................                   [100%]
54 passed in 5.10s
```

**Statut global : ✅ TOUT PASSE**

## 2. Mission de démonstration (bout en bout)

Preuves collectées pendant une mission complète jouée par l'orchestrateur (faux binaires d'outils, serveur local) :

| Mesure | Valeur |
|--------|--------|
| Durée de la mission | 0.68 s |
| Roster d'agents | 13 agents |
| Plan validé (correcteur) | 20.0/20 en 1 itération(s) |
| Phases exécutées | intake, planning, preconfig, scan, enumeration, exploitation, privesc, postexploit, report |
| Hôtes / services / findings | 1 / 3 / 11 |
| Findings élevés/critiques | 1 |
| Captures d'écran RÉELLES enregistrées | 1 (PNG valides : True) |
| Rapport généré | True (2610 o) |
| Tokens consommés (budget) | 155 |
| Chemins d'exploit appris (KB) | 4 |
| Arrêt par deadline | False |
