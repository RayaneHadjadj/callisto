# Exemple — scope d'entrée (produit par l'agent Intervieweur)

```yaml
mission_id: 2026-12-03_kioptrix1
authorization: "AUTORISATION-LAB-ECRITE-REF-001"
targets:
  - 192.168.56.101
out_of_scope:
  - 192.168.56.1          # passerelle
forbidden_actions:
  - dos
  - ddos
  - ransomware
objectives:
  - "Obtenir un accès et des privilèges root, avec preuves"
time_window: { start: "", end: "" }
token_budget: 300000
time_budget_minutes: 25    # la mission ne doit pas durer
hitl: [exploit, msf, sqlmap, hydra]
lab_auto_approve: true     # labo isolé + snapshot
```

Les trois champs **obligatoires** : `mission_id`, `targets`, `authorization`.
Une cible absente de `targets` (ou présente dans `out_of_scope`) est **refusée**.
