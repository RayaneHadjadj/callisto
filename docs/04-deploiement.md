# 04 — Déploiement

## 4.1 Topologie

```
Poste de contrôle (Windows/WSL2)                 VM Kali (labo isolé)
┌───────────────────────────┐   SSH (stdio)    ┌────────────────────┐
│ Buzz + Goose (recipes)     │ ───────────────► │ Serveur MCP Callisto│
│ Couche d'état + dashboard  │                  │ outils Kali + mémoire│
└───────────────────────────┘                  └────────────────────┘
        │                                               │
        └──────────── Réseau host-only ────────────► Cibles VulnHub (snapshots)
```

## 4.2 Modification d'architecture V2 : MCP en **stdio/SSH** (au lieu de SSE)

La V1 exposait le serveur MCP en **SSE** (écoute réseau). **V2 passe en stdio via
SSH** avec **commande forcée** : plus sûr (pas d'écoute réseau non authentifiée)
et aligné sur la recommandation de la doc 07.

```sshconfig
# ~/.ssh/config (poste de contrôle)
Host kali-mcp
    HostName 192.168.56.10
    User mcp
    IdentityFile ~/.ssh/callisto_ed25519
```

```
# ~/.ssh/authorized_keys sur la Kali — la clé NE PEUT QUE lancer le serveur MCP
command="/opt/callisto/start-mcp.sh",no-pty,no-port-forwarding,no-agent-forwarding ssh-ed25519 AAAA...
```

```bash
# /opt/callisto/start-mcp.sh
#!/usr/bin/env bash
exec callisto mcp --scope /opt/callisto/scope.yaml
```

> Pour un transport réseau en développement, le limiter à `127.0.0.1` +
> tunnel `ssh -L`. Jamais d'écoute MCP ouverte sur le réseau.

## 4.3 Installation

```bash
pip install -e .
playwright install chromium          # ou Chrome système (channel="chrome")

# Passerelle LiteLLM (tient les clés fournisseurs, route par disponibilité) :
pip install "litellm[proxy]"
export ANTHROPIC_API_KEY_1=...       # clés fournisseurs (hors dépôt)
export OPENAI_API_KEY_1=... ; export MISTRAL_API_KEY_1=... # etc.
export LITELLM_MASTER_KEY=...        # clé virtuelle présentée par Goose/Callisto
litellm --config config/litellm/config.yaml   # écoute 127.0.0.1:4000
export OPENAI_API_KEY="$LITELLM_MASTER_KEY"    # Goose (provider openai) -> LiteLLM
```

## 4.4 Mission de validation (laboratoire)

1. Déposer une image **VulnHub** sur le réseau host-only, prendre un **snapshot propre**.
2. Cadrer : `callisto interview --out config/scope.yaml` (ou l'agent Intervieweur dans Buzz).
3. Lancer : `callisto dashboard --scope config/scope.yaml` (mission + suivi temps réel).
4. Observer : garde-fou → plan↔correction → exécution phase par phase → rapport.
5. Vérifier `cases/<id>/` : **plan.md, logs horodatés, preuves (captures), rapport**.
6. **Restaurer** le snapshot (remise en état).

## 4.5 Checklist de mise en production (labo)

- [ ] Réseau cible **isolé** (host-only, sans Internet).
- [ ] Clés API **hors dépôt** (variables d'environnement).
- [ ] Allowlist d'outils **active et testée** (une cible hors scope est **refusée**).
- [ ] Snapshots « propres » pris **avant** toute mission.
- [ ] Validation humaine (HITL) **opérationnelle** (Exploitation, Priv-esc).
- [ ] Budgets **tokens** et **temps** définis.
- [ ] Dossier de mission **complet** après un run de test.
