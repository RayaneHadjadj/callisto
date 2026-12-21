#!/usr/bin/env bash
# Cible de la COMMANDE FORCÉE SSH (cf. docs/04-deploiement.md).
# Cette clé SSH ne peut lancer QUE ce script — jamais un shell.
# À installer sur la VM Kali en /opt/callisto/start-mcp.sh (chmod +x).
set -euo pipefail
cd /opt/callisto
exec callisto mcp --scope /opt/callisto/scope.yaml
