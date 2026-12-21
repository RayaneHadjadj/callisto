# Image du nœud de contrôle Callisto (orchestrateur + dashboard + CLI).
# Le serveur MCP tourne, lui, sur la VM Kali (via SSH) — pas dans cette image.
FROM python:3.12-slim

WORKDIR /app
COPY . /app

RUN pip install --no-cache-dir -e . \
 && pip install --no-cache-dir "litellm[proxy]"

# Pour les captures d'écran réelles dans le conteneur, décommenter :
# RUN playwright install --with-deps chromium

EXPOSE 8787
# Par défaut : affiche l'aide. On lance une mission/dashboard via `docker compose run`.
CMD ["callisto", "--help"]
