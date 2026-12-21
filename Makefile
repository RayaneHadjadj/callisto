# Callisto v2.0 — raccourcis de développement et d'exploitation.
SCOPE ?= config/scope.yaml

.PHONY: install test selftest recipes gateway dashboard mission mcp clean

install:            ## installe le paquet + le navigateur des captures
	pip install -e . && playwright install chromium

test:               ## suite de tests
	pytest -q

selftest:           ## régénère REPORT.md (mesuré)
	PATH=tests/fakebin:$$PATH python3 scripts/selftest.py

recipes:            ## (re)génère et valide les recipes Goose
	python3 scripts/gen_recipes.py

gateway:            ## lance la passerelle LiteLLM (tes clés via env)
	litellm --config config/litellm/config.yaml

mcp:                ## serveur MCP (stdio) pour Goose
	callisto mcp --scope $(SCOPE)

mission:            ## joue une mission
	callisto mission --scope $(SCOPE)

dashboard:          ## mission + tableau de bord temps réel (127.0.0.1:8787)
	callisto dashboard --scope $(SCOPE)

clean:              ## supprime artefacts de mission et caches
	rm -rf cases *.db .pytest_cache *.egg-info
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
