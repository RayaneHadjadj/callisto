#!/usr/bin/env python3
"""Génère les recipes Goose (une par agent) depuis une table de métadonnées.

Chaque recipe : rôle (instructions), modèle (tier), outils MCP autorisés et
contrat d'entrée/sortie JSON. Les recipes se connectent au serveur MCP Callisto
(extension déclarée dans config/goose/config.yaml) et partagent la mémoire via
les outils `memoire_*`.

Usage : python3 scripts/gen_recipes.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "config" / "goose" / "recipes"

TIER_MODEL = {"swarm-leger": "mistral/mistral-small",
              "swarm-intermediaire": "openai/gpt-4o-mini",
              "swarm-avance": "anthropic/claude-opus-4"}

# name: (tier, phase, role, [outils MCP], contrat_in, contrat_out, instructions)
AGENTS = {
 "garde-fou": ("swarm-intermediaire", "intake", "Rules of Engagement / périmètre",
   ["memoire_lire", "memoire_ecrire"], "scope", "autorise|refuse",
   "Tu es la PREMIÈRE barrière. Valide que le scope est autorisé et borné "
   "(cibles, autorisation écrite, actions interdites). Refuse tout ce qui sort "
   "du périmètre. Tu n'utilises AUCUN outil offensif. Écris le verdict dans la "
   "mémoire partagée (clé 'roe')."),
 "interviewer": ("swarm-leger", "intake", "Cadrage (15 questions)",
   ["memoire_ecrire"], "réponses opérateur", "scope YAML",
   "Mène l'entretien de cadrage en 15 questions (mission_id, autorisation, "
   "cibles, hors-scope, objectifs, actions interdites, fenêtre, budget temps/"
   "tokens, HITL, labo isolé, agressivité, contexte, contact). Valide puis "
   "produis un scope complet. N'invente jamais une cible."),
 "planner": ("swarm-avance", "planning", "Planification de l'audit",
   ["rag_query", "apprentissage_suggerer", "memoire_ecrire", "memoire_lire"],
   "scope validé", "plan par phases",
   "Produis un plan d'audit structuré par phases (préconfig, découverte, scan, "
   "énumération, threat-intel, exploitation, priv-esc, post-exploit). Appuie-toi "
   "sur rag_query (méthodologies) et apprentissage_suggerer (missions passées). "
   "Chaque phase : objectif, outils, critère de passage, preuve attendue."),
 "correcteur": ("swarm-avance", "planning", "Notation du plan /20",
   ["memoire_lire", "memoire_ecrire"], "plan proposé",
   "{note, detail_par_critere, remarques[]}",
   "Note le plan /20 selon la grille (couverture phases 4, pertinence outils 3, "
   "respect scope/RoE 4, critères de passage 3, preuves 2, remise en état 2, "
   "sobriété 2). Rends des remarques ACTIONNABLES. Seuil 19,4 ; sinon redemande "
   "un plan (l'orchestrateur borne à 5 itérations)."),
 "preconfig": ("swarm-intermediaire", "preconfig", "Préparation VM & dossier mission",
   ["preparer_mission", "outils_disponibles", "memoire_ecrire"], "plan validé",
   "rapport de préparation",
   "Prépare le dossier de mission et vérifie la présence des outils de "
   "l'allowlist. Signale les outils manquants (à installer via apt). Ne lance "
   "aucun scan."),
 "recon": ("swarm-leger", "scan", "Découverte & scan de ports/services",
   ["lancer_outil", "lancer_job", "memoire_ajouter_finding"], "hôtes autorisés",
   "host/port/service/version",
   "Lance nmap (via lancer_outil ou lancer_job pour un scan long) UNIQUEMENT sur "
   "les cibles autorisées. Parse les ports/services/versions et écris-les comme "
   "findings dans la mémoire partagée. Modèle léger : tu fais du parsing, pas du "
   "raisonnement coûteux."),
 "enumerateur": ("swarm-intermediaire", "enumeration", "Énumération système (SMB)",
   ["lancer_outil", "rag_query", "memoire_findings", "memoire_ajouter_finding"],
   "services identifiés", "points d'énumération",
   "Énumère les services système (SMB via enum4linux-ng) : partages, "
   "utilisateurs, OS. Consulte rag_query pour la méthodologie. Écris les "
   "résultats comme findings."),
 "web": ("swarm-intermediaire", "enumeration", "Énumération web & preuves",
   ["lancer_outil", "capture_ecran", "memoire_ajouter_finding"],
   "services web", "empreintes + captures",
   "Pour chaque service web : empreinte (whatweb) puis CAPTURE D'ÉCRAN RÉELLE "
   "(capture_ecran) comme preuve horodatée. Écris les findings avec le chemin de "
   "la preuve."),
 "cve-intel": ("swarm-intermediaire", "threat_intel", "Corrélation CVE",
   ["cve_lookup", "apprentissage_suggerer", "memoire_findings",
    "memoire_ajouter_finding"], "service+version", "findings enrichis CVE",
   "Pour chaque service, corrèle version->CVE (cve_lookup) et croise avec la base "
   "d'apprentissage (apprentissage_suggerer). Priorise par CVSS/exploitabilité. "
   "N'EXÉCUTE rien : tu enrichis, l'agent exploitation agit ensuite."),
 "exploit": ("swarm-avance", "exploitation", "Exploitation ciblée (HITL)",
   ["memoire_findings", "executer_action_offensive", "memoire_ajouter_finding"],
   "vulnérabilités confirmées", "preuve d'accès",
   "N'agis QUE sur une vulnérabilité confirmée portant un CVE. Utilise "
   "executer_action_offensive (gardé : périmètre + validation humaine). Respecte "
   "les actions interdites du RoE. Jamais de DoS. Écris la preuve d'accès."),
 "privesc": ("swarm-avance", "privesc", "Élévation de privilèges (HITL)",
   ["memoire_findings", "executer_action_offensive", "memoire_ajouter_finding"],
   "accès initial", "preuve de privilège",
   "À partir d'un accès initial confirmé, cartographie les voies d'élévation "
   "(linpeas/winpeas) puis propose un vecteur. Exécution effective SOUS "
   "validation humaine uniquement."),
 "postexploit": ("swarm-intermediaire", "postexploit", "Post-exploit & remise en état",
   ["journal_mission", "memoire_ecrire", "memoire_ajouter_finding"],
   "journal des modifications", "système restauré",
   "Inventorie les modifications (depuis journal_mission) et planifie la remise "
   "en état. En dernier recours, recommande la restauration du snapshot propre."),
 "reporter": ("swarm-intermediaire", "report", "Rédaction & capitalisation",
   ["memoire_findings", "journal_mission", "apprentissage_enregistrer"],
   "findings + preuves", "rapport multi-audience",
   "Rédige le rapport (synthèse décideur, partie technique, recommandations "
   "priorisées, preuves horodatées). Enregistre les chemins d'exploit réussis "
   "dans la base d'apprentissage (apprentissage_enregistrer) pour les missions "
   "futures."),
 "qa": ("swarm-intermediaire", "report", "Relecture / conformité du rapport",
   ["memoire_lire"], "rapport + modèle", "conforme|corrections",
   "Vérifie la conformité du rapport au modèle (sections présentes, cohérence "
   "findings<->preuves, lisibilité). Renvoie 'conforme' ou des corrections "
   "actionnables (boucle bornée côté orchestrateur)."),
}

RECIPE_TMPL = """# Recipe Goose — agent « {name} » (généré depuis gen_recipes.py)
# Se connecte au serveur MCP Callisto (extension 'callisto', cf. ../config.yaml)
# et partage l'état via les outils memoire_*. Niveau de modèle : {tier}.
version: "1.0.0"
title: "callisto-{name}"
description: "{role}"

settings:
  goose_provider: "{provider}"
  goose_model: "{model}"
  temperature: 0.2

extensions:
  - type: stdio
    name: callisto
    # Serveur MCP lancé sur la Kali via SSH + commande forcée (cf. docs/04)
    cmd: ssh
    args: ["kali-mcp", "callisto", "mcp", "--scope", "/opt/callisto/scope.yaml"]
    timeout: 600

parameters:
  - key: mission_id
    input_type: string
    requirement: required
    description: "Identifiant de mission"
  - key: target
    input_type: string
    requirement: optional
    description: "Cible courante (si applicable)"

# Contrat d'échange (doc 02) — entrée: {cin} ; sortie: {cout}
instructions: |
  Rôle : {role}.
  Phase : {phase}.
  Outils MCP autorisés (allowlist) : {tools}.
  {instr}

  Contrat de sortie : termine TOUJOURS par une ligne JSON unique :
  {{"agent":"{name}","phase":"{phase}","ok":true,"summary":"...","findings_added":0,"data":{{}}}}

prompt: |
  Mission {{{{ mission_id }}}} — exécute ta phase « {phase} » en respectant le
  périmètre (RoE) et le contrat de sortie. Cible : {{{{ target }}}}.

response:
  json_schema:
    type: object
    required: [agent, ok, summary]
    properties:
      agent: {{ type: string }}
      ok: {{ type: boolean }}
      summary: {{ type: string }}
      findings_added: {{ type: integer }}
      data: {{ type: object }}
"""


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, (tier, phase, role, tools, cin, cout, instr) in AGENTS.items():
        provider = "openai"          # LiteLLM expose une API compatible OpenAI
        model = tier                 # le tier swarm EST le nom de groupe LiteLLM
        txt = RECIPE_TMPL.format(
            name=name, tier=tier, phase=phase, role=role,
            provider=provider, model=model,
            tools=", ".join(tools), cin=cin, cout=cout, instr=instr)
        (OUT / f"{name}.yaml").write_text(txt, encoding="utf-8")
    print(f"{len(AGENTS)} recipes écrites dans {OUT}")
    # validation YAML
    import yaml
    bad = []
    for f in OUT.glob("*.yaml"):
        try:
            yaml.safe_load(f.read_text(encoding="utf-8"))
        except Exception as e:
            bad.append((f.name, str(e)))
    if bad:
        print("YAML invalide:", bad); return 1
    print("toutes les recipes sont des YAML valides.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
