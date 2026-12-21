"""Service Connaissance / RAG (doc 08 §8.12) — version hors-ligne.

Les autres agents interrogent ce corpus (méthodologies MITRE ATT&CK, OWASP WSTG,
PTES, man-pages) au lieu de charger le savoir dans chaque prompt → économie de
tokens. Implémentation hors-ligne par mots-clés ; remplaçable par un vrai moteur
vectoriel sans changer l'interface `query()`.
"""
from __future__ import annotations

_CORPUS = {
    "smb": "SMB/Samba : énumérer partages et utilisateurs (enum4linux-ng), "
           "vérifier null sessions, corréler version→CVE (ex. usermap script).",
    "http": "Web (OWASP WSTG) : empreinte (whatweb), découverte de contenu "
            "(gobuster/ffuf), vulnérabilités (nikto/nuclei), capture de preuve.",
    "ftp": "FTP : bannière+version, accès anonyme, corréler version→CVE "
           "(ex. backdoor vsftpd 2.3.4).",
    "ssh": "SSH : bannière+version, politiques d'auth, énumération d'utilisateurs "
           "selon version ; pas de brute-force hors RoE.",
    "privesc": "Élévation (PTES post-exploit) : linpeas/winpeas, SUID, sudo, "
               "noyau, tâches planifiées ; validation humaine avant l'élévation.",
    "report": "Rapport multi-audience (synthèse décideur, partie technique, "
              "recommandations priorisées, preuves horodatées).",
}


class RagCorpus:
    def __init__(self, extra: dict | None = None):
        self._c = dict(_CORPUS)
        if extra:
            self._c.update(extra)

    def query(self, topic: str, *, limit: int = 3) -> list[str]:
        t = (topic or "").lower()
        hits = [v for k, v in self._c.items() if k in t or t in k]
        if not hits:  # recherche par mot-clé dans le contenu
            hits = [v for v in self._c.values() if any(w in v.lower() for w in t.split())]
        return hits[:limit]
