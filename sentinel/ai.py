"""Optional AI analysis with Claude.

Only pseudonymised findings and statistics are sent: never raw log lines,
never real IP addresses, user names or host names. The answer is translated
back locally with the Pseudonymizer mapping.
"""
from __future__ import annotations

import json

from .anonymize import Pseudonymizer, pseudonymize_findings

MODEL = "claude-opus-5-5"

SYSTEM = """Tu es analyste SOC niveau 2 dans une petite entreprise.
Tu reçois des détections produites par des règles sur les journaux d'un pare-feu pfSense et d'un serveur SSH.
Les identifiants sont pseudonymisés : IP-EXT-n = adresse publique, IP-INT-n = adresse du réseau interne,
USER-n = compte, HOST-n = machine. Réutilise ces jetons tels quels, n'invente jamais de vraie adresse.

Rédige en français un rapport d'incident court, en Markdown, avec ces sections :
1. Synthèse (3 phrases maximum, compréhensible par un dirigeant)
2. Priorités (liste numérotée, de la plus urgente à la moins urgente, avec la raison)
3. Actions immédiates (commandes ou réglages concrets pfSense / Linux / Windows)
4. Hypothèses et points à vérifier (ce que les données ne permettent pas d'affirmer)
Base-toi uniquement sur les données fournies. Si une détection paraît être un faux positif, dis-le."""


class AIUnavailable(Exception):
    """The AI step could not run; the caller keeps the rule-based report."""


def analyse(findings: list, stats: dict) -> tuple[str, dict]:
    """Return (markdown analysis with real values restored, what was sent)."""
    try:
        import anthropic
    except ImportError as exc:  # optional dependency
        raise AIUnavailable("le paquet « anthropic » n'est pas installé (pip install anthropic)") from exc

    p = Pseudonymizer()
    payload = {
        "detections": pseudonymize_findings(findings, p),
        "statistiques": {
            **{k: v for k, v in stats.items() if k != "top_blocked_ports"},
            "top_ports_bloques": stats.get("top_blocked_ports", []),
        },
    }
    client = anthropic.Anthropic()
    try:
        response = client.beta.messages.create(
            model=MODEL,
            max_tokens=16000,
            system=SYSTEM,
            output_config={"effort": "medium"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            messages=[{"role": "user",
                       "content": "Détections à analyser :\n```json\n"
                                  + json.dumps(payload, ensure_ascii=False, indent=2) + "\n```"}],
        )
    except anthropic.AuthenticationError as exc:
        raise AIUnavailable("clé API absente ou invalide (variable ANTHROPIC_API_KEY)") from exc
    except anthropic.RateLimitError as exc:
        raise AIUnavailable("limite de débit atteinte, réessayer plus tard") from exc
    except anthropic.APIStatusError as exc:
        raise AIUnavailable(f"erreur de l'API ({exc.status_code})") from exc
    except anthropic.APIConnectionError as exc:
        raise AIUnavailable("pas de connexion à l'API") from exc

    if response.stop_reason == "refusal":
        raise AIUnavailable("la demande a été refusée par le modèle")
    text = "".join(block.text for block in response.content if block.type == "text")
    if response.stop_reason == "max_tokens":
        text += "\n\n_(analyse tronquée)_"
    return p.restore(text), payload
