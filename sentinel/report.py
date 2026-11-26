"""Markdown and JSON reports."""
from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime

ICON = {"critical": "🔴 CRITIQUE", "high": "🟠 ÉLEVÉE", "medium": "🟡 MOYENNE", "low": "⚪ FAIBLE"}


def markdown(findings: list, stats: dict, ai_text: str | None = None, ai_note: str | None = None) -> str:
    lines = [
        "# Rapport Log Sentinel",
        "",
        f"_Généré le {datetime.now().strftime('%d/%m/%Y à %H:%M')}_",
        "",
        "## Vue d'ensemble",
        "",
        "| Indicateur | Valeur |",
        "|---|---|",
        f"| Événements pare-feu | {stats['firewall_events']} |",
        f"| Paquets bloqués | {stats['blocked']} |",
        f"| Événements SSH | {stats['auth_events']} |",
        f"| Échecs SSH | {stats['ssh_failures']} |",
        f"| Connexions SSH réussies | {stats['ssh_success']} |",
    ]
    if stats.get("period"):
        lines.append(f"| Période | {stats['period'][0]} → {stats['period'][1]} |")
    if stats.get("top_blocked_ports"):
        ports = ", ".join(f"{p} ({n})" for p, n in stats["top_blocked_ports"])
        lines.append(f"| Ports les plus visés | {ports} |")

    lines += ["", f"## Détections ({len(findings)})", ""]
    if not findings:
        lines.append("Aucune détection sur la période. ✅")
    for i, f in enumerate(findings, 1):
        lines += [
            f"### {i}. {ICON[f.severity]} · {f.kind} · `{f.source}`",
            "",
            f"**Constat :** {f.summary}",
            "",
            f"**Action recommandée :** {f.recommendation}",
            "",
            "<details><summary>Éléments de preuve</summary>",
            "",
            "```json",
            json.dumps(f.evidence, ensure_ascii=False, indent=2),
            "```",
            "</details>",
            "",
        ]

    lines += ["## Analyse IA", ""]
    if ai_text:
        lines += ["_Analyse produite par Claude à partir des détections pseudonymisées "
                  "(aucune adresse ni aucun compte réel n'a été envoyé)._", "", ai_text]
    else:
        lines.append(f"_Non exécutée : {ai_note or 'option --ai non utilisée'}._")
    return "\n".join(lines) + "\n"


def to_json(findings: list, stats: dict) -> str:
    return json.dumps({"stats": stats, "findings": [asdict(f) for f in findings]},
                      ensure_ascii=False, indent=2, default=str)
