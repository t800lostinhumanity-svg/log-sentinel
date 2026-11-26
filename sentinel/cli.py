"""Command line: python -m sentinel <log files> [options]"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta

from . import detect, report
from .parsers import iter_files, read_events


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="sentinel",
        description="Analyse des journaux pfSense et SSH : détections locales + rapport IA optionnel.")
    ap.add_argument("logs", nargs="+", help="fichiers de journaux (filterlog, auth.log)")
    ap.add_argument("-o", "--output", help="fichier Markdown de sortie (défaut : affichage)")
    ap.add_argument("--json", help="écrire aussi les détections en JSON dans ce fichier")
    ap.add_argument("--ai", action="store_true",
                    help="ajouter une analyse Claude (données pseudonymisées, clé ANTHROPIC_API_KEY requise)")
    ap.add_argument("--dry-run-ai", action="store_true",
                    help="afficher exactement ce qui serait envoyé à l'IA, sans l'envoyer")
    ap.add_argument("--year", type=int, default=datetime.now().year,
                    help="année des journaux syslog (ils ne la contiennent pas)")
    ap.add_argument("--scan-ports", type=int, default=15, help="seuil de ports distincts pour un scan")
    ap.add_argument("--brute-attempts", type=int, default=8, help="seuil d'échecs SSH pour une attaque")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                    help="code de sortie 2 si une détection atteint ce niveau (pour l'automatisation)")
    args = ap.parse_args(argv)

    fw, auth = read_events(iter_files(args.logs), args.year)
    t = detect.Thresholds(scan_ports=args.scan_ports, brute_attempts=args.brute_attempts,
                          scan_window=timedelta(minutes=5), brute_window=timedelta(minutes=10))
    findings = detect.run_all(fw, auth, t)
    stats = detect.stats(fw, auth)

    if args.dry_run_ai:
        from .anonymize import Pseudonymizer, pseudonymize_findings
        print(json.dumps(pseudonymize_findings(findings, Pseudonymizer()), ensure_ascii=False, indent=2))
        return 0

    ai_text = ai_note = None
    if args.ai:
        if not findings:
            ai_note = "aucune détection à analyser"
        else:
            from .ai import AIUnavailable, analyse
            try:
                ai_text, _ = analyse(findings, stats)
            except AIUnavailable as exc:
                ai_note = str(exc)
                print(f"[sentinel] analyse IA indisponible : {exc}", file=sys.stderr)

    md = report.markdown(findings, stats, ai_text, ai_note)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(md)
        print(f"[sentinel] {len(findings)} détection(s) · rapport : {args.output}", file=sys.stderr)
    else:
        print(md)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(report.to_json(findings, stats))

    if args.fail_on:
        limit = detect.SEVERITY_ORDER[args.fail_on]
        if any(detect.SEVERITY_ORDER[f.severity] <= limit for f in findings):
            return 2
    return 0
