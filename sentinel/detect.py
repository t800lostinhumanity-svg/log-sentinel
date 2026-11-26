"""Rule-based detections. They run locally and never need the network.

Each detection returns ``Finding`` objects with a severity, the evidence and
a recommended action, so the report is useful even without AI.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Iterable

from .netutil import is_internal
from .parsers import AuthEvent, FirewallEvent

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Thresholds:
    scan_ports: int = 15                # distinct destination ports
    scan_window: timedelta = timedelta(minutes=5)
    brute_attempts: int = 8             # failed SSH logins
    brute_window: timedelta = timedelta(minutes=10)
    noisy_blocks: int = 100             # blocked packets from one source


@dataclass
class Finding:
    kind: str
    severity: str
    source: str
    summary: str
    evidence: dict = field(default_factory=dict)
    recommendation: str = ""


def _external(ip: str) -> bool:
    return not is_internal(ip)


def _sliding_max(times: list, window: timedelta) -> int:
    """Largest number of events inside any window of the given length."""
    times = sorted(times)
    best, start = 0, 0
    for end in range(len(times)):
        while times[end] - times[start] > window:
            start += 1
        best = max(best, end - start + 1)
    return best


def detect_port_scans(events: Iterable[FirewallEvent], t: Thresholds) -> list[Finding]:
    by_src: dict[str, list[FirewallEvent]] = defaultdict(list)
    for ev in events:
        if ev.action in ("block", "reject") and ev.dst_port is not None:
            by_src[ev.src].append(ev)
    findings = []
    for src, evs in by_src.items():
        evs.sort(key=lambda e: e.time)
        best_ports: set[int] = set()
        start = 0
        for end in range(len(evs)):
            while evs[end].time - evs[start].time > t.scan_window:
                start += 1
            ports = {e.dst_port for e in evs[start:end + 1]}
            if len(ports) > len(best_ports):
                best_ports = ports
        if len(best_ports) >= t.scan_ports:
            targets = sorted({e.dst for e in evs})
            findings.append(Finding(
                kind="port_scan",
                severity="high" if _external(src) else "medium",
                source=src,
                summary=f"{len(best_ports)} ports différents sondés en moins de "
                        f"{int(t.scan_window.total_seconds() // 60)} min",
                evidence={"ports_sample": sorted(best_ports)[:20], "targets": targets[:5],
                          "first_seen": evs[0].time.isoformat(), "last_seen": evs[-1].time.isoformat()},
                recommendation="Vérifier qu'aucun port sondé n'est ouvert vers l'extérieur ; "
                               "bloquer la source sur le WAN (alias pfBlockerNG ou règle dédiée).",
            ))
    return findings


def detect_ssh_bruteforce(events: Iterable[AuthEvent], t: Thresholds) -> list[Finding]:
    fails: dict[str, list[AuthEvent]] = defaultdict(list)
    success: dict[str, list[AuthEvent]] = defaultdict(list)
    for ev in events:
        (success if ev.outcome == "accepted" else fails)[ev.src].append(ev)
    findings = []
    for src, evs in fails.items():
        peak = _sliding_max([e.time for e in evs], t.brute_window)
        if peak < t.brute_attempts:
            continue
        last_fail = max(e.time for e in evs)
        later_ok = [e for e in success.get(src, []) if e.time >= min(e.time for e in evs)]
        users = sorted({e.user for e in evs})
        if later_ok:
            ok = later_ok[0]
            findings.append(Finding(
                kind="ssh_bruteforce_success",
                severity="critical",
                source=src,
                summary=f"{len(evs)} échecs SSH puis connexion RÉUSSIE au compte « {ok.user} » sur {ok.host}",
                evidence={"failed_attempts": len(evs), "users_tried": users[:10],
                          "accepted_user": ok.user, "accepted_at": ok.time.isoformat(), "host": ok.host},
                recommendation="Considérer le compte comme compromis : couper la session, changer le mot de passe, "
                               "vérifier les connexions et les modifications récentes, isoler la machine si besoin.",
            ))
        else:
            findings.append(Finding(
                kind="ssh_bruteforce",
                severity="high" if peak >= t.brute_attempts * 3 else "medium",
                source=src,
                summary=f"{len(evs)} échecs SSH (pic de {peak} en "
                        f"{int(t.brute_window.total_seconds() // 60)} min), {len(users)} comptes essayés",
                evidence={"failed_attempts": len(evs), "peak_in_window": peak, "users_tried": users[:10],
                          "last_attempt": last_fail.isoformat()},
                recommendation="Désactiver l'authentification SSH par mot de passe (clés uniquement), "
                               "activer fail2ban et ne pas exposer SSH sur Internet.",
            ))
    return findings


def detect_noisy_sources(events: Iterable[FirewallEvent], t: Thresholds,
                         already: set[str]) -> list[Finding]:
    counts: dict[str, int] = defaultdict(int)
    for ev in events:
        if ev.action in ("block", "reject"):
            counts[ev.src] += 1
    return [
        Finding(kind="noisy_source", severity="low", source=src,
                summary=f"{n} paquets bloqués",
                evidence={"blocked_packets": n},
                recommendation="Surveiller ; ajouter à une liste de blocage si la source persiste.")
        for src, n in sorted(counts.items(), key=lambda kv: -kv[1])
        if n >= t.noisy_blocks and src not in already
    ]


def run_all(fw: list[FirewallEvent], auth: list[AuthEvent], t: Thresholds | None = None) -> list[Finding]:
    t = t or Thresholds()
    findings = detect_port_scans(fw, t) + detect_ssh_bruteforce(auth, t)
    findings += detect_noisy_sources(fw, t, {f.source for f in findings})
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.source))


def stats(fw: list[FirewallEvent], auth: list[AuthEvent]) -> dict:
    blocked = [e for e in fw if e.action in ("block", "reject")]
    ports: dict[int, int] = defaultdict(int)
    for e in blocked:
        if e.dst_port is not None:
            ports[e.dst_port] += 1
    times = [e.time for e in fw] + [e.time for e in auth]
    return {
        "firewall_events": len(fw),
        "blocked": len(blocked),
        "auth_events": len(auth),
        "ssh_failures": sum(1 for e in auth if e.outcome != "accepted"),
        "ssh_success": sum(1 for e in auth if e.outcome == "accepted"),
        "top_blocked_ports": sorted(ports.items(), key=lambda kv: -kv[1])[:5],
        "period": (min(times).isoformat(), max(times).isoformat()) if times else None,
    }
