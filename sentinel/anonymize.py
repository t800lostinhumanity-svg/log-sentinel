"""Pseudonymisation before anything leaves the machine.

IP addresses, user names and host names are replaced by stable tokens
(IP-1, USER-1, HOST-1...). Only the tokens are sent to the AI; the mapping
stays local so the answer can be translated back.

Private addresses keep a hint of their nature ("IP-INT-3") so the AI can
still tell an internal machine from an outside attacker.
"""
from __future__ import annotations

import json
import re
from ipaddress import ip_address

from .netutil import is_internal

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class Pseudonymizer:
    def __init__(self) -> None:
        self.forward: dict[str, str] = {}
        self.counters: dict[str, int] = {}

    def _token(self, kind: str, value: str) -> str:
        if value not in self.forward:
            self.counters[kind] = self.counters.get(kind, 0) + 1
            self.forward[value] = f"{kind}-{self.counters[kind]}"
        return self.forward[value]

    def ip(self, value: str) -> str:
        try:
            ip_address(value)
        except ValueError:
            return value
        return self._token("IP-INT" if is_internal(value) else "IP-EXT", value)

    def user(self, value: str) -> str:
        return self._token("USER", value)

    def host(self, value: str) -> str:
        return self._token("HOST", value)

    def text(self, value: str) -> str:
        return IP_RE.sub(lambda m: self.ip(m.group(0)), value)

    def restore(self, value: str) -> str:
        """Put the real values back into a text written with tokens."""
        for real, token in sorted(self.forward.items(), key=lambda kv: -len(kv[1])):
            value = re.sub(rf"\b{re.escape(token)}\b", real, value)
        return value


def pseudonymize_findings(findings: list, p: Pseudonymizer) -> list[dict]:
    """Return JSON-ready copies of the findings with every identifier replaced."""
    out = []
    for f in findings:
        ev = json.loads(json.dumps(f.evidence))
        for key in ("users_tried",):
            if key in ev:
                ev[key] = [p.user(u) for u in ev[key]]
        if "accepted_user" in ev:
            ev["accepted_user"] = p.user(ev["accepted_user"])
        if "host" in ev:
            ev["host"] = p.host(ev["host"])
        if "targets" in ev:
            ev["targets"] = [p.ip(t) for t in ev["targets"]]
        summary = p.text(f.summary)
        names = []
        if "host" in f.evidence:
            names.append((f.evidence["host"], ev["host"]))
        if "accepted_user" in f.evidence:
            names.append((f.evidence["accepted_user"], ev["accepted_user"]))
        # longest first, whole words only: "backup" must not eat into "srv-backup"
        for real, token in sorted(names, key=lambda n: -len(n[0])):
            summary = re.sub(rf"(?<![\w-]){re.escape(real)}(?![\w-])", token, summary)
        out.append({"kind": f.kind, "severity": f.severity, "source": p.ip(f.source),
                    "summary": summary, "evidence": ev})
    return out
