# 🛡️ Log Sentinel

[![tests](https://github.com/t800lostinhumanity-svg/log-sentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/t800lostinhumanity-svg/log-sentinel/actions/workflows/tests.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License: MIT](https://img.shields.io/badge/license-MIT-green)

**Detect attacks in pfSense and SSH logs, then let AI write the incident report, without sending a single real IP address.**

Part of my homelab ([homelab-proxmox](https://github.com/t800lostinhumanity-svg/homelab-proxmox)): pfSense forwards its firewall logs and the Linux servers their SSH logs to a Debian box, where Log Sentinel runs every hour.

> 🇫🇷 Analyse les journaux pfSense et SSH, détecte scans de ports et attaques par force brute, et produit un rapport d'incident en français. L'IA (Claude) n'est utilisée qu'en option, sur des données **pseudonymisées**. Version française plus bas.

---

## Why

Small companies collect logs but nobody reads them. AI can turn hundreds of lines into a clear "what happened, what to do first" report — but sending raw logs to a cloud API leaks internal addresses, user names and server names.

Log Sentinel splits the job:

1. **Local, rule-based detection** — deterministic, explainable, works offline.
2. **Privacy-preserving AI analysis (optional)** — only the *findings* are sent, with every IP, account and host replaced by a token (`IP-EXT-1`, `USER-2`, `HOST-1`). The answer is translated back locally.

```mermaid
flowchart LR
    A[pfSense filterlog] --> P[Parsers]
    B[SSH auth.log] --> P
    P --> D[Rule-based detections]
    D --> R[Markdown / JSON report]
    D --> N[Pseudonymizer<br/>IP-EXT-1, USER-1, HOST-1]
    N -- tokens only --> C[(Claude API)]
    C -- analysis with tokens --> N2[Restore real values locally]
    N2 --> R
```

## What it detects

| Detection | Rule (defaults) | Severity |
|---|---|---|
| **Port scan** | one source probes ≥ 15 distinct ports within 5 min (blocked traffic) | high (outside source), medium (internal) |
| **SSH brute force** | ≥ 8 failed logins within 10 min from one source | medium / high |
| **SSH brute force followed by a successful login** | same source then logs in | **critical** — the account must be treated as compromised |
| **Noisy source** | ≥ 100 blocked packets | low |

Every finding comes with its evidence (ports, accounts tried, timestamps) and a concrete recommendation.

## Quick start

```bash
git clone https://github.com/t800lostinhumanity-svg/log-sentinel
cd log-sentinel

# rule-based report on the synthetic sample logs (no dependency needed)
python3 -m sentinel samples/*.log --year 2026

# see exactly what would be sent to the AI (nothing is sent)
python3 -m sentinel samples/*.log --year 2026 --dry-run-ai

# full report with the AI analysis
pip install -r requirements.txt
export ANTHROPIC_API_KEY=...
python3 -m sentinel samples/*.log --year 2026 --ai -o report.md
```

Example outputs: [rule-based report](docs/example-report.md) · [what the AI receives](docs/example-ai-payload.json).

### Options

| Option | Purpose |
|---|---|
| `-o report.md` | write the Markdown report to a file |
| `--json findings.json` | also export the findings as JSON (for a SIEM or a dashboard) |
| `--ai` | add the Claude analysis (needs `ANTHROPIC_API_KEY`) |
| `--dry-run-ai` | print the pseudonymised payload and stop |
| `--scan-ports N`, `--brute-attempts N` | tune the thresholds |
| `--fail-on critical` | exit code 2 when a finding reaches that level — handy for alerting |

If the AI step fails (no key, no network, rate limit), the rule-based report is still written.

## Deploy it in the homelab

1. **pfSense** → *Status › System Logs › Settings*: enable remote logging of *Firewall events* to the Debian VM (UDP 514).
2. **Debian VM** (management VLAN): let `rsyslog` receive them, e.g. in `/etc/rsyslog.d/10-pfsense.conf`:
   ```
   module(load="imudp")
   input(type="imudp" port="514")
   if $programname == 'filterlog' then /var/log/pfsense/filterlog.log
   & stop
   ```
   and forward each server's `auth.log` the same way (or read it locally).
3. **Run every hour** with cron and alert on critical findings:
   ```
   0 * * * * cd /opt/log-sentinel && python3 -m sentinel /var/log/pfsense/filterlog.log /var/log/auth.log -o /var/www/reports/latest.md --fail-on critical || /usr/local/bin/notify-admin
   ```
4. Rotate the logs with `logrotate` so each run reads a bounded window.

## Security & privacy choices

- **Raw log lines never leave the machine.** Only aggregated findings are sent, after pseudonymisation; a unit test checks that no real IP, account or host name reaches the payload.
- **Internal vs external is kept**: `IP-INT-n` for RFC 1918 addresses, `IP-EXT-n` for the rest, so the AI can still reason about the threat.
- **The AI is optional**: detection is deterministic and auditable; the AI only explains and prioritises.
- **Model**: Claude Opus 5.5 via the official Anthropic Python SDK, with a server-side fallback model enabled in case a security-related request is declined.
- **No secrets in the repo**: the API key comes from the environment.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

Sample logs are fully synthetic (documentation IP ranges, RFC 5737) and reproducible: `python3 samples/generate.py`.

## Roadmap

- [ ] Windows Security events (4625 failed logons, 4720 account created) from the domain controller
- [ ] Zabbix integration: push the number of critical findings as an item and trigger
- [ ] Geo/ASN enrichment of outside sources
- [ ] HTML dashboard of the last 30 days

---

## 🇫🇷 En français

**Log Sentinel** lit les journaux du pare-feu pfSense et des serveurs SSH, détecte localement les scans de ports et les attaques par force brute (et surtout celles qui **réussissent**), puis produit un rapport d'incident en français.

L'analyse par IA est **optionnelle** et respecte la confidentialité : seules les détections sont envoyées, avec les adresses, les comptes et les noms de machines remplacés par des jetons. La réponse est retraduite en local. C'est exactement ce que je veux apporter aux entreprises : **utiliser l'IA, sans mettre leurs données en danger**.

**Auteur :** Antoine Ricci — Technicien Systèmes & Réseaux (TSSR) · IA × cybersécurité · [LinkedIn](https://www.linkedin.com/in/antoine-ricci-389471452/)

Licence MIT.
