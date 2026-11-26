"""Generate realistic, fully synthetic sample logs for demos and tests.

Outside addresses come from the documentation ranges (RFC 5737:
192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), so no real host appears.

Scenarios written:
- 203.0.113.45  port scan of the WAN (blocked)
- 198.51.100.23 SSH brute force that fails
- 192.0.2.77    SSH brute force that SUCCEEDS on the "backup" account
- background noise: normal traffic, a few stray blocks, normal logins
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

HERE = Path(__file__).parent
rng = random.Random(42)
START = datetime(2026, 11, 26, 9, 0, 0)


def ts(t: datetime) -> str:
    # syslog pads single-digit days with a space: "Nov  6 09:00:00"
    return f"{t.strftime('%b')} {t.day:>2} {t.strftime('%H:%M:%S')}"


def filterlog(t, action, proto, src, dst, sport, dport, iface="vtnet0", direction="in"):
    pid = {"tcp": 6, "udp": 17}[proto]
    csv = (f"5,,,1000000103,{iface},match,{action},{direction},4,0x0,,64,{rng.randint(1000, 65000)},0,DF,"
           f"{pid},{proto},60,{src},{dst},{sport},{dport},0")
    if proto == "tcp":
        csv += ",S,123456789,,64240,,mss;sackOK;TS;nop;wscale"
    return f"{ts(t)} pfsense filterlog[4242]: {csv}"


def sshd(t, host, msg):
    return f"{ts(t)} {host} sshd[{rng.randint(1000, 9999)}]: {msg}"


def main() -> None:
    fw, auth = [], []
    wan = "203.0.113.10"   # our public IP (documentation range)

    # background: normal outbound traffic and a few stray blocks
    for i in range(400):
        t = START + timedelta(seconds=rng.randint(0, 3 * 3600))
        src = f"192.168.20.{rng.randint(100, 140)}"
        fw.append((t, filterlog(t, "pass", "tcp", src, f"198.51.100.{rng.randint(1, 250)}",
                                rng.randint(40000, 60000), rng.choice([443, 443, 443, 80, 53]),
                                iface="vtnet1.20", direction="out")))
    for i in range(60):
        t = START + timedelta(seconds=rng.randint(0, 3 * 3600))
        src = f"198.51.100.{rng.randint(100, 200)}"
        fw.append((t, filterlog(t, "block", "tcp", src, wan, rng.randint(40000, 60000),
                                rng.choice([23, 445, 3389, 22]))))

    # scenario 1: port scan, 120 ports in about 2 minutes
    t0 = START + timedelta(minutes=37)
    ports = rng.sample(range(1, 10000), 120) + [22, 80, 443, 3389, 445]
    for k, port in enumerate(ports):
        t = t0 + timedelta(seconds=k)
        fw.append((t, filterlog(t, "block", "tcp", "203.0.113.45", wan, rng.randint(40000, 60000), port)))

    # normal logins
    for k in range(5):
        t = START + timedelta(minutes=10 + 30 * k)
        auth.append((t, sshd(t, "srv-files", f"Accepted publickey for antoine from 192.168.30.5 port {rng.randint(40000, 60000)} ssh2")))

    # scenario 2: failed brute force
    users = ["root", "admin", "test", "oracle", "ubuntu", "pi", "postgres", "git"]
    t0 = START + timedelta(minutes=70)
    for k in range(40):
        t = t0 + timedelta(seconds=7 * k)
        u = rng.choice(users)
        msg = (f"Failed password for invalid user {u} from 198.51.100.23 port {rng.randint(40000, 60000)} ssh2"
               if u not in ("root",) else f"Failed password for root from 198.51.100.23 port {rng.randint(40000, 60000)} ssh2")
        auth.append((t, sshd(t, "srv-files", msg)))

    # scenario 3: brute force that succeeds
    t0 = START + timedelta(minutes=125)
    for k in range(14):
        t = t0 + timedelta(seconds=11 * k)
        auth.append((t, sshd(t, "srv-backup", f"Failed password for backup from 192.0.2.77 port {rng.randint(40000, 60000)} ssh2")))
    t = t0 + timedelta(seconds=11 * 14 + 4)
    auth.append((t, sshd(t, "srv-backup", f"Accepted password for backup from 192.0.2.77 port {rng.randint(40000, 60000)} ssh2")))

    for name, rows in (("pfsense-filterlog.log", fw), ("auth.log", auth)):
        rows.sort(key=lambda r: r[0])
        (HERE / name).write_text("\n".join(r[1] for r in rows) + "\n", encoding="utf-8")
        print(f"{name}: {len(rows)} lignes")


if __name__ == "__main__":
    main()
