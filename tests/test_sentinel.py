import json
import unittest
from datetime import timedelta
from pathlib import Path

from sentinel import detect
from sentinel.anonymize import Pseudonymizer, pseudonymize_findings
from sentinel.cli import main
from sentinel.parsers import iter_files, parse_auth, parse_filterlog, read_events

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
LOGS = [str(SAMPLES / "pfsense-filterlog.log"), str(SAMPLES / "auth.log")]


class ParserTests(unittest.TestCase):
    def test_filterlog_tcp(self):
        line = ("Nov 26 09:37:00 pfsense filterlog[4242]: 5,,,1000000103,vtnet0,match,block,in,4,0x0,,64,"
                "1234,0,DF,6,tcp,60,203.0.113.45,203.0.113.10,51515,3389,0,S,1,,64240,,mss")
        ev = parse_filterlog(line, 2026)
        self.assertEqual((ev.action, ev.proto, ev.src, ev.dst_port), ("block", "tcp", "203.0.113.45", 3389))

    def test_filterlog_ignores_ipv6_and_garbage(self):
        self.assertIsNone(parse_filterlog("Nov 26 09:37:00 pfsense filterlog[1]: 5,,,1,vtnet0,match,block,in,6,0x00", 2026))
        self.assertIsNone(parse_filterlog("not a log line", 2026))

    def test_auth_variants(self):
        a = parse_auth("Nov 26 10:00:00 srv sshd[1]: Failed password for invalid user pi from 198.51.100.23 port 5 ssh2", 2026)
        b = parse_auth("Nov 26 10:00:01 srv sshd[1]: Accepted publickey for antoine from 192.168.30.5 port 5 ssh2", 2026)
        self.assertEqual((a.outcome, a.user), ("invalid_user", "pi"))
        self.assertEqual((b.outcome, b.user, b.src), ("accepted", "antoine", "192.168.30.5"))


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fw, cls.auth = read_events(iter_files(LOGS), 2026)
        cls.findings = detect.run_all(cls.fw, cls.auth)
        cls.by_kind = {(f.kind, f.source): f for f in cls.findings}

    def test_port_scan_found(self):
        f = self.by_kind[("port_scan", "203.0.113.45")]
        self.assertEqual(f.severity, "high")

    def test_failed_bruteforce(self):
        f = self.by_kind[("ssh_bruteforce", "198.51.100.23")]
        self.assertIn(f.severity, ("medium", "high"))

    def test_successful_bruteforce_is_critical_and_first(self):
        f = self.by_kind[("ssh_bruteforce_success", "192.0.2.77")]
        self.assertEqual(f.severity, "critical")
        self.assertEqual(self.findings[0], f)

    def test_normal_admin_not_flagged(self):
        self.assertFalse(any(f.source == "192.168.30.5" for f in self.findings))

    def test_background_noise_not_a_scan(self):
        self.assertFalse(any(f.kind == "port_scan" and f.source.startswith("198.51.100.") for f in self.findings))

    def test_thresholds_are_respected(self):
        strict = detect.Thresholds(brute_attempts=100, scan_ports=500, scan_window=timedelta(minutes=5))
        self.assertFalse(any(f.kind.startswith("ssh") or f.kind == "port_scan"
                             for f in detect.run_all(self.fw, self.auth, strict)))


class PrivacyTests(unittest.TestCase):
    def test_nothing_identifying_is_sent(self):
        fw, auth = read_events(iter_files(LOGS), 2026)
        findings = detect.run_all(fw, auth)
        p = Pseudonymizer()
        sent = json.dumps(pseudonymize_findings(findings, p))
        for secret in ("203.0.113.45", "198.51.100.23", "192.0.2.77", "203.0.113.10", "backup", "srv-backup", "root"):
            self.assertNotIn(secret, sent)
        self.assertIn("IP-EXT-", sent)
        critical = next(f for f in pseudonymize_findings(findings, Pseudonymizer())
                        if f["kind"] == "ssh_bruteforce_success")
        self.assertIn("« USER-1 » sur HOST-1", critical["summary"])

    def test_restore_round_trip(self):
        p = Pseudonymizer()
        tokens = [p.ip(f"198.51.100.{i}") for i in range(1, 12)]
        text = f"Bloquer {tokens[0]} et {tokens[10]} ; vérifier {p.ip('192.168.1.5')}"
        self.assertEqual(p.restore(text), "Bloquer 198.51.100.1 et 198.51.100.11 ; vérifier 192.168.1.5")


class CliTests(unittest.TestCase):
    def test_fail_on_exit_code(self):
        self.assertEqual(main(LOGS + ["--year", "2026", "--fail-on", "critical", "-o", "/dev/null"]), 2)


if __name__ == "__main__":
    unittest.main()
