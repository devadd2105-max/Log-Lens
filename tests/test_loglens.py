import json
import subprocess
import sys
import unittest
from pathlib import Path

from loglens.detect import Settings, classify_request, detect_ssh, detect_web
from loglens.parse import deep_decode, parse_auth, parse_web
from loglens.simulate import simulate

ROOT = Path(__file__).resolve().parents[1]


class ParseTests(unittest.TestCase):
    def test_syslog_and_iso_lines(self):
        lines = [
            "Mar  3 14:02:11 web01 sshd[2211]: Failed password for root from 203.0.113.9 port 51022 ssh2",
            "2027-03-03T14:02:12+08:00 web01 sshd[2212]: Failed password for invalid user bob from 203.0.113.9 port 51023 ssh2",
            "2027-03-03T14:02:13+08:00 web01 sshd[2213]: Accepted publickey for alice from 10.0.0.5 port 40000 ssh2",
            "2027-03-03T14:02:14+08:00 web01 sshd[2214]: Invalid user bob from 203.0.113.9 port 51023",
            "this line is not a log line",
        ]
        ev = parse_auth(lines, 2027)
        self.assertEqual([e.kind for e in ev], ["failed", "invalid_user", "accepted"])
        self.assertEqual(ev[1].user, "bob")

    def test_combined_log(self):
        line = '203.0.113.9 - - [03/Mar/2027:14:02:11 +0800] "GET /a?q=%2527x HTTP/1.1" 404 120 "-" "curl/8.0"'
        (ev,) = parse_web([line])
        self.assertEqual((ev.status, ev.method, ev.agent), (404, "GET", "curl/8.0"))
        self.assertEqual(ev.decoded, "/a?q='x")

    def test_deep_decode_stops(self):
        self.assertEqual(deep_decode("%25252e"), ".")
        self.assertEqual(deep_decode("plain"), "plain")


class RuleTests(unittest.TestCase):
    def _fails(self, n, users, src="198.51.100.9", gap=3):
        return [f"2027-03-03T10:{(i * gap) // 60:02d}:{(i * gap) % 60:02d}+08:00 h sshd[1]: Failed password for {users[i % len(users)]} from {src} port 1 ssh2" for i in range(n)]

    def test_guessing(self):
        a = detect_ssh(parse_auth(self._fails(15, ["root"])))
        self.assertEqual({x.technique for x in a}, {"T1110.001"})

    def test_below_threshold_is_quiet(self):
        self.assertEqual(detect_ssh(parse_auth(self._fails(9, ["root"]))), [])

    def test_spraying(self):
        a = detect_ssh(parse_auth(self._fails(20, [f"u{i}" for i in range(10)], gap=30)))
        self.assertIn("T1110.003", {x.technique for x in a})
        self.assertNotIn("T1110.001", {x.technique for x in a})

    def test_success_after_failures(self):
        lines = self._fails(12, ["deploy"]) + ["2027-03-03T10:01:00+08:00 h sshd[1]: Accepted password for deploy from 198.51.100.9 port 1 ssh2"]
        a = detect_ssh(parse_auth(lines))
        self.assertIn("T1078", {x.technique for x in a})
        self.assertEqual([x for x in a if x.technique == "T1078"][0].severity, "high")

    def test_typos_then_success_is_quiet(self):
        lines = self._fails(3, ["alice"], src="10.0.0.5") + ["2027-03-03T10:00:20+08:00 h sshd[1]: Accepted password for alice from 10.0.0.5 port 1 ssh2"]
        self.assertEqual(detect_ssh(parse_auth(lines)), [])

    def test_payload_families(self):
        def fam(q):
            (e,) = parse_web([f'1.2.3.4 - - [03/Mar/2027:14:02:11 +0800] "GET /p?x={q} HTTP/1.1" 200 1 "-" "-"'])
            return classify_request(e)
        self.assertEqual(fam("1%27%20UNION%20SELECT%20a%20FROM%20b"), ["SQL injection"])
        self.assertEqual(fam("..%252f..%252fetc%252fpasswd"), ["path traversal"])
        self.assertEqual(fam("8.8.8.8%3Bcat%20x"), ["command injection"])
        self.assertEqual(fam("o%27neil"), [])

    def test_scanner_by_404s(self):
        lines = [f'198.51.100.7 - - [03/Mar/2027:14:02:{i % 60:02d} +0800] "GET /w{i} HTTP/1.1" 404 1 "-" "Mozilla/5.0"' for i in range(30)]
        self.assertEqual({x.technique for x in detect_web(parse_web(lines))}, {"T1595.002"})


class EndToEnd(unittest.TestCase):
    def test_simulated_day(self):
        auth, web, _, truth = simulate(7, 1)
        found = {a.key() for a in detect_ssh(parse_auth(auth)) + detect_web(parse_web(web))}
        self.assertFalse(found - truth, "no false alarms on a simulated day")
        missed = truth - found
        self.assertLessEqual(len(missed), 1, "only the slow guessing attack may be missed")

    def test_cli_json(self):
        tmp = ROOT / "samples" / "_test"
        subprocess.run([sys.executable, "-m", "loglens", "simulate", "--day", "2", "--out", str(tmp)], cwd=ROOT, check=True, capture_output=True)
        r = subprocess.run([sys.executable, "-m", "loglens", "scan", "--auth", str(tmp / "auth.log"), "--web", str(tmp / "access.log"), "--json"],
                           cwd=ROOT, check=True, capture_output=True, text=True)
        data = json.loads(r.stdout)
        self.assertTrue(all("attack" in a for a in data) and data)
        for f in tmp.iterdir():
            f.unlink()
        tmp.rmdir()


if __name__ == "__main__":
    unittest.main()
