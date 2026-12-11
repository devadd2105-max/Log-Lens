"""Makes realistic, labelled practice logs. All addresses come from reserved ranges.

10.0.0.0/8 is the office, 203.0.113.0/24 is ordinary internet visitors,
198.51.100.0/24 is background noise and 198.51.100.200-254 are the simulated attackers.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

SGT = timezone(timedelta(hours=8))
STAFF = [f"user{i:02d}" for i in range(1, 26)] + ["deploy", "backup"]
COMMON = ["root", "admin", "test", "ubuntu", "oracle", "postgres", "git", "pi", "guest", "user"]
PAGES = ["/", "/about", "/contact", "/products", "/products/42", "/products/7", "/blog",
         "/blog/how-to-backup", "/login", "/static/app.js", "/static/site.css", "/img/logo.png",
         "/docs/getting-started", "/docs/api", "/pricing", "/careers"]
SEARCHES = ["o'neil", "rock 'n' roll", "1=1 maths worksheet", "select a laptop", "union jack flag",
            "drop shipping", "where's my order", "cat food", "100% cotton", "c# tutorial",
            "a+b", "who am i quiz", "sleep tips", "café"]
BROWSERS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 Version/18.1 Safari/605.1.15"]
BOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"


def _q(s: str) -> str:
    from urllib.parse import quote_plus
    return quote_plus(s)


class Day:
    def __init__(self, seed: int, day: int):
        self.rng = random.Random(seed * 1000 + day)
        self.t0 = datetime(2027, 3, 1, tzinfo=SGT) + timedelta(days=day)
        self.auth: list[tuple[datetime, str]] = []
        self.web: list[tuple[datetime, str, str | None]] = []   # (time, line, family label or None)
        self.truth: set[tuple[str, str]] = set()
        self._pid = 1000

    # ------------------------------------------------ helpers
    def _at(self, seconds: float) -> datetime:
        return self.t0 + timedelta(seconds=seconds)

    def ssh(self, when: datetime, msg: str):
        self._pid += 1
        self.auth.append((when, f"{when.isoformat()} web01 sshd[{self._pid}]: {msg}"))

    def fail(self, when, user, src, valid=True):
        port = self.rng.randint(32768, 60999)
        if not valid:
            self.ssh(when, f"Invalid user {user} from {src} port {port}")
            self.ssh(when, f"Failed password for invalid user {user} from {src} port {port} ssh2")
        else:
            self.ssh(when, f"Failed password for {user} from {src} port {port} ssh2")

    def ok(self, when, user, src, method="publickey"):
        self.ssh(when, f"Accepted {method} for {user} from {src} port {self.rng.randint(32768, 60999)} ssh2")

    def hit(self, when, src, path, status=200, agent=None, label=None, method="GET"):
        size = self.rng.randint(300, 40000) if status == 200 else self.rng.randint(150, 600)
        ts = when.strftime("%d/%b/%Y:%H:%M:%S %z")
        self.web.append((when, f'{src} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "-" "{agent or self.rng.choice(BROWSERS)}"', label))

    # ------------------------------------------------ normal activity
    def normal(self):
        r = self.rng
        for i, user in enumerate(STAFF[:25]):
            src = f"10.0.0.{10 + i}"
            for _ in range(r.randint(1, 4)):
                t = self._at(r.uniform(8 * 3600, 19 * 3600))
                if r.random() < 0.15:                      # typed the password wrong a few times
                    for k in range(r.randint(1, 3)):
                        self.fail(t + timedelta(seconds=4 * k), user, src)
                    self.ok(t + timedelta(seconds=15), user, src, "password")
                else:
                    self.ok(t, user, src)
        for h in range(24):                                 # backup job
            self.ok(self._at(h * 3600 + 120), "backup", "10.0.1.5")
        for _ in range(r.randint(20, 40)):                  # background internet noise, a few tries each
            src = f"198.51.100.{r.randint(1, 199)}"
            t = self._at(r.uniform(0, 86000))
            for k in range(r.randint(1, 3)):
                self.fail(t + timedelta(seconds=k * r.uniform(2, 20)), r.choice(COMMON), src, valid=False)

        visitors = [f"203.0.113.{i}" for i in range(1, 200)]
        for _ in range(r.randint(2500, 3500)):
            t = self._at(r.uniform(0, 86399))
            src = r.choice(visitors)
            if r.random() < 0.12:
                self.hit(t, src, "/search?q=" + _q(r.choice(SEARCHES)))
            elif r.random() < 0.03:
                self.hit(t, src, r.choice(["/old-page", "/favicon.ico", "/blog/2019/draft", "/promo"]), 404)
            else:
                self.hit(t, src, r.choice(PAGES))
        for k in range(0, 86400, 30):                       # health checks
            self.hit(self._at(k), "10.0.1.5", "/health", 200, "kube-probe/1.31")
        for _ in range(r.randint(150, 300)):                # search engine crawler, some dead links
            t = self._at(r.uniform(0, 86399))
            st = 404 if r.random() < 0.1 else 200
            self.hit(t, "203.0.113.250", r.choice(PAGES + ["/old-page", "/blog/2019/draft"]) if st == 404 else r.choice(PAGES), st, BOT)

    # ------------------------------------------------ attacks
    def brute_force(self, src):
        r, t = self.rng, self._at(self.rng.uniform(0, 80000))
        users = r.sample(["root", "admin", "ubuntu"], r.randint(1, 2))
        for k in range(r.randint(40, 200)):
            self.fail(t + timedelta(seconds=k * r.uniform(1.5, 6)), r.choice(users), src, valid=True)
        self.truth.add(("T1110.001", src))

    def brute_then_success(self, src):
        r, t = self.rng, self._at(self.rng.uniform(0, 80000))
        n = r.randint(25, 60)
        for k in range(n):
            self.fail(t + timedelta(seconds=k * r.uniform(2, 5)), "deploy", src)
        self.ok(t + timedelta(seconds=n * 5 + 3), "deploy", src, "password")
        self.truth |= {("T1110.001", src), ("T1078", src)}

    def spray(self, src):
        r, t = self.rng, self._at(self.rng.uniform(0, 75000))
        targets = r.sample(STAFF[:25], 20)
        k = 0
        for _round in range(2):
            for u in targets:
                self.fail(t + timedelta(seconds=k * r.uniform(15, 45)), u, src)
                k += 1
        self.truth.add(("T1110.003", src))

    def slow_brute(self, src):
        r, t = self.rng, self._at(self.rng.uniform(0, 60000))
        for k in range(48):                                 # one guess every 5 minutes for 4 hours
            self.fail(t + timedelta(seconds=k * 300 + r.uniform(-20, 20)), "root", src)
        self.truth.add(("T1110.001", src))

    def sqlmap(self, src):
        r, t = self.rng, self._at(self.rng.uniform(0, 80000))
        agent = "sqlmap/1.8.11#stable (https://sqlmap.org)"
        payloads = ["42' AND 1=1-- -", "42' AND 1=2-- -", "42 UNION ALL SELECT NULL,NULL,NULL-- -",
                    "42' AND SLEEP(5)-- -", "42) AND (SELECT 1 FROM information_schema.tables)-- -",
                    "42' OR 'a'='a", "42';SELECT pg_sleep(5)--"]
        for k in range(r.randint(80, 160)):
            p = r.choice(payloads)
            self.hit(t + timedelta(seconds=k * r.uniform(0.2, 1.0)), src, "/products?id=" + _q(p),
                     r.choice([200, 500, 200, 400]), agent, "SQL injection")
        self.truth |= {("T1190", src), ("T1595.002", src)}

    def manual_sqli(self, src):
        r, t = self.rng, self._at(self.rng.uniform(0, 80000))
        payloads = ["admin'--", "x' OR '1'='1", "' UNION SELECT username, password FROM users--",
                    "1' AND SLEEP(3)#", "1'; DROP TABLE users--", "' or 1=1#"]
        for k, p in enumerate(payloads):
            self.hit(t + timedelta(seconds=k * r.uniform(20, 90)), src, "/login?user=" + _q(p),
                     200 if k == 2 else 403, None, "SQL injection")
        self.truth.add(("T1190", src))

    def traversal(self, src):
        r, t = self.rng, self._at(self.rng.uniform(0, 80000))
        payloads = ["../../../../etc/passwd", "..%2f..%2f..%2fetc%2fpasswd", "....//....//etc/passwd",
                    "..\\..\\..\\windows\\win.ini", "../../../../etc/shadow%00.png", "%2e%2e%2f%2e%2e%2fetc%2fhosts"]
        for k, p in enumerate(payloads):
            enc = _q(p) if r.random() < 0.5 else _q(_q(p))   # sometimes double-encoded
            self.hit(t + timedelta(seconds=k * r.uniform(5, 40)), src, "/download?file=" + enc, 400, None, "path traversal")
        self.truth.add(("T1190", src))

    def cmd_injection(self, src):
        r, t = self.rng, self._at(self.rng.uniform(0, 80000))
        payloads = ["8.8.8.8;cat /etc/passwd", "8.8.8.8 | id", "8.8.8.8 && whoami", "$(uname -a)", "`id`"]
        for k, p in enumerate(payloads):
            self.hit(t + timedelta(seconds=k * r.uniform(10, 60)), src, "/tools/ping?host=" + _q(p), 500, None, "command injection")
        self.truth.add(("T1190", src))

    def dir_scan(self, src):
        r, t = self.rng, self._at(self.rng.uniform(0, 80000))
        words = ["admin", "backup", ".git/config", ".env", "wp-login.php", "phpmyadmin", "config.php",
                 "old", "test", "dev", "api/v1", "server-status", "debug", "console", "uploads"]
        for k in range(r.randint(200, 400)):
            w = r.choice(words) + r.choice(["", ".bak", ".zip", "/", ".old"])
            self.hit(t + timedelta(seconds=k * r.uniform(0.2, 0.8)), src, "/" + w,
                     200 if r.random() < 0.05 else 404, BROWSERS[0])
        self.truth.add(("T1595.002", src))


ATTACKS = ["brute_force", "brute_then_success", "spray", "slow_brute", "sqlmap", "manual_sqli",
           "traversal", "cmd_injection", "dir_scan"]


def simulate(seed: int = 7, day: int = 0, attacks=ATTACKS):
    d = Day(seed, day)
    d.normal()
    for n, kind in enumerate(attacks):
        getattr(d, kind)(f"198.51.100.{200 + (day * 11 + n) % 55}")
    d.auth.sort(key=lambda x: x[0])
    d.web.sort(key=lambda x: x[0])
    return ([l for _, l in d.auth], [l for _, l, _ in d.web], [lab for _, _, lab in d.web], d.truth)
