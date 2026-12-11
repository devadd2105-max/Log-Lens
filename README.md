<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Log-Lens: Finds attacks in SSH and web server logs, and explains each one" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Log-Lens/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Log-Lens/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Log-Lens

Log-Lens reads SSH sign-in logs and web server access logs, finds attacks, and explains each one with its MITRE ATT&CK technique and a next step. It runs on Python 3.10+ with no other packages.

## What it finds

| Technique | What Log-Lens looks for |
|---|---|
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password guessing | 10 or more failed SSH sign-ins from one address within 10 minutes, aimed at 3 accounts or fewer |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password spraying | Failed sign-ins for 8 or more different accounts from one address within 30 minutes |
| [T1078](https://attack.mitre.org/techniques/T1078/) Valid accounts | A successful sign-in from an address that failed 5 or more times since its last good sign-in (marked high) |
| [T1190](https://attack.mitre.org/techniques/T1190/) Exploit public-facing application | Requests carrying SQL injection, path traversal or command injection, decoded up to three times so double-encoding does not hide them. High if any got a 2xx response |
| [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Vulnerability scanning | A known scanner's user agent, or 20+ requests in 5 minutes of which at least half were for missing pages |

## Try it

```bash
python -m loglens simulate --day 3 --out samples      # a labelled practice day
python -m loglens scan --auth samples/auth.log --web samples/access.log
python -m loglens scan --auth /var/log/auth.log --json # your own logs
python -m loglens evaluate --report reports/evaluation.md
python -m unittest discover -s tests
```

Times are shown in Singapore time. Syslog lines have no year, so `scan` uses the current year unless you pass `--year`.

## Results

Scored on 10 simulated days (days 40 to 49) that were not used while writing the rules. Each simulated day has about 6,700 web requests and 500 SSH log lines of normal activity: staff signing in, staff mistyping passwords, an hourly backup job, health checks, a search engine crawler with dead links, searches like `o'neil` and `rock 'n' roll`, and low-level internet noise. Nine attacks are added each day. Full report: [reports/evaluation.md](reports/evaluation.md).

| Technique | Caught | False alarms | Missed |
|---|---|---|---|
| T1078 Valid accounts | 10 | 0 | 0 |
| T1110.001 Password guessing | 20 | 0 | 10 |
| T1110.003 Password spraying | 10 | 0 | 0 |
| T1190 Web exploitation | 40 | 0 | 0 |
| T1595.002 Scanning | 20 | 0 | 0 |

The 10 missed guessing attacks are the slow one: one guess every 5 minutes for 4 hours. It never crosses the 10-in-10-minutes line, which is the point of attacking slowly.

## Honest limits

- **The simulator and the rules share a blind spot.** The simulated payloads come from the same families the rules look for, so 100% on simulated requests is an upper bound. On 16 hand-written evasions the rules catch **6**: comment-padded `UNION/**/SELECT`, `||` string tricks, `LIKE`, stacked `EXEC` and newline command injection all get through.
- **Signatures also flag harmless text.** Of 10 hand-written harmless searches, **4** were flagged, including `union select tutorial` and `/etc/passwd file format explained`. A real site with technical users would see these.
- **One change was made after testing.** Days 20 to 29 showed a staff member who mistyped twice in an hour being flagged as a compromised account. The rule now counts only failures since that address's last good sign-in, and the results above come from days 40 to 49, which were not looked at before the change.
- Only GET query strings are logged by web servers, so payloads in POST bodies or headers are invisible here.
- A shared address (a school or office behind one public IP) can look like spraying.

## Safety

Log-Lens only reads files. Every address in the simulator comes from ranges reserved for documentation (RFC 5737) or private networks, and no attack traffic is ever sent anywhere.

## Layout

```
loglens/parse.py       sshd and combined-format parsers, repeated URL decoding
loglens/detect.py      the rules
loglens/attack_map.py  ATT&CK names, tactics and next steps
loglens/simulate.py    labelled practice days
loglens/hard_cases.py  hand-written evasions and harmless searches
loglens/evaluate.py    scoring
```
