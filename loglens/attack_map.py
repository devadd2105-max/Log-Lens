"""MITRE ATT&CK techniques Log-Lens can raise, with a plain explanation and a next step."""

TECHNIQUES = {
    "T1110.001": dict(name="Brute Force: Password Guessing", tactic="Credential Access",
                      why="Many wrong passwords for the same account from one address in a short time.",
                      next_step="Block the address, check the account for a later successful sign-in, and turn off password sign-in for SSH."),
    "T1110.003": dict(name="Brute Force: Password Spraying", tactic="Credential Access",
                      why="One address tried a few passwords against many different accounts.",
                      next_step="Block the address and check every targeted account for a successful sign-in."),
    "T1078": dict(name="Valid Accounts", tactic="Initial Access",
                  why="A sign-in succeeded from an address that had just failed many times.",
                  next_step="Treat the account as compromised: end its sessions, reset its password and review what it did after signing in."),
    "T1595.002": dict(name="Active Scanning: Vulnerability Scanning", tactic="Reconnaissance",
                      why="One address requested many pages that do not exist, or used a known scanner.",
                      next_step="Rate-limit or block the address and make sure the paths it probed really are absent."),
    "T1190": dict(name="Exploit Public-Facing Application", tactic="Initial Access",
                  why="Requests carried SQL injection, path traversal or command injection payloads.",
                  next_step="Check whether any of these requests got a 200 response, review the application's input handling and its logs for the same address."),
}


def describe(tid: str) -> dict:
    t = TECHNIQUES[tid]
    return {"id": tid, **t, "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"}
