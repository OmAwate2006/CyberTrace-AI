"""
Response playbook for CyberTrace AI.

For every attack technique the detection rules can report, this gives:
  - title / phase: plain-language name and attack stage
  - explain: what the attacker did ({src}, {dst}, {user} are filled in from the logs)
  - contain: what to do right now to stop this step
  - eradicate: how to remove the attacker's foothold
  - prevent: what to change so it can't happen again
"""

from typing import Dict

# Stage order of a typical intrusion, used to sort and label the story.
PHASES = [
    "Reconnaissance",
    "Initial Access",
    "Execution",
    "Command & Control",
    "Credential Access",
    "Lateral Movement",
    "Privilege Escalation",
    "Collection",
    "Exfiltration",
]

PLAYBOOK: Dict[str, Dict] = {
    "T1046": {
        "title": "Network scanning",
        "phase": "Reconnaissance",
        "explain": "{src} scanned {dst} to discover open ports and services.",
        "contain": ["Block {src} at the firewall.", "Check whether any scanned service on {dst} was accessed afterwards."],
        "eradicate": ["Close ports on {dst} that do not need to be reachable."],
        "prevent": ["Enable port-scan detection on the firewall/IDS.", "Expose only required services to the network."],
    },
    "T1566.001": {
        "title": "Phishing email with malicious attachment",
        "phase": "Initial Access",
        "explain": "A phishing email from {src} delivered a malicious attachment through {dst}.",
        "contain": ["Quarantine the email and every copy in other mailboxes.", "Block the sender address and {src} at the mail gateway."],
        "eradicate": ["Find every user who opened the attachment and scan their machines."],
        "prevent": ["Turn on attachment sandboxing and block executable attachments.", "Run phishing-awareness training."],
    },
    "T1110.003": {
        "title": "Password guessing (brute force / password spray)",
        "phase": "Credential Access",
        "explain": "{src} repeatedly tried to log in to {dst} as {user}.",
        "contain": ["Block {src}.", "Lock or reset the password of {user}."],
        "eradicate": ["Check whether any of the attempts succeeded and review that session."],
        "prevent": ["Enforce multi-factor authentication.", "Set account lockout after repeated failed logins."],
    },
    "T1059.001": {
        "title": "Malicious PowerShell executed",
        "phase": "Execution",
        "explain": "Hidden or encoded PowerShell ran on {src}{user_part}, contacting {dst}.",
        "contain": ["Isolate {src} from the network.", "Kill the PowerShell process and block {dst}."],
        "eradicate": ["Collect the script/payload for analysis, then re-image {src} if malware is confirmed."],
        "prevent": ["Enable PowerShell script-block logging and Constrained Language Mode.", "Block Office apps from launching child processes."],
    },
    "T1105": {
        "title": "Attacker tool downloaded",
        "phase": "Command & Control",
        "explain": "A suspicious executable was written to a temporary folder on {src}.",
        "contain": ["Isolate {src}.", "Quarantine the dropped file."],
        "eradicate": ["Hash the file and search for it on every other machine."],
        "prevent": ["Use application allow-listing to stop unknown executables from running."],
    },
    "T1071.001": {
        "title": "Connection to attacker's command server (C2)",
        "phase": "Command & Control",
        "explain": "{src} kept calling out to the attacker's server {dst}, giving the attacker remote control.",
        "contain": ["Block {dst} at the firewall and DNS.", "Isolate {src}."],
        "eradicate": ["Find and remove the implant that makes the call-backs on {src}."],
        "prevent": ["Restrict outbound traffic to approved destinations and monitor for regular beaconing."],
    },
    "T1003.001": {
        "title": "Passwords stolen from memory (LSASS dump)",
        "phase": "Credential Access",
        "explain": "The attacker read password data from the memory of {src}.",
        "contain": ["Isolate {src}.", "Reset passwords for every account that logged in to {src}."],
        "eradicate": ["Re-image {src}; treat all cached credentials on it as stolen."],
        "prevent": ["Enable Credential Guard / LSA protection.", "Do not let admins log in to ordinary workstations."],
    },
    "T1021.002": {
        "title": "Moved to another computer (SMB / admin share)",
        "phase": "Lateral Movement",
        "explain": "Using stolen credentials{user_part}, the attacker moved from {src} to {dst} over the network.",
        "contain": ["Isolate {dst}.", "Disable or reset {user} and block SMB from {src} to {dst}."],
        "eradicate": ["Remove any services or tools the attacker installed on {dst}."],
        "prevent": ["Use unique local admin passwords (LAPS).", "Block workstation-to-workstation SMB traffic."],
    },
    "T1021.006": {
        "title": "Remote command execution (WinRM)",
        "phase": "Lateral Movement",
        "explain": "The attacker ran commands remotely on {dst} from {src}{user_part}.",
        "contain": ["Isolate {dst}.", "Disable {user} and block WinRM (ports 5985/5986) from {src}."],
        "eradicate": ["Review what was executed on {dst} and remove persistence."],
        "prevent": ["Allow WinRM only from dedicated admin machines.", "Require MFA for privileged accounts."],
    },
    "T1003.006": {
        "title": "Domain passwords stolen (DCSync)",
        "phase": "Privilege Escalation",
        "explain": "The attacker abused {src} to copy password hashes for the whole domain.",
        "contain": ["Isolate {src}.", "Reset the KRBTGT password twice and all admin passwords."],
        "eradicate": ["Treat every domain account as compromised; rotate service-account passwords."],
        "prevent": ["Limit who has directory-replication rights.", "Alert on replication requests from non-domain-controllers."],
    },
    "T1005": {
        "title": "Sensitive data collected",
        "phase": "Collection",
        "explain": "The attacker pulled large amounts of data from {dst}{user_part}.",
        "contain": ["Disable {user} on {dst}.", "Block connections to {dst} from {src}."],
        "eradicate": ["Identify exactly which tables/files were read."],
        "prevent": ["Give database accounts least privilege.", "Alert on unusually large queries."],
    },
    "T1213": {
        "title": "Sensitive data collected",
        "phase": "Collection",
        "explain": "The attacker read data from {dst}.",
        "contain": ["Restrict access to {dst}."],
        "eradicate": ["Identify which data was accessed."],
        "prevent": ["Apply least-privilege access to data stores."],
    },
    "T1048": {
        "title": "Data stolen (exfiltration)",
        "phase": "Exfiltration",
        "explain": "A large amount of data was sent from {src} to the attacker at {dst}.",
        "contain": ["Block {dst} immediately.", "Isolate {src}."],
        "eradicate": ["Determine what data left the network and when."],
        "prevent": ["Deploy data-loss prevention and alert on large outbound transfers."],
        "notify": True,
    },
}

GENERIC = {
    "title": "Suspicious activity",
    "phase": "Execution",
    "explain": "Suspicious activity between {src} and {dst}.",
    "contain": ["Isolate the affected machines until reviewed."],
    "eradicate": ["Investigate the related log lines."],
    "prevent": ["Add monitoring for this activity."],
}


def entry_for(technique_id: str) -> Dict:
    if not technique_id:
        return GENERIC
    if technique_id in PLAYBOOK:
        return PLAYBOOK[technique_id]
    base = technique_id.split(".")[0]
    for key, value in PLAYBOOK.items():
        if key.split(".")[0] == base:
            return value
    return GENERIC


def fill(texts, **values):
    """Fill {placeholders} in a string or list of strings with what the logs contain."""
    user = values.get("user")
    values = {
        "src": values.get("src") or "an unknown source",
        "dst": values.get("dst") or "an unknown target",
        "user": user or "the account used",
        "user_part": f" as {user}" if user else "",
    }
    if isinstance(texts, str):
        return texts.format(**values)
    return [t.format(**values) for t in texts]
