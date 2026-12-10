"""
Attack story for CyberTrace AI.

Turns the suspicious events detected in an organization's logs into:
  - route:  the order in which the attacker reached machines
            (e.g. Attacker -> PC-01 -> PC-02 -> SERVER-01 -> DATABASE -> Attacker)
  - steps:  each attacker action in time order, with the log lines that prove it
            and what to do about it
  - response_plan: one prioritized plan (contain -> clean up -> prevent)
"""

from collections import OrderedDict
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.models.entity import Entity
from app.models.event import Event
from app.models.investigation import Investigation
from app.models.raw_log import RawLog
from app.models.uploaded_file import UploadedFile
from app.services.playbook import PHASES, entry_for, fill

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
HOST_TYPES = {"WORKSTATION", "SERVER", "DATABASE"}
# Records of the same action this close together are treated as one attack step.
MERGE_WINDOW_SECONDS = 600


def _iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _duration(start, end) -> Optional[str]:
    if not start or not end:
        return None
    s = int((end - start).total_seconds())
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return f"{h}h {m}m" if h else (f"{m}m {sec}s" if m else f"{sec}s")


class _Node:
    """A machine or address taking part in the attack."""

    def __init__(self, name: str, kind: str, ip: Optional[str] = None):
        self.name = name
        self.kind = kind  # ATTACKER | INTERNAL
        self.ips = {ip} if ip else set()
        self.role = None


def _host_resolver(events: List[Event], entities: Dict[int, Entity]):
    """Map IP addresses to host names using everything the logs reveal."""
    ip_to_host: Dict[str, str] = {}
    for ent in entities.values():
        if ent.entity_type in HOST_TYPES:
            for ip in (ent.metadata_json or {}).get("associated_ips", []):
                ip_to_host.setdefault(ip, ent.display_name or ent.entity_value)
    for ev in events:
        for ent_id, ip in ((ev.source_entity_id, ev.source_ip), (ev.target_entity_id, ev.dest_ip)):
            ent = entities.get(ent_id) if ent_id else None
            if ent and ent.entity_type in HOST_TYPES and ip:
                ip_to_host.setdefault(ip, ent.display_name or ent.entity_value)

    def resolve(ent_id: Optional[int], ip: Optional[str]) -> Optional[_Node]:
        ent = entities.get(ent_id) if ent_id else None
        if ent is not None and ent.entity_type in HOST_TYPES:
            return _Node(ent.display_name or ent.entity_value, "INTERNAL", ip)
        if ent is not None and ent.entity_type == "EXTERNAL_IP":
            return _Node(ent.entity_value, "ATTACKER", ent.entity_value)
        if ip and ip in ip_to_host:
            return _Node(ip_to_host[ip], "INTERNAL", ip)
        if ip:
            # Private ranges are internal machines we have no name for.
            internal = ip.startswith(("10.", "192.168.")) or any(
                ip.startswith(f"172.{n}.") for n in range(16, 32)
            )
            return _Node(ip, "INTERNAL" if internal else "ATTACKER", ip)
        return None

    return resolve


SEVERITY_POINTS = {"CRITICAL": 35, "HIGH": 25, "MEDIUM": 15, "LOW": 5, "INFO": 0}
RECOMMENDATION = {
    "HIGH": "Isolate from the network now, collect evidence, then re-image.",
    "MEDIUM": "Investigate: check running processes and reset passwords used on it.",
    "LOW": "No action needed beyond normal monitoring.",
}


def _score_assets(steps: List[Dict], compromised: List[str], nodes, entities: Dict[int, Entity]) -> List[Dict]:
    """Risk score (0-100) and High/Medium/Low level for every machine seen in the logs."""
    hosts: "OrderedDict[str, Dict]" = OrderedDict()
    for name in compromised:
        node = nodes.get(name)
        hosts[name] = {"type": None, "ips": set(node.ips) if node else set()}
    for ent in entities.values():
        if ent.entity_type in HOST_TYPES:
            name = ent.display_name or ent.entity_value
            h = hosts.setdefault(name, {"type": None, "ips": set()})
            h["type"] = ent.entity_type
            h["ips"] |= set((ent.metadata_json or {}).get("associated_ips", []))

    out = []
    for name, h in hosts.items():
        involved = [s for s in steps if name in (s["from"], s["to"])]
        score, reasons = 0, []
        if involved:
            worst = max((s["severity"] for s in involved), key=lambda x: SEVERITY_RANK[x])
            score += SEVERITY_POINTS[worst]
            score += min(20, 5 * len(involved))
            reasons.append(f"Involved in {len(involved)} attack step(s), worst severity {worst.lower()}")

            def any_step(pred):
                return any(pred(s) for s in involved)

            if name in compromised:
                score += 15
                reasons.append("On the attacker's route (compromised)")
            if any_step(lambda s: s["phase"] in ("Credential Access", "Privilege Escalation") and s["from"] == name and s["fromKind"] == "INTERNAL"):
                score += 15
                reasons.append("Passwords were stolen from this machine")
            if any_step(lambda s: s["isLateralMove"] and s["to"] == name):
                score += 10
                reasons.append("Attacker moved into it from another machine")
            if any_step(lambda s: s["phase"] == "Command & Control" and s["from"] == name):
                score += 10
                reasons.append("Talking to the attacker's server")
            if any_step(lambda s: (s["phase"] == "Exfiltration" and s["from"] == name) or (s["phase"] == "Collection" and s["to"] == name)):
                score += 15
                reasons.append("Sensitive data was taken from it")
        else:
            reasons.append("No suspicious activity in the logs")
        score = min(100, score)
        level = "HIGH" if score >= 70 else "MEDIUM" if score >= 35 else "LOW"
        out.append({
            "name": name,
            "type": h["type"] or "MACHINE",
            "ips": sorted(h["ips"]),
            "compromised": name in compromised,
            "order": compromised.index(name) + 1 if name in compromised else None,
            "riskScore": score,
            "riskLevel": level,
            "reasons": reasons,
            "recommendation": RECOMMENDATION[level],
            "firstSeen": involved[0]["startTime"] if involved else None,
            "worstSeverity": max((s["severity"] for s in involved), key=lambda x: SEVERITY_RANK[x], default=None),
            "steps": [s["number"] for s in involved],
            "whatHappened": sorted({s["title"] for s in involved}),
        })
    out.sort(key=lambda a: (-a["riskScore"], a["name"]))
    return out


def build_story(db: Session, inv: Investigation) -> Dict:
    events = list(
        db.scalars(
            select(Event)
            .where(Event.investigation_id == inv.id)
            .options(selectinload(Event.raw_log))
            .order_by(Event.event_timestamp, Event.id)
        ).all()
    )
    entities = {e.id: e for e in db.scalars(select(Entity).where(Entity.investigation_id == inv.id)).all()}
    total_logs = db.scalar(
        select(func.coalesce(func.sum(UploadedFile.total_records), 0)).where(UploadedFile.investigation_id == inv.id)
    ) or 0
    files = db.scalars(select(UploadedFile).where(UploadedFile.investigation_id == inv.id)).all()

    resolve = _host_resolver(events, entities)
    suspicious = [e for e in events if e.is_suspicious]

    # ---- steps: merge back-to-back events of the same kind between the same machines
    steps: List[Dict] = []
    nodes: "OrderedDict[str, _Node]" = OrderedDict()
    for ev in suspicious:
        src = resolve(ev.source_entity_id, ev.source_ip)
        dst = resolve(ev.target_entity_id, ev.dest_ip)
        for n in (src, dst):
            if n and n.name not in nodes:
                nodes[n.name] = n
            elif n:
                nodes[n.name].ips |= n.ips
        src_name = src.name if src else None
        dst_name = dst.name if dst else None
        if dst_name == src_name:
            dst_name = None  # action on a single machine
        raw = ev.raw_log.raw_content if ev.raw_log else None

        # Same action seen again shortly after (repeats, or the same activity recorded by
        # another log source that is missing one side): fold it into that step.
        def compatible(a, b):
            return a is None or b is None or a == b

        last = None
        for cand in reversed(steps):
            if (ev.event_timestamp - cand["endTime"]).total_seconds() > MERGE_WINDOW_SECONDS:
                continue
            if cand["_type"] == ev.event_type and compatible(cand["from"], src_name) and compatible(cand["to"], dst_name):
                last = cand
                break
        if last is not None:
            if last["from"] is None and src_name:
                last["from"], last["fromKind"] = src_name, src.kind
            if last["to"] is None and dst_name:
                last["to"], last["toKind"] = dst_name, dst.kind
            last["eventIds"].append(ev.id)
            last["count"] += 1
            last["endTime"] = max(last["endTime"], ev.event_timestamp)
            if SEVERITY_RANK[ev.severity] > SEVERITY_RANK[last["severity"]]:
                last["severity"] = ev.severity
            if raw and len(last["evidence"]) < 5:
                last["evidence"].append(raw)
            if ev.username and ev.username not in last["users"]:
                last["users"].append(ev.username)
            continue

        pb = entry_for(ev.mitre_technique_id)
        steps.append({
            "_type": ev.event_type,
            "_pb": pb,
            "count": 1,
            "startTime": ev.event_timestamp,
            "endTime": ev.event_timestamp,
            "from": src_name,
            "fromKind": src.kind if src else None,
            "to": dst_name,
            "toKind": dst.kind if dst else None,
            "title": pb["title"],
            "phase": pb["phase"],
            "technique": ev.mitre_technique_id,
            "severity": ev.severity,
            "protocol": ev.protocol,
            "port": ev.port,
            "users": [ev.username] if ev.username else [],
            "evidence": [raw] if raw else [],
            "eventIds": [ev.id],
        })

    out_steps = []
    for i, st in enumerate(steps, 1):
        pb = st.pop("_pb")
        st.pop("_type")
        target = st["to"] or st["from"]
        user = st["users"][0] if st["users"] else None
        vals = dict(src=st["from"], dst=target, user=user)
        st.update({
            "number": i,
            "startTime": _iso(st["startTime"]),
            "endTime": _iso(st["endTime"]),
            "isLateralMove": st["fromKind"] == "INTERNAL" and st["toKind"] == "INTERNAL" and st["to"] is not None,
            "explanation": fill(pb["explain"], **vals) + (f" (seen {st['count']} times)" if st["count"] > 1 else ""),
            "respond": fill(pb["contain"], **vals),
        })
        out_steps.append(st)

    # ---- route: attacker entry -> internal machines in order of compromise -> where data went
    route: List[Dict] = []
    seen = set()

    def add(name, kind, how=None, time=None):
        if name and name not in seen:
            seen.add(name)
            route.append({"name": name, "kind": kind, "how": how, "time": time})

    for st in out_steps:
        if st["fromKind"] == "ATTACKER" and not route:
            add(st["from"], "ATTACKER")
        for name, kind in ((st["from"], st["fromKind"]), (st["to"], st["toKind"])):
            if kind == "INTERNAL":
                add(name, "INTERNAL", st["title"], st["startTime"])
    exfil = [s for s in out_steps if s["phase"] in ("Exfiltration",) and s["toKind"] == "ATTACKER"]
    if exfil:
        route.append({"name": exfil[-1]["to"], "kind": "ATTACKER", "how": exfil[-1]["title"], "time": exfil[-1]["startTime"], "isExit": True})

    # ---- phases reached
    phases = []
    for ph in PHASES:
        ph_steps = [s for s in out_steps if s["phase"] == ph]
        if ph_steps:
            phases.append({"phase": ph, "firstSeen": ph_steps[0]["startTime"], "steps": [s["number"] for s in ph_steps]})

    # ---- machines involved
    compromised = [r["name"] for r in route if r["kind"] == "INTERNAL"]
    attackers = sorted({n.name for n in nodes.values() if n.kind == "ATTACKER"})
    # Organization accounts the attacker used or targeted (not built-ins, not the phishing sender).
    builtin = {"system", "local service", "network service", "nt authority\\system"}
    users = sorted({
        u for s in out_steps if s["phase"] != "Initial Access"
        for u in s["users"] if u.lower() not in builtin
    })
    assets = _score_assets(out_steps, compromised, nodes, entities)

    # ---- overall response plan
    plan = {"contain": [], "eradicate": [], "prevent": []}

    def push(section, items):
        for item in items:
            if item not in plan[section]:
                plan[section].append(item)

    if compromised:
        push("contain", [f"Disconnect these machines from the network: {', '.join(compromised)}."])
    if attackers:
        push("contain", [f"Block these attacker addresses at the firewall: {', '.join(attackers)}."])
    if users:
        push("contain", [f"Disable or reset these accounts: {', '.join(users)}."])
    for st in out_steps:
        pb = entry_for(st["technique"])
        vals = dict(src=st["from"], dst=st["to"] or st["from"], user=st["users"][0] if st["users"] else None)
        push("eradicate", fill(pb["eradicate"], **vals))
        push("prevent", fill(pb["prevent"], **vals))
        if pb.get("notify"):
            push("contain", ["Data left the network: inform management and check legal/regulatory breach-notification duties."])

    first = suspicious[0].event_timestamp if suspicious else None
    last = suspicious[-1].event_timestamp if suspicious else None
    worst = max((e.severity for e in suspicious), key=lambda x: SEVERITY_RANK[x], default=None)

    headline = None
    if out_steps:
        lateral = [s for s in out_steps if s["isLateralMove"]]
        headline = (
            f"The attacker got in via {out_steps[0]['title'].lower()}"
            + (f" and moved through {len(compromised)} machine(s): {' → '.join(compromised)}" if compromised else "")
            + (". Data was sent out of the network." if exfil else ".")
        )
        if lateral:
            headline += f" {len(lateral)} lateral move(s) between internal machines."

    return {
        "case": {
            "id": inv.id,
            "organization": getattr(inv, "organization", None),
            "title": inv.title,
            "description": inv.description,
            "status": inv.status,
            "severity": worst or inv.severity,
            "createdAt": _iso(inv.created_at),
            "files": [{"name": f.original_filename, "records": f.total_records, "status": f.processing_status} for f in files],
        },
        "summary": {
            "headline": headline,
            "logsAnalyzed": int(total_logs),
            "eventsDetected": len(events),
            "suspiciousEvents": len(suspicious),
            "attackSteps": len(out_steps),
            "machinesCompromised": len(compromised),
            "attackerAddresses": attackers,
            "accountsUsed": users,
            "dataExfiltrated": bool(exfil),
            "firstActivity": _iso(first),
            "lastActivity": _iso(last),
            "duration": _duration(first, last),
        },
        "route": route,
        "phases": phases,
        "steps": out_steps,
        "assets": assets,
        "responsePlan": plan,
    }
