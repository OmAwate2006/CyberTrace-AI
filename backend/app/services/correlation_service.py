"""
Correlation Service for CyberTrace AI (Stage 9).
Provides simple deterministic correlation based on event attributes.
"""

from datetime import timedelta
from typing import List, Dict, Tuple, Set

from sqlalchemy.orm import Session

from app.models.event import Event
from app.models.correlation import Correlation
from app.models.correlation_event import CorrelationEvent
from app.schemas.correlation import CorrelationBase


def _fetch_events(db: Session, investigation_id: str) -> List[Event]:
    """Fetch chronological events scoped to an investigation."""
    return (
        db.query(Event)
        .filter(Event.investigation_id == investigation_id)
        .order_by(Event.event_timestamp, Event.id)
        .all()
    )


_C2_EVENT_TYPES = {
    "c2_network_beacon",
    "c2_beacon",
    "c2_communication",
    "command_and_control",
}
_C2_RULE_IDS = {
    "rule_c2_beacon",
    "rule_syslog_fw_c2",
}
_BLOCKED_ACTIONS = {"block", "blocked", "drop", "dropped", "deny", "denied"}


def _is_c2_event(ev: Event) -> bool:
    """Return True only when the event itself represents active C2 beacon activity."""
    action_lower = (ev.action or "").strip().lower()
    if action_lower in _BLOCKED_ACTIONS:
        return False
    evt_lower = (ev.event_type or "").strip().lower()
    rule_id = ((ev.normalized_details or {}).get("rule_id") or "").strip().lower()
    return (
        evt_lower in _C2_EVENT_TYPES
        or rule_id in _C2_RULE_IDS
        or "c2_beacon" in evt_lower
    )


def _maximal_windows(evs: List[Event]) -> List[List[Event]]:
    """Yield maximal 30-minute sliding windows with >=2 distinct event IDs."""
    evs_sorted = sorted(evs, key=lambda e: (e.event_timestamp, e.id))
    windows: List[List[Event]] = []
    last_end_idx = -1
    for i in range(len(evs_sorted)):
        start = evs_sorted[i].event_timestamp
        end_idx = i
        while (
            end_idx + 1 < len(evs_sorted)
            and evs_sorted[end_idx + 1].event_timestamp - start <= timedelta(minutes=30)
        ):
            end_idx += 1
        if end_idx <= last_end_idx:
            continue
        # Deduplicate preserving chronological order
        seen_ids: Set[int] = set()
        deduped: List[Event] = []
        for ev in evs_sorted[i : end_idx + 1]:
            if ev.id not in seen_ids:
                seen_ids.add(ev.id)
                deduped.append(ev)
        if len(deduped) >= 2:
            windows.append(deduped)
            last_end_idx = end_idx
    return windows


def _group_events(events: List[Event]) -> List[Tuple[CorrelationBase, List[Event]]]:
    """Group investigation events by deterministic correlation rules within 30-minute windows."""
    groups: List[Tuple[CorrelationBase, List[Event]]] = []
    user_index: Dict[str, List[Event]] = {}
    entity_index: Dict[int, List[Event]] = {}
    ip_index: Dict[str, List[Event]] = {}
    for ev in events:
        if ev.username:
            user_index.setdefault(ev.username, []).append(ev)
        if ev.source_entity_id:
            entity_index.setdefault(ev.source_entity_id, []).append(ev)
        if ev.target_entity_id:
            entity_index.setdefault(ev.target_entity_id, []).append(ev)
        if ev.source_ip:
            ip_index.setdefault(ev.source_ip, []).append(ev)
        if ev.dest_ip:
            ip_index.setdefault(ev.dest_ip, []).append(ev)

    def add_group(reason: str, corr_type: str, ev_list: List[Event]):
        seen_ids: Set[int] = set()
        deduped_ev_list: List[Event] = []
        for e in ev_list:
            if e.id not in seen_ids:
                seen_ids.add(e.id)
                deduped_ev_list.append(e)

        if len(deduped_ev_list) < 2:
            return
        rule_name = reason.split()[0]
        base = CorrelationBase(
            rule_name=rule_name,
            correlation_type=corr_type,
            reason=reason,
            confidence_score=80.0,
            time_window_seconds=1800,
            created_at=deduped_ev_list[0].event_timestamp,
        )
        groups.append((base, deduped_ev_list))

    # Genuine C2 beacon groups take precedence over generic temporal proximity.
    # Require all members of a C2_BEACON group to be C2 events (>=2 events on the same IP).
    for ip, evs in ip_index.items():
        c2_evs = [ev for ev in evs if _is_c2_event(ev)]
        for window in _maximal_windows(c2_evs):
            add_group(f"C3 C2 beacon activity on IP {ip} within 30 min", "C2_BEACON", window)

    # Rule C1 – Same user within 30 min window (CREDENTIAL_PIVOT)
    for user, evs in user_index.items():
        for window in _maximal_windows(evs):
            add_group(f"C1 Same user '{user}' within 30 min", "CREDENTIAL_PIVOT", window)

    # Rule C2 – Same source or target entity within 30 min (TEMPORAL_PROXIMITY)
    for ent_id, evs in entity_index.items():
        for window in _maximal_windows(evs):
            add_group(f"C2 Shared entity id {ent_id} within 30 min", "TEMPORAL_PROXIMITY", window)

    # Rule C3 – Same IP (source or dest) within 30 min (TEMPORAL_PROXIMITY)
    for ip, evs in ip_index.items():
        for window in _maximal_windows(evs):
            add_group(f"C3 Shared IP {ip} within 30 min", "TEMPORAL_PROXIMITY", window)

    # Deduplicate groups by exact frozenset of event ids (preserving higher-precedence rules above)
    unique: Dict[frozenset, Tuple[CorrelationBase, List[Event]]] = {}
    for base, evs in groups:
        key = frozenset(e.id for e in evs)
        if key not in unique:
            unique[key] = (base, evs)
    return list(unique.values())


class CorrelationService:
    @classmethod
    def correlate_events_for_investigation(cls, db: Session, investigation_id: str) -> Dict:
        """Create or reuse correlations for an investigation using exact event-set idempotency."""
        events = _fetch_events(db, investigation_id)
        if not events:
            return {"created": 0, "reused": 0, "details": []}

        # Load exact existing event-ID sets for this investigation so subsets never match supersets
        existing_rows = (
            db.query(Correlation.id, Correlation.rule_name, CorrelationEvent.event_id)
            .join(
                CorrelationEvent,
                (Correlation.id == CorrelationEvent.correlation_id)
                & (Correlation.investigation_id == CorrelationEvent.investigation_id),
            )
            .filter(Correlation.investigation_id == investigation_id)
            .all()
        )
        corr_members: Dict[Tuple[int, str], Set[int]] = {}
        for cid, rname, eid in existing_rows:
            corr_members.setdefault((cid, rname), set()).add(eid)
        existing_by_key: Dict[Tuple[str, frozenset], int] = {
            (rname, frozenset(eids)): cid for (cid, rname), eids in corr_members.items()
        }

        groups = _group_events(events)
        created = 0
        reused = 0
        details = []
        for base, ev_list in groups:
            event_ids = [e.id for e in ev_list]
            lookup_key = (base.rule_name, frozenset(event_ids))
            existing_id = existing_by_key.get(lookup_key)
            if existing_id is not None:
                reused += 1
                corr_id = existing_id
            else:
                corr = Correlation(
                    investigation_id=investigation_id,
                    rule_name=base.rule_name,
                    correlation_type=base.correlation_type,
                    reason=base.reason,
                    confidence_score=base.confidence_score,
                    time_window_seconds=base.time_window_seconds,
                )
                db.add(corr)
                db.flush()  # get corr.id
                for order, ev in enumerate(ev_list, start=1):
                    role = "TRIGGER" if order == 1 else ("OBJECTIVE" if order == len(ev_list) else "INTERMEDIATE")
                    link = CorrelationEvent(
                        correlation_id=corr.id,
                        event_id=ev.id,
                        investigation_id=investigation_id,
                        event_order=order,
                        role_in_correlation=role,
                    )
                    db.add(link)
                db.commit()
                created += 1
                corr_id = corr.id
                existing_by_key[lookup_key] = corr_id
            details.append({"correlation_id": corr_id, "event_ids": event_ids})
        return {"created": created, "reused": reused, "details": details}
