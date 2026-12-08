"""
Attack‑Path Reconstruction Service

Creates directed attack paths from Event records within a given investigation.
The implementation follows the strict requirements for graph construction,
scoring, persistence, and idempotency.
"""

import json
from typing import List, Tuple

import networkx as nx
from sqlalchemy.orm import Session

from app.models.attack_path import AttackPath
from app.models.attack_path_step import AttackPathStep
from app.models.event import Event
from app.models.entity import Entity
from app.models.investigation import Investigation

# Severity to numeric value mapping (used for scoring)
_SEVERITY_MAP = {
    "CRITICAL": 100,
    "HIGH": 75,
    "MEDIUM": 50,
    "LOW": 25,
    "INFO": 0,
}

# Risk level thresholds – must match AttackPath model constraints
_RISK_THRESHOLDS = [
    (80, "CRITICAL"),
    (60, "HIGH"),
    (30, "MEDIUM"),
    (0, "LOW"),
]

_MAX_PATH_LENGTH = 5  # edges
_MAX_CANDIDATE_PATHS = 500  # safeguard against explosion


def _build_graph(db: Session, investigation_id: str) -> nx.MultiDiGraph:
    """Build a MultiDiGraph from Event records.

    - Only events belonging to the given investigation are considered.
    - Edges are directed from ``source_entity_id`` → ``target_entity_id``.
    - Multiple events between the same pair are kept as parallel edges.
    """
    graph = nx.MultiDiGraph()

    # Fetch events with both source and target defined
    events = (
        db.query(Event)
        .filter(
            Event.investigation_id == investigation_id,
            Event.source_entity_id.isnot(None),
            Event.target_entity_id.isnot(None),
        )
        .order_by(Event.event_timestamp)
        .all()
    )

    for ev in events:
        src = ev.source_entity_id
        tgt = ev.target_entity_id
        # Add nodes (entity ids) – NetworkX will create them automatically if missing
        graph.add_node(src)
        graph.add_node(tgt)
        # Edge key = event.id to keep parallel edges distinct
        graph.add_edge(
            src,
            tgt,
            key=ev.id,
            event_id=ev.id,
            timestamp=ev.event_timestamp,
            severity=ev.severity,
            action=ev.action or "",
            detection_rule=ev.event_type,
            mitre_id=ev.mitre_technique_id,
        )
    return graph


def _score_path(events: List[Event]) -> Tuple[float, str]:
    """Calculate a deterministic score (0‑100) and risk level for a path.

    The score is the average severity value of the events in the path.
    """
    if not events:
        return 0.0, "LOW"
    total = sum(_SEVERITY_MAP.get(ev.severity.upper(), 0) for ev in events)
    avg = round(total / len(events), 2)
    # Determine risk level according to thresholds
    for threshold, level in _RISK_THRESHOLDS:
        if avg >= threshold:
            return avg, level
    return avg, "LOW"


def _path_fingerprint(event_ids: List[int]) -> str:
    """Create a deterministic fingerprint string for a path.

    The fingerprint is a JSON‑encoded list of ordered event IDs.
    """
    return json.dumps(event_ids)


def _existing_fingerprints(db: Session, investigation_id: str) -> set:
    """Collect deterministic fingerprints of already persisted attack paths for the investigation."""
    fps = set()
    paths = db.query(AttackPath).filter(AttackPath.investigation_id == investigation_id).all()
    for p in paths:
        ordered_steps = sorted(p.steps, key=lambda s: s.step_number)
        step_ids = [step.event_id for step in ordered_steps if step.event_id]
        fps.add(_path_fingerprint(step_ids))
    return fps


def _is_contiguous_subsequence(smaller: List[int], larger: List[int]) -> bool:
    """Return True if smaller appears as a strict contiguous sublist inside larger."""
    if len(smaller) >= len(larger) or not smaller:
        return False
    limit = len(larger) - len(smaller) + 1
    return any(larger[i : i + len(smaller)] == smaller for i in range(limit))


def reconstruct_attack_paths(db: Session, investigation_id: str) -> List[AttackPath]:
    """Reconstruct maximal directed causal attack paths from investigation events.

    Self-loop events (source_entity_id == target_entity_id) are excluded from simple
    multi-hop paths and path scoring, remaining preserved in the Event timeline.
    When parallel events exist between the same entities, a representative chronological
    event is chosen as step.event_id and causally valid parallel events are stored in
    step.supporting_event_ids without duplicating step.event_id.
    """
    investigation = db.get(Investigation, investigation_id)
    if not investigation:
        raise ValueError(f"Investigation '{investigation_id}' not found")

    graph = _build_graph(db, investigation_id)
    if graph.number_of_edges() == 0:
        return []

    existing_fps = _existing_fingerprints(db, investigation_id)
    candidates: List[Tuple[int, int, List[Event], List[int], List[List[int]]]] = []

    ordered_nodes = sorted(graph.nodes)
    for source in ordered_nodes:
        for target in ordered_nodes:
            if source == target:
                continue
            try:
                paths = nx.all_simple_paths(
                    graph, source=source, target=target, cutoff=_MAX_PATH_LENGTH
                )
            except nx.NetworkXNoPath:
                continue
            for node_path in paths:
                edge_events: List[Event] = []
                edge_ids: List[int] = []
                hop_pairs: List[Tuple[int, int]] = []
                valid = True
                for u, v in zip(node_path, node_path[1:]):
                    edge_data = sorted(
                        graph.get_edge_data(u, v).values(),
                        key=lambda d: (d["timestamp"], d["event_id"]),
                    )
                    chosen = None
                    for ed in edge_data:
                        if not edge_events or ed["timestamp"] > edge_events[-1].event_timestamp:
                            chosen = ed
                            break
                    if not chosen:
                        valid = False
                        break
                    ev = db.get(Event, chosen["event_id"])
                    if not ev or ev.investigation_id != investigation_id:
                        valid = False
                        break
                    edge_events.append(ev)
                    edge_ids.append(ev.id)
                    hop_pairs.append((u, v))
                if not valid or not edge_events:
                    continue

                # Collect causally valid parallel supporting event IDs per hop (excluding chosen event_id)
                supporting_per_step: List[List[int]] = []
                for idx, (u, v) in enumerate(hop_pairs):
                    rep_ev = edge_events[idx]
                    prev_ts = edge_events[idx - 1].event_timestamp if idx > 0 else None
                    next_ts = edge_events[idx + 1].event_timestamp if idx + 1 < len(edge_events) else None
                    edge_data = sorted(
                        graph.get_edge_data(u, v).values(),
                        key=lambda d: (d["timestamp"], d["event_id"]),
                    )
                    supp_ids: List[int] = []
                    seen_supp = {rep_ev.id}
                    for ed in edge_data:
                        eid = ed["event_id"]
                        if eid in seen_supp:
                            continue
                        ts = ed["timestamp"]
                        if (prev_ts is None or ts > prev_ts) and (next_ts is None or ts < next_ts):
                            seen_supp.add(eid)
                            supp_ids.append(eid)
                    supporting_per_step.append(supp_ids)

                candidates.append((source, target, edge_events, edge_ids, supporting_per_step))
                if len(candidates) >= _MAX_CANDIDATE_PATHS:
                    break
        if len(candidates) >= _MAX_CANDIDATE_PATHS:
            break

    # Retain maximal candidate paths; prune proper prefix/suffix/infix subpaths
    all_edge_id_lists = [c[3] for c in candidates]
    maximal_candidates = [
        c
        for idx, c in enumerate(candidates)
        if not any(
            j != idx and _is_contiguous_subsequence(c[3], other)
            for j, other in enumerate(all_edge_id_lists)
        )
    ]

    created_paths: List[AttackPath] = []
    for source, target, edge_events, edge_ids, supporting_per_step in maximal_candidates:
        fp = _path_fingerprint(edge_ids)
        if fp in existing_fps:
            continue
        score, risk = _score_path(edge_events)
        path = AttackPath(
            investigation_id=investigation_id,
            path_name=f"Path_{source}_to_{target}_{len(created_paths)+1}",
            start_entity_id=source,
            end_entity_id=target,
            hop_count=len(edge_events),
            risk_level=risk,
            path_score=score,
            algorithm_used="ALL_SIMPLE_PATHS",
            summary="Auto-generated maximal attack path",
        )
        db.add(path)
        db.flush()  # obtain path.id
        for idx, (ev, supp_ids) in enumerate(zip(edge_events, supporting_per_step), start=1):
            step = AttackPathStep(
                attack_path_id=path.id,
                investigation_id=investigation_id,
                step_number=idx,
                source_entity_id=ev.source_entity_id,
                target_entity_id=ev.target_entity_id,
                event_id=ev.id,
                supporting_event_ids=supp_ids,
                action=ev.action or "",
                detection_rule=ev.event_type,
                step_description=ev.normalized_details.get("description", ""),
                mitre_technique=ev.mitre_technique_id,
                mitre_id=ev.mitre_technique_id,
                causal_confidence=None,
            )
            db.add(step)
        db.commit()
        created_paths.append(path)
        existing_fps.add(fp)
    return created_paths
