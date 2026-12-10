import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Network, DataSet } from 'vis-network/standalone';
import { ShieldCheck, ChevronDown, ChevronRight, Clock, Monitor, Skull } from 'lucide-react';
import StatusBadge from './StatusBadge';
import { formatTimestamp } from '../utils/format';

export const SEV_COLOR = { CRITICAL: '#ff2a55', HIGH: '#ff8a00', MEDIUM: '#ffd000', LOW: '#00e5ff' };
export const STATUSES = ['ACTIVE', 'UNDER_REVIEW', 'CONTAINED', 'RESOLVED'];

export function timeOnly(iso) {
  if (!iso) return '';
  return new Date(iso).toISOString().substring(11, 19);
}

/** Network map: machines as boxes, attacker addresses in red, numbered arrows = attack steps. */
export function AttackMap({ story, selected, onSelect }) {
  const container = useRef(null);
  const network = useRef(null);

  const { nodes, edges } = useMemo(() => {
    const level = new Map();
    story.route.forEach((r, i) => {
      if (!level.has(r.name)) level.set(r.name, i);
    });
    const exit = story.route.find((r) => r.isExit);
    const exitId = exit ? `${exit.name}#exit` : null;
    const kinds = new Map();
    const edgeMap = new Map();
    for (const s of story.steps) {
      if (s.from) kinds.set(s.from, s.fromKind);
      if (s.to) kinds.set(s.to, s.toKind);
      if (!s.from || !s.to) continue;
      const to = exitId && s.phase === 'Exfiltration' && s.to === exit.name ? exitId : s.to;
      const key = `${s.from}→${to}`;
      const e = edgeMap.get(key) || { from: s.from, to, steps: [], severity: s.severity, lateral: s.isLateralMove };
      e.steps.push(s.number);
      edgeMap.set(key, e);
    }
    const nodeList = [...kinds.entries()].map(([name, kind]) => ({ name, kind, level: level.has(name) ? level.get(name) : 0 }));
    if (exitId) nodeList.push({ name: exit.name, id: exitId, kind: 'ATTACKER', level: story.route.length - 1 });
    return {
      nodes: nodeList.map((n) => {
        const attacker = n.kind === 'ATTACKER';
        return {
          id: n.id || n.name,
          label: n.id ? `${n.name}\n(data sent here)` : attacker ? `${n.name}\n(attacker)` : n.name,
          level: n.level,
          shape: 'box',
          margin: 10,
          font: { color: '#fff', face: 'monospace', size: 15 },
          color: {
            background: attacker ? 'rgba(255,42,85,0.25)' : 'rgba(0,229,255,0.15)',
            border: attacker ? '#ff2a55' : '#00e5ff',
            highlight: { background: attacker ? 'rgba(255,42,85,0.45)' : 'rgba(0,229,255,0.35)', border: '#fff' },
          },
          borderWidth: 2,
        };
      }),
      edges: [...edgeMap.values()].map((e, i) => ({
        id: i,
        from: e.from,
        to: e.to,
        steps: e.steps,
        label: `#${e.steps.join(', #')}`,
        arrows: 'to',
        width: e.lateral ? 3 : 2,
        dashes: !e.lateral && e.severity !== 'CRITICAL',
        color: { color: SEV_COLOR[e.severity] || '#888', highlight: '#fff' },
        font: { color: '#ddd', strokeWidth: 0, size: 13, face: 'monospace', align: 'middle' },
        smooth: { type: 'curvedCW', roundness: 0.15 },
      })),
    };
  }, [story]);

  useEffect(() => {
    if (!container.current) return undefined;
    const edgeSet = new DataSet(edges);
    network.current = new Network(
      container.current,
      { nodes: new DataSet(nodes), edges: edgeSet },
      {
        layout: { hierarchical: { direction: 'UD', levelSeparation: 95, nodeSpacing: 220, sortMethod: 'directed' } },
        physics: false,
        interaction: { hover: true, zoomView: false, dragView: false, dragNodes: false },
      },
    );
    network.current.on('selectEdge', (p) => {
      if (p.nodes.length === 0 && p.edges.length) onSelect(edgeSet.get(p.edges[0]).steps[0]);
    });
    return () => network.current?.destroy();
  }, [nodes, edges, onSelect]);

  useEffect(() => {
    if (!network.current || !selected) return;
    const hit = edges.filter((e) => e.steps.includes(selected)).map((e) => e.id);
    network.current.setSelection({ nodes: [], edges: hit });
  }, [selected, edges]);

  const levels = Math.max(...nodes.map((n) => n.level), 0) + 1;
  return <div ref={container} style={{ height: Math.max(260, levels * 95 + 40), width: '100%' }} />;
}

export function Step({ step, open, onToggle, refCb }) {
  const [showLogs, setShowLogs] = useState(false);
  const color = SEV_COLOR[step.severity] || '#888';
  return (
    <div ref={refCb} className="d-flex gap-3">
      <div className="d-flex flex-column align-items-center">
        <div
          className="rounded-circle d-flex align-items-center justify-content-center font-mono fw-bold flex-shrink-0"
          style={{ width: 34, height: 34, border: `2px solid ${color}`, color }}
        >
          {step.number}
        </div>
        <div className="flex-grow-1" style={{ width: 2, background: 'rgba(255,255,255,0.1)' }} />
      </div>
      <div
        className="cyber-card flex-grow-1 mb-3"
        style={{ borderLeft: `3px solid ${color}`, outline: open ? '1px solid rgba(255,255,255,0.4)' : 'none' }}
      >
        <button className="w-100 text-start bg-transparent border-0 p-3" onClick={onToggle}>
          <div className="d-flex flex-wrap justify-content-between gap-2 mb-1">
            <span className="font-mono text-muted-cyber" style={{ fontSize: '0.72rem' }}>
              <Clock size={11} className="me-1" />
              {formatTimestamp(step.startTime)}
              {step.count > 1 && ` → ${timeOnly(step.endTime)} · ${step.count}×`} · {step.phase}
              {step.technique && ` · MITRE ${step.technique}`}
            </span>
            <StatusBadge text={step.severity} />
          </div>
          <div className="text-light fw-bold mb-1">{step.title}</div>
          <div className="d-flex align-items-center gap-2 font-mono mb-2" style={{ fontSize: '0.82rem' }}>
            {step.fromKind === 'ATTACKER' ? <Skull size={13} className="text-crimson" /> : <Monitor size={13} className="text-cyan" />}
            <span className={step.fromKind === 'ATTACKER' ? 'text-crimson' : 'text-cyan'}>{step.from || '?'}</span>
            {step.to && (
              <>
                <span className="text-muted-cyber">→</span>
                {step.toKind === 'ATTACKER' ? <Skull size={13} className="text-crimson" /> : <Monitor size={13} className="text-cyan" />}
                <span className={step.toKind === 'ATTACKER' ? 'text-crimson' : 'text-cyan'}>{step.to}</span>
              </>
            )}
            {step.isLateralMove && <span className="cyber-badge cyber-badge-high ms-1">lateral move</span>}
          </div>
          <div className="text-light" style={{ fontSize: '0.88rem' }}>{step.explanation}</div>
        </button>

        <div className="px-3 pb-3">
          <div className="rounded p-2 mb-2" style={{ background: 'rgba(0,255,150,0.06)', border: '1px solid rgba(0,255,150,0.25)' }}>
            <div className="fw-semibold mb-1" style={{ fontSize: '0.78rem', color: '#3ddc97' }}>
              <ShieldCheck size={13} className="me-1" /> How to respond to this step
            </div>
            <ul className="mb-0 ps-3 text-light" style={{ fontSize: '0.82rem' }}>
              {step.respond.map((r) => <li key={r}>{r}</li>)}
            </ul>
          </div>
          {step.evidence.length > 0 && (
            <>
              <button className="btn btn-link p-0 text-cyan" style={{ fontSize: '0.78rem' }} onClick={() => setShowLogs(!showLogs)}>
                {showLogs ? <ChevronDown size={13} /> : <ChevronRight size={13} />} Proof from your logs ({step.evidence.length}
                {step.count > step.evidence.length ? ` of ${step.count}` : ''})
              </button>
              {showLogs && (
                <pre className="mt-2 mb-0 p-2 rounded font-mono text-muted-cyber" style={{ fontSize: '0.7rem', background: 'rgba(0,0,0,0.35)', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                  {step.evidence.join('\n')}
                </pre>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

export function PlanSection({ icon: Icon, title, color, items, caseId, section }) {
  const storageKey = `plan:${caseId}:${section}`;
  const [done, setDone] = useState(() => {
    try {
      return JSON.parse(localStorage.getItem(storageKey)) || [];
    } catch {
      return [];
    }
  });
  const toggle = (item) => {
    const next = done.includes(item) ? done.filter((x) => x !== item) : [...done, item];
    setDone(next);
    localStorage.setItem(storageKey, JSON.stringify(next));
  };
  return (
    <div className="col-lg-4">
      <div className="cyber-card p-3 h-100">
        <div className="fw-bold mb-2 d-flex align-items-center gap-2" style={{ color }}>
          <Icon size={16} /> {title}
          <span className="text-muted-cyber fw-normal ms-auto font-mono" style={{ fontSize: '0.72rem' }}>
            {items.filter((i) => done.includes(i)).length}/{items.length}
          </span>
        </div>
        {items.map((item) => (
          <label key={item} className="d-flex gap-2 mb-2 text-light" style={{ fontSize: '0.83rem', cursor: 'pointer' }}>
            <input type="checkbox" className="form-check-input flex-shrink-0 mt-1" checked={done.includes(item)} onChange={() => toggle(item)} />
            <span style={{ textDecoration: done.includes(item) ? 'line-through' : 'none', opacity: done.includes(item) ? 0.55 : 1 }}>{item}</span>
          </label>
        ))}
      </div>
    </div>
  );
}

