import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Network, DataSet } from 'vis-network/standalone';
import CasePage from '../components/CasePage';
import StatusBadge from '../components/StatusBadge';
import { SEV_COLOR } from '../components/StoryParts';
import { formatTimestamp } from '../utils/format';

const STYLE = {
  ATTACKER: { shape: 'diamond', color: '#ff2a55', label: 'Attacker IP' },
  WORKSTATION: { shape: 'box', color: '#00e5ff', label: 'Workstation' },
  SERVER: { shape: 'box', color: '#a78bfa', label: 'Server' },
  DATABASE: { shape: 'database', color: '#3ddc97', label: 'Database' },
  MACHINE: { shape: 'box', color: '#00e5ff', label: 'Internal IP' },
  ACCOUNT: { shape: 'ellipse', color: '#ffd000', label: 'User account' },
};
const BUILTIN = new Set(['system', 'local service', 'network service']);

/** Entities (machines, attacker IPs, accounts) and how they are connected by the attack. */
function buildGraph(story) {
  const types = new Map(story.assets.map((a) => [a.name, a.type]));
  const nodes = new Map();
  const edges = [];
  const addNode = (id, kind) => {
    if (!id || nodes.has(id)) return;
    const type = kind === 'ATTACKER' ? 'ATTACKER' : kind === 'ACCOUNT' ? 'ACCOUNT' : types.get(id) || 'MACHINE';
    nodes.set(id, { id, type });
  };
  for (const st of story.steps) {
    addNode(st.from, st.fromKind);
    addNode(st.to, st.toKind);
    if (st.from && st.to) {
      edges.push({ from: st.from, to: st.to, label: `#${st.number} ${st.title}`, severity: st.severity, step: st.number, kind: 'attack' });
    }
    const host = st.fromKind === 'INTERNAL' ? st.from : st.to;
    for (const u of st.users) {
      if (BUILTIN.has(u.toLowerCase()) || !host) continue;
      const id = `user:${u}`;
      if (!nodes.has(id)) nodes.set(id, { id, type: 'ACCOUNT', name: u });
      const key = `${id}->${host}`;
      if (!edges.some((e) => e.key === key)) edges.push({ key, from: id, to: host, label: 'used on', kind: 'account' });
    }
  }
  return { nodes: [...nodes.values()], edges };
}

function GraphCanvas({ graph, onPick }) {
  const box = useRef(null);
  useEffect(() => {
    if (!box.current) return undefined;
    const nodes = new DataSet(
      graph.nodes.map((n) => {
        const s = STYLE[n.type];
        return {
          id: n.id,
          label: n.name || n.id,
          shape: s.shape,
          size: 22,
          margin: 8,
          font: { color: '#fff', face: 'monospace', size: 13 },
          color: { background: `${s.color}33`, border: s.color, highlight: { background: `${s.color}66`, border: '#fff' } },
          borderWidth: 2,
        };
      }),
    );
    const edges = new DataSet(
      graph.edges.map((e, i) => ({
        id: i,
        from: e.from,
        to: e.to,
        label: e.label,
        arrows: e.kind === 'attack' ? 'to' : undefined,
        dashes: e.kind === 'account',
        width: e.kind === 'attack' ? 2 : 1,
        color: { color: e.kind === 'attack' ? SEV_COLOR[e.severity] || '#888' : 'rgba(255,208,0,0.6)', highlight: '#fff' },
        font: { color: '#ccc', size: 10, strokeWidth: 0, face: 'monospace' },
        smooth: { type: 'dynamic' },
      })),
    );
    const net = new Network(box.current, { nodes, edges }, {
      physics: { solver: 'forceAtlas2Based', forceAtlas2Based: { gravitationalConstant: -80, springLength: 160 }, stabilization: { iterations: 300 } },
      interaction: { hover: true, zoomView: false },
    });
    net.once('stabilizationIterationsDone', () => net.setOptions({ physics: false }));
    net.on('click', (p) => onPick(p.nodes[0] || null));
    return () => net.destroy();
  }, [graph, onPick]);
  return <div ref={box} style={{ height: 520, width: '100%' }} />;
}

export default function AttackGraph() {
  const [picked, setPicked] = useState(null);
  return (
    <CasePage
      title="Attack Graph"
      description="Relationships between attacker IP addresses, user accounts, workstations, servers and databases. Drag nodes to rearrange; click one for details."
    >
      {(story) => <GraphView story={story} picked={picked} setPicked={setPicked} />}
    </CasePage>
  );
}

function GraphView({ story, picked, setPicked }) {
  const graph = useMemo(() => buildGraph(story), [story]);
  const node = graph.nodes.find((n) => n.id === picked);
  const name = node ? node.name || node.id : null;
  const related = node
    ? story.steps.filter((st) => (node.type === 'ACCOUNT' ? st.users.includes(name) : st.from === name || st.to === name))
    : [];
  const asset = story.assets.find((a) => a.name === name);
  const counts = graph.nodes.reduce((acc, n) => ({ ...acc, [n.type]: (acc[n.type] || 0) + 1 }), {});

  return (
    <div className="row g-3">
      <div className="col-xl-8">
        <div className="cyber-card">
          <div className="p-2 rounded" style={{ background: 'rgba(0,0,0,0.25)' }}>
            <GraphCanvas graph={graph} onPick={setPicked} />
          </div>
          <div className="d-flex flex-wrap gap-3 p-3 text-muted-cyber" style={{ fontSize: '0.75rem' }}>
            {Object.entries(STYLE).filter(([k]) => counts[k]).map(([k, s]) => (
              <span key={k}>
                <span style={{ display: 'inline-block', width: 10, height: 10, background: s.color, borderRadius: 2, marginRight: 4 }} />
                {s.label} ({counts[k]})
              </span>
            ))}
            <span>— arrow = attack step · dashed = account used on machine</span>
          </div>
        </div>
      </div>
      <div className="col-xl-4">
        <div className="cyber-card p-3 h-100">
          {!node ? (
            <div className="text-muted-cyber" style={{ fontSize: '0.85rem' }}>
              Click a node to see what happened to it.
              <div className="mt-3 font-mono" style={{ fontSize: '0.78rem' }}>
                {graph.nodes.length} entities · {graph.edges.filter((e) => e.kind === 'attack').length} attack connections ·{' '}
                {graph.edges.filter((e) => e.kind === 'account').length} account links
              </div>
            </div>
          ) : (
            <>
              <div className="text-muted-cyber text-uppercase" style={{ fontSize: '0.7rem' }}>{STYLE[node.type].label}</div>
              <div className="text-light fw-bold font-mono mb-2" style={{ fontSize: '1.05rem' }}>{name}</div>
              {asset && (
                <div className="mb-3" style={{ fontSize: '0.8rem' }}>
                  <span className="text-muted-cyber">Risk: </span>
                  <StatusBadge text={asset.riskLevel} /> <span className="font-mono text-light ms-1">{asset.riskScore}/100</span>
                  {asset.ips.length > 0 && <div className="text-muted-cyber font-mono mt-1">IP: {asset.ips.join(', ')}</div>}
                </div>
              )}
              <div className="text-light fw-semibold mb-2" style={{ fontSize: '0.82rem' }}>Attack steps involving it ({related.length})</div>
              {related.map((st) => (
                <div key={st.number} className="mb-2 p-2 rounded" style={{ background: 'rgba(255,255,255,0.04)', fontSize: '0.78rem' }}>
                  <div className="text-light">#{st.number} {st.title}</div>
                  <div className="text-muted-cyber font-mono" style={{ fontSize: '0.7rem' }}>
                    {st.from || '?'} → {st.to || '(same machine)'} · {formatTimestamp(st.startTime)}
                  </div>
                </div>
              ))}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
