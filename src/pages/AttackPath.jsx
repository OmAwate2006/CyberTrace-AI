import React, { useState } from 'react';
import { ShieldAlert, ArrowDown } from 'lucide-react';
import CasePage from '../components/CasePage';
import RouteChips from '../components/RouteChips';
import StatusBadge from '../components/StatusBadge';
import { AttackMap, SEV_COLOR } from '../components/StoryParts';
import { formatTimestamp } from '../utils/format';

export default function AttackPath() {
  const [selected, setSelected] = useState(null);

  return (
    <CasePage
      title="Attack Path"
      description="The reconstructed order in which the attacker reached your machines — how they got in and how they moved."
    >
      {(story) => {
        const { summary: s, route, steps } = story;
        // Hops: how the attacker arrived at each stop on the route.
        const hops = route.slice(1).map((stop, i) => {
          const prev = route[i];
          const step = steps.find((st) => st.to === stop.name && (st.from === prev.name || st.toKind === 'ATTACKER'))
            || steps.find((st) => st.to === stop.name || st.from === stop.name);
          return { from: prev, to: stop, step };
        });
        return (
          <>
            <div className="cyber-card cyber-card-danger p-4 d-flex gap-2 align-items-start">
              <ShieldAlert size={22} className="text-crimson flex-shrink-0" />
              <div>
                <div className="text-light fw-semibold" style={{ fontSize: '1rem' }}>{s.headline}</div>
                <div className="text-muted-cyber font-mono mt-1" style={{ fontSize: '0.75rem' }}>
                  {s.machinesCompromised} machines · {s.attackSteps} steps · {s.duration || '—'}
                  {s.dataExfiltrated && <span className="text-crimson"> · data stolen</span>}
                </div>
              </div>
            </div>

            <div className="cyber-card">
              <div className="cyber-card-header">
                <h3 className="h6 mb-0 text-light fw-bold">Route</h3>
                <span className="text-muted-cyber" style={{ fontSize: '0.72rem' }}>Numbers on arrows = step number in the Event Timeline</span>
              </div>
              <div className="p-3">
                <RouteChips route={route} />
                <div className="mt-3 rounded" style={{ background: 'rgba(0,0,0,0.25)' }}>
                  <AttackMap story={story} selected={selected} onSelect={setSelected} />
                </div>
                <div className="d-flex flex-wrap gap-3 mt-2 text-muted-cyber" style={{ fontSize: '0.72rem' }}>
                  {Object.entries(SEV_COLOR).map(([k, col]) => (
                    <span key={k}><span style={{ display: 'inline-block', width: 18, height: 3, background: col, verticalAlign: 'middle' }} /> {k.toLowerCase()}</span>
                  ))}
                  <span>thick arrow = lateral move between your machines</span>
                </div>
              </div>
            </div>

            <div className="cyber-card">
              <div className="cyber-card-header">
                <h3 className="h6 mb-0 text-light fw-bold">Hop by hop</h3>
              </div>
              <div className="p-3 d-flex flex-column align-items-stretch">
                {hops.map((h, i) => (
                  <React.Fragment key={i}>
                    {i === 0 && <RouteChips route={[h.from]} />}
                    <div className="d-flex align-items-center gap-3 my-2 ms-3 ps-3" style={{ borderLeft: '2px dashed rgba(255,255,255,0.2)' }}>
                      <ArrowDown size={16} className="text-muted-cyber" />
                      <div style={{ fontSize: '0.82rem' }}>
                        <span className="text-light fw-semibold">{h.step?.title || h.to.how || 'Moved'}</span>
                        {h.step && (
                          <span className="text-muted-cyber font-mono ms-2" style={{ fontSize: '0.72rem' }}>
                            step #{h.step.number} · {formatTimestamp(h.step.startTime)}
                            {h.step.users.length > 0 && ` · account ${h.step.users.join(', ')}`}
                          </span>
                        )}
                        {h.step && <span className="ms-2"><StatusBadge text={h.step.severity} /></span>}
                        {h.step?.isLateralMove && <span className="cyber-badge cyber-badge-high ms-2">lateral move</span>}
                      </div>
                    </div>
                    <RouteChips route={[h.to]} />
                  </React.Fragment>
                ))}
              </div>
            </div>
          </>
        );
      }}
    </CasePage>
  );
}
