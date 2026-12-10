import React, { useState } from 'react';
import CasePage from '../components/CasePage';
import { Step } from '../components/StoryParts';
import { formatTimestamp } from '../utils/format';

export default function EventTimeline() {
  const [phase, setPhase] = useState('ALL');
  const [open, setOpen] = useState(null);

  return (
    <CasePage
      title="Event Timeline"
      description="Every suspicious event in the order it happened, with the log lines that prove it."
    >
      {(story) => {
        const { summary: s, phases, steps } = story;
        const shown = phase === 'ALL' ? steps : steps.filter((st) => st.phase === phase);
        return (
          <>
            <div className="row g-3">
              {[
                ['First activity', formatTimestamp(s.firstActivity)],
                ['Last activity', formatTimestamp(s.lastActivity)],
                ['Duration', s.duration || '—'],
                ['Suspicious events', `${s.suspiciousEvents} (in ${s.attackSteps} steps)`],
              ].map(([k, v]) => (
                <div className="col-6 col-lg-3" key={k}>
                  <div className="cyber-card p-3 h-100">
                    <div className="text-muted-cyber text-uppercase fw-semibold" style={{ fontSize: '0.7rem' }}>{k}</div>
                    <div className="text-light fw-bold font-mono mt-1" style={{ fontSize: '0.9rem' }}>{v}</div>
                  </div>
                </div>
              ))}
            </div>

            <div className="d-flex flex-wrap gap-2">
              {[{ phase: 'ALL', steps }, ...phases].map((p) => (
                <button
                  key={p.phase}
                  onClick={() => setPhase(p.phase)}
                  className={phase === p.phase ? 'btn-cyber-primary' : 'btn-cyber-outline'}
                  style={{ fontSize: '0.75rem', padding: '4px 10px' }}
                >
                  {p.phase === 'ALL' ? 'All stages' : p.phase} ({p.steps.length})
                </button>
              ))}
            </div>

            <div>
              {shown.map((st) => (
                <Step key={st.number} step={st} open={open === st.number} onToggle={() => setOpen(open === st.number ? null : st.number)} />
              ))}
            </div>
          </>
        );
      }}
    </CasePage>
  );
}
