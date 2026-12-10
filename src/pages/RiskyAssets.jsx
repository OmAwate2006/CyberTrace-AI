import React from 'react';
import { ShieldAlert, ShieldQuestion, ShieldCheck } from 'lucide-react';
import CasePage from '../components/CasePage';
import StatusBadge from '../components/StatusBadge';
import { formatTimestamp } from '../utils/format';

const LEVELS = [
  ['HIGH', '#ff2a55', ShieldAlert, 'Isolate now'],
  ['MEDIUM', '#ffd000', ShieldQuestion, 'Investigate'],
  ['LOW', '#3ddc97', ShieldCheck, 'Monitor'],
];

export default function RiskyAssets() {
  return (
    <CasePage
      title="Risky Assets"
      description="Every machine seen in the logs, scored 0–100 from what the attacker did to it, and grouped into high, medium and low risk."
      needsAttack={false}
    >
      {(story) => {
        const assets = (story.assets || []).map((a) => ({
          ...a,
          type: a.type || 'machine',
          ips: a.ips || [],
          riskScore: a.riskScore ?? 0,
          riskLevel: a.riskLevel || 'LOW',
          reasons: a.reasons || [],
          recommendation: a.recommendation || '',
        }));
        return (
          <>
            <div className="row g-3">
              {LEVELS.map(([level, color, Icon, action]) => {
                const n = assets.filter((a) => a.riskLevel === level).length;
                return (
                  <div className="col-md-4" key={level}>
                    <div className="cyber-card p-3 h-100" style={{ borderTop: `3px solid ${color}` }}>
                      <div className="d-flex justify-content-between">
                        <span className="text-uppercase fw-semibold" style={{ color, fontSize: '0.78rem' }}>{level} risk</span>
                        <Icon size={18} style={{ color }} />
                      </div>
                      <div className="h2 text-light fw-bold font-mono mb-0">{n}</div>
                      <div className="text-muted-cyber" style={{ fontSize: '0.75rem' }}>
                        {n} of {assets.length} machine(s) · {action}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>

            {assets.length === 0 ? (
              <div className="cyber-card p-4 text-muted-cyber text-center">No machines were identified in the uploaded logs.</div>
            ) : (
              <div className="cyber-card">
                <div className="cyber-card-header">
                  <h3 className="h6 mb-0 text-light fw-bold">Assets by risk</h3>
                </div>
                <div className="cyber-table-container">
                  <table className="cyber-table">
                    <thead>
                      <tr>
                        <th>Machine</th><th style={{ minWidth: 140 }}>Risk score</th><th style={{ minWidth: 260 }}>Why</th><th style={{ minWidth: 180 }}>What to do</th>
                      </tr>
                    </thead>
                    <tbody>
                      {assets.map((a) => {
                        const color = (LEVELS.find(([l]) => l === a.riskLevel) || LEVELS[2])[1];
                        return (
                          <tr key={a.name}>
                            <td className="font-mono text-light fw-semibold">
                              {a.name}
                              <div className="text-muted-cyber fw-normal" style={{ fontSize: '0.7rem' }}>
                                {a.type.toLowerCase()} · {a.ips.join(', ') || 'IP unknown'}
                              </div>
                              {a.order && <div className="text-crimson fw-normal" style={{ fontSize: '0.68rem' }}>#{a.order} on attack route</div>}
                            </td>
                            <td>
                              <div className="d-flex align-items-center gap-2">
                                <StatusBadge text={a.riskLevel} />
                                <span className="font-mono text-light">{a.riskScore}</span>
                              </div>
                              <div className="mt-1 rounded" style={{ height: 6, background: 'rgba(255,255,255,0.08)' }}>
                                <div className="rounded" style={{ height: 6, width: `${a.riskScore}%`, background: color }} />
                              </div>
                            </td>
                            <td style={{ fontSize: '0.76rem' }}>
                              <ul className="mb-0 ps-3">{a.reasons.map((r) => <li key={r}>{r}</li>)}</ul>
                              {a.firstSeen && <div className="text-muted-cyber font-mono mt-1" style={{ fontSize: '0.68rem' }}>first hit {formatTimestamp(a.firstSeen)}</div>}
                            </td>
                            <td style={{ fontSize: '0.78rem' }}>{a.recommendation}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                <div className="p-3 text-muted-cyber" style={{ fontSize: '0.72rem' }}>
                  Score = worst severity (up to 35) + number of attack steps (up to 20) + 15 if on the attack route + 15 if passwords were
                  stolen there + 10 if the attacker moved into it + 10 if it talked to the attacker's server + 15 if data was taken from it.
                  70+ = high, 35–69 = medium, below 35 = low.
                </div>
              </div>
            )}
          </>
        );
      }}
    </CasePage>
  );
}
