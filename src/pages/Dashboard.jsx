import React from 'react';
import { useNavigate } from 'react-router-dom';
import { UploadCloud, ShieldAlert, FileText, Radar, ArrowRight } from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import apiService from '../services/apiService';
import usePolling from '../hooks/usePolling';
import { ErrorState, LiveIndicator, LoadingState } from '../components/LiveState';
import RouteChips from '../components/RouteChips';
import { useCases } from '../context/CaseContext';
import { formatTimestamp } from '../utils/format';

export default function Dashboard() {
  const navigate = useNavigate();
  const { setSelectedId } = useCases();
  const { data, error, loading, lastUpdated, refresh } = usePolling(async () => {
    const [cases, stats] = await Promise.all([apiService.getCases(), apiService.getCaseStats()]);
    return { cases, stats };
  });

  if (loading && !data) return <LoadingState label="Connecting to CyberTrace AI…" />;
  if (error && !data) return <ErrorState message={error} onRetry={refresh} />;

  const { cases, stats } = data;

  return (
    <div className="d-flex flex-column gap-4">
      {/* Call to action */}
      <div className="cyber-card p-4 p-md-5 text-center">
        <ShieldAlert size={36} className="text-crimson mb-3" />
        <h2 className="h4 text-light fw-bold mb-2">Received a security alert?</h2>
        <p className="text-muted-cyber mx-auto mb-4" style={{ maxWidth: 620, fontSize: '0.92rem' }}>
          Upload your network and security log files. CyberTrace AI reconstructs how the attacker got in,
          which machines they moved through, and tells you exactly how to respond.
        </p>
        <button className="btn-cyber-primary mx-auto px-4 py-2" style={{ fontSize: '0.95rem' }} onClick={() => navigate('/upload')}>
          <UploadCloud size={18} />
          <span>Upload logs &amp; investigate</span>
        </button>
      </div>

      {/* Totals */}
      <div className="row g-3">
        {[
          ['Cases', stats.cases, FileText],
          ['Open cases', stats.openCases, ShieldAlert],
          ['Log lines analysed', stats.logsAnalyzed.toLocaleString(), Radar],
          ['Suspicious events found', stats.suspiciousEvents.toLocaleString(), ShieldAlert],
        ].map(([label, value, Icon]) => (
          <div className="col-6 col-lg-3" key={label}>
            <div className="cyber-card p-3 h-100">
              <div className="d-flex justify-content-between text-muted-cyber" style={{ fontSize: '0.75rem' }}>
                <span className="text-uppercase fw-semibold">{label}</span>
                <Icon size={16} className="text-cyan" />
              </div>
              <div className="h3 text-light fw-bold font-mono mb-0 mt-2">{value}</div>
            </div>
          </div>
        ))}
      </div>

      {/* Cases */}
      <div className="cyber-card">
        <div className="cyber-card-header">
          <h3 className="h6 mb-0 text-light fw-bold">Investigated incidents</h3>
          <LiveIndicator lastUpdated={lastUpdated} error={error} />
        </div>
        {cases.length === 0 ? (
          <div className="p-5 text-center text-muted-cyber" style={{ fontSize: '0.88rem' }}>
            No incidents yet. Upload logs to create the first case.
          </div>
        ) : (
          <div className="d-flex flex-column">
            {cases.map((c) => (
              <button
                key={c.id}
                onClick={() => {
                  setSelectedId(c.id);
                  navigate('/attack-path');
                }}
                className="text-start p-3 border-0 border-bottom border-secondary border-opacity-25 bg-transparent w-100"
              >
                <div className="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-1">
                  <div className="d-flex align-items-center gap-2">
                    <span className="text-light fw-bold">{c.organization || 'Unknown organization'}</span>
                    <span className="text-muted-cyber">·</span>
                    <span className="text-light">{c.title}</span>
                  </div>
                  <div className="d-flex align-items-center gap-2">
                    <StatusBadge text={c.severity} />
                    <StatusBadge text={c.status} />
                    <ArrowRight size={16} className="text-cyan" />
                  </div>
                </div>
                <div className="font-mono text-muted-cyber mb-2" style={{ fontSize: '0.72rem' }}>
                  {c.id} · reported {formatTimestamp(c.createdAt)} · {c.logsAnalyzed.toLocaleString()} log lines ·{' '}
                  {c.attackSteps} attack steps · {c.machinesCompromised} machines involved
                  {c.dataExfiltrated && <span className="text-crimson"> · data stolen</span>}
                </div>
                {c.route.length > 0 ? (
                  <RouteChips route={c.route} small />
                ) : (
                  <div className="text-muted-cyber" style={{ fontSize: '0.8rem' }}>No attack activity detected in the uploaded logs.</div>
                )}
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
