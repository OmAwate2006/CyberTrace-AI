import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  GitMerge,
  RefreshCw,
  Shield,
  Zap,
} from 'lucide-react';
import apiService from '../services/apiService';

function correlationBadgeClass(corrType) {
  if (corrType === 'C2_BEACON') return 'bg-danger text-light';
  if (corrType === 'CREDENTIAL_PIVOT') return 'bg-warning text-dark';
  if (corrType === 'TEMPORAL_PROXIMITY') return 'bg-info text-dark';
  return 'bg-secondary text-light';
}

function severityBadgeClass(severity) {
  if (severity === 'CRITICAL') return 'bg-danger text-light';
  if (severity === 'HIGH') return 'bg-warning text-dark';
  if (severity === 'MEDIUM') return 'bg-info text-dark';
  return 'bg-secondary text-light';
}

export default function CorrelationsPanel({ investigationId }) {
  const [correlations, setCorrelations] = useState([]);
  const [loading, setLoading] = useState(false);
  const [correlating, setCorrelating] = useState(false);
  const [error, setError] = useState(null);
  const [runSummary, setRunSummary] = useState(null);

  const [selectedDetail, setSelectedDetail] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState(null);
  const [showDetailModal, setShowDetailModal] = useState(false);

  useEffect(() => {
    let cancelled = false;

    async function initLoad() {
      if (!investigationId) return;
      setLoading(true);
      setError(null);
      setRunSummary(null);
      try {
        const data = await apiService.getCorrelations(investigationId);
        if (!cancelled) {
          setCorrelations(Array.isArray(data) ? data : []);
        }
      } catch (err) {
        if (!cancelled) {
          setCorrelations([]);
          setError(err.message || 'Failed to load correlations.');
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    }

    initLoad();
    return () => {
      cancelled = true;
    };
  }, [investigationId]);

  const handleRefresh = async () => {
    if (!investigationId || loading) return;
    setLoading(true);
    setError(null);
    try {
      const data = await apiService.getCorrelations(investigationId);
      setCorrelations(Array.isArray(data) ? data : []);
    } catch (err) {
      setError(err.message || 'Failed to refresh correlations.');
    } finally {
      setLoading(false);
    }
  };

  const handleCorrelateEvents = async () => {
    if (!investigationId || correlating) return;
    setCorrelating(true);
    setError(null);
    try {
      const result = await apiService.correlateEvents(investigationId);
      setRunSummary(result);
      const list = await apiService.getCorrelations(investigationId);
      setCorrelations(Array.isArray(list) ? list : []);
    } catch (err) {
      setError(err.message || 'Event correlation failed.');
    } finally {
      setCorrelating(false);
    }
  };

  const handleInspectCorrelation = async (correlationId) => {
    if (!investigationId || !correlationId) return;
    setShowDetailModal(true);
    setLoadingDetail(true);
    setDetailError(null);
    setSelectedDetail(null);
    try {
      const detail = await apiService.getCorrelationDetail(investigationId, correlationId);
      setSelectedDetail(detail);
    } catch (err) {
      setDetailError(err.message || 'Failed to load correlation evidence.');
    } finally {
      setLoadingDetail(false);
    }
  };

  return (
    <div className="cyber-card">
      <div className="cyber-card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
        <div className="d-flex align-items-center gap-2">
          <GitMerge size={18} className="text-warning" />
          <div>
            <h2 className="h6 text-light fw-bold mb-0 font-mono">
              STAGE 9: TEMPORAL EVENT CORRELATION GROUPS
            </h2>
            <span className="text-muted-cyber font-mono" style={{ fontSize: '0.75rem' }}>
              Correlates detected events within 30-minute windows across shared users, entities, IPs, and C2 beacon activity.
            </span>
          </div>
        </div>
        <div className="d-flex align-items-center gap-2">
          <button
            onClick={handleCorrelateEvents}
            disabled={correlating || !investigationId}
            className="btn btn-sm btn-warning text-dark font-mono d-flex align-items-center gap-2 px-3 py-1 fw-bold"
            style={{ fontSize: '0.8rem' }}
          >
            {correlating ? (
              <>
                <div className="spinner-border spinner-border-sm text-dark" role="status"></div>
                <span>Correlating Events...</span>
              </>
            ) : (
              <>
                <Zap size={14} />
                <span>Correlate Events</span>
              </>
            )}
          </button>
          <button
            onClick={handleRefresh}
            disabled={loading || !investigationId}
            className="btn btn-sm btn-outline-secondary font-mono"
            style={{ fontSize: '0.75rem' }}
            title="Refresh correlation groups"
          >
            <RefreshCw size={12} className={loading ? 'spinner-border spinner-border-sm' : ''} />
          </button>
        </div>
      </div>

      <div className="cyber-card-body p-3">
        {error && (
          <div
            className="alert alert-danger bg-danger bg-opacity-10 border-danger text-light d-flex align-items-center gap-2 mb-3 font-mono"
            style={{ fontSize: '0.82rem' }}
          >
            <AlertCircle size={16} className="text-danger flex-shrink-0" />
            <span>{error}</span>
          </div>
        )}

        {runSummary && (
          <div className="p-3 mb-3 rounded bg-dark border border-warning border-opacity-50">
            <div className="d-flex align-items-center justify-content-between flex-wrap gap-2 mb-2">
              <span className="text-warning font-mono fw-bold d-flex align-items-center gap-1" style={{ fontSize: '0.85rem' }}>
                <CheckCircle2 size={14} className="text-warning" />
                <span>Event Correlation Complete</span>
              </span>
              <span className="text-muted-cyber font-mono" style={{ fontSize: '0.75rem' }}>
                {(runSummary.details || []).length} active groups returned
              </span>
            </div>
            <div className="row g-2">
              <div className="col-sm-4">
                <div className="p-2 rounded bg-black border border-secondary border-opacity-25 font-mono">
                  <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>NEW GROUPS CREATED</div>
                  <div className="text-warning fw-bold" style={{ fontSize: '1.1rem' }}>{runSummary.created ?? 0}</div>
                </div>
              </div>
              <div className="col-sm-4">
                <div className="p-2 rounded bg-black border border-secondary border-opacity-25 font-mono">
                  <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>EXISTING REUSED</div>
                  <div className="text-green fw-bold" style={{ fontSize: '1.1rem' }}>{runSummary.reused ?? 0}</div>
                </div>
              </div>
              <div className="col-sm-4">
                <div className="p-2 rounded bg-black border border-secondary border-opacity-25 font-mono">
                  <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>TOTAL PERSISTED</div>
                  <div className="text-cyan fw-bold" style={{ fontSize: '1.1rem' }}>{correlations.length}</div>
                </div>
              </div>
            </div>
          </div>
        )}

        {loading ? (
          <div className="p-4 text-center text-muted-cyber font-mono" style={{ fontSize: '0.85rem' }}>
            <div className="spinner-border spinner-border-sm text-warning me-2" role="status"></div>
            Loading correlation groups...
          </div>
        ) : correlations.length === 0 ? (
          <div className="p-4 text-center text-muted-cyber font-mono" style={{ fontSize: '0.85rem' }}>
            No correlation groups found yet for investigation [{investigationId || 'NONE'}]. Detect security events first, then click <strong>Correlate Events</strong>.
          </div>
        ) : (
          <div className="cyber-table-container">
            <table className="cyber-table mb-0">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Rule Name</th>
                  <th>Correlation Type</th>
                  <th>Event Count</th>
                  <th>Member Event IDs</th>
                  <th>Confidence</th>
                  <th>Reason / Evidence Summary</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {correlations.map((corr) => {
                  const eventIds = Array.isArray(corr.event_ids) ? corr.event_ids : [];
                  return (
                    <tr key={corr.id}>
                      <td className="font-mono text-cyan" style={{ fontSize: '0.78rem' }}>
                        #{corr.id}
                      </td>
                      <td className="font-mono text-light fw-bold" style={{ fontSize: '0.8rem' }}>
                        {corr.rule_name}
                      </td>
                      <td>
                        <span
                          className={`badge font-mono ${correlationBadgeClass(corr.correlation_type)}`}
                          style={{ fontSize: '0.7rem' }}
                        >
                          {corr.correlation_type}
                        </span>
                      </td>
                      <td className="font-mono text-light fw-bold" style={{ fontSize: '0.8rem' }}>
                        {corr.event_count ?? eventIds.length}
                      </td>
                      <td className="font-mono text-cyan" style={{ fontSize: '0.74rem', maxWidth: '180px' }}>
                        {eventIds.length > 0 ? eventIds.map((eid) => `#${eid}`).join(', ') : '—'}
                      </td>
                      <td className="font-mono text-green" style={{ fontSize: '0.78rem' }}>
                        {corr.confidence_score != null ? `${corr.confidence_score}%` : '—'}
                      </td>
                      <td className="font-mono text-muted-cyber" style={{ fontSize: '0.74rem', maxWidth: '280px' }}>
                        <div className="text-truncate" title={corr.reason}>
                          {corr.reason}
                        </div>
                      </td>
                      <td>
                        <button
                          onClick={() => handleInspectCorrelation(corr.id)}
                          className="btn btn-sm btn-outline-info font-mono py-0 px-2"
                          style={{ fontSize: '0.72rem' }}
                        >
                          <Eye size={12} className="me-1" />
                          Evidence
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {showDetailModal && (
        <div
          className="modal fade show d-block"
          tabIndex="-1"
          style={{ backgroundColor: 'rgba(0, 0, 0, 0.85)', zIndex: 1055 }}
        >
          <div className="modal-dialog modal-lg modal-dialog-centered">
            <div className="cyber-card w-100 border border-warning">
              <div className="cyber-card-header d-flex justify-content-between align-items-center">
                <div className="d-flex align-items-center gap-2">
                  <Shield size={18} className="text-warning" />
                  <span className="text-light fw-bold font-mono" style={{ fontSize: '0.9rem' }}>
                    CORRELATION GROUP EVIDENCE
                  </span>
                </div>
                <button
                  type="button"
                  className="btn-close btn-close-white"
                  aria-label="Close"
                  onClick={() => setShowDetailModal(false)}
                ></button>
              </div>

              <div className="cyber-card-body p-3 font-mono">
                {loadingDetail ? (
                  <div className="p-4 text-center text-muted-cyber">
                    <div className="spinner-border spinner-border-sm text-warning me-2" role="status"></div>
                    Loading correlated event evidence...
                  </div>
                ) : detailError ? (
                  <div className="alert alert-danger mb-0">{detailError}</div>
                ) : !selectedDetail ? (
                  <div className="text-muted-cyber">No correlation details available.</div>
                ) : (
                  <div className="d-flex flex-column gap-3">
                    <div className="row g-2">
                      <div className="col-sm-3">
                        <div className="p-2 rounded bg-black border border-secondary border-opacity-25">
                          <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>CORRELATION ID</div>
                          <div className="text-cyan fw-bold">#{selectedDetail.id}</div>
                        </div>
                      </div>
                      <div className="col-sm-3">
                        <div className="p-2 rounded bg-black border border-secondary border-opacity-25">
                          <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>RULE</div>
                          <div className="text-light fw-bold">{selectedDetail.rule_name}</div>
                        </div>
                      </div>
                      <div className="col-sm-3">
                        <div className="p-2 rounded bg-black border border-secondary border-opacity-25">
                          <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>TYPE</div>
                          <div className="text-warning fw-bold">{selectedDetail.correlation_type}</div>
                        </div>
                      </div>
                      <div className="col-sm-3">
                        <div className="p-2 rounded bg-black border border-secondary border-opacity-25">
                          <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>EVENTS / WINDOW</div>
                          <div className="text-light fw-bold">
                            {selectedDetail.event_count} ({selectedDetail.time_window_seconds ?? '—'}s)
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="p-2 rounded bg-dark border border-secondary border-opacity-25" style={{ fontSize: '0.8rem' }}>
                      <span className="text-muted-cyber">Reason: </span>
                      <span className="text-light">{selectedDetail.reason}</span>
                    </div>

                    <div>
                      <div className="text-muted-cyber mb-2" style={{ fontSize: '0.75rem' }}>
                        LINKED MEMBER EVENTS ({(selectedDetail.events || []).length})
                      </div>
                      {Array.isArray(selectedDetail.events) && selectedDetail.events.length > 0 ? (
                        <div className="cyber-table-container">
                          <table className="cyber-table mb-0">
                            <thead>
                              <tr>
                                <th>Event ID</th>
                                <th>Timestamp</th>
                                <th>Event Type</th>
                                <th>Severity</th>
                              </tr>
                            </thead>
                            <tbody>
                              {selectedDetail.events.map((ev) => (
                                <tr key={ev.id}>
                                  <td className="text-cyan">#{ev.id}</td>
                                  <td className="text-muted-cyber" style={{ fontSize: '0.75rem' }}>
                                    {ev.timestamp ? new Date(ev.timestamp).toISOString().replace('.000Z', 'Z') : '—'}
                                  </td>
                                  <td className="text-light fw-bold">{ev.type}</td>
                                  <td>
                                    <span className={`badge ${severityBadgeClass(ev.severity)}`} style={{ fontSize: '0.7rem' }}>
                                      {ev.severity}
                                    </span>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      ) : (
                        <div className="text-muted-cyber">No member event telemetry returned.</div>
                      )}
                    </div>
                  </div>
                )}
              </div>

              <div className="p-3 border-top border-secondary border-opacity-25 d-flex justify-content-end">
                <button
                  type="button"
                  className="btn btn-sm btn-secondary font-mono"
                  onClick={() => setShowDetailModal(false)}
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
