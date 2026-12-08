import React, { useEffect, useState } from 'react';
import { useNavigate, useLocation, useParams } from 'react-router-dom';
import apiService from '../services/apiService';
import StatusBadge from '../components/StatusBadge';

export default function AttackPathDetail() {
  const navigate = useNavigate();
  const { pathId } = useParams();
  const { search } = useLocation();
  const query = new URLSearchParams(search);
  const investigationId = query.get('investigationId');

  const [detail, setDetail] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!investigationId || !pathId) {
      setError('Missing investigationId or pathId');
      setLoading(false);
      return;
    }
    async function fetchDetail() {
      try {
        const data = await apiService.getAttackPathDetail(investigationId, pathId);
        setDetail(data);
      } catch (err) {
        setError(err.message);
      } finally {
        setLoading(false);
      }
    }
    fetchDetail();
  }, [investigationId, pathId]);

  if (loading) {
    return (
      <div className="d-flex align-items-center justify-content-center" style={{ minHeight: '50vh' }}>
        <div className="spinner-border text-cyan" role="status" />
      </div>
    );
  }

  if (error) {
    return <div className="text-danger">Error: {error}</div>;
  }

  if (!detail) {
    return <div className="text-muted">No data found.</div>;
  }

  const { path_name, risk_level, path_score, hop_count, start_entity_id, end_entity_id, steps } = detail;

  return (
    <div className="d-flex flex-column gap-4">
      <h2 className="h4 text-light fw-bold mb-2">Attack Path: {path_name}</h2>
      <div className="d-flex flex-wrap gap-3 mb-3">
        <StatusBadge text={risk_level} />
        <span className="text-light">Score: {path_score ?? '—'}</span>
        <span className="text-light">Hops: {hop_count}</span>
        <span className="text-light">Start Entity: {start_entity_id}</span>
        <span className="text-light">End Entity: {end_entity_id}</span>
      </div>

      <button
        className="btn-cyber-outline w-auto"
        onClick={() => navigate(`/attack-paths/${pathId}/graph?investigationId=${investigationId}`)}
      >
        View Graph
      </button>

      <h3 className="h5 text-light mt-4 mb-2">Steps</h3>
      {steps && steps.length > 0 ? (
        <div className="table-responsive">
          <table className="table table-dark table-striped align-middle">
            <thead>
              <tr>
                <th>#</th>
                <th>Source Entity</th>
                <th>Target Entity</th>
                <th>Detection Rule</th>
                <th>Action</th>
                <th>MITRE</th>
                <th>Primary Event</th>
                <th>Supporting Events</th>
              </tr>
            </thead>
            <tbody>
              {[...steps]
                .sort((a, b) => a.step_number - b.step_number)
                .map((s) => {
                  const supportingIds = Array.isArray(s.supporting_event_ids)
                    ? s.supporting_event_ids
                    : [];
                  return (
                    <tr key={s.id}>
                      <td>{s.step_number}</td>
                      <td>{s.source_entity_id}</td>
                      <td>{s.target_entity_id}</td>
                      <td>{s.detection_rule ?? '—'}</td>
                      <td>{s.action || '—'}</td>
                      <td>{s.mitre_technique || s.mitre_id || '—'}</td>
                      <td className="font-mono">
                        {s.event_id != null ? `#${s.event_id}` : '—'}
                      </td>
                      <td>
                        {supportingIds.length > 0 ? (
                          <div className="d-flex flex-wrap align-items-center gap-1">
                            <span className="badge bg-secondary">{supportingIds.length}</span>
                            <span className="font-mono small text-info">
                              {supportingIds.map((eid) => `#${eid}`).join(', ')}
                            </span>
                          </div>
                        ) : (
                          <span className="text-muted">—</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="text-muted">No steps recorded.</div>
      )}
    </div>
  );
}
