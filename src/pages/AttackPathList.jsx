import React, { useEffect, useState } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import apiService from '../services/apiService';

export default function AttackPathList() {
  const navigate = useNavigate();
  const { search } = useLocation();
  const query = new URLSearchParams(search);
  const investigationId = query.get('investigationId');

  const [paths, setPaths] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!investigationId) {
      setError('Investigation ID missing in URL');
      setLoading(false);
      return;
    }
    async function fetchPaths() {
      try {
        const data = await apiService.getAttackPaths(investigationId);
        setPaths(data);
      } catch (err) {
        setError(err.message);
      } finally {
        setLoading(false);
      }
    }
    fetchPaths();
  }, [investigationId]);

  if (loading) {
    return (
      <div className="d-flex align-items-center justify-content-center" style={{ minHeight: '50vh' }}>
        <div className="spinner-border text-cyan" role="status" />.
      </div>
    );
  }

  if (error) {
    return <div className="text-danger">Error: {error}</div>;
  }

  if (paths.length === 0) {
    return <div className="text-muted">No attack paths reconstructed for this investigation.</div>;
  }

  return (
    <div className="d-flex flex-column gap-4">
      <h2 className="h4 text-light fw-bold mb-3">Reconstructed Attack Paths</h2>
      <table className="table table-dark table-striped">
        <thead>
          <tr>
            <th>Name</th>
            <th>Risk</th>
            <th>Score</th>
            <th>Hops</th>
            <th>Start Entity</th>
            <th>End Entity</th>
          </tr>
        </thead>
        <tbody>
          {paths.map((p) => (
            <tr
              key={p.id}
              className="cursor-pointer"
              onClick={() =>
                navigate(`/attack-paths/${p.id}?investigationId=${investigationId}`)
              }
            >
              <td>{p.path_name}</td>
              <td>{p.risk_level}</td>
              <td>{p.path_score ?? '—'}</td>
              <td>{p.hop_count}</td>
              <td>{p.start_entity_id}</td>
              <td>{p.end_entity_id}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
