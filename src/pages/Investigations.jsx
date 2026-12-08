import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  FolderGit2,
  Search,
  Filter,
  ArrowRight,
  ShieldAlert,
  Calendar,
  UserCheck,
  CheckCircle2,
  AlertTriangle,
  GitCommit
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import apiService from '../services/apiService';
import { filterInvestigations } from '../utils/investigationFilter';

export default function Investigations() {
  const navigate = useNavigate();
  const [investigations, setInvestigations] = useState([]);
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const data = await apiService.getInvestigations();
        setInvestigations(data);
      } finally {
        setLoading(false);
      }
    }
    load();
  }, []);

  const filtered = filterInvestigations(investigations, {
    searchTerm,
    severityFilter,
    statusFilter,
  });

  return (
    <div className="d-flex flex-column gap-4">
      {/* Page Header */}
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div>
          <h2 className="h5 text-light fw-bold mb-1">
            Incident Investigations Registry
          </h2>
          <p className="text-muted-cyber mb-0" style={{ fontSize: '0.85rem' }}>
            Browse automated and analyst-assisted cybersecurity incident investigations, triage records, and attack path reconstructions.
          </p>
        </div>
        <div className="d-flex align-items-center gap-2">
          <span className="cyber-badge cyber-badge-info">
            {filtered.length} INCIDENTS RECORDED
          </span>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="cyber-card p-3">
        <div className="row g-3">
          <div className="col-md-5">
            <div className="position-relative">
              <Search
                size={16}
                className="position-absolute text-muted-cyber"
                style={{ left: '12px', top: '50%', transform: 'translateY(-50%)' }}
              />
              <input
                type="text"
                placeholder="Search by ID, Title, Description, Status, or Investigator..."
                className="cyber-input ps-5"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />
            </div>
          </div>
          <div className="col-sm-6 col-md-3">
            <select
              className="cyber-select"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </div>
          <div className="col-sm-6 col-md-4">
            <select
              className="cyber-select"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="ALL">All Investigation Statuses</option>
              <option value="active">Active Investigation</option>
              <option value="review">Under Review</option>
              <option value="contained">Contained</option>
              <option value="resolved">Resolved</option>
            </select>
          </div>
        </div>
      </div>

      {/* Investigations Table */}
      <div className="cyber-card">
        <div className="cyber-table-container">
          <table className="cyber-table">
            <thead>
              <tr>
                <th>Investigation ID</th>
                <th>Incident Title & Narrative</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Source IP</th>
                <th>Root → Target Asset</th>
                <th>AI Confidence</th>
                <th>Detected At</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((inc) => (
                <tr key={inc.id} style={{ cursor: 'pointer' }} onClick={() => navigate(`/investigations/${inc.id}`)}>
                  <td className="font-mono text-cyan fw-bold">
                    {inc.id}
                  </td>
                  <td>
                    <div className="text-light fw-semibold" style={{ fontSize: '0.88rem' }}>
                      {inc.title}
                    </div>
                    <div className="text-muted-cyber text-truncate" style={{ maxWidth: '300px', fontSize: '0.74rem' }}>
                      {inc.description ?? inc.summary ?? '—'}
                    </div>
                  </td>
                  <td>
                    <StatusBadge text={inc.severity} />
                  </td>
                  <td>
                    <StatusBadge text={inc.status} />
                  </td>
                  <td className="font-mono text-crimson" style={{ fontSize: '0.8rem' }}>
                    {inc.sourceIp ?? '—'}
                  </td>
                  <td className="font-mono text-light" style={{ fontSize: '0.78rem' }}>
                    <span className="text-muted-cyber">{inc.rootAsset ?? '—'}</span>
                    <span className="text-cyan mx-1">→</span>
                    <span className="text-amber fw-bold">{inc.targetAsset ?? '—'}</span>
                  </td>
                  <td>
                    <span className="font-mono text-green fw-bold">
                      {inc.confidence_score != null
                        ? `${inc.confidence_score}%`
                        : inc.confidence != null
                        ? `${inc.confidence}%`
                        : '—'}
                    </span>
                  </td>
                  <td className="font-mono text-muted-cyber" style={{ fontSize: '0.75rem' }}>
                    {inc.created_at
                      ? new Date(inc.created_at).toLocaleString()
                      : inc.detectedAt ?? '—'}
                  </td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <button
                      onClick={() => navigate(`/investigations/${inc.id}`)}
                      className="btn-cyber-primary py-1 px-2"
                      style={{ fontSize: '0.75rem' }}
                    >
                      <span>Investigate</span>
                      <ArrowRight size={12} />
                    </button>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan="9" className="text-center py-4 text-muted-cyber font-mono">
                    No investigations match the selected filter query.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
