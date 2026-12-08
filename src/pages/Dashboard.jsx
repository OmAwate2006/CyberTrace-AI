import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  ShieldAlert,
  Activity,
  AlertTriangle,
  Server,
  GitCommit,
  CheckCircle2,
  Clock,
  ArrowRight,
  ExternalLink,
  Zap,
  TrendingUp,
  Cpu
} from 'lucide-react';
import StatCard from '../components/StatCard';
import StatusBadge from '../components/StatusBadge';
import apiService from '../services/apiService';
import { PRIMARY_INCIDENT } from '../data/mockData';

export default function Dashboard() {
  const navigate = useNavigate();
  const [stats, setStats] = useState(null);
  const [investigations, setInvestigations] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadData() {
      try {
        const [statsData, invData] = await Promise.all([
          apiService.getDashboardStats(),
          apiService.getInvestigations()
        ]);
        setStats(statsData);
        setInvestigations(invData);
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, []);

  if (loading) {
    return (
      <div className="d-flex align-items-center justify-content-center" style={{ minHeight: '60vh' }}>
        <div className="text-center font-mono text-cyan">
          <div className="spinner-border text-cyan mb-3" role="status"></div>
          <div>INITIALIZING CYBERTRACE AI TELEMETRY...</div>
        </div>
      </div>
    );
  }

  return (
    <div className="d-flex flex-column gap-4">
      {/* Top Banner Alert / Primary Incident Spotlight */}
      <div className="cyber-card cyber-card-danger p-4 position-relative overflow-hidden">
        <div className="row align-items-center g-3">
          <div className="col-lg-8">
            <div className="d-flex align-items-center gap-2 mb-2">
              <span className="pulse-dot pulse-dot-red"></span>
              <span className="cyber-badge cyber-badge-critical">PRIMARY INCIDENT DETECTED</span>
              <span className="font-mono text-muted-cyber" style={{ fontSize: '0.8rem' }}>
                ID: {PRIMARY_INCIDENT.id}
              </span>
            </div>
            <h2 className="h4 text-light fw-bold mb-2">
              {PRIMARY_INCIDENT.title}
            </h2>
            <p className="text-muted-cyber mb-3" style={{ fontSize: '0.88rem' }}>
              Multi-hop intrusion path reconstructed: Spearphishing initial access to internal pivot, domain elevation, and exfiltration.
            </p>
            {/* Visual Mini Path */}
            <div className="p-2 rounded bg-dark bg-opacity-50 border border-secondary border-opacity-25 mb-3 font-mono" style={{ fontSize: '0.8rem' }}>
              <span className="text-crimson fw-bold">Attacker (198.51.100.45)</span>
              <span className="text-cyan mx-2">→</span>
              <span className="text-light">PC-01</span>
              <span className="text-cyan mx-2">→</span>
              <span className="text-light">PC-02</span>
              <span className="text-cyan mx-2">→</span>
              <span className="text-amber">SERVER-01</span>
              <span className="text-cyan mx-2">→</span>
              <span className="text-crimson fw-bold">DATABASE</span>
            </div>
            <div className="d-flex flex-wrap gap-2">
              <button
                onClick={() => navigate('/attack-graph')}
                className="btn-cyber-primary"
              >
                <GitCommit size={15} />
                <span>Inspect Attack Graph</span>
              </button>
              <button
                onClick={() => navigate('/attack-path')}
                className="btn-cyber-outline"
              >
                <span>Ordered Path Steps</span>
                <ArrowRight size={14} />
              </button>
              <button
                onClick={() => navigate('/evidence')}
                className="btn-cyber-outline"
              >
                <span>AI Reasoner Evidence</span>
              </button>
            </div>
          </div>

          <div className="col-lg-4 text-lg-end">
            <div className="p-3 rounded bg-dark border border-secondary border-opacity-25 d-inline-block text-start w-100">
              <div className="text-muted-cyber font-mono mb-1" style={{ fontSize: '0.72rem' }}>
                AI MODEL CONFIDENCE
              </div>
              <div className="d-flex align-items-baseline gap-2 mb-2">
                <span className="h2 text-cyan fw-bold font-mono mb-0">96.8%</span>
                <span className="cyber-badge cyber-badge-success">HIGH ACCURACY</span>
              </div>
              <div className="progress mb-2" style={{ height: '6px', background: '#131e36' }}>
                <div
                  className="progress-bar"
                  role="progressbar"
                  style={{ width: '96.8%', background: 'var(--cyber-cyan)' }}
                ></div>
              </div>
              <div className="text-muted-cyber font-mono" style={{ fontSize: '0.72rem' }}>
                Reconstruction Time: 1h 27m across 24 correlated events
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Metric Cards Grid */}
      <div className="row g-3">
        <div className="col-sm-6 col-xl-3">
          <StatCard
            title="Total Logs Processed"
            value={stats.totalAlertsProcessed.toLocaleString()}
            subtitle="Demonstration SIEM telemetry"
            icon={Activity}
            color="cyan"
            badge="Live Feed"
          />
        </div>
        <div className="col-sm-6 col-xl-3">
          <StatCard
            title="Active Investigations"
            value={stats.activeInvestigations}
            subtitle="3 Critical / 2 High severity"
            icon={ShieldAlert}
            color="crimson"
            badge="Triage Req."
          />
        </div>
        <div className="col-sm-6 col-xl-3">
          <StatCard
            title="Compromised Assets"
            value={stats.compromisedAssets}
            subtitle="PC-01, PC-02, SERVER-01, DB"
            icon={Server}
            color="amber"
            badge="4 In Path"
          />
        </div>
        <div className="col-sm-6 col-xl-3">
          <StatCard
            title="Mean Time to Detect (MTTD)"
            value={stats.meanTimeToDetect}
            subtitle="Automated graph clustering"
            icon={TrendingUp}
            color="green"
            badge="-68% vs Manual"
          />
        </div>
      </div>

      {/* Investigations Table & Live Feed */}
      <div className="row g-4">
        {/* Recent Investigations List */}
        <div className="col-lg-8">
          <div className="cyber-card">
            <div className="cyber-card-header">
              <div className="d-flex align-items-center gap-2">
                <ShieldAlert size={18} className="text-cyan" />
                <h3 className="h6 mb-0 text-light fw-bold">Recent Incident Investigations</h3>
              </div>
              <button
                onClick={() => navigate('/investigations')}
                className="btn btn-sm btn-link text-cyan text-decoration-none p-0 font-mono"
                style={{ fontSize: '0.8rem' }}
              >
                View All ({investigations.length}) →
              </button>
            </div>
            <div className="cyber-table-container">
              <table className="cyber-table">
                <thead>
                  <tr>
                    <th>Incident ID</th>
                    <th>Title & Vector</th>
                    <th>Severity</th>
                    <th>Target Asset</th>
                    <th>Confidence</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {investigations.slice(0, 4).map((inc) => (
                    <tr key={inc.id}>
                      <td className="font-mono text-cyan fw-bold">{inc.id}</td>
                      <td>
                        <div className="text-light fw-semibold" style={{ fontSize: '0.85rem' }}>
                          {inc.title}
                        </div>
                        <div className="text-muted-cyber font-mono" style={{ fontSize: '0.72rem' }}>
                          Source: {inc.sourceIp}
                        </div>
                      </td>
                      <td>
                        <StatusBadge text={inc.severity} />
                      </td>
                      <td className="font-mono text-muted-cyber" style={{ fontSize: '0.8rem' }}>
                        {inc.targetAsset}
                      </td>
                      <td>
                        <span className="font-mono text-light fw-bold">{inc.confidence}%</span>
                      </td>
                      <td>
                        <button
                          onClick={() => navigate(`/investigations/${inc.id}`)}
                          className="btn-cyber-outline py-1 px-2"
                          style={{ fontSize: '0.75rem' }}
                        >
                          Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Live Attack Feed & Engine Stats */}
        <div className="col-lg-4">
          <div className="cyber-card h-100 d-flex flex-column">
            <div className="cyber-card-header">
              <div className="d-flex align-items-center gap-2">
                <Cpu size={18} className="text-cyan" />
                <h3 className="h6 mb-0 text-light fw-bold">AI Correlation Engine</h3>
              </div>
              <span className="pulse-dot pulse-dot-green"></span>
            </div>
            <div className="cyber-card-body d-flex flex-column gap-3 flex-grow-1">
              <div className="p-3 rounded bg-dark border border-secondary border-opacity-25">
                <div className="text-muted-cyber font-mono" style={{ fontSize: '0.72rem' }}>
                  CORRELATION ALGORITHM
                </div>
                <div className="text-light fw-semibold mt-1" style={{ fontSize: '0.85rem' }}>
                  Spatiotemporal Graph Random Walk + GNN
                </div>
                <div className="text-muted-cyber mt-1" style={{ fontSize: '0.78rem' }}>
                  Correlating Sysmon process trees, Zeek netflow logs, and Windows Auth events into multi-hop paths.
                </div>
              </div>

              <div className="p-3 rounded bg-dark border border-secondary border-opacity-25">
                <div className="d-flex justify-content-between mb-1">
                  <span className="text-muted-cyber" style={{ fontSize: '0.78rem' }}>Graph Density</span>
                  <span className="font-mono text-cyan" style={{ fontSize: '0.78rem' }}>7 Nodes / 7 Edges</span>
                </div>
                <div className="d-flex justify-content-between mb-1">
                  <span className="text-muted-cyber" style={{ fontSize: '0.78rem' }}>False Positive Filtering</span>
                  <span className="font-mono text-green" style={{ fontSize: '0.78rem' }}>99.1% Suppressed</span>
                </div>
                <div className="d-flex justify-content-between">
                  <span className="text-muted-cyber" style={{ fontSize: '0.78rem' }}>MITRE ATT&CK Alignment</span>
                  <span className="font-mono text-amber" style={{ fontSize: '0.78rem' }}>5 Techniques</span>
                </div>
              </div>

              <div className="mt-auto pt-2">
                <div className="text-muted-cyber text-uppercase font-mono mb-2" style={{ fontSize: '0.7rem' }}>
                  Quick Operations
                </div>
                <div className="d-grid gap-2">
                  <button
                    onClick={() => navigate('/upload')}
                    className="btn-cyber-outline justify-content-center"
                  >
                    <span>Upload & Ingest New CSV Log</span>
                  </button>
                  <button
                    onClick={() => navigate('/reports')}
                    className="btn-cyber-outline justify-content-center"
                  >
                    <span>Generate Triage Report</span>
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
