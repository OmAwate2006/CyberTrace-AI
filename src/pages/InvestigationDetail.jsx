import React, { useState, useEffect } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import {
  ShieldAlert,
  ArrowLeft,
  Share2,
  GitCommit,
  Clock,
  FileSearch,
  FileText,
  Lock,
  Radio,
  Server,
  AlertTriangle,
  CheckCircle,
  Copy,
  ExternalLink
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import CorrelationsPanel from '../components/CorrelationsPanel';
import apiService from '../services/apiService';

export default function InvestigationDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [incident, setIncident] = useState(null);
  const [loading, setLoading] = useState(true);
  const [isolated, setIsolated] = useState(false);
  const [copied, setCopied] = useState(false);
  const [reconstructing, setReconstructing] = useState(false);
  const [reconstructError, setReconstructError] = useState(null);

  useEffect(() => {
    async function load() {
      try {
        const data = await apiService.getInvestigationById(id);
        setIncident(data);
      } finally {
        setLoading(false);
      }
    }
    load();
  }, [id]);

  if (loading || !incident) {
    return (
      <div className="d-flex align-items-center justify-content-center" style={{ minHeight: '50vh' }}>
        <div className="spinner-border text-cyan" role="status"></div>
      </div>
    );
  }

  const handleCopyId = () => {
    navigator.clipboard.writeText(incident.id);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="d-flex flex-column gap-4">
      {/* Top Navigation & Back */}
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-3">
        <button
          onClick={() => navigate('/investigations')}
          className="btn-cyber-outline py-1 px-3"
        >
          <ArrowLeft size={14} />
          <span>Back to All Investigations</span>
        </button>

        <div className="d-flex align-items-center gap-2">
          {/* Reconstruct Attack Paths Button */}
          <button
            onClick={async () => {
              if (reconstructing) return;
              setReconstructing(true);
              setReconstructError(null);
              const targetId = incident?.id || id;
              try {
                await apiService.reconstructAttackPaths(targetId);
                navigate(`/attack-paths?investigationId=${encodeURIComponent(targetId)}`);
              } catch (err) {
                console.error('Attack path reconstruction failed:', err);
                setReconstructError(err.message || 'Failed to reconstruct attack paths');
              } finally {
                setReconstructing(false);
              }
            }}
            disabled={reconstructing}
            className="btn-cyber-primary py-1 px-3"
            style={{ fontSize: '0.85rem' }}
          >
            <GitCommit size={14} />
            <span>{reconstructing ? 'Reconstructing Paths...' : 'Reconstruct Attack Paths'}</span>
          </button>

          {/* Detect Events Button */}
          <button
            onClick={async () => {
              try {
                await apiService.detectEvents(incident.id);
                // After detection, navigate to timeline to view results
                navigate('/timeline');
              } catch (err) {
                console.error('Event detection failed:', err);
                alert('Failed to run event detection: ' + err.message);
              }
            }}
            className="btn-cyber-primary py-1 px-2"
            style={{ fontSize: '0.75rem' }}
          >
            <span>Detect Events</span>
          </button>
          <button
            onClick={() => setIsolated(!isolated)}
            className={isolated ? 'btn-cyber-outline text-green' : 'btn-cyber-danger'}
          >
            <Lock size={14} />
            <span>{isolated ? 'Endpoints Isolated (Active)' : 'Initiate Automated Host Containment'}</span>
          </button>
          <button
            onClick={() => navigate('/reports')}
            className="btn-cyber-primary"
          >
            <FileText size={14} />
            <span>Generate Incident Report</span>
          </button>
        </div>
      </div>

      {reconstructError && (
        <div className="alert alert-danger py-2 px-3 mb-0 d-flex justify-content-between align-items-center" role="alert">
          <div className="d-flex align-items-center gap-2">
            <AlertTriangle size={16} />
            <span><strong>Reconstruction Error:</strong> {reconstructError}</span>
          </div>
          <button
            type="button"
            className="btn-close btn-close-white"
            aria-label="Close"
            onClick={() => setReconstructError(null)}
          ></button>
        </div>
      )}

      {/* Incident Header Card */}
      <div className="cyber-card p-4">
        <div className="d-flex flex-wrap justify-content-between align-items-start gap-3 mb-3">
          <div>
            <div className="d-flex align-items-center gap-2 mb-2">
              <span className="font-mono text-cyan fw-bold" style={{ fontSize: '1.1rem' }}>
                {incident.id}
              </span>
              <button
                onClick={handleCopyId}
                className="btn btn-sm btn-link text-muted-cyber p-0"
                title="Copy Incident ID"
              >
                <Copy size={13} />
              </button>
              {copied && <span className="text-green font-mono" style={{ fontSize: '0.72rem' }}>Copied!</span>}
              <StatusBadge text={incident.severity} />
              <StatusBadge text={incident.status} />
            </div>

            <h2 className="h4 text-light fw-bold mb-2">
              {incident.title}
            </h2>
            <p className="text-muted-cyber mb-0" style={{ fontSize: '0.88rem' }}>
              {incident.summary}
            </p>
          </div>

          <div className="text-end">
            <div className="text-muted-cyber font-mono" style={{ fontSize: '0.72rem' }}>AI CONFIDENCE SCORE</div>
            <div className="font-mono text-cyan fw-bold h3 mb-0">{incident.confidence}%</div>
            <div className="text-muted-cyber font-mono" style={{ fontSize: '0.72rem' }}>
              Detected: {incident.detectedAt}
            </div>

          </div>
        </div>

        {/* Attack Vector Sequence Visualization */}
        <div className="p-3 rounded bg-dark border border-secondary border-opacity-25 font-mono mb-3">
          <div className="text-muted-cyber mb-1" style={{ fontSize: '0.7rem' }}>
            RECONSTRUCTED ATTACK PATH HOPS ({incident.hopCount} HOPS):
          </div>
          <div className="text-light fw-semibold" style={{ fontSize: '0.85rem' }}>
            <span className="text-crimson">{incident.sourceIp} (Attacker)</span>
            <span className="text-cyan mx-2">→</span>
            <span className="text-light">PC-01 (HR Initial Ingress)</span>
            <span className="text-cyan mx-2">→</span>
            <span className="text-light">PC-02 (Finance SMB Pivot)</span>
            <span className="text-cyan mx-2">→</span>
            <span className="text-amber">SERVER-01 (DC SYSTEM Escalation)</span>
            <span className="text-cyan mx-2">→</span>
            <span className="text-crimson fw-bold">DATABASE-PROD (PII Exfiltrated)</span>
          </div>
        </div>

        {/* Quick Nav Action Tiles */}
        <div className="row g-2 pt-2 border-top border-secondary border-opacity-25">
          <div className="col-sm-6 col-md-3">
            <button
              onClick={() => navigate('/attack-graph')}
              className="btn-cyber-outline w-100 justify-content-center"
            >
              <Share2 size={15} />
              <span>Interactive Graph</span>
            </button>
          </div>
          <div className="col-sm-6 col-md-3">
            <button
              onClick={() => navigate('/attack-path')}
              className="btn-cyber-outline w-100 justify-content-center"
            >
              <GitCommit size={15} />
              <span>Step-by-Step Path</span>
            </button>
          </div>
          <div className="col-sm-6 col-md-3">
            <button
              onClick={() => navigate('/timeline')}
              className="btn-cyber-outline w-100 justify-content-center"
            >
              <Clock size={15} />
              <span>Event Timeline</span>
            </button>
          </div>
          <div className="col-sm-6 col-md-3">
            <button
              onClick={() => navigate('/evidence')}
              className="btn-cyber-outline w-100 justify-content-center"
            >
              <FileSearch size={15} />
              <span>AI Reasoner & Logs</span>
            </button>
          </div>
        </div>
      </div>

      {/* Triage Synopsis Details */}
      <div className="row g-3">
        <div className="col-lg-6">
          <div className="cyber-card h-100 p-4">
            <h3 className="h6 text-light fw-bold mb-3 d-flex align-items-center gap-2">
              <Server size={16} className="text-cyan" />
              <span>Forensic Asset Scope & Impact</span>
            </h3>
            <div className="d-flex flex-column gap-3 font-mono" style={{ fontSize: '0.8rem' }}>
              <div className="d-flex justify-content-between pb-2 border-bottom border-dark border-opacity-50">
                <span className="text-muted-cyber">Adversary Source IP:</span>
                <span className="text-crimson">{incident.sourceIp} (Tor / Proxy Host)</span>
              </div>

              <div className="d-flex justify-content-between pb-2 border-bottom border-dark border-opacity-50">
                <span className="text-muted-cyber">Patient Zero (Root Asset):</span>
                <span className="text-light">{incident.rootAsset}</span>
              </div>

              <div className="d-flex justify-content-between pb-2 border-bottom border-dark border-opacity-50">
                <span className="text-muted-cyber">High-Value Target Asset:</span>
                <span className="text-amber">{incident.targetAsset}</span>
              </div>

              <div className="d-flex justify-content-between pb-2 border-bottom border-dark border-opacity-50">
                <span className="text-muted-cyber">Lead Investigator:</span>
                <span className="text-cyan">{incident.leadInvestigator}</span>
              </div>

              <div className="d-flex justify-content-between">
                <span className="text-muted-cyber">Blast Radius:</span>
                <span className="text-crimson">Enterprise-Wide (Active Directory + SQL)</span>
              </div>

            </div>

          </div>
        </div>

        <div className="col-lg-6">
          <div className="cyber-card h-100 p-4">
            <h3 className="h6 text-light fw-bold mb-3 d-flex align-items-center gap-2">
              <ShieldAlert size={16} className="text-crimson" />
              <span>Recommended Containment Actions</span>
            </h3>
            <div className="d-flex flex-column gap-2" style={{ fontSize: '0.85rem' }}>
              <div className="p-2 rounded bg-dark border border-secondary border-opacity-25 d-flex align-items-start gap-2">
                <CheckCircle size={16} className="text-green mt-1 flex-shrink-0" />
                <div>
                  <div className="text-light fw-semibold">Isolate Host PC-01 & PC-02</div>
                  <div className="text-muted-cyber" style={{ fontSize: '0.78rem' }}>Sever workstation VLAN routing to prevent further internal pivot scanning.</div>
                </div>

              </div>

              <div className="p-2 rounded bg-dark border border-secondary border-opacity-25 d-flex align-items-start gap-2">
                <CheckCircle size={16} className="text-green mt-1 flex-shrink-0" />
                <div>
                  <div className="text-light fw-semibold">Perform Kerberos KRBTGT Dual-Reset</div>
                  <div className="text-muted-cyber" style={{ fontSize: '0.78rem' }}>Invalidates potential Golden Tickets forged during DCSync phase.</div>
                </div>

              </div>

              <div className="p-2 rounded bg-dark border border-secondary border-opacity-25 d-flex align-items-start gap-2">
                <CheckCircle size={16} className="text-green mt-1 flex-shrink-0" />
                <div>
                  <div className="text-light fw-semibold">Block Adversary C2 at Boundary Firewall</div>
                  <div className="text-muted-cyber" style={{ fontSize: '0.78rem' }}>Drop all inbound/outbound packets to 198.51.100.45.</div>
                </div>

              </div>

            </div>

          </div>
        </div>
      </div>

      {/* Stage 9: Temporal Event Correlation Groups */}
      <CorrelationsPanel investigationId={incident?.id || id} />
    </div>
  );
}
