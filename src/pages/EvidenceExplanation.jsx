import React, { useState, useEffect } from 'react';
import {
  FileSearch,
  ShieldAlert,
  Terminal,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Cpu,
  BrainCircuit,
  Tag,
  ArrowRight
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import apiService from '../services/apiService';

export default function EvidenceExplanation() {
  const [evidenceList, setEvidenceList] = useState([]);
  const [selectedId, setSelectedId] = useState('EVD-001');
  const [copied, setCopied] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const data = await apiService.getEvidenceData();
        setEvidenceList(data);
      } finally {
        setLoading(false);
      }
    }
    load();
  }, []);

  if (loading || evidenceList.length === 0) {
    return (
      <div className="d-flex align-items-center justify-content-center" style={{ minHeight: '50vh' }}>
        <div className="spinner-border text-cyan" role="status"></div>
      </div>
    );
  }

  const selectedEvidence = evidenceList.find((e) => e.id === selectedId) || evidenceList[0];

  const handleCopyLog = () => {
    navigator.clipboard.writeText(selectedEvidence.rawLog);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="d-flex flex-column gap-4">
      {/* Header */}
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div>
          <h2 className="h5 text-light fw-bold mb-1">
            Evidence Excerpts & Explainable AI Reasoner
          </h2>
          <p className="text-muted-cyber mb-0" style={{ fontSize: '0.85rem' }}>
            Inspect raw forensic log extractions correlated with interpretable AI explanations detailing why anomalous behavior was flagged.
          </p>
        </div>
        <div className="d-flex align-items-center gap-2">
          <span className="cyber-badge cyber-badge-info">
            {evidenceList.length} FORENSIC PROOFS CATALOGED
          </span>
        </div>
      </div>

      {/* Evidence Tabs */}
      <div className="cyber-card p-3">
        <div className="text-muted-cyber font-mono mb-2" style={{ fontSize: '0.72rem' }}>
          SELECT FORENSIC EVIDENCE ARTIFACT:
        </div>
        <div className="d-flex flex-wrap gap-2">
          {evidenceList.map((item) => {
            const isSelected = item.id === selectedId;
            return (
              <button
                key={item.id}
                onClick={() => setSelectedId(item.id)}
                className={`btn py-2 px-3 text-start font-mono ${
                  isSelected ? 'btn-cyber-primary' : 'btn-cyber-outline'
                }`}
                style={{ fontSize: '0.8rem' }}
              >
                <div className="fw-bold">{item.id}</div>
                <div className="text-truncate" style={{ maxWidth: '180px', fontSize: '0.72rem' }}>
                  {item.title}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Main Dual Panel: Raw Log vs AI Explanation */}
      <div className="row g-4">
        {/* Left: Raw Log Excerpt */}
        <div className="col-lg-6">
          <div className="cyber-card h-100 d-flex flex-column">
            <div className="cyber-card-header">
              <div className="d-flex align-items-center gap-2">
                <Terminal size={17} className="text-cyan" />
                <h3 className="h6 mb-0 text-light fw-bold">Raw Log Excerpt</h3>
              </div>
              <div className="d-flex align-items-center gap-2">
                <button
                  onClick={handleCopyLog}
                  className="btn-cyber-outline py-1 px-2"
                  style={{ fontSize: '0.72rem' }}
                >
                  <Copy size={12} />
                  <span>{copied ? 'Copied' : 'Copy Log'}</span>
                </button>
              </div>
            </div>

            <div className="cyber-card-body d-flex flex-column gap-3 flex-grow-1">
              <div className="d-flex justify-content-between align-items-center font-mono" style={{ fontSize: '0.78rem' }}>
                <span className="text-muted-cyber">Associated Asset: <strong className="text-light">{selectedEvidence.asset}</strong></span>
                <span className="text-cyan">{selectedEvidence.timestamp}</span>
              </div>

              {/* Code/Log Viewer */}
              <div
                className="p-3 rounded bg-dark border border-secondary border-opacity-25 font-mono text-light flex-grow-1 overflow-auto"
                style={{
                  fontSize: '0.75rem',
                  lineHeight: '1.6',
                  whiteSpace: 'pre-wrap',
                  maxHeight: '440px',
                  background: '#050a14'
                }}
              >
                {selectedEvidence.rawLog}
              </div>

              <div className="text-muted-cyber font-mono" style={{ fontSize: '0.7rem' }}>
                Source: Ingested via standard Syslog / Event Tracing for Windows (ETW) collector.
              </div>
            </div>
          </div>
        </div>

        {/* Right: AI Reasoner & Explainability */}
        <div className="col-lg-6">
          <div className="cyber-card h-100 d-flex flex-column" style={{ borderLeft: '3px solid var(--cyber-cyan)' }}>
            <div className="cyber-card-header">
              <div className="d-flex align-items-center gap-2">
                <BrainCircuit size={18} className="text-cyan" />
                <h3 className="h6 mb-0 text-light fw-bold">AI Reasoner Analysis</h3>
              </div>
              <span className="cyber-badge cyber-badge-success" style={{ fontSize: '0.68rem' }}>
                CONFIDENCE: {selectedEvidence.confidence}%
              </span>
            </div>

            <div className="cyber-card-body d-flex flex-column gap-3 flex-grow-1">
              <div>
                <span className="text-muted-cyber font-mono" style={{ fontSize: '0.72rem' }}>
                  DETECTED ANOMALY CLASSIFICATION:
                </span>
                <h4 className="h6 text-cyan fw-bold mt-1">
                  {selectedEvidence.aiExplanation.headline}
                </h4>
              </div>

              {/* Why Flagged Breakdown */}
              <div>
                <span className="text-muted-cyber font-mono" style={{ fontSize: '0.72rem' }}>
                  WHY THIS EVENT WAS FLAGGED SUSPICIOUS:
                </span>
                <div className="d-flex flex-column gap-2 mt-2">
                  {selectedEvidence.aiExplanation.whyFlagged.map((reason, i) => (
                    <div
                      key={i}
                      className="p-2 rounded bg-dark border border-secondary border-opacity-25 d-flex align-items-start gap-2"
                      style={{ fontSize: '0.82rem' }}
                    >
                      <AlertTriangle size={15} className="text-amber mt-1 flex-shrink-0" />
                      <span className="text-light">{reason}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Heuristic Scores Breakdown */}
              <div className="p-3 rounded bg-dark border border-secondary border-opacity-25">
                <div className="text-muted-cyber font-mono mb-2" style={{ fontSize: '0.72rem' }}>
                  HEURISTIC & ISOLATION FOREST ANOMALY SCORES:
                </div>
                <div className="row g-2 font-mono" style={{ fontSize: '0.75rem' }}>
                  {Object.entries(selectedEvidence.aiExplanation.heuristicScores).map(([key, score]) => (
                    <div key={key} className="col-6">
                      <div className="d-flex justify-content-between p-1 border-bottom border-dark border-opacity-50">
                        <span className="text-muted-cyber text-capitalize">{key.replace(/([A-Z])/g, ' $1')}:</span>
                        <span className="text-green fw-bold">{score}</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* MITRE Mapping & Action */}
              <div className="mt-auto pt-2 border-top border-secondary border-opacity-25">
                <div className="d-flex justify-content-between align-items-center mb-2 font-mono" style={{ fontSize: '0.75rem' }}>
                  <span className="text-muted-cyber">MITRE Mapping:</span>
                  <span className="text-cyan">{selectedEvidence.aiExplanation.mitreMapping}</span>
                </div>
                <div className="p-2 rounded bg-dark border border-danger border-opacity-25 font-mono" style={{ fontSize: '0.75rem' }}>
                  <span className="text-crimson fw-bold">Recommended Mitigation: </span>
                  <span className="text-light">{selectedEvidence.aiExplanation.recommendedAction}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
