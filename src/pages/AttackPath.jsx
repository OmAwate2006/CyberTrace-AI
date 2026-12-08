import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  GitCommit,
  ShieldAlert,
  ArrowRight,
  CheckCircle2,
  AlertTriangle,
  FileSearch,
  ExternalLink,
  ChevronRight,
  TrendingUp,
  Cpu
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import apiService from '../services/apiService';
import { PRIMARY_INCIDENT } from '../data/mockData';

export default function AttackPath() {
  const navigate = useNavigate();
  const [pathData, setPathData] = useState(null);
  const [activeStepIndex, setActiveStepIndex] = useState(0);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const data = await apiService.getAttackPathData();
        setPathData(data);
      } finally {
        setLoading(false);
      }
    }
    load();
  }, []);

  if (loading || !pathData) {
    return (
      <div className="d-flex align-items-center justify-content-center" style={{ minHeight: '50vh' }}>
        <div className="spinner-border text-cyan" role="status"></div>
      </div>
    );
  }

  const steps = pathData.steps;
  const currentStep = steps[activeStepIndex];

  return (
    <div className="d-flex flex-column gap-4">
      {/* Header */}
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div>
          <h2 className="h5 text-light fw-bold mb-1">
            Reconstructed Multi-Hop Attack Path
          </h2>
          <p className="text-muted-cyber mb-0" style={{ fontSize: '0.85rem' }}>
            Causal step-by-step reconstruction of adversary movement from Initial Access to Target Database Exfiltration.
          </p>
        </div>
        <div className="d-flex gap-2">
          <button
            onClick={() => navigate('/attack-graph')}
            className="btn-cyber-primary"
          >
            <span>View Network Graph Topology</span>
            <ExternalLink size={14} />
          </button>
        </div>
      </div>

      {/* Path Stepper Overview Bar */}
      <div className="cyber-card p-3">
        <div className="text-muted-cyber font-mono mb-2" style={{ fontSize: '0.72rem' }}>
          MULTI-HOP CAUSAL SEQUENCE (CLICK HOP TO INSPECT):
        </div>
        <div className="d-flex flex-wrap gap-2 align-items-center">
          {steps.map((step, idx) => {
            const isActive = idx === activeStepIndex;
            return (
              <React.Fragment key={step.stepNumber}>
                <button
                  onClick={() => setActiveStepIndex(idx)}
                  className={`btn d-flex align-items-center gap-2 py-2 px-3 text-start font-mono ${
                    isActive
                      ? 'btn-cyber-primary'
                      : 'btn-cyber-outline'
                  }`}
                  style={{
                    fontSize: '0.78rem',
                    borderColor: isActive ? 'var(--cyber-cyan)' : 'rgba(255,255,255,0.1)'
                  }}
                >
                  <span
                    className="rounded-circle d-flex align-items-center justify-content-center"
                    style={{
                      width: '20px',
                      height: '20px',
                      background: isActive ? 'var(--cyber-cyan)' : '#1e293b',
                      color: isActive ? '#050b14' : '#94a3b8',
                      fontWeight: 700,
                      fontSize: '0.72rem'
                    }}
                  >
                    {step.stepNumber}
                  </span>
                  <span>Hop {step.stepNumber}: {step.source.split(' ')[0]} → {step.target.split(' ')[0]}</span>
                </button>
                {idx < steps.length - 1 && (
                  <ChevronRight size={16} className="text-muted-cyber d-none d-md-block" />
                )}
              </React.Fragment>
            );
          })}
        </div>
      </div>

      {/* Selected Step Deep Dive */}
      <div className="row g-4">
        {/* Left: Step Forensic Breakdown */}
        <div className="col-lg-7">
          <div className="cyber-card p-4 h-100">
            <div className="d-flex flex-wrap justify-content-between align-items-start gap-2 mb-3">
              <div>
                <div className="d-flex align-items-center gap-2 mb-1">
                  <span className="cyber-badge cyber-badge-critical">
                    HOP {currentStep.stepNumber} OF {steps.length}
                  </span>
                  <span className="font-mono text-cyan" style={{ fontSize: '0.8rem' }}>
                    {currentStep.protocol}
                  </span>
                  <span className="text-muted-cyber font-mono" style={{ fontSize: '0.75rem' }}>
                    {currentStep.timestamp}
                  </span>
                </div>
                <h3 className="h5 text-light fw-bold mb-1">
                  {currentStep.action}
                </h3>
              </div>
              <div className="text-end">
                <div className="text-muted-cyber font-mono" style={{ fontSize: '0.7rem' }}>CONFIDENCE</div>
                <div className="font-mono text-green fw-bold h4 mb-0">{currentStep.aiConfidence}%</div>
              </div>
            </div>

            {/* Hop Transition Box */}
            <div className="p-3 rounded bg-dark border border-secondary border-opacity-25 font-mono mb-3">
              <div className="row text-center align-items-center g-2">
                <div className="col-5 text-start">
                  <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>SOURCE ASSET</div>
                  <div className="text-crimson fw-bold" style={{ fontSize: '0.9rem' }}>{currentStep.source}</div>
                </div>
                <div className="col-2 text-center text-cyan fw-bold" style={{ fontSize: '1.2rem' }}>
                  →
                </div>
                <div className="col-5 text-end">
                  <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>TARGET ASSET</div>
                  <div className="text-amber fw-bold" style={{ fontSize: '0.9rem' }}>{currentStep.target}</div>
                </div>
              </div>
            </div>

            {/* Forensic Narrative */}
            <div className="mb-4">
              <div className="text-muted-cyber font-mono mb-1" style={{ fontSize: '0.72rem' }}>
                FORENSIC NARRATIVE
              </div>
              <p className="text-light" style={{ fontSize: '0.88rem', lineHeight: 1.6 }}>
                {currentStep.description}
              </p>
            </div>

            {/* Anomaly Indicators Checklist */}
            <div className="mb-4">
              <div className="text-muted-cyber font-mono mb-2" style={{ fontSize: '0.72rem' }}>
                DETECTED ANOMALY SIGNALS & INDICATORS:
              </div>
              <div className="d-flex flex-column gap-2">
                {currentStep.anomalyIndicators.map((ind, i) => (
                  <div
                    key={i}
                    className="p-2 rounded bg-dark border border-secondary border-opacity-25 d-flex align-items-start gap-2"
                    style={{ fontSize: '0.82rem' }}
                  >
                    <CheckCircle2 size={15} className="text-cyan mt-1 flex-shrink-0" />
                    <span className="text-light">{ind}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Direct Jump to Evidence */}
            <div className="mt-auto pt-3 border-top border-secondary border-opacity-25 d-flex justify-content-between align-items-center">
              <span className="font-mono text-muted-cyber" style={{ fontSize: '0.75rem' }}>
                Evidence Record: <strong className="text-cyan">{currentStep.evidenceId}</strong>
              </span>
              <button
                onClick={() => navigate('/evidence')}
                className="btn-cyber-primary py-1 px-3"
                style={{ fontSize: '0.8rem' }}
              >
                <FileSearch size={14} />
                <span>Inspect Raw Log & Reasoner</span>
              </button>
            </div>
          </div>
        </div>

        {/* Right: MITRE ATT&CK & Blast Radius Assessment */}
        <div className="col-lg-5">
          <div className="d-flex flex-column gap-3 h-100">
            {/* MITRE Mapping */}
            <div className="cyber-card p-4">
              <h4 className="h6 text-light fw-bold mb-3 d-flex align-items-center gap-2">
                <ShieldAlert size={16} className="text-amber" />
                <span>MITRE ATT&CK Framework Mapping</span>
              </h4>
              <div className="font-mono d-flex flex-column gap-2" style={{ fontSize: '0.8rem' }}>
                <div className="d-flex justify-content-between pb-2 border-bottom border-secondary border-opacity-25">
                  <span className="text-muted-cyber">Tactic:</span>
                  <span className="text-amber fw-bold">{currentStep.mitreTactic}</span>
                </div>
                <div className="d-flex justify-content-between pb-2 border-bottom border-secondary border-opacity-25">
                  <span className="text-muted-cyber">Technique ID:</span>
                  <span className="text-cyan fw-bold">{currentStep.technique}</span>
                </div>
                <div className="d-flex justify-content-between">
                  <span className="text-muted-cyber">Blast Radius:</span>
                  <span className="text-crimson fw-bold">{currentStep.blastRadius}</span>
                </div>
              </div>
            </div>

            {/* Causal Graph Path Narrative */}
            <div className="cyber-card p-4 flex-grow-1">
              <h4 className="h6 text-light fw-bold mb-3 d-flex align-items-center gap-2">
                <Cpu size={16} className="text-cyan" />
                <span>Autonomous Chain Reasoning</span>
              </h4>
              <p className="text-muted-cyber" style={{ fontSize: '0.82rem', lineHeight: 1.6 }}>
                CyberTrace AI evaluates candidate edges using spatiotemporal correlation:
              </p>
              <ul className="text-muted-cyber ps-3 font-mono" style={{ fontSize: '0.75rem', lineHeight: 1.8 }}>
                <li>Temporal interval: 12-25 mins between successive pivot events.</li>
                <li>Identified token theft matches subsequent remote logon credentials.</li>
                <li>Zero benign business justification detected for cross-subnet TDS RPC calls.</li>
              </ul>
              <div className="mt-3 p-2 rounded bg-dark border border-cyan border-opacity-25 text-center font-mono text-cyan" style={{ fontSize: '0.75rem' }}>
                Reconstructed Path Confidence: 96.8% Overall
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
