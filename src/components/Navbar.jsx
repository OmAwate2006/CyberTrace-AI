import React, { useState, useEffect } from 'react';
import { useNavigate, useLocation } from 'react-router-dom';
import { Search, Bell, Clock, ShieldCheck, Terminal, User } from 'lucide-react';
import StatusBadge from './StatusBadge';

export default function Navbar() {
  const [currentTime, setCurrentTime] = useState('');
  const location = useLocation();
  const navigate = useNavigate();

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setCurrentTime(now.toISOString().replace('T', ' ').substring(0, 19) + ' UTC');
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  const getPageTitle = () => {
    const p = location.pathname;
    if (p === '/') return 'SOC Overview & Incident Analytics';
    if (p === '/upload') return 'Security Log Ingestion & Schema Validation';
    if (p.startsWith('/investigations')) return 'Incident Investigations Registry';
    if (p === '/timeline') return 'Chronological Attack Event Timeline';
    if (p === '/attack-graph') return 'Interactive Graph Topology & Lateral Propagation';
    if (p === '/attack-path') return 'Reconstructed Multi-Hop Attack Path Analysis';
    if (p === '/evidence') return 'Explainable AI Reasoner & Forensic Log Excerpts';
    if (p === '/risky-assets') return 'Compromised Asset Inventory & Containment';
    if (p === '/reports') return 'Formal Incident Report & Remediation Export';
    return 'CyberTrace AI SOC Platform';
  };

  return (
    <header className="topbar-container">
      {/* Page Title & Breadcrumb */}
      <div className="d-flex align-items-center gap-3">
        <div>
          <h1 className="h6 mb-0 text-light fw-bold" style={{ fontSize: '0.95rem' }}>
            {getPageTitle()}
          </h1>
          <div className="text-muted-cyber font-mono" style={{ fontSize: '0.7rem' }}>
            EDI Target: AI-Powered Cybersecurity Incident Investigation
          </div>
        </div>
      </div>

      {/* Center Active Incident Pill */}
      <div className="d-none d-lg-flex align-items-center gap-2 px-3 py-1 rounded bg-dark border border-danger border-opacity-25">
        <span className="pulse-dot pulse-dot-red"></span>
        <span className="text-muted-cyber" style={{ fontSize: '0.75rem' }}>Current Incident:</span>
        <span className="font-mono text-cyan fw-bold" style={{ fontSize: '0.8rem' }}>INC-2026-8842</span>
        <span className="cyber-badge cyber-badge-critical py-0 px-2" style={{ fontSize: '0.62rem' }}>
          CRITICAL
        </span>
      </div>

      {/* Right Controls */}
      <div className="d-flex align-items-center gap-3">
        {/* UTC Clock */}
        <div className="d-none d-xl-flex align-items-center gap-1 font-mono text-muted-cyber" style={{ fontSize: '0.75rem' }}>
          <Clock size={13} className="text-cyan" />
          <span>{currentTime}</span>
        </div>

        {/* Quick Nav to Attack Graph */}
        <button
          onClick={() => navigate('/attack-graph')}
          className="btn-cyber-primary py-1 px-2 d-none d-md-flex align-items-center"
          style={{ fontSize: '0.78rem' }}
          title="Open Attack Graph"
        >
          <Terminal size={14} />
          <span>Graph View</span>
        </button>

        {/* User Pill */}
        <div className="d-flex align-items-center gap-2 ps-2 border-start border-secondary border-opacity-25">
          <div
            className="d-flex align-items-center justify-content-center rounded-circle bg-secondary bg-opacity-25 text-cyan"
            style={{ width: '32px', height: '32px', border: '1px solid rgba(0, 229, 255, 0.3)' }}
          >
            <User size={16} />
          </div>
          <div className="d-none d-sm-block text-start">
            <div className="text-light fw-semibold" style={{ fontSize: '0.78rem', lineHeight: 1.1 }}>
              Om Awate
            </div>
            <div className="text-muted-cyber" style={{ fontSize: '0.65rem' }}>
              Lead Investigator
            </div>
          </div>
        </div>
      </div>
    </header>
  );
}
