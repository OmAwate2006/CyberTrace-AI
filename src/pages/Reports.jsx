import React, { useState, useEffect } from 'react';
import {
  FileText,
  Printer,
  Download,
  Copy,
  Check,
  ShieldAlert,
  Calendar,
  User,
  ShieldCheck,
  Tag
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import apiService from '../services/apiService';
import { SAMPLE_REPORT, PRIMARY_INCIDENT } from '../data/mockData';

export default function Reports() {
  const [report, setReport] = useState(null);
  const [copied, setCopied] = useState(false);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const data = await apiService.getIncidentReport();
        setReport(data);
      } finally {
        setLoading(false);
      }
    }
    load();
  }, []);

  if (loading || !report) {
    return (
      <div className="d-flex align-items-center justify-content-center" style={{ minHeight: '50vh' }}>
        <div className="spinner-border text-cyan" role="status"></div>
      </div>
    );
  }

  const handlePrintPdf = () => {
    window.print();
  };

  const handleDownloadJson = () => {
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(report, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `incident_report_${report.incidentId}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const handleCopyMarkdown = () => {
    const markdown = `# ${report.title} - ${report.incidentId}
**Classification:** ${report.classification}
**Investigator:** ${report.investigator}
**Date:** ${report.generatedDate}

## Executive Summary
${report.summary}

## Attack Path Sequence
${PRIMARY_INCIDENT.attackPathSequence}

## Key Findings
${report.keyFindings.map((f) => `- ${f}`).join('\n')}

## Indicators of Compromise (IOCs)
### IP Addresses:
${report.iocs.ipAddresses.map((ip) => `- ${ip.ip} (${ip.role})`).join('\n')}

### File Hashes:
${report.iocs.fileHashes.map((h) => `- ${h.filename}: ${h.sha256} [${h.type}]`).join('\n')}

## Recommended Remediation Steps
${report.remediationPlan.map((r) => `${r.step}. **${r.action}**: ${r.description}`).join('\n')}
`;

    navigator.clipboard.writeText(markdown);
    setCopied(true);
    setTimeout(() => setCopied(false), 2500);
  };

  return (
    <div className="d-flex flex-column gap-4">
      {/* Header & Export Controls */}
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-3 no-print">
        <div>
          <h2 className="h5 text-light fw-bold mb-1">
            Forensic Incident Investigation Report
          </h2>
          <p className="text-muted-cyber mb-0" style={{ fontSize: '0.85rem' }}>
            Comprehensive report document with executive summary, reconstructed attack sequence, forensic IOCs, and mitigation recommendations.
          </p>
        </div>

        <div className="d-flex flex-wrap gap-2">
          <button
            onClick={handleCopyMarkdown}
            className="btn-cyber-outline"
          >
            {copied ? <Check size={14} className="text-green" /> : <Copy size={14} />}
            <span>{copied ? 'Markdown Copied!' : 'Copy Markdown'}</span>
          </button>
          <button
            onClick={handleDownloadJson}
            className="btn-cyber-outline"
          >
            <Download size={14} />
            <span>Export JSON</span>
          </button>
          <button
            onClick={handlePrintPdf}
            className="btn-cyber-primary"
          >
            <Printer size={14} />
            <span>Print / Save PDF</span>
          </button>
        </div>
      </div>

      {/* Printable Report Document Card */}
      <div className="cyber-card p-4 p-md-5" id="printable-report-section">
        {/* Document Header */}
        <div className="d-flex flex-wrap justify-content-between align-items-start pb-4 mb-4 border-bottom border-secondary border-opacity-25">
          <div>
            <div className="cyber-badge cyber-badge-critical mb-2">
              {report.classification}
            </div>
            <h1 className="h4 text-light fw-bold mb-1">
              {report.title}
            </h1>
            <div className="text-cyan font-mono" style={{ fontSize: '0.85rem' }}>
              Reference Case: {report.incidentId}
            </div>
          </div>

          <div className="text-md-end font-mono" style={{ fontSize: '0.78rem' }}>
            <div className="text-muted-cyber">Generated: <span className="text-light">{report.generatedDate}</span></div>
            <div className="text-muted-cyber">Lead Investigator: <span className="text-cyan">{report.investigator}</span></div>
            <div className="text-muted-cyber">Academic Context: <span className="text-light">{report.supervisor}</span></div>
          </div>
        </div>

        {/* Section 1: Executive Summary */}
        <div className="mb-4">
          <h3 className="h6 text-cyan fw-bold font-mono text-uppercase mb-2">
            1. Executive Summary & Incident Overview
          </h3>
          <p className="text-light" style={{ fontSize: '0.88rem', lineHeight: 1.7 }}>
            {report.summary}
          </p>
        </div>

        {/* Section 2: Reconstructed Attack Sequence */}
        <div className="mb-4">
          <h3 className="h6 text-cyan fw-bold font-mono text-uppercase mb-2">
            2. Reconstructed Attack Path (5 Causal Hops)
          </h3>
          <div className="p-3 rounded bg-dark border border-secondary border-opacity-25 font-mono mb-2" style={{ fontSize: '0.82rem' }}>
            <span className="text-crimson fw-bold">Attacker (198.51.100.45)</span>
            <span className="text-cyan mx-2">→</span>
            <span className="text-light">PC-01 (HR Ingress)</span>
            <span className="text-cyan mx-2">→</span>
            <span className="text-light">PC-02 (SMB Pivot)</span>
            <span className="text-cyan mx-2">→</span>
            <span className="text-amber">SERVER-01 (DC Elevation)</span>
            <span className="text-cyan mx-2">→</span>
            <span className="text-crimson fw-bold">DATABASE-PROD (Exfiltrated)</span>
          </div>
        </div>

        {/* Section 3: Key Forensic Findings */}
        <div className="mb-4">
          <h3 className="h6 text-cyan fw-bold font-mono text-uppercase mb-2">
            3. Key Forensic Findings
          </h3>
          <ul className="text-light ps-3" style={{ fontSize: '0.85rem', lineHeight: 1.8 }}>
            {report.keyFindings.map((finding, idx) => (
              <li key={idx}>{finding}</li>
            ))}
          </ul>
        </div>

        {/* Section 4: Indicators of Compromise (IOCs) */}
        <div className="mb-4">
          <h3 className="h6 text-cyan fw-bold font-mono text-uppercase mb-3">
            4. Indicators of Compromise (IOCs)
          </h3>

          <div className="row g-3">
            <div className="col-md-6">
              <div className="p-3 rounded bg-dark border border-secondary border-opacity-25 h-100">
                <div className="text-muted-cyber font-mono mb-2" style={{ fontSize: '0.72rem' }}>
                  ADVERSARY NETWORK DESTINATIONS:
                </div>
                {report.iocs.ipAddresses.map((item, i) => (
                  <div key={i} className="mb-2 pb-2 border-bottom border-secondary border-opacity-25 font-mono" style={{ fontSize: '0.78rem' }}>
                    <div className="text-crimson fw-bold">{item.ip}</div>
                    <div className="text-muted-cyber">{item.role} — {item.country}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="col-md-6">
              <div className="p-3 rounded bg-dark border border-secondary border-opacity-25 h-100">
                <div className="text-muted-cyber font-mono mb-2" style={{ fontSize: '0.72rem' }}>
                  MALICIOUS FILE HASHES (SHA-256):
                </div>
                {report.iocs.fileHashes.map((f, i) => (
                  <div key={i} className="mb-2 pb-2 border-bottom border-secondary border-opacity-25 font-mono" style={{ fontSize: '0.75rem' }}>
                    <div className="text-light fw-bold">{f.filename} ({f.type})</div>
                    <div className="text-cyan text-truncate" style={{ fontSize: '0.7rem' }}>{f.sha256}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* Section 5: Remediation & Containment Plan */}
        <div>
          <h3 className="h6 text-cyan fw-bold font-mono text-uppercase mb-3">
            5. Recommended Remediation & Hardening Plan
          </h3>
          <div className="d-flex flex-column gap-2">
            {report.remediationPlan.map((step) => (
              <div
                key={step.step}
                className="p-3 rounded bg-dark border border-secondary border-opacity-25 d-flex gap-3 align-items-start"
              >
                <span
                  className="rounded-circle d-flex align-items-center justify-content-center bg-cyan text-dark font-mono fw-bold flex-shrink-0"
                  style={{ width: '24px', height: '24px', fontSize: '0.75rem', background: 'var(--cyber-cyan)' }}
                >
                  {step.step}
                </span>
                <div>
                  <div className="text-light fw-bold" style={{ fontSize: '0.85rem' }}>
                    {step.action}
                  </div>
                  <div className="text-muted-cyber" style={{ fontSize: '0.8rem' }}>
                    {step.description}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Demonstration Disclaimer Signoff */}
        <div className="mt-4 pt-3 border-top border-secondary border-opacity-25 font-mono text-muted-cyber" style={{ fontSize: '0.72rem' }}>
          * Notice: Synthesized artifact for third-year BTech IT Engineering Design and Innovation (EDI). Reconstructed via CyberTrace AI demonstrator.
        </div>
      </div>
    </div>
  );
}
