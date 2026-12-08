import React, { useState, useEffect } from 'react';
import {
  Server,
  Search,
  ShieldAlert,
  Lock,
  Unlock,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  RefreshCw
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import apiService from '../services/apiService';

export default function RiskyAssets() {
  const [assets, setAssets] = useState([]);
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [quarantinedMap, setQuarantinedMap] = useState({});
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const data = await apiService.getRiskyAssets();
        setAssets(data);
      } finally {
        setLoading(false);
      }
    }
    load();
  }, []);

  const toggleContainment = (assetId) => {
    setQuarantinedMap((prev) => ({
      ...prev,
      [assetId]: !prev[assetId]
    }));
  };

  const filteredAssets = assets.filter((a) => {
    const matchesSearch =
      a.hostname.toLowerCase().includes(searchTerm.toLowerCase()) ||
      a.ip.includes(searchTerm) ||
      a.role.toLowerCase().includes(searchTerm.toLowerCase()) ||
      a.detectedVulnerabilities.some((v) => v.toLowerCase().includes(searchTerm.toLowerCase()));

    const matchesSeverity =
      severityFilter === 'ALL' || a.severity.toUpperCase() === severityFilter.toUpperCase();

    return matchesSearch && matchesSeverity;
  });

  return (
    <div className="d-flex flex-column gap-4">
      {/* Header */}
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div>
          <h2 className="h5 text-light fw-bold mb-1">
            Risky Assets & Vulnerability Inventory
          </h2>
          <p className="text-muted-cyber mb-0" style={{ fontSize: '0.85rem' }}>
            Compromise scoring and endpoint containment management for internal infrastructure impacted by Incident INC-2026-8842.
          </p>
        </div>
        <div className="d-flex align-items-center gap-2">
          <span className="cyber-badge cyber-badge-critical">
            {assets.filter((a) => a.riskScore > 80).length} HIGH CRITICALITY ASSETS
          </span>
        </div>
      </div>

      {/* Filter and Search */}
      <div className="cyber-card p-3">
        <div className="row g-3">
          <div className="col-md-7">
            <div className="position-relative">
              <Search
                size={16}
                className="position-absolute text-muted-cyber"
                style={{ left: '12px', top: '50%', transform: 'translateY(-50%)' }}
              />
              <input
                type="text"
                placeholder="Search hostname, IP address, role, or CVE identifier..."
                className="cyber-input ps-5"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
              />
            </div>
          </div>
          <div className="col-md-5">
            <select
              className="cyber-select"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="ALL">All Threat Severities</option>
              <option value="CRITICAL">Critical Risk (&gt;90)</option>
              <option value="HIGH">High Risk (70-89)</option>
              <option value="MEDIUM">Medium Risk (40-69)</option>
              <option value="LOW">Low Risk (&lt;40)</option>
            </select>
          </div>
        </div>
      </div>

      {/* Assets Table */}
      <div className="cyber-card">
        <div className="cyber-table-container">
          <table className="cyber-table">
            <thead>
              <tr>
                <th>Asset ID & Hostname</th>
                <th>IP Address & Subnet</th>
                <th>Role & Operating System</th>
                <th>Risk Score</th>
                <th>Compromise Status</th>
                <th>Detected CVEs / Flaws</th>
                <th>Containment Action</th>
              </tr>
            </thead>
            <tbody>
              {filteredAssets.map((asset) => {
                const isQuarantined = quarantinedMap[asset.id] !== undefined
                  ? quarantinedMap[asset.id]
                  : asset.containmentState.toLowerCase().includes('isolated') || asset.containmentState.toLowerCase().includes('quarantine');

                let scoreColor = 'var(--cyber-green)';
                if (asset.riskScore >= 90) scoreColor = 'var(--cyber-crimson)';
                else if (asset.riskScore >= 70) scoreColor = 'var(--cyber-orange)';
                else if (asset.riskScore >= 40) scoreColor = 'var(--cyber-amber)';

                return (
                  <tr key={asset.id}>
                    <td>
                      <div className="font-mono text-cyan fw-bold" style={{ fontSize: '0.88rem' }}>
                        {asset.hostname}
                      </div>
                      <div className="text-muted-cyber font-mono" style={{ fontSize: '0.72rem' }}>
                        {asset.id}
                      </div>
                    </td>
                    <td className="font-mono" style={{ fontSize: '0.8rem' }}>
                      <div className="text-light">{asset.ip}</div>
                      <div className="text-muted-cyber" style={{ fontSize: '0.72rem' }}>{asset.subnet}</div>
                    </td>
                    <td>
                      <div className="text-light" style={{ fontSize: '0.85rem' }}>{asset.role}</div>
                      <div className="text-muted-cyber font-mono" style={{ fontSize: '0.72rem' }}>{asset.os}</div>
                    </td>
                    <td>
                      <div className="d-flex align-items-center gap-2">
                        <span className="font-mono fw-bold" style={{ color: scoreColor, fontSize: '0.9rem' }}>
                          {asset.riskScore}/100
                        </span>
                      </div>
                      <div className="progress mt-1" style={{ height: '4px', width: '80px', background: '#131e36' }}>
                        <div
                          className="progress-bar"
                          style={{ width: `${asset.riskScore}%`, background: scoreColor }}
                        ></div>
                      </div>
                    </td>
                    <td>
                      <StatusBadge text={asset.status} />
                    </td>
                    <td>
                      <div className="d-flex flex-wrap gap-1" style={{ maxWidth: '220px' }}>
                        {asset.detectedVulnerabilities.map((v, i) => (
                          <span
                            key={i}
                            className="badge bg-dark border border-secondary border-opacity-50 font-mono text-light"
                            style={{ fontSize: '0.68rem' }}
                          >
                            {v}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td>
                      <button
                        onClick={() => toggleContainment(asset.id)}
                        className={`btn btn-sm d-flex align-items-center gap-1 font-mono ${
                          isQuarantined ? 'btn-outline-success' : 'btn-cyber-danger'
                        }`}
                        style={{ fontSize: '0.72rem', whiteSpace: 'nowrap' }}
                      >
                        {isQuarantined ? <Unlock size={12} /> : <Lock size={12} />}
                        <span>{isQuarantined ? 'Quarantine Active' : 'Isolate Host'}</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
              {filteredAssets.length === 0 && (
                <tr>
                  <td colSpan="7" className="text-center py-4 text-muted-cyber font-mono">
                    No enterprise assets match the current filter selection.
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
