import React, { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Clock,
  Search,
  Filter,
  ShieldAlert,
  ChevronDown,
  ChevronUp,
  Tag,
  Server,
  FileSearch,
  Terminal,
  Activity
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import apiService from '../services/apiService';
import { useParams } from 'react-router-dom';

export default function EventTimeline() {
  const navigate = useNavigate();
  const [events, setEvents] = useState([]);
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [expandedId, setExpandedId] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const { id } = useParams();
        const data = await apiService.getTimelineEvents(id);
        setEvents(data);
      } finally {
        setLoading(false);
      }
    }
    load();
  }, []);

  const toggleExpand = (id) => {
    setExpandedId(expandedId === id ? null : id);
  };

  const filteredEvents = events.filter((e) => {
    const matchesSearch =
      e.summary.toLowerCase().includes(searchTerm.toLowerCase()) ||
      e.asset.toLowerCase().includes(searchTerm.toLowerCase()) ||
      e.eventType.toLowerCase().includes(searchTerm.toLowerCase()) ||
      e.sourceIp.includes(searchTerm) ||
      e.destIp.includes(searchTerm) ||
      e.mitre.toLowerCase().includes(searchTerm.toLowerCase());

    const matchesSeverity =
      severityFilter === 'ALL' || e.severity.toUpperCase() === severityFilter.toUpperCase();

    const matchesCategory =
      categoryFilter === 'ALL' || e.category.toLowerCase() === categoryFilter.toLowerCase();

    return matchesSearch && matchesSeverity && matchesCategory;
  });

  const categories = ['ALL', 'Ingress', 'Execution', 'Command & Control', 'Credential Access', 'Lateral Movement', 'Persistence', 'Privilege Escalation', 'Discovery', 'Exfiltration', 'Detection Alert'];

  return (
    <div className="d-flex flex-column gap-4">
      {/* Header */}
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div>
          <h2 className="h5 text-light fw-bold mb-1">
            Chronological Attack Event Timeline
          </h2>
          <p className="text-muted-cyber mb-0" style={{ fontSize: '0.85rem' }}>
            Temporal sequence of correlated security alerts, endpoint execution logs, and network beacons spanning Incident INC-2026-8842.
          </p>
        </div>
        <div className="d-flex align-items-center gap-2">
          <span className="cyber-badge cyber-badge-info">
            {filteredEvents.length} OF {events.length} EVENTS DISPLAYED
          </span>
        </div>
      </div>

      {/* Filters Card */}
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
                placeholder="Search event summary, asset, IP, or MITRE technique..."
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
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
            >
              {categories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat === 'ALL' ? 'All Attack Categories' : cat}
                </option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {/* Timeline List */}
      <div className="position-relative ps-4 ps-md-5">
        {/* Vertical Spine Line */}
        <div
          className="position-absolute"
          style={{
            left: '20px',
            top: '10px',
            bottom: '10px',
            width: '2px',
            background: 'linear-gradient(180deg, var(--cyber-cyan) 0%, rgba(255, 42, 85, 0.8) 100%)'
          }}
        ></div>

        <div className="d-flex flex-column gap-3">
          {filteredEvents.map((evt, idx) => {
            const isExpanded = expandedId === evt.id;
            const isCritical = evt.severity.toLowerCase() === 'critical';

            return (
              <div key={evt.id} className="position-relative">
                {/* Node Marker on Spine */}
                <div
                  className="position-absolute rounded-circle d-flex align-items-center justify-content-center"
                  style={{
                    left: '-32px',
                    top: '16px',
                    width: '20px',
                    height: '20px',
                    background: isCritical ? 'var(--cyber-crimson)' : 'var(--cyber-cyan)',
                    boxShadow: isCritical ? '0 0 10px rgba(255, 42, 85, 0.7)' : '0 0 8px rgba(0, 229, 255, 0.7)',
                    zIndex: 2
                  }}
                >
                  <div className="rounded-circle bg-dark" style={{ width: '8px', height: '8px' }}></div>
                </div>

                {/* Event Card */}
                <div
                  className={`cyber-card p-3 ${isCritical ? 'border-danger border-opacity-50' : ''}`}
                  style={{ transition: 'all 0.2s' }}
                >
                  <div className="d-flex flex-wrap justify-content-between align-items-start gap-2 mb-2">
                    <div className="d-flex flex-wrap align-items-center gap-2">
                      <span className="font-mono text-cyan fw-bold" style={{ fontSize: '0.82rem' }}>
                        {evt.timestamp}
                      </span>
                      <StatusBadge text={evt.severity} />
                      <span className="cyber-badge cyber-badge-info" style={{ fontSize: '0.68rem' }}>
                        {evt.category}
                      </span>
                      <span className="font-mono text-light fw-semibold" style={{ fontSize: '0.8rem' }}>
                        {evt.asset}
                      </span>
                    </div>

                    <div className="d-flex align-items-center gap-2">
                      <span className="cyber-badge cyber-badge-medium font-mono" style={{ fontSize: '0.7rem' }}>
                        <Tag size={10} className="me-1" />
                        {evt.mitre}
                      </span>
                      <button
                        onClick={() => toggleExpand(evt.id)}
                        className="btn btn-sm btn-link text-muted-cyber p-0 ms-1"
                        title={isExpanded ? 'Collapse' : 'Expand Details'}
                      >
                        {isExpanded ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                      </button>
                    </div>
                  </div>

                  <div className="text-light fw-medium mb-2" style={{ fontSize: '0.9rem' }}>
                    {evt.summary}
                  </div>

                  <div className="d-flex flex-wrap justify-content-between align-items-center gap-2 text-muted-cyber font-mono" style={{ fontSize: '0.74rem' }}>
                    <div className="d-flex gap-3">
                      <span>Source: <span className="text-cyan">{evt.sourceIp}</span></span>
                      <span>Target: <span className="text-light">{evt.destIp}</span></span>
                    </div>
                    <div>
                      <span>Log Source: <span className="text-light">{evt.logSource}</span></span>
                    </div>
                  </div>

                  {/* Expandable Forensic Details */}
                  {isExpanded && (
                    <div className="mt-3 pt-3 border-top border-dark border-opacity-50 d-flex flex-column gap-2 font-mono">
                      <div className="p-2 rounded bg-dark border border-secondary border-opacity-25" style={{ fontSize: '0.75rem' }}>
                        <div className="text-muted-cyber mb-1">EVENT TYPE IDENTIFIER:</div>
                        <div className="text-cyan">{evt.eventType}</div>
                      </div>

                      <div className="d-flex justify-content-between align-items-center mt-1">
                        <span className="text-muted-cyber" style={{ fontSize: '0.72rem' }}>
                          Analyst Flagged: {evt.analystFlag ? 'Yes (Verified Indicator)' : 'No (Automated Telemetry)'}
                        </span>
                        <button
                          onClick={() => navigate('/evidence')}
                          className="btn-cyber-outline py-1 px-2"
                          style={{ fontSize: '0.72rem' }}
                        >
                          <FileSearch size={12} />
                          <span>View Corresponding AI Evidence</span>
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            );
          })}

          {filteredEvents.length === 0 && (
            <div className="cyber-card p-5 text-center text-muted-cyber font-mono">
              No timeline events match your current filter criteria.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
