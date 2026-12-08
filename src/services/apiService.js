import {
  DASHBOARD_STATS,
  RECENT_INVESTIGATIONS,
  PRIMARY_INCIDENT,
  ATTACK_GRAPH_DATA,
  ORDERED_ATTACK_PATH,
  TIMELINE_EVENTS,
  EVIDENCE_EXPLANATIONS,
  RISKY_ASSETS,
  SAMPLE_REPORT,
  DEMO_METADATA,
} from '../data/mockData';
import { sanitizeMlApiError } from '../utils/mlFlowValidation';

const API_BASE_URL = import.meta.env?.VITE_API_BASE_URL || 'http://localhost:8000';
const SIMULATED_LATENCY_MS = 150;

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export const apiService = {
  // Metadata & System Status
  async getSystemMetadata() {
    await delay(SIMULATED_LATENCY_MS);
    return { ...DEMO_METADATA };
  },

  // Dashboard Overview Metrics
  async getDashboardStats() {
    await delay(SIMULATED_LATENCY_MS);
    return { ...DASHBOARD_STATS };
  },

  // Investigations API (Stage 5 Live Endpoints)
  async getInvestigations() {
    try {
      const response = await fetch(`${API_BASE_URL}/api/investigations`, {
        headers: { Accept: 'application/json' },
      });
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: Failed to fetch investigations`);
      }
      const data = await response.json();
      if (Array.isArray(data) && data.length > 0) {
        return data;
      }
      return [...RECENT_INVESTIGATIONS];
    } catch (err) {
      console.warn('Backend unavailable, falling back to mock investigations:', err.message);
      return [...RECENT_INVESTIGATIONS];
    }
  },

  async createInvestigation(investigationData) {
    const response = await fetch(`${API_BASE_URL}/api/investigations`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(investigationData),
    });
    if (!response.ok) {
      const errorJson = await response.json().catch(() => ({}));
      const detail = errorJson.detail || `Server returned status ${response.status}`;
      throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
    }
    return await response.json();
  },

  async getInvestigationById(id = 'INC-2026-8842') {
    try {
      const response = await fetch(`${API_BASE_URL}/api/investigations/${id}`, {
        headers: { Accept: 'application/json' },
      });
      if (response.ok) {
        const data = await response.json();
        return { ...data };
      }
      const found = RECENT_INVESTIGATIONS.find((inv) => inv.id === id);
      return (
        found || {
          ...PRIMARY_INCIDENT,
        }
      );
    } catch {
      return { ...PRIMARY_INCIDENT };
    }
  },

  // File Upload & Storage API (Stage 5)
  uploadLogFile(file, investigationId, options = {}, onProgress = null) {
    return new Promise((resolve, reject) => {
      const formData = new FormData();
      formData.append('file', file);
      if (options.file_format) formData.append('file_format', options.file_format);
      if (options.log_source) formData.append('log_source', options.log_source);
      if (options.notes) formData.append('notes', options.notes);

      const xhr = new XMLHttpRequest();
      const targetUrl = `${API_BASE_URL}/api/investigations/${encodeURIComponent(investigationId)}/uploads`;
      xhr.open('POST', targetUrl, true);
      xhr.setRequestHeader('Accept', 'application/json');

      if (xhr.upload && onProgress) {
        xhr.upload.onprogress = (event) => {
          if (event.lengthComputable) {
            const percentComplete = Math.round((event.loaded / event.total) * 100);
            onProgress(percentComplete);
          }
        };
      }

      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(JSON.parse(xhr.response));
        } else {
          reject(new Error(`Upload failed with status ${xhr.status}`));
        }
      };
      xhr.onerror = () => reject(new Error('Network error during upload'));
      xhr.send(formData);
    });
  },

  // Event Detection API (Stage 8)
  async detectEvents(investigationId) {
    const response = await fetch(
      `${API_BASE_URL}/api/investigations/${encodeURIComponent(investigationId)}/detect-events`,
      {
        method: 'POST',
        headers: { Accept: 'application/json' },
      }
    );
    if (!response.ok) {
      const errorJson = await response.json().catch(() => ({}));
      const detail = errorJson.detail || `Event detection failed with status ${response.status}`;
      throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
    }
    return await response.json();
  },

  async getEvents(investigationId, params = {}) {
    const searchParams = new URLSearchParams();
    if (params.severity) searchParams.append('severity', params.severity);
    if (params.is_suspicious !== undefined && params.is_suspicious !== null) {
      searchParams.append('is_suspicious', params.is_suspicious);
    }
    if (params.skip !== undefined) searchParams.append('skip', params.skip);
    if (params.limit !== undefined) searchParams.append('limit', params.limit);

    const queryStr = searchParams.toString();
    const url = `${API_BASE_URL}/api/investigations/${encodeURIComponent(investigationId)}/events${queryStr ? '?' + queryStr : ''}`;
    const response = await fetch(url, { headers: { Accept: 'application/json' } });
    if (!response.ok) {
      const errorJson = await response.json().catch(() => ({}));
      throw new Error(errorJson.detail || `Failed to fetch events (status ${response.status})`);
    }
    return await response.json();
  },

  async getEventById(investigationId, eventId) {
    const response = await fetch(
      `${API_BASE_URL}/api/investigations/${encodeURIComponent(investigationId)}/events/${encodeURIComponent(eventId)}`,
      { headers: { Accept: 'application/json' } }
    );
    if (!response.ok) {
      const errorJson = await response.json().catch(() => ({}));
      throw new Error(errorJson.detail || `Failed to fetch event details (status ${response.status})`);
    }
    return await response.json();
  },

  // Event Correlations API (Stage 9)
  async correlateEvents(investigationId) {
    const response = await fetch(
      `${API_BASE_URL}/api/investigations/${encodeURIComponent(investigationId)}/correlate-events`,
      {
        method: 'POST',
        headers: { Accept: 'application/json' },
      }
    );
    if (!response.ok) {
      const errorJson = await response.json().catch(() => ({}));
      const detail = errorJson.detail || `Event correlation failed with status ${response.status}`;
      throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
    }
    return await response.json();
  },

  async getCorrelations(investigationId) {
    const response = await fetch(
      `${API_BASE_URL}/api/investigations/${encodeURIComponent(investigationId)}/correlations`,
      { headers: { Accept: 'application/json' } }
    );
    if (!response.ok) {
      const errorJson = await response.json().catch(() => ({}));
      const detail = errorJson.detail || `Failed to fetch correlations (status ${response.status})`;
      throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
    }
    return await response.json();
  },

  async getCorrelationDetail(investigationId, correlationId) {
    const response = await fetch(
      `${API_BASE_URL}/api/investigations/${encodeURIComponent(investigationId)}/correlations/${encodeURIComponent(correlationId)}`,
      { headers: { Accept: 'application/json' } }
    );
    if (!response.ok) {
      const errorJson = await response.json().catch(() => ({}));
      const detail = errorJson.detail || `Failed to fetch correlation detail (status ${response.status})`;
      throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
    }
    return await response.json();
  },

  // Attack‑Path Reconstruction API
  async reconstructAttackPaths(investigationId) {
    const response = await fetch(
      `${API_BASE_URL}/api/investigations/${encodeURIComponent(investigationId)}/reconstruct-attack-paths`,
      { method: 'POST', headers: { Accept: 'application/json' } }
    );
    if (!response.ok) {
      const errorJson = await response.json().catch(() => ({}));
      const detail = errorJson.detail || `Reconstruction failed with status ${response.status}`;
      throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
    }
    return await response.json();
  },

  async getAttackPaths(investigationId) {
    const response = await fetch(
      `${API_BASE_URL}/api/investigations/${encodeURIComponent(investigationId)}/attack-paths`,
      { headers: { Accept: 'application/json' } }
    );
    if (!response.ok) {
      const errorJson = await response.json().catch(() => ({}));
      throw new Error(errorJson.detail || `Failed to fetch attack paths (status ${response.status})`);
    }
    return await response.json();
  },

  async getAttackPathDetail(investigationId, pathId) {
    const response = await fetch(
      `${API_BASE_URL}/api/investigations/${encodeURIComponent(investigationId)}/attack-paths/${pathId}`,
      { headers: { Accept: 'application/json' } }
    );
    if (!response.ok) {
      const errorJson = await response.json().catch(() => ({}));
      throw new Error(errorJson.detail || `Failed to fetch attack path detail (status ${response.status})`);
    }
    return await response.json();
  },

  async getAttackPathGraph(investigationId, pathId) {
    const response = await fetch(
      `${API_BASE_URL}/api/investigations/${encodeURIComponent(investigationId)}/attack-paths/${pathId}/graph`,
      { headers: { Accept: 'application/json' } }
    );
    if (!response.ok) {
      const errorJson = await response.json().catch(() => ({}));
      throw new Error(errorJson.detail || `Failed to fetch attack path graph (status ${response.status})`);
    }
    return await response.json();
  },

  // Stage 11.5 Advisory ML Network Flow Analysis API
  async analyzeFlowCsv(file) {
    const formData = new FormData();
    formData.append('file', file);

    let response;
    try {
      response = await fetch(`${API_BASE_URL}/api/ml/flow-analysis`, {
        method: 'POST',
        headers: { Accept: 'application/json' },
        body: formData,
      });
    } catch {
      throw new Error('Unable to reach the CyberTrace AI backend API. Verify the server is running.');
    }

    const payload = await response.json().catch(() => null);
    if (!response.ok) {
      const detail = payload && typeof payload.detail === 'string' ? payload.detail : null;
      throw new Error(sanitizeMlApiError(response.status, detail));
    }

    if (
      !payload ||
      typeof payload !== 'object' ||
      !payload.summary ||
      !Array.isArray(payload.predictions)
    ) {
      throw new Error('Received an unexpected response format from the ML inference endpoint.');
    }

    return payload;
  },

  // Event Timeline
  async getTimelineEvents(incidentId = 'INC-2026-8842') {
    await delay(SIMULATED_LATENCY_MS);
    return [...TIMELINE_EVENTS];
  },

  // Evidence & AI Reasoner
  async getEvidenceData(incidentId = 'INC-2026-8842') {
    await delay(SIMULATED_LATENCY_MS);
    return [...EVIDENCE_EXPLANATIONS];
  },

  // Risky Assets Inventory
  async getRiskyAssets() {
    await delay(SIMULATED_LATENCY_MS);
    return [...RISKY_ASSETS];
  },

  // Incident Reports
  async getIncidentReport(incidentId = 'INC-2026-8842') {
    await delay(SIMULATED_LATENCY_MS);
    return { ...SAMPLE_REPORT, incidentId };
  },

  // CSV validation helper
  async parseAndValidateCsv(fileContent) {
    await delay(150);
    const lines = fileContent.trim().split(/\r?\n/);
    if (lines.length < 2) {
      return { valid: false, error: 'CSV file is empty or missing data rows.', rowCount: 0 };
    }
    const headers = lines[0].split(',').map((h) => h.trim().toLowerCase());
    const requiredFields = ['timestamp', 'source_ip', 'dest_ip', 'event_type'];
    const missingFields = requiredFields.filter((req) => !headers.includes(req));
    if (missingFields.length > 0) {
      return { valid: false, error: `Missing recommended security log headers: ${missingFields.join(', ')}`, rowCount: lines.length - 1, headers };
    }
    const sampleRows = lines.slice(1, 6).map((line, idx) => {
      const values = line.split(',');
      const rowObj = {};
      headers.forEach((h, i) => (rowObj[h] = values[i] ? values[i].trim() : ''));
      return { id: idx + 1, ...rowObj };
    });
    return { valid: true, rowCount: lines.length - 1, headers, sampleRows, formatDetected: 'Standard SIEM / Syslog CSV Schema' };
  },
};

export default apiService;
