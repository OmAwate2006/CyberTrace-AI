import { sanitizeMlApiError } from '../utils/mlFlowValidation';

// Backend runs on port 8000 of the same machine that served this page, so the app
// also works when a groupmate opens it from another computer on the network.
const API_BASE_URL =
  import.meta.env?.VITE_API_BASE_URL || `${window.location.protocol}//${window.location.hostname}:8000`;

export { API_BASE_URL };

// JSON request helper: throws a readable Error on network or HTTP failure.
async function request(path, { method = 'GET', body } = {}) {
  let response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      method,
      headers: {
        Accept: 'application/json',
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new Error(`Cannot reach the CyberTrace AI backend at ${API_BASE_URL}. Is the server running?`);
  }
  const payload = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = payload?.detail || `Request failed with status ${response.status}`;
    throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
  }
  return payload;
}

export const apiService = {
  // ---- Cases -------------------------------------------------------------
  getCases() {
    return request('/api/cases');
  },

  getCaseStats() {
    return request('/api/cases/stats');
  },

  getCaseStory(caseId) {
    return request(`/api/cases/${encodeURIComponent(caseId)}/story`);
  },

  getCaseGraph(caseId) {
    return request(`/api/investigations/${encodeURIComponent(caseId)}/graph`);
  },

  setCaseStatus(caseId, status) {
    return request(`/api/cases/${encodeURIComponent(caseId)}/status`, { method: 'PATCH', body: { status } });
  },

  createCase({ id, organization, title, description }) {
    return request('/api/investigations', {
      method: 'POST',
      body: { id, organization, title, description, severity: 'MEDIUM', status: 'ACTIVE', lead_investigator: organization || 'SOC' },
    });
  },

  // Upload one log file into a case. Reports progress 0-100.
  uploadLogFile(caseId, file, onProgress) {
    return new Promise((resolve, reject) => {
      const formData = new FormData();
      formData.append('file', file);
      const xhr = new XMLHttpRequest();
      xhr.open('POST', `${API_BASE_URL}/api/investigations/${encodeURIComponent(caseId)}/uploads`, true);
      xhr.setRequestHeader('Accept', 'application/json');
      if (xhr.upload && onProgress) {
        xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(Math.round((e.loaded / e.total) * 100));
      }
      xhr.onload = () => {
        let body = null;
        try {
          body = JSON.parse(xhr.responseText);
        } catch {
          /* not JSON */
        }
        if (xhr.status >= 200 && xhr.status < 300) resolve(body);
        else reject(new Error(body?.detail ? `${file.name}: ${body.detail}` : `${file.name}: upload failed (${xhr.status})`));
      };
      xhr.onerror = () => reject(new Error(`Cannot reach the backend at ${API_BASE_URL}.`));
      xhr.send(formData);
    });
  },

  // Parse uploads and run detection -> correlation -> attack reconstruction.
  analyzeCase(caseId) {
    return request(`/api/investigations/${encodeURIComponent(caseId)}/analyze`, { method: 'POST' });
  },

  // ---- Database browser --------------------------------------------------
  getDatabaseTables() {
    return request('/api/database/tables');
  },

  getDatabaseTableRows(tableName, limit = 50, offset = 0) {
    return request(`/api/database/tables/${encodeURIComponent(tableName)}?limit=${limit}&offset=${offset}`);
  },

  // ---- ML network-flow analysis -----------------------------------------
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
    if (!payload || typeof payload !== 'object' || !payload.summary || !Array.isArray(payload.predictions)) {
      throw new Error('Received an unexpected response format from the ML inference endpoint.');
    }
    return payload;
  },
};

export default apiService;
