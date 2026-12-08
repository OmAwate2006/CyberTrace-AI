import React, { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  UploadCloud,
  FileText,
  CheckCircle2,
  AlertCircle,
  Download,
  Play,
  Check,
  RefreshCw,
  ArrowRight,
  ShieldAlert,
  FolderOpen,
  PlusCircle,
  Clock,
  Layers,
  Database,
  XCircle,
  Info,
  Network,
  Cpu,
  Server,
  Users,
  Globe,
  Tag,
  Crosshair,
  Eye,
  Zap,
  Shield
} from 'lucide-react';
import apiService from '../services/apiService';
import CorrelationsPanel from '../components/CorrelationsPanel';
import { SAMPLE_LOG_CSV_TEMPLATE } from '../data/mockData';

export default function UploadLogs() {
  const navigate = useNavigate();

  // Investigation state
  const [investigations, setInvestigations] = useState([]);
  const [selectedInvestigationId, setSelectedInvestigationId] = useState('');
  const [loadingInvestigations, setLoadingInvestigations] = useState(false);
  const [showNewInvModal, setShowNewInvModal] = useState(false);
  const [newInvData, setNewInvData] = useState({
    id: `INV-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`,
    title: '',
    description: '',
    severity: 'HIGH',
    lead_investigator: 'SOC Analyst'
  });
  const [creatingInvestigation, setCreatingInvestigation] = useState(false);

  // File upload state
  const [file, setFile] = useState(null);
  const [logSource, setLogSource] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [isUploading, setIsUploading] = useState(false);
  const [uploadSuccess, setUploadSuccess] = useState(null);
  const [uploadError, setUploadError] = useState(null);

  // Uploaded files list state
  const [uploadedFiles, setUploadedFiles] = useState([]);
  const [loadingFiles, setLoadingFiles] = useState(false);
  const [processingIds, setProcessingIds] = useState({});

  // Client-side preview state
  const [validationResult, setValidationResult] = useState(null);

  // Stage 7: Entity Extraction State
  const [isExtracting, setIsExtracting] = useState(false);
  const [extractionStats, setExtractionStats] = useState(null);
  const [extractionError, setExtractionError] = useState(null);
  const [entitiesList, setEntitiesList] = useState([]);
  const [loadingEntities, setLoadingEntities] = useState(false);
  const [entityTypeFilter, setEntityTypeFilter] = useState('ALL');

  // Stage 8: Security Event Detection State
  const [isDetectingEvents, setIsDetectingEvents] = useState(false);
  const [detectionStats, setDetectionStats] = useState(null);
  const [detectionError, setDetectionError] = useState(null);
  const [eventsList, setEventsList] = useState([]);
  const [loadingEvents, setLoadingEvents] = useState(false);
  const [eventSeverityFilter, setEventSeverityFilter] = useState('ALL');
  const [selectedEventDetail, setSelectedEventDetail] = useState(null);
  const [loadingEventDetail, setLoadingEventDetail] = useState(false);
  const [showEventModal, setShowEventModal] = useState(false);

  // Fetch investigations on mount
  useEffect(() => {
    loadInvestigations();
  }, []);

  const loadInvestigations = async () => {
    setLoadingInvestigations(true);
    try {
      const list = await apiService.getInvestigations();
      setInvestigations(list);
      if (list.length > 0 && !selectedInvestigationId) {
        setSelectedInvestigationId(list[0].id);
      }
    } catch (err) {
      console.error('Error fetching investigations:', err);
    } finally {
      setLoadingInvestigations(false);
    }
  };

  // Fetch uploaded files whenever selected investigation changes
  const loadUploadedFiles = useCallback(async (invId) => {
    if (!invId) return;
    setLoadingFiles(true);
    try {
      const files = await apiService.getUploadedFiles(invId);
      setUploadedFiles(files);
    } catch {
      // If table doesn't have records or endpoint returns error for mock case, clear
      setUploadedFiles([]);
    } finally {
      setLoadingFiles(false);
    }
  }, []);

  const handleProcessFile = async (uploadId) => {
    setProcessingIds((prev) => ({ ...prev, [uploadId]: true }));
    try {
      await apiService.processUpload(uploadId);
      await loadUploadedFiles(selectedInvestigationId);
    } catch (err) {
      alert(`Processing error: ${err.message}`);
    } finally {
      setProcessingIds((prev) => ({ ...prev, [uploadId]: false }));
    }
  };

  const loadEntities = useCallback(async (invId) => {
    if (!invId) return;
    setLoadingEntities(true);
    try {
      const data = await apiService.getEntities(invId);
      setEntitiesList(Array.isArray(data) ? data : []);
    } catch {
      setEntitiesList([]);
    } finally {
      setLoadingEntities(false);
    }
  }, []);

  const handleExtractEntities = async () => {
    if (!selectedInvestigationId || isExtracting) return;
    setIsExtracting(true);
    setExtractionError(null);
    try {
      const res = await apiService.extractEntities(selectedInvestigationId);
      setExtractionStats(res.statistics);
      await loadEntities(selectedInvestigationId);
    } catch (err) {
      setExtractionError(err.message || 'Entity extraction failed.');
    } finally {
      setIsExtracting(false);
    }
  };

  const loadEvents = useCallback(async (invId, sev = null) => {
    if (!invId) return;
    setLoadingEvents(true);
    try {
      const params = {};
      if (sev && sev !== 'ALL') params.severity = sev;
      const data = await apiService.getEvents(invId, params);
      setEventsList(Array.isArray(data) ? data : []);
    } catch {
      setEventsList([]);
    } finally {
      setLoadingEvents(false);
    }
  }, []);

  const handleDetectEvents = async () => {
    if (!selectedInvestigationId || isDetectingEvents) return;
    setIsDetectingEvents(true);
    setDetectionError(null);
    try {
      const res = await apiService.detectEvents(selectedInvestigationId);
      setDetectionStats(res.statistics);
      await loadEvents(selectedInvestigationId, eventSeverityFilter);
    } catch (err) {
      setDetectionError(err.message || 'Event detection failed.');
    } finally {
      setIsDetectingEvents(false);
    }
  };

  const handleViewEventDetail = async (eventId) => {
    if (!selectedInvestigationId || !eventId) return;
    setLoadingEventDetail(true);
    setShowEventModal(true);
    try {
      const detail = await apiService.getEventById(selectedInvestigationId, eventId);
      setSelectedEventDetail(detail);
    } catch (err) {
      alert(`Failed to load event details: ${err.message}`);
      setShowEventModal(false);
    } finally {
      setLoadingEventDetail(false);
    }
  };

  useEffect(() => {
    if (selectedInvestigationId) {
      loadUploadedFiles(selectedInvestigationId);
      loadEntities(selectedInvestigationId);
      loadEvents(selectedInvestigationId, eventSeverityFilter);
      setUploadSuccess(null);
      setUploadError(null);
      setExtractionStats(null);
      setExtractionError(null);
      setDetectionStats(null);
      setDetectionError(null);
    }
  }, [selectedInvestigationId, loadUploadedFiles, loadEntities, loadEvents, eventSeverityFilter]);

  const handleCreateInvestigation = async (e) => {
    e.preventDefault();
    if (!newInvData.id || !newInvData.title) return;
    setCreatingInvestigation(true);
    try {
      const created = await apiService.createInvestigation(newInvData);
      setInvestigations((prev) => [created, ...prev]);
      setSelectedInvestigationId(created.id);
      setShowNewInvModal(false);
      setNewInvData({
        id: `INV-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`,
        title: '',
        description: '',
        severity: 'HIGH',
        lead_investigator: 'SOC Analyst'
      });
    } catch (err) {
      alert(`Failed to create investigation: ${err.message}`);
    } finally {
      setCreatingInvestigation(false);
    }
  };

  const handleFileChange = (e) => {
    const selected = e.target.files && e.target.files[0];
    if (selected) {
      processSelectedFile(selected);
    }
  };

  const processSelectedFile = (selectedFile) => {
    setFile(selectedFile);
    setUploadSuccess(null);
    setUploadError(null);

    // If it's a text/csv file, provide client-side instant preview
    if (selectedFile.name.endsWith('.csv')) {
      const reader = new FileReader();
      reader.onload = async (event) => {
        const text = event.target.result;
        const res = await apiService.parseAndValidateCsv(text);
        setValidationResult(res);
      };
      reader.readAsText(selectedFile);
    } else {
      setValidationResult(null);
    }
  };

  const handleDrag = (e) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      processSelectedFile(e.dataTransfer.files[0]);
    }
  };

  const handleUploadSubmit = async () => {
    if (!file) {
      setUploadError('Please select a security log file to upload.');
      return;
    }
    if (!selectedInvestigationId) {
      setUploadError('Please select or create an investigation first.');
      return;
    }

    setIsUploading(true);
    setUploadProgress(0);
    setUploadError(null);
    setUploadSuccess(null);

    try {
      const result = await apiService.uploadLogFile(
        selectedInvestigationId,
        file,
        logSource || null,
        (progress) => setUploadProgress(progress)
      );

      setUploadSuccess(result);
      setFile(null);
      setValidationResult(null);
      // Reload uploads list
      loadUploadedFiles(selectedInvestigationId);
    } catch (err) {
      setUploadError(err.message || 'An error occurred during file ingestion.');
    } finally {
      setIsUploading(false);
      setUploadProgress(100);
    }
  };

  const loadSampleTemplate = () => {
    const blob = new Blob([SAMPLE_LOG_CSV_TEMPLATE], { type: 'text/csv' });
    const sampleFile = new File([blob], 'sample_enterprise_apt_logs.csv', { type: 'text/csv' });
    processSelectedFile(sampleFile);
  };

  const downloadSampleTemplate = () => {
    const blob = new Blob([SAMPLE_LOG_CSV_TEMPLATE], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sample_cybertrace_security_logs.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const formatBytes = (bytes) => {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return `${parseFloat((bytes / Math.pow(k, i)).toFixed(2))} ${sizes[i]}`;
  };

  return (
    <div className="d-flex flex-column gap-4">
      {/* Page Header */}
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div>
          <h2 className="h5 text-light fw-bold mb-1">
            Security Log Ingestion & Forensic Storage
          </h2>
          <p className="text-muted-cyber mb-0" style={{ fontSize: '0.85rem' }}>
            Multi-source security log ingestion engine. Enforces size boundaries (10 MB max), binary rejection, format verification, and PostgreSQL persistence.
          </p>
        </div>
        <div className="d-flex gap-2">
          <button
            onClick={downloadSampleTemplate}
            className="btn-cyber-outline"
            title="Download CSV reference template"
          >
            <Download size={14} />
            <span>Download CSV Template</span>
          </button>
          <button
            onClick={loadSampleTemplate}
            className="btn-cyber-primary"
            title="Load sample demonstration log into file staging"
          >
            <RefreshCw size={14} />
            <span>Load Demo CSV</span>
          </button>
        </div>
      </div>

      {/* Investigation Selector & Case Context Bar */}
      <div className="cyber-card p-3">
        <div className="row g-3 align-items-center">
          <div className="col-lg-7 col-md-12">
            <label className="text-muted-cyber font-mono mb-1 d-flex align-items-center gap-2" style={{ fontSize: '0.75rem' }}>
              <FolderOpen size={14} className="text-cyan" />
              <span>ACTIVE INVESTIGATION CASE</span>
            </label>
            <div className="input-group">
              <select
                className="form-select bg-dark text-light border-secondary border-opacity-50 font-mono"
                value={selectedInvestigationId}
                onChange={(e) => setSelectedInvestigationId(e.target.value)}
                disabled={loadingInvestigations}
                style={{ fontSize: '0.85rem' }}
              >
                {investigations.length === 0 && (
                  <option value="">No investigations available</option>
                )}
                {investigations.map((inv) => (
                  <option key={inv.id} value={inv.id}>
                    [{inv.id}] {inv.title} {inv.severity ? `(${inv.severity})` : ''}
                  </option>
                ))}
              </select>
              <button
                className="btn btn-outline-info d-flex align-items-center gap-1 font-mono"
                style={{ fontSize: '0.8rem' }}
                onClick={() => setShowNewInvModal(true)}
                type="button"
              >
                <PlusCircle size={14} />
                <span>New Case</span>
              </button>
            </div>
          </div>

          <div className="col-lg-5 col-md-12">
            <label className="text-muted-cyber font-mono mb-1 d-flex align-items-center gap-2" style={{ fontSize: '0.75rem' }}>
              <Layers size={14} className="text-cyan" />
              <span>LOG SOURCE TELEMETRY (OPTIONAL)</span>
            </label>
            <select
              className="form-select bg-dark text-light border-secondary border-opacity-50 font-mono"
              value={logSource}
              onChange={(e) => setLogSource(e.target.value)}
              style={{ fontSize: '0.85rem' }}
            >
              <option value="">Auto-Detect / Default (SIEM_CSV / SYSLOG)</option>
              <option value="SIEM_CSV">SIEM_CSV — Normalized SIEM Event Log</option>
              <option value="SYSLOG">SYSLOG — Standard Linux / RFC Syslog</option>
              <option value="AUTH_LOG">AUTH_LOG — Authentication & Identity Telemetry</option>
              <option value="FIREWALL">FIREWALL — Network Perimeter & IDS Logs</option>
              <option value="EDR">EDR — Endpoint Detection & Response</option>
            </select>
          </div>
        </div>
      </div>

      {/* Modal for Creating New Investigation */}
      {showNewInvModal && (
        <div
          className="modal d-block"
          tabIndex="-1"
          style={{ backgroundColor: 'rgba(0,0,0,0.75)', zIndex: 1050 }}
        >
          <div className="modal-dialog modal-dialog-centered">
            <div className="modal-content cyber-card border border-info">
              <div className="cyber-card-header d-flex justify-content-between align-items-center">
                <h5 className="modal-title h6 text-light fw-bold font-mono">CREATE INCIDENT CASE</h5>
                <button
                  type="button"
                  className="btn btn-sm btn-link text-muted-cyber"
                  onClick={() => setShowNewInvModal(false)}
                >
                  <XCircle size={18} />
                </button>
              </div>
              <form onSubmit={handleCreateInvestigation}>
                <div className="cyber-card-body d-flex flex-column gap-3">
                  <div>
                    <label className="text-muted-cyber font-mono mb-1" style={{ fontSize: '0.75rem' }}>
                      CASE IDENTIFIER (SLUG)
                    </label>
                    <input
                      type="text"
                      className="form-control bg-dark text-light border-secondary border-opacity-50 font-mono"
                      value={newInvData.id}
                      onChange={(e) => setNewInvData({ ...newInvData, id: e.target.value })}
                      required
                    />
                  </div>
                  <div>
                    <label className="text-muted-cyber font-mono mb-1" style={{ fontSize: '0.75rem' }}>
                      CASE TITLE
                    </label>
                    <input
                      type="text"
                      placeholder="e.g. Operation DarkStorm: Lateral Movement Investigation"
                      className="form-control bg-dark text-light border-secondary border-opacity-50"
                      value={newInvData.title}
                      onChange={(e) => setNewInvData({ ...newInvData, title: e.target.value })}
                      required
                    />
                  </div>
                  <div className="row g-2">
                    <div className="col-md-6">
                      <label className="text-muted-cyber font-mono mb-1" style={{ fontSize: '0.75rem' }}>
                        INITIAL SEVERITY
                      </label>
                      <select
                        className="form-select bg-dark text-light border-secondary border-opacity-50 font-mono"
                        value={newInvData.severity}
                        onChange={(e) => setNewInvData({ ...newInvData, severity: e.target.value })}
                      >
                        <option value="CRITICAL">CRITICAL</option>
                        <option value="HIGH">HIGH</option>
                        <option value="MEDIUM">MEDIUM</option>
                        <option value="LOW">LOW</option>
                      </select>
                    </div>
                    <div className="col-md-6">
                      <label className="text-muted-cyber font-mono mb-1" style={{ fontSize: '0.75rem' }}>
                        LEAD INVESTIGATOR
                      </label>
                      <input
                        type="text"
                        className="form-control bg-dark text-light border-secondary border-opacity-50"
                        value={newInvData.lead_investigator}
                        onChange={(e) => setNewInvData({ ...newInvData, lead_investigator: e.target.value })}
                        required
                      />
                    </div>
                  </div>
                  <div>
                    <label className="text-muted-cyber font-mono mb-1" style={{ fontSize: '0.75rem' }}>
                      CASE DESCRIPTION
                    </label>
                    <textarea
                      rows="2"
                      placeholder="Summary of incident scope and telemetry..."
                      className="form-control bg-dark text-light border-secondary border-opacity-50"
                      value={newInvData.description}
                      onChange={(e) => setNewInvData({ ...newInvData, description: e.target.value })}
                    ></textarea>
                  </div>
                </div>
                <div className="p-3 border-top border-secondary border-opacity-25 d-flex justify-content-end gap-2">
                  <button
                    type="button"
                    className="btn btn-sm btn-secondary font-mono"
                    onClick={() => setShowNewInvModal(false)}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="btn-cyber-primary"
                    disabled={creatingInvestigation}
                  >
                    {creatingInvestigation ? 'Creating...' : 'Register Case in DB'}
                  </button>
                </div>
              </form>
            </div>
          </div>
        </div>
      )}

      {/* Success Notification Banner */}
      {uploadSuccess && (
        <div className="cyber-card p-3 border border-success bg-opacity-10 bg-success">
          <div className="d-flex align-items-center gap-3">
            <CheckCircle2 size={24} className="text-green flex-shrink-0" />
            <div className="flex-grow-1">
              <div className="text-light fw-bold font-mono" style={{ fontSize: '0.9rem' }}>
                LOG FILE INGESTION SUCCESSFUL (POSTGRESQL & SECURE DISK)
              </div>
              <div className="text-muted-cyber font-mono mt-1" style={{ fontSize: '0.8rem' }}>
                File ID: <span className="text-cyan">{uploadSuccess.file?.id}</span> | Filename:{' '}
                <span className="text-light">{uploadSuccess.file?.original_filename}</span> | Format:{' '}
                <span className="cyber-badge cyber-badge-cyan">{uploadSuccess.file?.file_format}</span> | Records:{' '}
                <span className="text-green fw-bold">{uploadSuccess.file?.total_records}</span> | Status:{' '}
                <span className="cyber-badge cyber-badge-warning">{uploadSuccess.file?.processing_status}</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Error Notification Banner */}
      {uploadError && (
        <div className="cyber-card p-3 border border-danger bg-opacity-10 bg-danger">
          <div className="d-flex align-items-center gap-3">
            <AlertCircle size={24} className="text-crimson flex-shrink-0" />
            <div className="flex-grow-1">
              <div className="text-light fw-bold font-mono" style={{ fontSize: '0.9rem' }}>
                INGESTION REJECTED BY SECURITY VALIDATION ENGINE
              </div>
              <div className="text-light font-mono mt-1" style={{ fontSize: '0.82rem' }}>
                {uploadError}
              </div>
            </div>
            <button
              className="btn btn-sm btn-link text-muted-cyber"
              onClick={() => setUploadError(null)}
            >
              <XCircle size={16} />
            </button>
          </div>
        </div>
      )}

      {/* Upload Dropzone */}
      <div
        className={`cyber-card p-4 text-center ${dragActive ? 'border-primary' : ''}`}
        style={{
          borderStyle: 'dashed',
          borderWidth: '2px',
          borderColor: dragActive ? 'var(--cyber-cyan)' : 'rgba(0, 229, 255, 0.25)',
          background: dragActive ? 'rgba(0, 229, 255, 0.05)' : 'var(--cyber-bg-card)',
          cursor: isUploading ? 'not-allowed' : 'pointer'
        }}
        onDragEnter={handleDrag}
        onDragOver={handleDrag}
        onDragLeave={handleDrag}
        onDrop={handleDrop}
        onClick={() => !isUploading && document.getElementById('logFileInput').click()}
      >
        <input
          id="logFileInput"
          type="file"
          accept=".csv,.json,.log,.syslog,.txt"
          className="d-none"
          disabled={isUploading}
          onChange={handleFileChange}
        />
        <div
          className="d-inline-flex p-3 rounded-circle mb-3"
          style={{ background: 'rgba(0, 229, 255, 0.1)', color: 'var(--cyber-cyan)' }}
        >
          <UploadCloud size={36} />
        </div>
        <h4 className="h6 text-light fw-bold mb-2">
          {file ? file.name : 'Drag & Drop your Security Log file here, or click to browse'}
        </h4>
        <p className="text-muted-cyber mb-0" style={{ fontSize: '0.82rem' }}>
          Supported Telemetry Formats: <span className="font-mono text-cyan">.csv, .json, .log, .syslog, .txt</span> (Max 10 MB)
        </p>
        <p className="text-muted-cyber mb-0 mt-1" style={{ fontSize: '0.75rem' }}>
          Strict forensic verification: PE/ELF executables and empty files are automatically rejected.
        </p>

        {file && (
          <div className="mt-3 d-inline-flex align-items-center gap-2 p-2 px-3 rounded bg-dark border border-secondary border-opacity-50">
            <FileText size={16} className="text-cyan" />
            <span className="font-mono text-light" style={{ fontSize: '0.8rem' }}>
              {file.name}
            </span>
            <span className="badge bg-secondary font-mono" style={{ fontSize: '0.75rem' }}>
              {formatBytes(file.size)}
            </span>
          </div>
        )}
      </div>

      {/* Upload Actions and Progress Bar */}
      {file && (
        <div className="cyber-card p-3 d-flex flex-wrap align-items-center justify-content-between gap-3">
          <div className="d-flex align-items-center gap-2">
            <Info size={16} className="text-cyan" />
            <span className="text-muted-cyber font-mono" style={{ fontSize: '0.8rem' }}>
              Target Case: <span className="text-light fw-bold">{selectedInvestigationId || 'None'}</span>
            </span>
          </div>

          <div className="d-flex align-items-center gap-3">
            {isUploading && (
              <div className="d-flex align-items-center gap-2" style={{ minWidth: '180px' }}>
                <div className="progress flex-grow-1" style={{ height: '8px', background: '#1a1f2c' }}>
                  <div
                    className="progress-bar bg-info progress-bar-striped progress-bar-animated"
                    role="progressbar"
                    style={{ width: `${uploadProgress}%` }}
                  ></div>
                </div>
                <span className="font-mono text-cyan" style={{ fontSize: '0.75rem' }}>
                  {uploadProgress}%
                </span>
              </div>
            )}

            <button
              onClick={handleUploadSubmit}
              disabled={isUploading || !selectedInvestigationId}
              className="btn-cyber-primary"
            >
              {isUploading ? (
                <>
                  <div className="spinner-border spinner-border-sm text-light me-1" role="status"></div>
                  <span>Ingesting Telemetry...</span>
                </>
              ) : (
                <>
                  <Database size={15} />
                  <span>Upload & Persist to Database</span>
                </>
              )}
            </button>
          </div>
        </div>
      )}

      {/* Client-Side CSV Preview (if available) */}
      {validationResult && validationResult.valid && (
        <div className="cyber-card">
          <div className="cyber-card-header d-flex justify-content-between align-items-center">
            <div className="d-flex align-items-center gap-2">
              <CheckCircle2 size={16} className="text-green" />
              <h3 className="h6 mb-0 text-light fw-bold font-mono">PRE-FLIGHT CLIENT SCHEMA VERIFICATION</h3>
            </div>
            <span className="cyber-badge cyber-badge-success">CSV FORMAT CONFIRMED</span>
          </div>
          <div className="cyber-card-body">
            <div className="row g-2 mb-3">
              <div className="col-md-4">
                <div className="p-2 rounded bg-dark border border-secondary border-opacity-25">
                  <div className="text-muted-cyber font-mono" style={{ fontSize: '0.7rem' }}>ESTIMATED ROWS</div>
                  <div className="text-light fw-bold font-mono" style={{ fontSize: '1rem' }}>
                    {validationResult.rowCount} log entries
                  </div>
                </div>
              </div>
              <div className="col-md-8">
                <div className="p-2 rounded bg-dark border border-secondary border-opacity-25">
                  <div className="text-muted-cyber font-mono" style={{ fontSize: '0.7rem' }}>DETECTED ATTRIBUTES</div>
                  <div className="text-cyan fw-bold font-mono text-truncate" style={{ fontSize: '0.8rem' }}>
                    {validationResult.headers.join(', ')}
                  </div>
                </div>
              </div>
            </div>

            {validationResult.sampleRows && validationResult.sampleRows.length > 0 && (
              <div className="cyber-table-container">
                <table className="cyber-table">
                  <thead>
                    <tr>
                      <th>Timestamp</th>
                      <th>Source IP</th>
                      <th>Dest IP</th>
                      <th>Event Type</th>
                    </tr>
                  </thead>
                  <tbody>
                    {validationResult.sampleRows.slice(0, 3).map((r) => (
                      <tr key={r.id}>
                        <td className="font-mono text-muted-cyber" style={{ fontSize: '0.75rem' }}>{r.timestamp}</td>
                        <td className="font-mono text-cyan" style={{ fontSize: '0.75rem' }}>{r.source_ip}</td>
                        <td className="font-mono text-light" style={{ fontSize: '0.75rem' }}>{r.dest_ip}</td>
                        <td className="font-mono text-green" style={{ fontSize: '0.75rem' }}>{r.event_type}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Uploaded Files History Table */}
      <div className="cyber-card">
        <div className="cyber-card-header d-flex justify-content-between align-items-center">
          <div className="d-flex align-items-center gap-2">
            <Database size={16} className="text-cyan" />
            <h3 className="h6 mb-0 text-light fw-bold font-mono">
              INGESTED TELEMETRY FILES FOR [{selectedInvestigationId || 'NONE'}]
            </h3>
          </div>
          <button
            onClick={() => loadUploadedFiles(selectedInvestigationId)}
            className="btn btn-sm btn-outline-secondary d-flex align-items-center gap-1 font-mono"
            style={{ fontSize: '0.75rem' }}
            disabled={loadingFiles || !selectedInvestigationId}
            title="Refresh database records"
          >
            <RefreshCw size={12} className={loadingFiles ? 'spinner-border spinner-border-sm' : ''} />
            <span>Refresh List</span>
          </button>
        </div>

        <div className="cyber-card-body p-0">
          {loadingFiles ? (
            <div className="p-4 text-center text-muted-cyber font-mono" style={{ fontSize: '0.85rem' }}>
              <div className="spinner-border spinner-border-sm text-cyan me-2" role="status"></div>
              Querying PostgreSQL 18 uploaded_files...
            </div>
          ) : uploadedFiles.length === 0 ? (
            <div className="p-4 text-center text-muted-cyber font-mono" style={{ fontSize: '0.85rem' }}>
              No telemetry files ingested yet for this investigation. Select a file above to begin ingestion.
            </div>
          ) : (
            <div className="cyber-table-container">
              <table className="cyber-table mb-0">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Original Filename</th>
                    <th>Format</th>
                    <th>Log Source</th>
                    <th>File Size</th>
                    <th>Records</th>
                    <th>Ingestion Date</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {uploadedFiles.map((up) => (
                    <tr key={up.id}>
                      <td className="font-mono text-cyan" style={{ fontSize: '0.75rem' }}>
                        #{up.id}
                      </td>
                      <td className="font-mono text-light fw-bold" style={{ fontSize: '0.78rem' }}>
                        {up.original_filename}
                      </td>
                      <td>
                        <span className="cyber-badge cyber-badge-cyan">
                          {up.file_format}
                        </span>
                      </td>
                      <td>
                        <span className="badge bg-secondary bg-opacity-25 text-light font-mono" style={{ fontSize: '0.72rem' }}>
                          {up.log_source}
                        </span>
                      </td>
                      <td className="font-mono text-muted-cyber" style={{ fontSize: '0.75rem' }}>
                        {formatBytes(up.file_size)}
                      </td>
                      <td className="font-mono text-green fw-bold" style={{ fontSize: '0.78rem' }}>
                        {up.total_records.toLocaleString()}
                      </td>
                      <td className="font-mono text-muted-cyber" style={{ fontSize: '0.75rem' }}>
                        {new Date(up.upload_timestamp).toLocaleString()}
                      </td>
                      <td>
                        <span
                          className={`cyber-badge ${
                            up.processing_status === 'COMPLETED'
                              ? 'cyber-badge-success'
                              : up.processing_status === 'FAILED'
                              ? 'cyber-badge-critical'
                              : 'cyber-badge-warning'
                          }`}
                        >
                          {up.processing_status}
                        </span>
                      </td>
                      <td>
                        {up.processing_status === 'PENDING' ? (
                          <button
                            onClick={() => handleProcessFile(up.id)}
                            disabled={processingIds[up.id]}
                            className="btn btn-sm btn-outline-info font-mono py-0 px-2 d-inline-flex align-items-center gap-1"
                            style={{ fontSize: '0.72rem' }}
                          >
                            {processingIds[up.id] ? (
                              <>
                                <span className="spinner-border spinner-border-sm" role="status"></span>
                                <span>Parsing...</span>
                              </>
                            ) : (
                              <>
                                <Play size={10} />
                                <span>Parse Logs</span>
                              </>
                            )}
                          </button>
                        ) : up.processing_status === 'COMPLETED' ? (
                          <span className="text-green font-mono d-flex align-items-center gap-1" style={{ fontSize: '0.72rem' }}>
                            <Check size={12} />
                            <span>Parsed ({up.successfully_processed})</span>
                          </span>
                        ) : (
                          <span className="text-crimson font-mono d-flex align-items-center gap-1" style={{ fontSize: '0.72rem' }}>
                            <AlertCircle size={12} />
                            <span>Failed</span>
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Stage 7: Discovered Entities & Graph Nodes */}
      <div className="cyber-card">
        <div className="cyber-card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
          <div className="d-flex align-items-center gap-2">
            <Network size={16} className="text-cyan" />
            <h3 className="h6 mb-0 text-light fw-bold font-mono">
              DISCOVERED INVESTIGATION ENTITIES & GRAPH NODES (STAGE 7)
            </h3>
            {entitiesList.length > 0 && (
              <span className="cyber-badge cyber-badge-cyan">
                {entitiesList.length} Entities
              </span>
            )}
          </div>
          <div className="d-flex align-items-center gap-2">
            <button
              onClick={handleExtractEntities}
              disabled={isExtracting || !selectedInvestigationId}
              className="btn btn-sm btn-cyber-primary d-inline-flex align-items-center gap-1 font-mono"
              style={{ fontSize: '0.78rem' }}
            >
              {isExtracting ? (
                <>
                  <span className="spinner-border spinner-border-sm" role="status"></span>
                  <span>Extracting Entities...</span>
                </>
              ) : (
                <>
                  <RefreshCw size={13} />
                  <span>Extract Entities from Parsed Logs</span>
                </>
              )}
            </button>
            <button
              onClick={() => loadEntities(selectedInvestigationId)}
              disabled={loadingEntities || !selectedInvestigationId}
              className="btn btn-sm btn-outline-secondary font-mono"
              style={{ fontSize: '0.75rem' }}
              title="Refresh entities"
            >
              <RefreshCw size={12} className={loadingEntities ? 'spinner-border spinner-border-sm' : ''} />
            </button>
          </div>
        </div>

        <div className="cyber-card-body p-3">
          {/* Error Banner */}
          {extractionError && (
            <div className="alert alert-danger bg-danger bg-opacity-10 border-danger text-light d-flex align-items-center gap-2 mb-3 font-mono" style={{ fontSize: '0.82rem' }}>
              <AlertCircle size={16} className="text-danger flex-shrink-0" />
              <span>{extractionError}</span>
            </div>
          )}

          {/* Success Statistics Banner */}
          {extractionStats && (
            <div className="p-3 mb-3 rounded bg-dark border border-info border-opacity-50">
              <div className="d-flex align-items-center justify-content-between flex-wrap gap-2 mb-2">
                <span className="text-green font-mono fw-bold d-flex align-items-center gap-1" style={{ fontSize: '0.85rem' }}>
                  <Check size={14} />
                  <span>Entity Extraction Run Complete</span>
                </span>
                <span className="text-muted-cyber font-mono" style={{ fontSize: '0.75rem' }}>
                  {extractionStats.successfully_processed_logs} logs examined | {extractionStats.total_entity_occurrences} occurrences
                </span>
              </div>
              <div className="row g-2 mb-2">
                <div className="col-sm-6 col-md-3">
                  <div className="p-2 rounded bg-black border border-secondary border-opacity-25 font-mono">
                    <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>UNIQUE DISCOVERED</div>
                    <div className="text-light fw-bold" style={{ fontSize: '1.1rem' }}>{extractionStats.unique_entities_discovered}</div>
                  </div>
                </div>
                <div className="col-sm-6 col-md-3">
                  <div className="p-2 rounded bg-black border border-secondary border-opacity-25 font-mono">
                    <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>NEW INSERTED</div>
                    <div className="text-cyan fw-bold" style={{ fontSize: '1.1rem' }}>{extractionStats.new_entities_inserted}</div>
                  </div>
                </div>
                <div className="col-sm-6 col-md-3">
                  <div className="p-2 rounded bg-black border border-secondary border-opacity-25 font-mono">
                    <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>EXISTING REUSED</div>
                    <div className="text-green fw-bold" style={{ fontSize: '1.1rem' }}>{extractionStats.existing_entities_reused}</div>
                  </div>
                </div>
                <div className="col-sm-6 col-md-3">
                  <div className="p-2 rounded bg-black border border-secondary border-opacity-25 font-mono">
                    <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>EXAMINED LOGS</div>
                    <div className="text-light fw-bold" style={{ fontSize: '1.1rem' }}>{extractionStats.total_raw_logs_examined}</div>
                  </div>
                </div>
              </div>
              {extractionStats.entity_counts_by_type && Object.keys(extractionStats.entity_counts_by_type).length > 0 && (
                <div className="d-flex flex-wrap gap-2 pt-1 border-top border-secondary border-opacity-25">
                  {Object.entries(extractionStats.entity_counts_by_type).map(([type, count]) => (
                    <span key={type} className="badge bg-secondary bg-opacity-25 text-light font-mono" style={{ fontSize: '0.75rem' }}>
                      {type}: <strong className="text-cyan">{count}</strong>
                    </span>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Type Filter Pills */}
          {entitiesList.length > 0 && (
            <div className="d-flex flex-wrap gap-2 mb-3">
              {['ALL', 'WORKSTATION', 'SERVER', 'DATABASE', 'USER_ACCOUNT', 'EXTERNAL_IP'].map((f) => {
                const count = f === 'ALL' ? entitiesList.length : entitiesList.filter((e) => e.entity_type === f).length;
                return (
                  <button
                    key={f}
                    onClick={() => setEntityTypeFilter(f)}
                    className={`btn btn-sm font-mono py-1 px-2 ${
                      entityTypeFilter === f ? 'btn-info text-dark fw-bold' : 'btn-outline-secondary text-muted-cyber'
                    }`}
                    style={{ fontSize: '0.72rem' }}
                  >
                    {f} ({count})
                  </button>
                );
              })}
            </div>
          )}

          {/* Entities Table */}
          {loadingEntities ? (
            <div className="p-4 text-center text-muted-cyber font-mono" style={{ fontSize: '0.85rem' }}>
              <div className="spinner-border spinner-border-sm text-cyan me-2" role="status"></div>
              Loading entities from PostgreSQL 18...
            </div>
          ) : entitiesList.length === 0 ? (
            <div className="p-4 text-center text-muted-cyber font-mono" style={{ fontSize: '0.85rem' }}>
              No entities extracted yet for investigation [{selectedInvestigationId || 'NONE'}]. Ingest and parse security logs above, then click <strong>Extract Entities from Parsed Logs</strong>.
            </div>
          ) : (
            <div className="cyber-table-container">
              <table className="cyber-table mb-0">
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Normalized Value</th>
                    <th>Display Name</th>
                    <th>Criticality</th>
                    <th>Occurrences</th>
                    <th>First Seen</th>
                    <th>Associated Details</th>
                  </tr>
                </thead>
                <tbody>
                  {entitiesList
                    .filter((e) => entityTypeFilter === 'ALL' || e.entity_type === entityTypeFilter)
                    .map((entity) => {
                      const meta = entity.metadata_json || {};
                      const occCount = meta.occurrence_count || 1;
                      const assocIps = meta.associated_ips || [];
                      const firstFile = meta.first_seen_file || '';
                      const firstLine = meta.first_seen_line ? `L${meta.first_seen_line}` : '';

                      return (
                        <tr key={entity.id}>
                          <td>
                            <span
                              className={`cyber-badge ${
                                entity.entity_type === 'EXTERNAL_IP'
                                  ? 'cyber-badge-critical'
                                  : entity.entity_type === 'DATABASE'
                                  ? 'cyber-badge-danger'
                                  : entity.entity_type === 'SERVER'
                                  ? 'cyber-badge-warning'
                                  : entity.entity_type === 'USER_ACCOUNT'
                                  ? 'cyber-badge-success'
                                  : 'cyber-badge-cyan'
                              }`}
                            >
                              {entity.entity_type}
                            </span>
                          </td>
                          <td className="font-mono text-light fw-bold" style={{ fontSize: '0.8rem' }}>
                            {entity.entity_value}
                          </td>
                          <td className="font-mono text-muted-cyber" style={{ fontSize: '0.78rem' }}>
                            {entity.display_name}
                          </td>
                          <td>
                            <span
                              className={`badge ${
                                entity.criticality === 'CRITICAL'
                                  ? 'bg-danger text-light'
                                  : entity.criticality === 'HIGH'
                                  ? 'bg-warning text-dark'
                                  : entity.criticality === 'LOW'
                                  ? 'bg-secondary text-light'
                                  : 'bg-info text-dark'
                              } font-mono`}
                              style={{ fontSize: '0.7rem' }}
                            >
                              {entity.criticality}
                            </span>
                          </td>
                          <td className="font-mono text-cyan fw-bold" style={{ fontSize: '0.78rem' }}>
                            {occCount.toLocaleString()}
                          </td>
                          <td className="font-mono text-muted-cyber" style={{ fontSize: '0.72rem' }}>
                            {firstFile ? `${firstFile} ${firstLine}` : new Date(entity.created_at).toLocaleTimeString()}
                          </td>
                          <td className="font-mono text-muted-cyber" style={{ fontSize: '0.72rem' }}>
                            {assocIps.length > 0 && (
                              <span className="text-cyan">IP: {assocIps.join(', ')}</span>
                            )}
                            {meta.first_seen_timestamp && (
                              <span className="d-block text-secondary">{meta.first_seen_timestamp}</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* STAGE 8: SECURITY EVENT DETECTION & MITRE ATT&CK CORRELATION */}
      <div className="cyber-card">
        <div className="cyber-card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
          <div className="d-flex align-items-center gap-2">
            <Crosshair size={18} className="text-danger" />
            <div>
              <h2 className="h6 text-light fw-bold mb-0 font-mono">
                STAGE 8: RULE-BASED SECURITY EVENT DETECTION & MITRE CORRELATION
              </h2>
              <span className="text-muted-cyber font-mono" style={{ fontSize: '0.75rem' }}>
                Evaluates parsed raw logs against cybersecurity heuristics, resolves source/target graph entities, and maps MITRE ATT&CK techniques.
              </span>
            </div>
          </div>
          <div className="d-flex align-items-center gap-2">
            <button
              onClick={handleDetectEvents}
              disabled={isDetectingEvents || !selectedInvestigationId}
              className="btn btn-sm btn-danger font-mono d-flex align-items-center gap-2 px-3 py-1 fw-bold"
              style={{ fontSize: '0.8rem' }}
            >
              {isDetectingEvents ? (
                <>
                  <div className="spinner-border spinner-border-sm" role="status"></div>
                  <span>Evaluating Detection Rules...</span>
                </>
              ) : (
                <>
                  <Zap size={14} />
                  <span>Detect Security Events</span>
                </>
              )}
            </button>
            <button
              onClick={() => loadEvents(selectedInvestigationId, eventSeverityFilter)}
              disabled={loadingEvents || !selectedInvestigationId}
              className="btn btn-sm btn-outline-secondary font-mono"
              style={{ fontSize: '0.75rem' }}
              title="Refresh security events"
            >
              <RefreshCw size={12} className={loadingEvents ? 'spinner-border spinner-border-sm' : ''} />
            </button>
          </div>
        </div>

        <div className="cyber-card-body p-3">
          {/* Error Banner */}
          {detectionError && (
            <div className="alert alert-danger bg-danger bg-opacity-10 border-danger text-light d-flex align-items-center gap-2 mb-3 font-mono" style={{ fontSize: '0.82rem' }}>
              <AlertCircle size={16} className="text-danger flex-shrink-0" />
              <span>{detectionError}</span>
            </div>
          )}

          {/* Success Statistics Banner */}
          {detectionStats && (
            <div className="p-3 mb-3 rounded bg-dark border border-danger border-opacity-50">
              <div className="d-flex align-items-center justify-content-between flex-wrap gap-2 mb-2">
                <span className="text-danger font-mono fw-bold d-flex align-items-center gap-1" style={{ fontSize: '0.85rem' }}>
                  <CheckCircle2 size={14} className="text-danger" />
                  <span>Security Event Detection Complete</span>
                </span>
                <span className="text-muted-cyber font-mono" style={{ fontSize: '0.75rem' }}>
                  {detectionStats.total_raw_logs_examined} parsed logs examined | {detectionStats.total_events_detected} events evaluated
                </span>
              </div>
              <div className="row g-2 mb-2">
                <div className="col-sm-6 col-md-3">
                  <div className="p-2 rounded bg-black border border-secondary border-opacity-25 font-mono">
                    <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>TOTAL DETECTED</div>
                    <div className="text-light fw-bold" style={{ fontSize: '1.1rem' }}>{detectionStats.total_events_detected}</div>
                  </div>
                </div>
                <div className="col-sm-6 col-md-3">
                  <div className="p-2 rounded bg-black border border-secondary border-opacity-25 font-mono">
                    <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>NEW INSERTED</div>
                    <div className="text-danger fw-bold" style={{ fontSize: '1.1rem' }}>{detectionStats.new_events_inserted}</div>
                  </div>
                </div>
                <div className="col-sm-6 col-md-3">
                  <div className="p-2 rounded bg-black border border-secondary border-opacity-25 font-mono">
                    <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>EXISTING REUSED</div>
                    <div className="text-green fw-bold" style={{ fontSize: '1.1rem' }}>{detectionStats.existing_events_reused}</div>
                  </div>
                </div>
                <div className="col-sm-6 col-md-3">
                  <div className="p-2 rounded bg-black border border-secondary border-opacity-25 font-mono">
                    <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>EXAMINED LOGS</div>
                    <div className="text-cyan fw-bold" style={{ fontSize: '1.1rem' }}>{detectionStats.total_raw_logs_examined}</div>
                  </div>
                </div>
              </div>

              {/* Severity & Rules Triggered breakdown */}
              {detectionStats.events_by_severity && Object.keys(detectionStats.events_by_severity).length > 0 && (
                <div className="d-flex flex-wrap gap-2 pt-1 border-top border-secondary border-opacity-25">
                  {Object.entries(detectionStats.events_by_severity).map(([sev, count]) => (
                    <span
                      key={sev}
                      className={`badge font-mono ${
                        sev === 'CRITICAL'
                          ? 'bg-danger text-light'
                          : sev === 'HIGH'
                          ? 'bg-warning text-dark'
                          : sev === 'MEDIUM'
                          ? 'bg-info text-dark'
                          : 'bg-secondary text-light'
                      }`}
                      style={{ fontSize: '0.75rem' }}
                    >
                      {sev}: <strong>{count}</strong>
                    </span>
                  ))}
                  {detectionStats.rules_triggered && Object.keys(detectionStats.rules_triggered).length > 0 && (
                    <span className="text-muted-cyber font-mono align-self-center ms-2" style={{ fontSize: '0.75rem' }}>
                      Rules Triggered: <strong className="text-light">{Object.keys(detectionStats.rules_triggered).length}</strong>
                    </span>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Severity Filter Pills */}
          {eventsList.length > 0 && (
            <div className="d-flex flex-wrap gap-2 mb-3">
              {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((s) => {
                const count = s === 'ALL' ? eventsList.length : eventsList.filter((e) => e.severity === s).length;
                return (
                  <button
                    key={s}
                    onClick={() => {
                      setEventSeverityFilter(s);
                      loadEvents(selectedInvestigationId, s);
                    }}
                    className={`btn btn-sm font-mono py-1 px-2 ${
                      eventSeverityFilter === s ? 'btn-danger text-light fw-bold' : 'btn-outline-secondary text-muted-cyber'
                    }`}
                    style={{ fontSize: '0.72rem' }}
                  >
                    {s} ({count})
                  </button>
                );
              })}
            </div>
          )}

          {/* Events Table */}
          {loadingEvents ? (
            <div className="p-4 text-center text-muted-cyber font-mono" style={{ fontSize: '0.85rem' }}>
              <div className="spinner-border spinner-border-sm text-danger me-2" role="status"></div>
              Loading detected events from PostgreSQL 18...
            </div>
          ) : eventsList.length === 0 ? (
            <div className="p-4 text-center text-muted-cyber font-mono" style={{ fontSize: '0.85rem' }}>
              No security events detected yet for investigation [{selectedInvestigationId || 'NONE'}]. Ingest logs and extract entities above, then click <strong>Detect Security Events</strong>.
            </div>
          ) : (
            <div className="cyber-table-container">
              <table className="cyber-table mb-0">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Severity</th>
                    <th>Event Type</th>
                    <th>MITRE ATT&CK</th>
                    <th>Source Entity</th>
                    <th>Target Entity</th>
                    <th>Action / Protocol</th>
                    <th>Details</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {eventsList
                    .filter((e) => eventSeverityFilter === 'ALL' || e.severity === eventSeverityFilter)
                    .map((ev) => {
                      const dtStr = new Date(ev.event_timestamp).toISOString().replace('.000Z', 'Z');
                      const desc = ev.normalized_details?.details || ev.normalized_details?.description || ev.action || '';
                      return (
                        <tr key={ev.id}>
                          <td className="font-mono text-muted-cyber" style={{ fontSize: '0.75rem', whiteSpace: 'nowrap' }}>
                            {dtStr}
                          </td>
                          <td>
                            <span
                              className={`badge font-mono ${
                                ev.severity === 'CRITICAL'
                                  ? 'bg-danger text-light'
                                  : ev.severity === 'HIGH'
                                  ? 'bg-warning text-dark'
                                  : ev.severity === 'MEDIUM'
                                  ? 'bg-info text-dark'
                                  : 'bg-secondary text-light'
                              }`}
                              style={{ fontSize: '0.7rem' }}
                            >
                              {ev.severity}
                            </span>
                          </td>
                          <td className="font-mono text-light fw-bold" style={{ fontSize: '0.8rem' }}>
                            {ev.event_type}
                          </td>
                          <td>
                            {ev.mitre_technique_id ? (
                              <span className="badge bg-dark border border-secondary text-cyan font-mono" style={{ fontSize: '0.72rem' }}>
                                {ev.mitre_technique_id}
                              </span>
                            ) : (
                              <span className="text-secondary font-mono" style={{ fontSize: '0.72rem' }}>-</span>
                            )}
                          </td>
                          <td className="font-mono" style={{ fontSize: '0.78rem' }}>
                            {ev.source_entity_label ? (
                              <span className="text-light fw-bold">{ev.source_entity_label}</span>
                            ) : ev.source_ip ? (
                              <span className="text-cyan">{ev.source_ip}</span>
                            ) : (
                              <span className="text-secondary">-</span>
                            )}
                          </td>
                          <td className="font-mono" style={{ fontSize: '0.78rem' }}>
                            {ev.target_entity_label ? (
                              <span className="text-light fw-bold">{ev.target_entity_label}</span>
                            ) : ev.dest_ip ? (
                              <span className="text-cyan">{ev.dest_ip}</span>
                            ) : (
                              <span className="text-secondary">-</span>
                            )}
                          </td>
                          <td className="font-mono text-muted-cyber" style={{ fontSize: '0.75rem' }}>
                            {ev.action && <span className="text-warning me-1">{ev.action}</span>}
                            {ev.protocol && <span className="text-secondary">({ev.protocol}{ev.port ? `:${ev.port}` : ''})</span>}
                          </td>
                          <td className="font-mono text-muted-cyber" style={{ fontSize: '0.72rem', maxWidth: '300px' }}>
                            <div className="text-truncate" title={desc}>
                              {desc}
                            </div>
                          </td>
                          <td>
                            <button
                              onClick={() => handleViewEventDetail(ev.id)}
                              className="btn btn-sm btn-outline-info font-mono py-0 px-2"
                              style={{ fontSize: '0.72rem' }}
                            >
                              <Eye size={12} className="me-1" />
                              Inspect
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* EVENT DETAIL INSPECTION MODAL */}
      {showEventModal && (
        <div
          className="modal fade show d-block"
          tabIndex="-1"
          style={{ backgroundColor: 'rgba(0, 0, 0, 0.85)', zIndex: 1055 }}
        >
          <div className="modal-dialog modal-lg modal-dialog-centered">
            <div className="cyber-card w-100 border border-info">
              <div className="cyber-card-header d-flex justify-content-between align-items-center">
                <div className="d-flex align-items-center gap-2">
                  <Shield size={18} className="text-cyan" />
                  <span className="text-light fw-bold font-mono" style={{ fontSize: '0.9rem' }}>
                    FORENSIC EVENT TELEMETRY SNAPSHOT
                  </span>
                </div>
                <button
                  type="button"
                  className="btn-close btn-close-white"
                  onClick={() => setShowEventModal(false)}
                ></button>
              </div>

              <div className="cyber-card-body p-3 font-mono">
                {loadingEventDetail || !selectedEventDetail ? (
                  <div className="p-4 text-center text-muted-cyber">
                    <div className="spinner-border spinner-border-sm text-cyan me-2" role="status"></div>
                    Loading event provenance from PostgreSQL...
                  </div>
                ) : (
                  <div className="d-flex flex-column gap-3">
                    {/* Header info row */}
                    <div className="row g-2">
                      <div className="col-sm-6 col-md-3">
                        <div className="p-2 rounded bg-black border border-secondary border-opacity-25">
                          <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>EVENT ID</div>
                          <div className="text-light fw-bold">#{selectedEventDetail.id}</div>
                        </div>
                      </div>
                      <div className="col-sm-6 col-md-3">
                        <div className="p-2 rounded bg-black border border-secondary border-opacity-25">
                          <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>SEVERITY</div>
                          <div className={`fw-bold ${selectedEventDetail.severity === 'CRITICAL' ? 'text-danger' : selectedEventDetail.severity === 'HIGH' ? 'text-warning' : 'text-cyan'}`}>
                            {selectedEventDetail.severity}
                          </div>
                        </div>
                      </div>
                      <div className="col-sm-6 col-md-3">
                        <div className="p-2 rounded bg-black border border-secondary border-opacity-25">
                          <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>MITRE ATT&CK</div>
                          <div className="text-cyan fw-bold">{selectedEventDetail.mitre_technique_id || 'N/A'}</div>
                        </div>
                      </div>
                      <div className="col-sm-6 col-md-3">
                        <div className="p-2 rounded bg-black border border-secondary border-opacity-25">
                          <div className="text-muted-cyber" style={{ fontSize: '0.7rem' }}>RAW LOG ID</div>
                          <div className="text-light fw-bold">#{selectedEventDetail.raw_log_id || 'N/A'}</div>
                        </div>
                      </div>
                    </div>

                    {/* Telemetry details */}
                    <div className="p-3 rounded bg-dark border border-secondary border-opacity-25">
                      <div className="row g-2" style={{ fontSize: '0.8rem' }}>
                        <div className="col-md-6">
                          <span className="text-muted-cyber">Event Type: </span>
                          <span className="text-light fw-bold">{selectedEventDetail.event_type}</span>
                        </div>
                        <div className="col-md-6">
                          <span className="text-muted-cyber">Timestamp: </span>
                          <span className="text-light">{new Date(selectedEventDetail.event_timestamp).toISOString()}</span>
                        </div>
                        <div className="col-md-6">
                          <span className="text-muted-cyber">Source Entity: </span>
                          <span className="text-cyan">{selectedEventDetail.source_entity_label || 'Unlinked'} ({selectedEventDetail.source_ip || 'No IP'})</span>
                        </div>
                        <div className="col-md-6">
                          <span className="text-muted-cyber">Target Entity: </span>
                          <span className="text-cyan">{selectedEventDetail.target_entity_label || 'Unlinked'} ({selectedEventDetail.dest_ip || 'No IP'})</span>
                        </div>
                        <div className="col-md-6">
                          <span className="text-muted-cyber">Protocol / Port: </span>
                          <span className="text-light">{selectedEventDetail.protocol || 'N/A'} / {selectedEventDetail.port || 'N/A'}</span>
                        </div>
                        <div className="col-md-6">
                          <span className="text-muted-cyber">User Identity: </span>
                          <span className="text-warning">{selectedEventDetail.username || 'N/A'}</span>
                        </div>
                        <div className="col-12">
                          <span className="text-muted-cyber">Action: </span>
                          <span className="text-light">{selectedEventDetail.action || 'N/A'}</span>
                        </div>
                      </div>
                    </div>

                    {/* Underlying Raw Log Provenance */}
                    {selectedEventDetail.raw_log_content && (
                      <div>
                        <div className="text-muted-cyber mb-1" style={{ fontSize: '0.75rem' }}>
                          RAW LOG EVIDENCE PROVENANCE (FILE: {selectedEventDetail.file_name || `#${selectedEventDetail.file_id}`} | LINE: {selectedEventDetail.line_number})
                        </div>
                        <pre className="p-2 rounded bg-black text-green border border-secondary border-opacity-25 mb-0" style={{ fontSize: '0.75rem', overflowX: 'auto', whiteSpace: 'pre-wrap' }}>
                          {selectedEventDetail.raw_log_content}
                        </pre>
                      </div>
                    )}

                    {/* Normalized Details JSON */}
                    <div>
                      <div className="text-muted-cyber mb-1" style={{ fontSize: '0.75rem' }}>
                        NORMALIZED HEURISTIC DETAILS (JSONB)
                      </div>
                      <pre className="p-2 rounded bg-black text-light border border-secondary border-opacity-25 mb-0" style={{ fontSize: '0.75rem', overflowX: 'auto' }}>
                        {JSON.stringify(selectedEventDetail.normalized_details, null, 2)}
                      </pre>
                    </div>
                  </div>
                )}
              </div>

              <div className="p-3 border-top border-secondary border-opacity-25 d-flex justify-content-end">
                <button
                  type="button"
                  className="btn btn-sm btn-secondary font-mono"
                  onClick={() => setShowEventModal(false)}
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* STAGE 9: TEMPORAL EVENT CORRELATION */}
      <CorrelationsPanel investigationId={selectedInvestigationId} />
    </div>
  );
}
