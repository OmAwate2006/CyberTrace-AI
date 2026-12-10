import React, { useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  FileSpreadsheet,
  Info,
  RotateCcw,
  ShieldAlert,
  UploadCloud,
} from 'lucide-react';
import StatCard from '../components/StatCard';
import apiService from '../services/apiService';
import { formatFileSize, validateFlowCsvFile } from '../utils/mlFlowValidation';

const PAGE_SIZE = 25;

export default function MLFlowAnalysis() {
  const fileInputRef = useRef(null);

  const [selectedFile, setSelectedFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);

  const [predictionFilter, setPredictionFilter] = useState('ALL');
  const [currentPage, setCurrentPage] = useState(1);

  const handleFileSelect = (e) => {
    const file = e.target.files?.[0] || null;
    setError(null);
    setResult(null);
    setPredictionFilter('ALL');
    setCurrentPage(1);

    if (!file) {
      setSelectedFile(null);
      return;
    }

    const check = validateFlowCsvFile(file);
    if (!check.valid) {
      setSelectedFile(null);
      setError(check.error);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
      return;
    }

    setSelectedFile(file);
  };

  const handleAnalyze = async () => {
    if (loading) return;
    const check = validateFlowCsvFile(selectedFile);
    if (!check.valid) {
      setError(check.error);
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const data = await apiService.analyzeFlowCsv(selectedFile);
      setResult(data);
      setPredictionFilter('ALL');
      setCurrentPage(1);
    } catch (err) {
      setResult(null);
      setError(err.message || 'ML flow analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleReset = () => {
    if (loading) return;
    setSelectedFile(null);
    setError(null);
    setResult(null);
    setPredictionFilter('ALL');
    setCurrentPage(1);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const filteredPredictions = useMemo(() => {
    const rows = result?.predictions || [];
    if (predictionFilter === 'RF_PORTSCAN') {
      return rows.filter((r) => r.random_forest_prediction === 'PortScan');
    }
    if (predictionFilter === 'OCSVM_ANOMALY') {
      return rows.filter((r) => r.one_class_svm_prediction === 'ANOMALY');
    }
    return rows;
  }, [result, predictionFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredPredictions.length / PAGE_SIZE));
  const safePage = Math.min(currentPage, totalPages);
  const paginatedRows = useMemo(() => {
    const start = (safePage - 1) * PAGE_SIZE;
    return filteredPredictions.slice(start, start + PAGE_SIZE);
  }, [filteredPredictions, safePage]);

  const summary = result?.summary;

  return (
    <div className="d-flex flex-column gap-4">
      {/* Header */}
      <div className="d-flex flex-wrap justify-content-between align-items-start gap-3">
        <div>
          <h2 className="h4 text-light fw-bold mb-1 d-flex align-items-center gap-2">
            <Activity size={22} className="text-cyan" />
            <span>ML Network Flow Analysis</span>
          </h2>
          <p className="text-muted-cyber mb-0" style={{ fontSize: '0.88rem' }}>
            Upload a CICIDS2017-compatible 28-feature network flow CSV to obtain stateless, advisory
            Random Forest classification and One-Class SVM anomaly scoring.
          </p>
        </div>
        {result?.model_versions && (
          <div className="d-flex flex-wrap gap-2 font-mono">
            <span className="cyber-badge cyber-badge-info">
              RF v{result.model_versions.random_forest}
            </span>
            <span className="cyber-badge cyber-badge-medium">
              OCSVM v{result.model_versions.one_class_svm}
            </span>
          </div>
        )}
      </div>

      {/* Advisory & Scope Warning Banners */}
      <div className="row g-3">
        <div className="col-lg-6">
          <div className="cyber-card p-3 border border-warning border-opacity-50 h-100">
            <div className="d-flex align-items-start gap-2">
              <AlertTriangle size={18} className="text-amber flex-shrink-0 mt-1" />
              <div style={{ fontSize: '0.82rem' }}>
                <div className="text-light fw-bold font-mono mb-1">ADVISORY-ONLY PREDICTIONS</div>
                <div className="text-muted-cyber">
                  Predictions are advisory signals only. This module does not automatically block
                  traffic, modify investigations, or store uploaded flow data in the database.
                </div>
              </div>
            </div>
          </div>
        </div>
        <div className="col-lg-6">
          <div className="cyber-card p-3 border border-info border-opacity-50 h-100">
            <div className="d-flex align-items-start gap-2">
              <Info size={18} className="text-cyan flex-shrink-0 mt-1" />
              <div style={{ fontSize: '0.82rem' }}>
                <div className="text-light fw-bold font-mono mb-1">DATASET SCOPE LIMITATION</div>
                <div className="text-muted-cyber">
                  Models are trained on CICIDS2017 BENIGN vs PortScan flow data. Results are
                  experimental and do not guarantee detection of other attack types.
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* CSV Upload Card */}
      <div className="cyber-card p-4">
        <div className="d-flex flex-column gap-3">
          <div>
            <label
              htmlFor="mlFlowCsvInput"
              className="form-label text-light fw-semibold font-mono mb-2"
              style={{ fontSize: '0.82rem' }}
            >
              SELECT NETWORK FLOW CSV (.csv only, max 5 MB, max 5,000 rows)
            </label>
            <input
              ref={fileInputRef}
              id="mlFlowCsvInput"
              type="file"
              accept=".csv"
              disabled={loading}
              onChange={handleFileSelect}
              className="form-control bg-dark text-light border-secondary"
            />
          </div>

          {selectedFile && (
            <div className="p-2 px-3 rounded bg-dark border border-secondary border-opacity-50 d-flex flex-wrap justify-content-between align-items-center gap-2 font-mono">
              <div className="d-flex align-items-center gap-2" style={{ fontSize: '0.82rem' }}>
                <FileSpreadsheet size={16} className="text-cyan" />
                <span className="text-light fw-bold">{selectedFile.name}</span>
              </div>
              <span className="text-muted-cyber" style={{ fontSize: '0.78rem' }}>
                Size: {formatFileSize(selectedFile.size)}
              </span>
            </div>
          )}

          {error && (
            <div
              className="alert alert-danger bg-danger bg-opacity-10 border-danger text-light d-flex align-items-center gap-2 mb-0 font-mono"
              role="alert"
              style={{ fontSize: '0.82rem' }}
            >
              <ShieldAlert size={16} className="text-crimson flex-shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div className="d-flex flex-wrap align-items-center gap-2">
            <button
              type="button"
              onClick={handleAnalyze}
              disabled={loading || !selectedFile}
              className="btn-cyber-primary"
            >
              {loading ? (
                <>
                  <span className="spinner-border spinner-border-sm" role="status" />
                  <span>Analyzing Flows...</span>
                </>
              ) : (
                <>
                  <UploadCloud size={15} />
                  <span>Analyze Flow CSV</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleReset}
              disabled={loading || (!selectedFile && !result && !error)}
              className="btn-cyber-outline"
            >
              <RotateCcw size={14} />
              <span>Reset / Clear</span>
            </button>
          </div>
        </div>
      </div>

      {/* Empty State */}
      {!loading && !result && !error && (
        <div className="cyber-card p-4 text-center text-muted-cyber font-mono" style={{ fontSize: '0.85rem' }}>
          Select a CICIDS2017-compatible network flow <code>.csv</code> file (without{' '}
          <code>label</code> or <code>target</code> columns) and click <strong>Analyze Flow CSV</strong>{' '}
          to view Random Forest and One-Class SVM advisory predictions.
        </div>
      )}

      {/* Results Dashboard */}
      {summary && (
        <>
          <div className="row g-3">
            <div className="col-sm-6 col-lg-3">
              <StatCard
                title="Total Flows Analyzed"
                value={summary.total_flows_analyzed}
                subtitle={`${result.feature_count} numerical flow features`}
                icon={Activity}
                color="cyan"
              />
            </div>
            <div className="col-sm-6 col-lg-3">
              <StatCard
                title="RF PortScan Flagged"
                value={summary.rf_portscan_count}
                subtitle={`${summary.rf_portscan_percentage}% of analyzed flows`}
                icon={ShieldAlert}
                color="crimson"
                badge="Random Forest"
              />
            </div>
            <div className="col-sm-6 col-lg-3">
              <StatCard
                title="RF BENIGN Flows"
                value={summary.rf_benign_count}
                subtitle="Supervised benign classification"
                icon={CheckCircle2}
                color="green"
              />
            </div>
            <div className="col-sm-6 col-lg-3">
              <StatCard
                title="OCSVM Anomalies"
                value={summary.ocsvm_anomaly_count}
                subtitle={`${summary.ocsvm_anomaly_percentage}% anomalous (${summary.ocsvm_normal_count} normal)`}
                icon={AlertTriangle}
                color="amber"
                badge="One-Class SVM"
              />
            </div>
          </div>

          {/* Predictions Table */}
          <div className="cyber-card">
            <div className="cyber-card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
              <div className="font-mono text-light fw-bold" style={{ fontSize: '0.9rem' }}>
                PER-FLOW ADVISORY PREDICTIONS ({filteredPredictions.length} shown)
              </div>
              <div className="d-flex flex-wrap gap-2">
                {[
                  { key: 'ALL', label: `ALL (${result.predictions.length})` },
                  { key: 'RF_PORTSCAN', label: `RF PortScan (${summary.rf_portscan_count})` },
                  { key: 'OCSVM_ANOMALY', label: `OCSVM Anomaly (${summary.ocsvm_anomaly_count})` },
                ].map((f) => (
                  <button
                    key={f.key}
                    type="button"
                    onClick={() => {
                      setPredictionFilter(f.key);
                      setCurrentPage(1);
                    }}
                    className={`btn btn-sm font-mono py-1 px-2 ${
                      predictionFilter === f.key
                        ? 'btn-info text-dark fw-bold'
                        : 'btn-outline-secondary text-muted-cyber'
                    }`}
                    style={{ fontSize: '0.72rem' }}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="cyber-table-container">
              <table className="cyber-table mb-0">
                <thead>
                  <tr>
                    <th>Row #</th>
                    <th>RF Prediction</th>
                    <th>RF PortScan Prob.</th>
                    <th>OCSVM Prediction</th>
                    <th>OCSVM Score</th>
                    <th>Advisory Explanation</th>
                  </tr>
                </thead>
                <tbody>
                  {paginatedRows.length > 0 ? (
                    paginatedRows.map((row) => (
                      <tr key={row.row_index}>
                        <td className="font-mono text-cyan">{row.row_index}</td>
                        <td>
                          <span
                            className={`badge font-mono ${
                              row.random_forest_prediction === 'PortScan'
                                ? 'bg-danger text-light'
                                : 'bg-success text-light'
                            }`}
                          >
                            {row.random_forest_prediction}
                          </span>
                        </td>
                        <td className="font-mono text-light">
                          {(row.random_forest_portscan_probability * 100).toFixed(2)}%
                        </td>
                        <td>
                          <span
                            className={`badge font-mono ${
                              row.one_class_svm_prediction === 'ANOMALY'
                                ? 'bg-warning text-dark'
                                : 'bg-info text-dark'
                            }`}
                          >
                            {row.one_class_svm_prediction}
                          </span>
                        </td>
                        <td className="font-mono text-light">
                          {Number(row.one_class_svm_anomaly_score).toFixed(4)}
                        </td>
                        <td className="text-muted-cyber" style={{ fontSize: '0.78rem' }}>
                          {row.explanation}
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan="6" className="text-center py-4 text-muted-cyber font-mono">
                        No flows match the selected filter.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {totalPages > 1 && (
              <div className="p-3 border-top border-secondary border-opacity-25 d-flex justify-content-between align-items-center font-mono">
                <span className="text-muted-cyber" style={{ fontSize: '0.78rem' }}>
                  Page {safePage} of {totalPages} ({PAGE_SIZE} rows/page)
                </span>
                <div className="d-flex gap-2">
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    disabled={safePage <= 1}
                    onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-outline-secondary"
                    disabled={safePage >= totalPages}
                    onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
