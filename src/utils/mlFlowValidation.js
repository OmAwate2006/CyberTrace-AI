export const MAX_FLOW_FILE_BYTES = 5 * 1024 * 1024; // 5 MB

/**
 * Validate a selected File object before sending to POST /api/ml/flow-analysis.
 * Only .csv network flow files up to 5 MB (non-empty) are permitted.
 */
export function validateFlowCsvFile(file) {
  if (!file) {
    return { valid: false, error: 'Please select a .csv network flow file.' };
  }

  const name = String(file.name || '').trim();
  if (!name.toLowerCase().endsWith('.csv')) {
    return {
      valid: false,
      error:
        'Only .csv network flow files are supported (SIEM, EDR, SYSLOG, and JSON logs are not accepted).',
    };
  }

  if (typeof file.size === 'number' && file.size <= 0) {
    return { valid: false, error: 'Selected CSV file is empty (0 bytes).' };
  }

  if (typeof file.size === 'number' && file.size > MAX_FLOW_FILE_BYTES) {
    return {
      valid: false,
      error: 'Selected CSV file exceeds the maximum allowed limit of 5 MB.',
    };
  }

  return { valid: true, error: null };
}

export function formatFileSize(bytes) {
  if (typeof bytes !== 'number' || Number.isNaN(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/**
 * Produce clean user-facing error messages without exposing stack traces or filesystem paths.
 */
export function sanitizeMlApiError(status, detail) {
  const safeDetail =
    typeof detail === 'string' && !detail.includes('Traceback') && !/[A-Za-z]:\\/.test(detail)
      ? detail
      : null;

  if (status === 413) {
    return safeDetail || 'Uploaded CSV exceeds the 5 MB file size or 5,000 row limit.';
  }
  if (status === 400 || status === 422) {
    return safeDetail || 'Invalid CICIDS2017 network flow CSV format or feature columns.';
  }
  if (status === 503) {
    return safeDetail || 'ML inference service is temporarily unavailable (model artifacts could not be loaded).';
  }
  if (status >= 500) {
    return 'Server error occurred during ML flow analysis. Please try again later.';
  }
  return safeDetail || `ML flow analysis failed (HTTP ${status}).`;
}
