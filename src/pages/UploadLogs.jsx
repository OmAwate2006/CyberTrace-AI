import React, { useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { UploadCloud, FileText, X, Loader2, AlertTriangle, CheckCircle2 } from 'lucide-react';
import apiService from '../services/apiService';
import { useCases } from '../context/CaseContext';

const ACCEPT = '.csv,.json,.log,.syslog,.txt';
const MAX_MB = 50;

function caseId() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `CASE-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

export default function UploadLogs() {
  const navigate = useNavigate();
  const { refresh: refreshCases, setSelectedId } = useCases();
  const inputRef = useRef(null);
  const [organization, setOrganization] = useState('');
  const [alert, setAlert] = useState('');
  const [files, setFiles] = useState([]);
  const [dragging, setDragging] = useState(false);
  const [working, setWorking] = useState(false);
  const [stage, setStage] = useState('');
  const [error, setError] = useState(null);

  const addFiles = (list) => {
    setError(null);
    const next = [...files];
    for (const f of list) {
      const ext = `.${f.name.split('.').pop().toLowerCase()}`;
      if (!ACCEPT.split(',').includes(ext)) {
        setError(`${f.name}: only ${ACCEPT.replaceAll(',', ' ')} files are accepted.`);
        continue;
      }
      if (f.size > MAX_MB * 1024 * 1024) {
        setError(`${f.name}: larger than ${MAX_MB} MB.`);
        continue;
      }
      if (!next.some((x) => x.name === f.name && x.size === f.size)) next.push(f);
    }
    setFiles(next);
  };

  const submit = async (e) => {
    e.preventDefault();
    if (!organization.trim() || files.length === 0) return;
    setWorking(true);
    setError(null);
    const id = caseId();
    try {
      setStage('Creating case…');
      await apiService.createCase({
        id,
        organization: organization.trim(),
        title: alert.trim() ? alert.trim().slice(0, 120) : `Security alert at ${organization.trim()}`,
        description: alert.trim() || null,
      });
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        await apiService.uploadLogFile(id, f, (pct) =>
          setStage(`Uploading ${f.name} (${i + 1}/${files.length}) — ${pct}%`),
        );
      }
      setStage('Reconstructing the attack…');
      const result = await apiService.analyzeCase(id);
      if (result.errors?.length && !result.recordsParsed) {
        throw new Error(result.errors.join(' · '));
      }
      setSelectedId(id);
      await refreshCases();
      navigate('/attack-path');
    } catch (err) {
      setError(err.message);
      setWorking(false);
      setStage('');
    }
  };

  return (
    <div className="mx-auto" style={{ maxWidth: 760 }}>
      <h2 className="h4 text-light fw-bold mb-1">Investigate a security alert</h2>
      <p className="text-muted-cyber mb-4" style={{ fontSize: '0.9rem' }}>
        Upload the logs from around the time of the alert (firewall, SIEM, EDR, Windows, syslog…). We will show how the
        attacker got in, which machines they moved through, and what to do now.
      </p>
      <p className="text-muted-cyber mb-4" style={{ fontSize: '0.8rem', marginTop: '-0.75rem' }}>
        No logs to hand? Use the test files in the project's <code className="text-cyan">sample_logs</code> folder.
      </p>

      <form className="cyber-card p-4 d-flex flex-column gap-3" onSubmit={submit}>
        <div>
          <label className="form-label text-light fw-semibold" style={{ fontSize: '0.85rem' }}>
            Organization name <span className="text-crimson">*</span>
          </label>
          <input
            className="cyber-input w-100"
            value={organization}
            onChange={(e) => setOrganization(e.target.value)}
            placeholder="e.g. ABC Hospital"
            maxLength={150}
            required
            disabled={working}
          />
        </div>

        <div>
          <label className="form-label text-light fw-semibold" style={{ fontSize: '0.85rem' }}>
            What alert did you receive? <span className="text-muted-cyber fw-normal">(optional)</span>
          </label>
          <textarea
            className="cyber-input w-100"
            rows={3}
            value={alert}
            onChange={(e) => setAlert(e.target.value)}
            placeholder="e.g. Antivirus flagged PowerShell on PC-01, unusual outbound traffic at night"
            disabled={working}
          />
        </div>

        <div>
          <label className="form-label text-light fw-semibold" style={{ fontSize: '0.85rem' }}>
            Log files <span className="text-crimson">*</span>
          </label>
          <div
            role="button"
            tabIndex={0}
            onClick={() => !working && inputRef.current?.click()}
            onKeyDown={(e) => e.key === 'Enter' && inputRef.current?.click()}
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              if (!working) addFiles(e.dataTransfer.files);
            }}
            className="rounded p-4 text-center"
            style={{
              border: `2px dashed ${dragging ? 'var(--cyber-cyan)' : 'rgba(255,255,255,0.2)'}`,
              background: dragging ? 'rgba(0,229,255,0.06)' : 'transparent',
              cursor: working ? 'default' : 'pointer',
            }}
          >
            <UploadCloud size={30} className="text-cyan mb-2" />
            <div className="text-light" style={{ fontSize: '0.9rem' }}>Drop log files here or click to choose</div>
            <div className="text-muted-cyber" style={{ fontSize: '0.75rem' }}>
              CSV, JSON, syslog/.log/.txt · up to {MAX_MB} MB each · you can add several files
            </div>
            <input
              ref={inputRef}
              type="file"
              accept={ACCEPT}
              multiple
              hidden
              onChange={(e) => {
                addFiles(e.target.files);
                e.target.value = '';
              }}
            />
          </div>

          {files.length > 0 && (
            <ul className="list-unstyled mt-2 mb-0 d-flex flex-column gap-1">
              {files.map((f) => (
                <li key={f.name + f.size} className="d-flex align-items-center gap-2 font-mono" style={{ fontSize: '0.8rem' }}>
                  <FileText size={14} className="text-cyan" />
                  <span className="text-light">{f.name}</span>
                  <span className="text-muted-cyber">{(f.size / 1024).toFixed(1)} KB</span>
                  {!working && (
                    <button
                      type="button"
                      className="btn btn-link p-0 text-muted-cyber"
                      aria-label={`Remove ${f.name}`}
                      onClick={() => setFiles(files.filter((x) => x !== f))}
                    >
                      <X size={14} />
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>

        {error && (
          <div className="cyber-card cyber-card-danger p-3 d-flex gap-2" style={{ fontSize: '0.85rem' }}>
            <AlertTriangle size={18} className="text-crimson flex-shrink-0" />
            <span className="text-light">{error}</span>
          </div>
        )}

        <button
          type="submit"
          className="btn-cyber-primary justify-content-center py-2"
          disabled={working || !organization.trim() || files.length === 0}
        >
          {working ? <Loader2 size={18} className="spin" /> : <CheckCircle2 size={18} />}
          <span>{working ? stage : 'Investigate'}</span>
        </button>
      </form>
    </div>
  );
}
