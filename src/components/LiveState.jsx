import React from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle, Inbox, RefreshCw } from 'lucide-react';

export function LoadingState({ label = 'Loading live data…' }) {
  return (
    <div className="d-flex align-items-center justify-content-center" style={{ minHeight: '40vh' }}>
      <div className="text-center font-mono text-cyan">
        <div className="spinner-border text-cyan mb-3" role="status"></div>
        <div>{label}</div>
      </div>
    </div>
  );
}

export function ErrorState({ message, onRetry }) {
  return (
    <div className="cyber-card cyber-card-danger p-4 d-flex align-items-start gap-3">
      <AlertTriangle size={20} className="text-crimson flex-shrink-0 mt-1" />
      <div className="flex-grow-1">
        <div className="text-light fw-semibold mb-1">Could not load data</div>
        <div className="text-muted-cyber font-mono" style={{ fontSize: '0.8rem' }}>{message}</div>
      </div>
      {onRetry && (
        <button className="btn-cyber-outline" onClick={onRetry}>
          <RefreshCw size={14} />
          <span>Retry</span>
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title, message, actionLabel, actionTo }) {
  const navigate = useNavigate();
  return (
    <div className="cyber-card p-5 text-center">
      <Inbox size={32} className="text-muted-cyber mb-3" />
      <div className="text-light fw-semibold mb-1">{title}</div>
      {message && (
        <div className="text-muted-cyber mx-auto" style={{ fontSize: '0.85rem', maxWidth: 520 }}>{message}</div>
      )}
      {actionLabel && actionTo && (
        <button className="btn-cyber-primary mt-3 mx-auto" onClick={() => navigate(actionTo)}>
          {actionLabel}
        </button>
      )}
    </div>
  );
}

export function LiveIndicator({ lastUpdated, error }) {
  return (
    <span className="d-inline-flex align-items-center gap-2 font-mono text-muted-cyber" style={{ fontSize: '0.72rem' }}>
      <span className={`pulse-dot ${error ? 'pulse-dot-red' : 'pulse-dot-green'}`}></span>
      {error ? 'Refresh failed — showing last data' : lastUpdated ? `Live · updated ${lastUpdated.toLocaleTimeString()}` : 'Connecting…'}
    </span>
  );
}
