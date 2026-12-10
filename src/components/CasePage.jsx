import React from 'react';
import { useCases, useCaseStory } from '../context/CaseContext';
import { EmptyState, ErrorState, LiveIndicator, LoadingState } from './LiveState';
import StatusBadge from './StatusBadge';

/**
 * Frame for every per-case page: handles "no cases yet", loading and errors,
 * shows which case is on screen, then renders children(story).
 */
export default function CasePage({ title, description, children, needsAttack = true }) {
  const { cases, loading: casesLoading, error: casesError, refresh: refreshCases } = useCases();
  const { data: story, error, loading, lastUpdated, refresh } = useCaseStory();

  if (casesLoading) return <LoadingState label="Loading cases…" />;
  if (casesError && !cases.length) return <ErrorState message={casesError} onRetry={refreshCases} />;
  if (!cases.length) {
    return (
      <EmptyState
        title="No cases yet"
        message="Upload an organization's log files to create the first case."
        actionLabel="Upload Logs"
        actionTo="/upload"
      />
    );
  }
  if (loading && !story) return <LoadingState label="Reconstructing attack…" />;
  if (error && !story) return <ErrorState message={error} onRetry={refresh} />;
  if (!story) return null;

  const c = story.case;
  return (
    <div className="d-flex flex-column gap-4">
      <div className="d-flex flex-wrap justify-content-between align-items-start gap-2">
        <div>
          <h2 className="h5 text-light fw-bold mb-1">{title}</h2>
          {description && <div className="text-muted-cyber" style={{ fontSize: '0.82rem' }}>{description}</div>}
          <div className="text-muted-cyber font-mono mt-1" style={{ fontSize: '0.72rem' }}>
            {c.organization || 'Unknown organization'} · {c.title} · {c.id}
          </div>
        </div>
        <div className="d-flex align-items-center gap-2">
          <LiveIndicator lastUpdated={lastUpdated} error={error} />
          <StatusBadge text={c.severity} />
          <StatusBadge text={c.status} />
        </div>
      </div>
      {needsAttack && story.steps.length === 0 ? (
        <EmptyState
          title="No attack activity found in this case"
          message={`${story.summary.logsAnalyzed.toLocaleString()} log lines were checked and none matched a known attack technique.`}
        />
      ) : (
        children(story, refresh)
      )}
    </div>
  );
}
