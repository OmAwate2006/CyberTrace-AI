import React from 'react';
import { useCases } from '../context/CaseContext';

export default function CasePicker() {
  const { cases, selectedId, setSelectedId } = useCases();
  if (!cases.length) return null;
  return (
    <div className="d-flex align-items-center gap-2">
      <span className="text-muted-cyber" style={{ fontSize: '0.75rem' }}>Case:</span>
      <select
        className="cyber-select"
        style={{ maxWidth: 340 }}
        value={selectedId || ''}
        onChange={(e) => setSelectedId(e.target.value)}
        aria-label="Select case"
      >
        {cases.map((c) => (
          <option key={c.id} value={c.id}>
            {(c.organization || 'Unknown org') + ' — ' + c.title}
          </option>
        ))}
      </select>
    </div>
  );
}
