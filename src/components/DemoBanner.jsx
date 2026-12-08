import React from 'react';
import { ShieldAlert, Info } from 'lucide-react';
import { DEMO_METADATA } from '../data/mockData';

export default function DemoBanner() {
  return (
    <div className="demo-banner">
      <div className="d-flex align-items-center gap-2">
        <ShieldAlert size={15} className="text-amber flex-shrink-0" />
        <span>
          <strong>DEMONSTRATION & RESEARCH PROTOTYPE:</strong> {DEMO_METADATA.academicContext} — All telemetry, attack graph nodes, and forensic records are demonstration mock data.
        </span>
      </div>
      <div className="d-none d-md-flex align-items-center gap-3 font-mono text-muted-cyber">
        <span>Model: {DEMO_METADATA.modelName}</span>
        <span className="badge bg-dark border border-secondary text-light">MOCK RECONSTRUCTION</span>
      </div>
    </div>
  );
}
