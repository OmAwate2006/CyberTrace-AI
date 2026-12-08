import React from 'react';

export default function StatCard({ title, value, subtitle, icon: Icon, color = 'cyan', badge }) {
  const colorMap = {
    cyan: 'var(--cyber-cyan)',
    crimson: 'var(--cyber-crimson)',
    amber: 'var(--cyber-amber)',
    green: 'var(--cyber-green)',
    purple: 'var(--cyber-purple)'
  };

  const activeColor = colorMap[color] || 'var(--cyber-cyan)';

  return (
    <div className="cyber-card p-3 h-100" style={{ borderTop: `2px solid ${activeColor}` }}>
      <div className="d-flex align-items-center justify-content-between mb-2">
        <span className="text-muted-cyber text-uppercase" style={{ fontSize: '0.75rem', fontWeight: 600, letterSpacing: '0.05em' }}>
          {title}
        </span>
        {Icon && (
          <div
            className="d-flex align-items-center justify-content-center rounded"
            style={{
              width: '32px',
              height: '32px',
              background: `rgba(255, 255, 255, 0.04)`,
              color: activeColor
            }}
          >
            <Icon size={18} />
          </div>
        )}
      </div>

      <div className="d-flex align-items-baseline gap-2 mb-1">
        <h3 className="mb-0 fw-bold font-mono text-light" style={{ fontSize: '1.75rem' }}>
          {value}
        </h3>
        {badge && (
          <span className="cyber-badge cyber-badge-info" style={{ fontSize: '0.65rem' }}>
            {badge}
          </span>
        )}
      </div>

      {subtitle && (
        <div className="text-muted-cyber" style={{ fontSize: '0.78rem' }}>
          {subtitle}
        </div>
      )}
    </div>
  );
}
