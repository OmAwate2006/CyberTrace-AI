import React from 'react';

export default function StatusBadge({ text, type }) {
  if (!text) return null;

  const lower = (type || text).toLowerCase();

  let badgeClass = 'cyber-badge-info';
  let pulse = null;

  if (lower.includes('critical')) {
    badgeClass = 'cyber-badge-critical';
    pulse = <span className="pulse-dot pulse-dot-red me-1"></span>;
  } else if (lower.includes('high')) {
    badgeClass = 'cyber-badge-high';
    pulse = <span className="pulse-dot pulse-dot-red me-1"></span>;
  } else if (lower.includes('medium')) {
    badgeClass = 'cyber-badge-medium';
  } else if (lower.includes('low') || lower.includes('info')) {
    badgeClass = 'cyber-badge-low';
  } else if (lower.includes('contained') || lower.includes('resolved') || lower.includes('success') || lower.includes('secure')) {
    badgeClass = 'cyber-badge-success';
    pulse = <span className="pulse-dot pulse-dot-green me-1"></span>;
  } else if (lower.includes('active') || lower.includes('investigat')) {
    badgeClass = 'cyber-badge-critical';
    pulse = <span className="pulse-dot pulse-dot-red me-1"></span>;
  }

  return (
    <span className={`cyber-badge ${badgeClass}`}>
      {pulse}
      {text}
    </span>
  );
}
