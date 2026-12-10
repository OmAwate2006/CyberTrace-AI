import React from 'react';
import { NavLink } from 'react-router-dom';
import {
  Shield, LayoutDashboard, UploadCloud, Clock, Share2, GitCommit, Server, ListChecks, Activity, Database,
} from 'lucide-react';

const navItems = [
  { path: '/', label: 'Dashboard', icon: LayoutDashboard },
  { path: '/upload', label: 'Upload Logs', icon: UploadCloud },
  { path: '/timeline', label: 'Event Timeline', icon: Clock },
  { path: '/attack-graph', label: 'Attack Graph', icon: Share2 },
  { path: '/attack-path', label: 'Attack Path', icon: GitCommit },
  { path: '/risky-assets', label: 'Risky Assets', icon: Server },
  { path: '/response-plan', label: 'Response Plan', icon: ListChecks },
  { path: '/ml-flow-analysis', label: 'ML Flow Analysis', icon: Activity },
  { path: '/database', label: 'Database', icon: Database },
];

export default function Sidebar() {
  return (
    <aside className="sidebar-container d-flex flex-column">
      {/* Brand Header */}
      <div className="p-3 border-bottom border-dark border-opacity-50">
        <div className="d-flex align-items-center gap-2">
          <div
            className="d-flex align-items-center justify-content-center rounded"
            style={{
              width: '36px',
              height: '36px',
              background: 'linear-gradient(135deg, rgba(0, 229, 255, 0.2) 0%, rgba(255, 42, 85, 0.2) 100%)',
              border: '1px solid var(--cyber-cyan)',
              color: 'var(--cyber-cyan)'
            }}
          >
            <Shield size={20} />
          </div>
          <div>
            <div className="fw-bold text-light font-mono" style={{ fontSize: '1rem', letterSpacing: '0.02em' }}>
              CyberTrace <span className="text-cyan">AI</span>
            </div>
            <div className="text-muted-cyber" style={{ fontSize: '0.68rem', letterSpacing: '0.04em' }}>
              INCIDENT RECONSTRUCTOR
            </div>
          </div>
        </div>
      </div>

      {/* Navigation Links */}
      <div className="py-2 flex-grow-1 overflow-y-auto">
        <div className="px-3 py-1 text-muted-cyber text-uppercase font-mono" style={{ fontSize: '0.68rem', letterSpacing: '0.08em' }}>
          Core Modules
        </div>
        <nav className="d-flex flex-column gap-1 mt-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.path}
                to={item.path}
                end={item.path === '/'}
                className={({ isActive }) => `cyber-nav-item ${isActive ? 'active' : ''}`}
              >
                <Icon size={17} className="flex-shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>
      </div>

      <div className="p-3 mt-auto text-muted-cyber font-mono" style={{ fontSize: '0.68rem' }}>
        EDI Academic Project
      </div>
    </aside>
  );
}
