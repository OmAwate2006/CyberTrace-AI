import React from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { UploadCloud } from 'lucide-react';
import CasePicker from './CasePicker';

const TITLES = {
  '/': ['Dashboard', 'Project overview, incidents, statistics and security status'],
  '/upload': ['Upload Logs', 'An organization uploads its logs after a security alert'],
  '/timeline': ['Event Timeline', 'Suspicious events in chronological order'],
  '/attack-graph': ['Attack Graph', 'IP addresses, accounts, workstations, servers and databases'],
  '/attack-path': ['Attack Path', 'How the attacker moved through the network'],
  '/risky-assets': ['Risky Assets', 'Which machines are high, medium or low risk'],
  '/response-plan': ['Response Plan', 'How to tackle the incident'],
  '/ml-flow-analysis': ['ML Flow Analysis', 'Random Forest and One-Class SVM on CICIDS2017 flows'],
  '/database': ['Database', 'Raw stored data'],
};
const PER_CASE = ['/timeline', '/attack-graph', '/attack-path', '/risky-assets', '/response-plan'];

export default function Navbar() {
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const [title, subtitle] = TITLES[pathname] || TITLES['/'];

  return (
    <header className="topbar-container d-print-none">
      <div>
        <h1 className="h5 mb-0 text-light fw-bold">{title}</h1>
        <div className="text-muted-cyber" style={{ fontSize: '0.75rem' }}>{subtitle}</div>
      </div>
      <div className="d-flex align-items-center gap-3">
        {PER_CASE.includes(pathname) && <CasePicker />}
        {pathname !== '/upload' && (
          <button className="btn-cyber-primary" onClick={() => navigate('/upload')}>
            <UploadCloud size={16} />
            <span>New investigation</span>
          </button>
        )}
      </div>
    </header>
  );
}
