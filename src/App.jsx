import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import Layout from './components/Layout';
import Dashboard from './pages/Dashboard';
import UploadLogs from './pages/UploadLogs';
import Investigations from './pages/Investigations';
import InvestigationDetail from './pages/InvestigationDetail';
import EventTimeline from './pages/EventTimeline';
import AttackGraph from './pages/AttackGraph';
import AttackPath from './pages/AttackPath';
import EvidenceExplanation from './pages/EvidenceExplanation';
import RiskyAssets from './pages/RiskyAssets';
import Reports from './pages/Reports';
// New pages for attack path functionality
import AttackPathList from './pages/AttackPathList';
import AttackPathDetail from './pages/AttackPathDetail';
import AttackPathGraph from './pages/AttackPathGraph';
import MLFlowAnalysis from './pages/MLFlowAnalysis';

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Layout />}> 
          <Route index element={<Dashboard />} />
          <Route path="upload" element={<UploadLogs />} />
          <Route path="investigations" element={<Investigations />} />
          <Route path="investigations/:id" element={<InvestigationDetail />} />
          <Route path="timeline" element={<EventTimeline />} />
          <Route path="attack-graph" element={<AttackGraph />} />
          <Route path="attack-path" element={<AttackPath />} />
          <Route path="attack-paths" element={<AttackPathList />} />
          <Route path="attack-paths/:pathId" element={<AttackPathDetail />} />
          <Route path="attack-paths/:pathId/graph" element={<AttackPathGraph />} />
          <Route path="evidence" element={<EvidenceExplanation />} />
          <Route path="risky-assets" element={<RiskyAssets />} />
          <Route path="ml-flow-analysis" element={<MLFlowAnalysis />} />
          <Route path="reports" element={<Reports />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
