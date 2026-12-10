import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import Layout from './components/Layout';
import Dashboard from './pages/Dashboard';
import UploadLogs from './pages/UploadLogs';
import EventTimeline from './pages/EventTimeline';
import AttackGraph from './pages/AttackGraph';
import AttackPath from './pages/AttackPath';
import RiskyAssets from './pages/RiskyAssets';
import ResponsePlan from './pages/ResponsePlan';
import MLFlowAnalysis from './pages/MLFlowAnalysis';
import DatabaseTables from './pages/DatabaseTables';

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Layout />}>
          <Route index element={<Dashboard />} />
          <Route path="upload" element={<UploadLogs />} />
          <Route path="timeline" element={<EventTimeline />} />
          <Route path="attack-graph" element={<AttackGraph />} />
          <Route path="attack-path" element={<AttackPath />} />
          <Route path="risky-assets" element={<RiskyAssets />} />
          <Route path="response-plan" element={<ResponsePlan />} />
          <Route path="ml-flow-analysis" element={<MLFlowAnalysis />} />
          <Route path="database" element={<DatabaseTables />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
