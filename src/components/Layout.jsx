import React from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import ErrorBoundary from './ErrorBoundary';
import Sidebar from './Sidebar';
import Navbar from './Navbar';
import { CaseProvider } from '../context/CaseContext';

export default function Layout() {
  const { pathname } = useLocation();
  return (
    <CaseProvider>
      <div className="app-shell">
        <Sidebar />
        <div className="main-wrapper">
          <Navbar />
          <main className="page-content">
            <ErrorBoundary resetKey={pathname}>
              <Outlet />
            </ErrorBoundary>
          </main>
        </div>
      </div>
    </CaseProvider>
  );
}
