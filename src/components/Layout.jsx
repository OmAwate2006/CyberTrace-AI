import React from 'react';
import { Outlet } from 'react-router-dom';
import Sidebar from './Sidebar';
import Navbar from './Navbar';
import DemoBanner from './DemoBanner';

export default function Layout() {
  return (
    <div className="app-shell">
      <Sidebar />
      <div className="main-wrapper">
        <DemoBanner />
        <Navbar />
        <main className="page-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
