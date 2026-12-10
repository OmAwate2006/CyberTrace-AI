import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

/** Shows an error card instead of a blank screen when a page crashes. */
export default class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { error: null };
  }

  static getDerivedStateFromError(error) {
    return { error };
  }

  componentDidUpdate(prev) {
    // Clear the error when the user navigates to another page.
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null });
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="cyber-card cyber-card-danger p-4 d-flex align-items-start gap-3">
        <AlertTriangle size={20} className="text-crimson flex-shrink-0 mt-1" />
        <div className="flex-grow-1">
          <div className="text-light fw-semibold mb-1">This page could not be displayed</div>
          <div className="text-muted-cyber" style={{ fontSize: '0.82rem' }}>
            The backend may be running an older version. Close the server windows and start <code>run.bat</code> again.
          </div>
          <div className="text-muted-cyber font-mono mt-2" style={{ fontSize: '0.72rem' }}>{String(this.state.error.message || this.state.error)}</div>
        </div>
        <button className="btn-cyber-outline" onClick={() => window.location.reload()}>
          <RefreshCw size={14} /> <span>Reload</span>
        </button>
      </div>
    );
  }
}
