import React, { useState } from 'react';
import { Database, ChevronLeft, ChevronRight } from 'lucide-react';
import apiService from '../services/apiService';
import usePolling from '../hooks/usePolling';
import { ErrorState, LiveIndicator, LoadingState } from '../components/LiveState';

const PAGE_SIZE = 50;

function Cell({ value }) {
  if (value === null || value === undefined) return <span className="text-muted-cyber">—</span>;
  if (typeof value === 'boolean') return <span>{value ? 'true' : 'false'}</span>;
  if (typeof value === 'object') {
    const text = JSON.stringify(value);
    return <span title={text}>{text.length > 80 ? `${text.slice(0, 80)}…` : text}</span>;
  }
  const text = String(value);
  return <span title={text}>{text.length > 80 ? `${text.slice(0, 80)}…` : text}</span>;
}

export default function DatabaseTables() {
  const [selected, setSelected] = useState(null);
  const [page, setPage] = useState(0);

  const tables = usePolling(() => apiService.getDatabaseTables(), []);
  const tableName = selected || tables.data?.find((t) => t.rows > 0)?.name || tables.data?.[0]?.name;
  const rows = usePolling(() => apiService.getDatabaseTableRows(tableName, PAGE_SIZE, page * PAGE_SIZE), [tableName, page], {
    enabled: !!tableName,
  });

  if (tables.loading && !tables.data) return <LoadingState label="Opening database…" />;
  if (tables.error && !tables.data) return <ErrorState message={tables.error} onRetry={tables.refresh} />;

  const data = rows.data;
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1;

  return (
    <div className="d-flex flex-column gap-4">
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div>
          <h2 className="h5 text-light fw-bold mb-1">Database Tables</h2>
          <p className="text-muted-cyber mb-0" style={{ fontSize: '0.85rem' }}>
            Everything stored by CyberTrace AI, shown as plain tables (read-only). Newest rows first.
          </p>
        </div>
        <LiveIndicator lastUpdated={rows.lastUpdated || tables.lastUpdated} error={rows.error || tables.error} />
      </div>

      <div className="row g-4">
        <div className="col-lg-3">
          <div className="cyber-card">
            <div className="cyber-card-header">
              <div className="d-flex align-items-center gap-2">
                <Database size={16} className="text-cyan" />
                <span className="text-light fw-bold" style={{ fontSize: '0.9rem' }}>Tables</span>
              </div>
            </div>
            <div className="d-flex flex-column p-2 gap-1">
              {tables.data.map((t) => (
                <button
                  key={t.name}
                  onClick={() => {
                    setSelected(t.name);
                    setPage(0);
                  }}
                  className={`btn py-1 px-2 d-flex justify-content-between font-mono ${t.name === tableName ? 'btn-cyber-primary' : 'btn-cyber-outline'}`}
                  style={{ fontSize: '0.78rem' }}
                >
                  <span>{t.name}</span>
                  <span>{t.rows.toLocaleString()}</span>
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="col-lg-9">
          <div className="cyber-card">
            <div className="cyber-card-header">
              <span className="font-mono text-cyan fw-bold">{tableName}</span>
              {data && (
                <div className="d-flex align-items-center gap-2 font-mono text-muted-cyber" style={{ fontSize: '0.75rem' }}>
                  <span>{data.total.toLocaleString()} rows</span>
                  <button className="btn-cyber-outline py-0 px-1" disabled={page === 0} onClick={() => setPage((p) => p - 1)}>
                    <ChevronLeft size={14} />
                  </button>
                  <span>page {page + 1} / {pages}</span>
                  <button className="btn-cyber-outline py-0 px-1" disabled={page + 1 >= pages} onClick={() => setPage((p) => p + 1)}>
                    <ChevronRight size={14} />
                  </button>
                </div>
              )}
            </div>
            {rows.error && !data && <div className="p-3"><ErrorState message={rows.error} onRetry={rows.refresh} /></div>}
            {!data && !rows.error && <LoadingState label="Loading rows…" />}
            {data && (
              <div className="cyber-table-container" style={{ maxHeight: '65vh', overflow: 'auto' }}>
                <table className="cyber-table">
                  <thead>
                    <tr>
                      {data.columns.map((c) => <th key={c} className="font-mono">{c}</th>)}
                    </tr>
                  </thead>
                  <tbody>
                    {data.rows.map((row, i) => (
                      <tr key={i}>
                        {data.columns.map((c) => (
                          <td key={c} className="font-mono" style={{ fontSize: '0.75rem', whiteSpace: 'nowrap' }}>
                            <Cell value={row[c]} />
                          </td>
                        ))}
                      </tr>
                    ))}
                    {data.rows.length === 0 && (
                      <tr>
                        <td colSpan={data.columns.length} className="text-center py-4 text-muted-cyber font-mono">
                          This table is empty.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
