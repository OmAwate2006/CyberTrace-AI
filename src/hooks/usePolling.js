import { useCallback, useEffect, useRef, useState } from 'react';

// Interval between automatic refreshes of live data, in milliseconds.
export const LIVE_REFRESH_MS = Number(import.meta.env?.VITE_REFRESH_INTERVAL_MS) || 10000;

/**
 * Runs `fetcher` now and then every `intervalMs` while the tab is visible.
 * Re-runs immediately when `deps` change. Keeps the last good data on a failed refresh.
 * Pass `enabled: false` to pause (e.g. until an investigation is selected).
 */
export default function usePolling(fetcher, deps = [], { intervalMs = LIVE_REFRESH_MS, enabled = true } = {}) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [loading, setLoading] = useState(enabled);
  const [lastUpdated, setLastUpdated] = useState(null);
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;
  const runId = useRef(0);

  const refresh = useCallback(async () => {
    const id = ++runId.current;
    try {
      const result = await fetcherRef.current();
      if (id !== runId.current) return;
      setData(result);
      setError(null);
      setLastUpdated(new Date());
    } catch (err) {
      if (id !== runId.current) return;
      setError(err.message || String(err));
    } finally {
      if (id === runId.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      return undefined;
    }
    setLoading(true);
    setData(null);
    refresh();
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') refresh();
    }, intervalMs);
    const onVisible = () => document.visibilityState === 'visible' && refresh();
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      runId.current++;
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, intervalMs, refresh, ...deps]);

  return { data, error, loading, lastUpdated, refresh };
}
