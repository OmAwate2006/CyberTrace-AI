import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';
import apiService from '../services/apiService';
import usePolling from '../hooks/usePolling';

const STORAGE_KEY = 'cybertrace.selectedCase';
const CaseContext = createContext(null);

/** Keeps the list of cases and which one every page is showing. */
export function CaseProvider({ children }) {
  const { data: cases, error, loading, refresh } = usePolling(() => apiService.getCases());
  const [chosen, setChosen] = useState(() => localStorage.getItem(STORAGE_KEY));

  const setSelectedId = useCallback((id) => {
    setChosen(id);
    if (id) localStorage.setItem(STORAGE_KEY, id);
  }, []);

  const value = useMemo(() => {
    const list = cases || [];
    // Fall back to the newest case when nothing (or a deleted case) is chosen.
    const selectedId = list.some((c) => c.id === chosen) ? chosen : list[0]?.id || null;
    return {
      cases: list,
      selectedId,
      selected: list.find((c) => c.id === selectedId) || null,
      setSelectedId,
      loading: loading && !cases,
      error,
      refresh,
    };
  }, [cases, chosen, error, loading, refresh, setSelectedId]);

  return <CaseContext.Provider value={value}>{children}</CaseContext.Provider>;
}

export function useCases() {
  return useContext(CaseContext);
}

/** Live attack story of the selected case. */
export function useCaseStory() {
  const { selectedId } = useCases();
  return usePolling(() => apiService.getCaseStory(selectedId), [selectedId], { enabled: !!selectedId, intervalMs: 30000 });
}
