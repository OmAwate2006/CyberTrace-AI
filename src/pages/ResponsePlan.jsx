import React from 'react';
import { Lock, Wrench, ShieldCheck, Printer } from 'lucide-react';
import CasePage from '../components/CasePage';
import { PlanSection, STATUSES } from '../components/StoryParts';
import apiService from '../services/apiService';
import { useCases } from '../context/CaseContext';

export default function ResponsePlan() {
  const { refresh: refreshCases } = useCases();
  return (
    <CasePage
      title="Response Plan"
      description="How the organization should tackle this incident: contain it now, clean up, and prevent it next time."
    >
      {(story, refresh) => {
        const { case: c, summary: s, responsePlan } = story;
        const changeStatus = async (status) => {
          await apiService.setCaseStatus(c.id, status);
          refresh();
          refreshCases();
        };
        return (
          <>
            <div className="cyber-card p-3 d-flex flex-wrap align-items-center justify-content-between gap-3">
              <div className="text-light" style={{ fontSize: '0.88rem' }}>
                {s.headline}
                <div className="text-muted-cyber mt-1" style={{ fontSize: '0.75rem' }}>
                  Tick items as your team completes them. Set the case to CONTAINED once column 1 is done, RESOLVED after column 2.
                </div>
              </div>
              <div className="d-flex align-items-center gap-2 d-print-none">
                <span className="text-muted-cyber" style={{ fontSize: '0.75rem' }}>Case status</span>
                <select className="cyber-select" value={c.status} onChange={(e) => changeStatus(e.target.value)} aria-label="Case status">
                  {STATUSES.map((st) => <option key={st} value={st}>{st.replace('_', ' ')}</option>)}
                </select>
                <button className="btn-cyber-outline" onClick={() => window.print()}>
                  <Printer size={14} /> <span>Print</span>
                </button>
              </div>
            </div>
            <div className="row g-3">
              <PlanSection icon={Lock} title="1. Contain now" color="#ff2a55" items={responsePlan.contain} caseId={c.id} section="contain" />
              <PlanSection icon={Wrench} title="2. Clean up" color="#ff8a00" items={responsePlan.eradicate} caseId={c.id} section="eradicate" />
              <PlanSection icon={ShieldCheck} title="3. Prevent next time" color="#3ddc97" items={responsePlan.prevent} caseId={c.id} section="prevent" />
            </div>
          </>
        );
      }}
    </CasePage>
  );
}
