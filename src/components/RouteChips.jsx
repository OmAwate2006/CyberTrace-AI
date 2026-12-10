import React from 'react';
import { ChevronRight, Skull, Monitor } from 'lucide-react';

/** Attacker route drawn as chips: Attacker → PC-01 → PC-02 → … */
export default function RouteChips({ route, small = false, onSelect, selected }) {
  const size = small ? '0.75rem' : '0.9rem';
  return (
    <div className="d-flex flex-wrap align-items-center gap-1">
      {route.map((stop, i) => {
        const attacker = stop.kind === 'ATTACKER';
        const isSel = selected && selected === stop.name;
        return (
          <React.Fragment key={`${stop.name}-${i}`}>
            {i > 0 && <ChevronRight size={small ? 14 : 20} className="text-muted-cyber" />}
            <span
              role={onSelect ? 'button' : undefined}
              onClick={onSelect ? () => onSelect(stop.name) : undefined}
              title={stop.how ? `${stop.how}${stop.time ? ` · ${stop.time}` : ''}` : undefined}
              className="d-inline-flex align-items-center gap-1 rounded font-mono fw-semibold"
              style={{
                fontSize: size,
                padding: small ? '2px 8px' : '6px 12px',
                background: attacker ? 'rgba(255, 42, 85, 0.15)' : 'rgba(0, 229, 255, 0.1)',
                border: `1px solid ${attacker ? 'var(--cyber-crimson)' : isSel ? '#ffffff' : 'var(--cyber-cyan)'}`,
                color: attacker ? 'var(--cyber-crimson)' : 'var(--cyber-cyan)',
                cursor: onSelect ? 'pointer' : 'default',
              }}
            >
              {attacker ? <Skull size={small ? 11 : 14} /> : <Monitor size={small ? 11 : 14} />}
              {stop.name}
              {!small && attacker && <span className="text-muted-cyber fw-normal ms-1">{stop.isExit ? '(data sent here)' : '(attacker)'}</span>}
            </span>
          </React.Fragment>
        );
      })}
    </div>
  );
}
