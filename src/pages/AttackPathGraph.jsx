import React, { useEffect, useRef, useState } from 'react';
import { useNavigate, useLocation, useParams } from 'react-router-dom';
import { Network, DataSet } from 'vis-network/standalone';
import {
  ZoomIn,
  ZoomOut,
  Maximize2,
  Lock,
  Unlock,
  ArrowRight,
  GitCommit,
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import apiService from '../services/apiService';

export default function AttackPathGraph() {
  const navigate = useNavigate();
  const { pathId } = useParams();
  const { search } = useLocation();
  const query = new URLSearchParams(search);
  const investigationId = query.get('investigationId');

  const containerRef = useRef(null);
  const networkInstanceRef = useRef(null);

  const [graphData, setGraphData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [physicsEnabled, setPhysicsEnabled] = useState(false);

  useEffect(() => {
    if (!investigationId || !pathId) {
      setError('Missing investigationId or pathId');
      setLoading(false);
      return;
    }
    async function fetchGraph() {
      try {
        const data = await apiService.getAttackPathGraph(investigationId, pathId);
        setGraphData(data);
      } catch (err) {
        setError(err.message);
      } finally {
        setLoading(false);
      }
    }
    fetchGraph();
  }, [investigationId, pathId]);

  useEffect(() => {
    if (!graphData || !containerRef.current) return;

    // Node ID: n.entity_id ?? n.id
    // Node Label: n.label ?? ('Entity ' + (n.entity_id ?? n.id))
    const nodes = new DataSet(
      (graphData.nodes || []).map((n) => {
        const nodeId = n.entity_id ?? n.id;
        const nodeLabel = n.label ?? `Entity ${nodeId}`;
        return {
          id: nodeId,
          label: nodeLabel,
          title: `Entity ID: ${nodeId}\n${nodeLabel}`,
          color: {
            background: '#0d1b2a',
            border: '#00e5ff',
            highlight: {
              background: '#1b263b',
              border: '#00ffff',
            },
          },
          borderWidth: 2,
        };
      })
    );

    // Edge mapping:
    // from: e.source_entity_id
    // to: e.target_entity_id
    // label: e.action || e.detection_rule || ''
    // title/tooltip: includes event_id, severity, timestamp, action, detection_rule
    const edges = new DataSet(
      (graphData.edges || []).map((e, idx) => {
        const edgeId = e.id ?? `edge_${e.source_entity_id}_${e.target_entity_id}_${e.event_id ?? idx}`;
        const displayLabel = e.action || e.detection_rule || '';
        const tooltipParts = [
          `Event ID: ${e.event_id ?? 'N/A'}`,
          e.severity ? `Severity: ${e.severity}` : null,
          e.action ? `Action: ${e.action}` : null,
          e.detection_rule ? `Rule: ${e.detection_rule}` : null,
          e.timestamp ? `Time: ${e.timestamp}` : null,
        ].filter(Boolean);

        const edgeColor =
          e.severity === 'CRITICAL'
            ? '#ff2a55'
            : e.severity === 'HIGH'
            ? '#ff7b00'
            : '#00e5ff';

        return {
          id: edgeId,
          from: e.source_entity_id,
          to: e.target_entity_id,
          label: displayLabel,
          title: tooltipParts.join('\n'),
          color: {
            color: edgeColor,
            highlight: '#ffffff',
          },
        };
      })
    );
    const data = { nodes, edges };

    const options = {
      autoResize: true,
      height: '100%',
      width: '100%',
      physics: { enabled: physicsEnabled },
      interaction: {
        hover: true,
        tooltipDelay: 100,
        zoomView: true,
        dragView: true,
        selectable: true,
      },
      nodes: {
        shape: 'dot',
        size: 20,
        font: {
          color: '#ffffff',
          face: 'JetBrains Mono, monospace',
          size: 12,
        },
      },
      edges: {
        arrows: {
          to: {
            enabled: true,
            scaleFactor: 1,
          },
        },
        smooth: {
          type: 'curvedCW',
          roundness: 0.15,
        },
        font: {
          color: '#00e5ff',
          face: 'JetBrains Mono, monospace',
          size: 11,
          align: 'middle',
          background: 'rgba(7, 11, 20, 0.85)',
          strokeWidth: 0,
        },
      },
    };

    const network = new Network(containerRef.current, data, options);
    networkInstanceRef.current = network;

    return () => {
      if (networkInstanceRef.current) {
        networkInstanceRef.current.destroy();
        networkInstanceRef.current = null;
      }
    };
  }, [graphData, physicsEnabled]);

  const togglePhysics = () => {
    const next = !physicsEnabled;
    setPhysicsEnabled(next);
    if (networkInstanceRef.current) {
      networkInstanceRef.current.setOptions({ physics: { enabled: next } });
    }
  };

  if (loading) {
    return (
      <div className="d-flex align-items-center justify-content-center" style={{ minHeight: '50vh' }}>
        <div className="spinner-border text-cyan" role="status" />
      </div>
    );
  }

  if (error) {
    return <div className="text-danger">Error: {error}</div>;
  }

  return (
    <div className="d-flex flex-column gap-4">
      <div className="d-flex justify-content-between align-items-center">
        <h2 className="h5 text-light fw-bold mb-0">Attack Path Graph</h2>
        <button className="btn-cyber-outline" onClick={() => navigate(-1)}>
          <ArrowRight size={14} /> Back
        </button>
      </div>
      <div className="d-flex gap-2">
        <button onClick={togglePhysics} className="btn-cyber-outline py-1 px-2">
          {physicsEnabled ? <Unlock size={14} /> : <Lock size={14} />}
          {physicsEnabled ? 'Physics On' : 'Physics Off'}
        </button>
        <button onClick={() => networkInstanceRef.current?.fit()} className="btn-cyber-outline py-1 px-2">
          <Maximize2 size={14} /> Fit
        </button>
        <button onClick={() => {
          if (!networkInstanceRef.current) return;
          const scale = networkInstanceRef.current.getScale();
          networkInstanceRef.current.moveTo({ scale: scale * 1.25 });
        }} className="btn-cyber-outline py-1 px-2">
          <ZoomIn size={14} /> Zoom In
        </button>
        <button onClick={() => {
          if (!networkInstanceRef.current) return;
          const scale = networkInstanceRef.current.getScale();
          networkInstanceRef.current.moveTo({ scale: scale * 0.8 });
        }} className="btn-cyber-outline py-1 px-2">
          <ZoomOut size={14} /> Zoom Out
        </button>
      </div>
      <div ref={containerRef} className="vis-graph-box" style={{ height: '560px' }} />
    </div>
  );
}
