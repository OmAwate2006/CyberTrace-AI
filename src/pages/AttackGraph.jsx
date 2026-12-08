import React, { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Network, DataSet } from 'vis-network/standalone';
import {
  Share2,
  ZoomIn,
  ZoomOut,
  Maximize2,
  Lock,
  Unlock,
  Info,
  ShieldAlert,
  ArrowRight,
  Server,
  Terminal,
  RefreshCw,
  GitCommit
} from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import { ATTACK_GRAPH_DATA, PRIMARY_INCIDENT } from '../data/mockData';

export default function AttackGraph() {
  const navigate = useNavigate();
  const containerRef = useRef(null);
  const networkInstanceRef = useRef(null);

  const [selectedNode, setSelectedNode] = useState(ATTACK_GRAPH_DATA.nodes[1]); // default to PC-01
  const [selectedEdge, setSelectedEdge] = useState(null);
  const [physicsEnabled, setPhysicsEnabled] = useState(false);
  const [quarantinedNodes, setQuarantinedNodes] = useState([]);

  useEffect(() => {
    if (!containerRef.current) return;

    // Define vis-network datasets
    const nodes = new DataSet(ATTACK_GRAPH_DATA.nodes);
    const edges = new DataSet(ATTACK_GRAPH_DATA.edges);

    const data = { nodes, edges };

    const options = {
      autoResize: true,
      height: '100%',
      width: '100%',
      physics: {
        enabled: physicsEnabled,
        solver: 'forceAtlas2Based',
        forceAtlas2Based: {
          gravitationalConstant: -50,
          centralGravity: 0.01,
          springLength: 120,
          springConstant: 0.08,
          damping: 0.4
        }
      },
      layout: {
        randomSeed: 42,
        improvedLayout: true
      },
      interaction: {
        hover: true,
        tooltipDelay: 100,
        zoomView: true,
        dragView: true,
        selectable: true,
        selectConnectedEdges: true
      },
      nodes: {
        font: {
          color: '#ffffff',
          face: 'JetBrains Mono, monospace',
          size: 13
        },
        borderWidth: 2,
        shadow: {
          enabled: true,
          color: 'rgba(0,0,0,0.6)',
          size: 10,
          x: 3,
          y: 3
        }
      },
      edges: {
        font: {
          color: '#00e5ff',
          face: 'JetBrains Mono, monospace',
          size: 11,
          background: 'rgba(7, 11, 20, 0.85)',
          strokeWidth: 0
        },
        smooth: {
          type: 'curvedCW',
          roundness: 0.15
        },
        shadow: {
          enabled: true,
          color: 'rgba(0, 229, 255, 0.2)',
          size: 4
        }
      }
    };

    const network = new Network(containerRef.current, data, options);
    networkInstanceRef.current = network;

    // Handle node selection
    network.on('click', (params) => {
      if (params.nodes && params.nodes.length > 0) {
        const nodeId = params.nodes[0];
        const found = ATTACK_GRAPH_DATA.nodes.find((n) => n.id === nodeId);
        if (found) {
          setSelectedNode(found);
          setSelectedEdge(null);
        }
      } else if (params.edges && params.edges.length > 0) {
        const edgeId = params.edges[0];
        const foundEdge = ATTACK_GRAPH_DATA.edges.find((e) => e.id === edgeId);
        if (foundEdge) {
          setSelectedEdge(foundEdge);
          setSelectedNode(null);
        }
      }
    });

    // Initial stabilization and focus
    network.fit({
      animation: {
        duration: 800,
        easingFunction: 'easeInOutQuad'
      }
    });

    return () => {
      if (networkInstanceRef.current) {
        networkInstanceRef.current.destroy();
        networkInstanceRef.current = null;
      }
    };
  }, []);

  const handleZoomIn = () => {
    if (!networkInstanceRef.current) return;
    const scale = networkInstanceRef.current.getScale();
    networkInstanceRef.current.moveTo({ scale: scale * 1.25 });
  };

  const handleZoomOut = () => {
    if (!networkInstanceRef.current) return;
    const scale = networkInstanceRef.current.getScale();
    networkInstanceRef.current.moveTo({ scale: scale * 0.8 });
  };

  const handleResetFit = () => {
    if (!networkInstanceRef.current) return;
    networkInstanceRef.current.fit({
      animation: { duration: 600, easingFunction: 'easeInOutQuad' }
    });
  };

  const togglePhysics = () => {
    const nextState = !physicsEnabled;
    setPhysicsEnabled(nextState);
    if (networkInstanceRef.current) {
      networkInstanceRef.current.setOptions({ physics: { enabled: nextState } });
    }
  };

  const toggleQuarantine = (nodeId) => {
    if (quarantinedNodes.includes(nodeId)) {
      setQuarantinedNodes(quarantinedNodes.filter((id) => id !== nodeId));
    } else {
      setQuarantinedNodes([...quarantinedNodes, nodeId]);
    }
  };

  const isCurrentQuarantined = selectedNode && quarantinedNodes.includes(selectedNode.id);

  return (
    <div className="d-flex flex-column gap-4">
      {/* Page Title & Context */}
      <div className="d-flex flex-wrap justify-content-between align-items-center gap-3">
        <div>
          <h2 className="h5 text-light fw-bold mb-1">
            Interactive Attack Graph Visualization
          </h2>
          <p className="text-muted-cyber mb-0" style={{ fontSize: '0.85rem' }}>
            Topology reconstruction of causal adversary lateral propagation from initial ingress to database exfiltration.
          </p>
        </div>
        <div className="d-flex gap-2">
          <button
            onClick={() => navigate('/attack-path')}
            className="btn-cyber-outline"
          >
            <GitCommit size={14} />
            <span>Switch to Step-by-Step Path View</span>
          </button>
        </div>
      </div>

      {/* Main Canvas & Inspector Layout */}
      <div className="row g-3">
        {/* Graph Canvas Column */}
        <div className="col-lg-8">
          <div className="cyber-card p-0 overflow-hidden position-relative">
            {/* Top Canvas Controls Bar */}
            <div className="p-2 border-bottom border-secondary border-opacity-25 d-flex justify-content-between align-items-center bg-dark bg-opacity-75">
              <div className="d-flex align-items-center gap-2 ps-2 font-mono text-muted-cyber" style={{ fontSize: '0.75rem' }}>
                <span className="pulse-dot pulse-dot-cyan"></span>
                <span>ATTACK GRAPH: Attacker → PC-01 → PC-02 → SERVER-01 → DATABASE</span>
              </div>
              <div className="d-flex align-items-center gap-1">
                <button
                  onClick={handleZoomIn}
                  className="btn-cyber-outline py-1 px-2"
                  title="Zoom In"
                >
                  <ZoomIn size={14} />
                </button>
                <button
                  onClick={handleZoomOut}
                  className="btn-cyber-outline py-1 px-2"
                  title="Zoom Out"
                >
                  <ZoomOut size={14} />
                </button>
                <button
                  onClick={handleResetFit}
                  className="btn-cyber-outline py-1 px-2"
                  title="Fit to Canvas"
                >
                  <Maximize2 size={14} />
                </button>
                <button
                  onClick={togglePhysics}
                  className={`btn-cyber-outline py-1 px-2 ${physicsEnabled ? 'text-cyan border-info' : ''}`}
                  title="Toggle Physics Simulation"
                >
                  {physicsEnabled ? <Unlock size={14} /> : <Lock size={14} />}
                  <span className="d-none d-sm-inline" style={{ fontSize: '0.72rem' }}>
                    {physicsEnabled ? 'Physics On' : 'Lock Layout'}
                  </span>
                </button>
              </div>
            </div>

            {/* vis-network rendering container */}
            <div
              ref={containerRef}
              className="vis-graph-box"
              style={{ height: '560px' }}
            ></div>

            {/* Bottom Legend */}
            <div className="p-2 bg-dark border-top border-secondary border-opacity-25 d-flex flex-wrap align-items-center gap-3 font-mono" style={{ fontSize: '0.72rem' }}>
              <span className="text-muted-cyber">LEGEND:</span>
              <div className="d-flex align-items-center gap-1">
                <span className="badge" style={{ background: '#ff2a55' }}>&nbsp;</span>
                <span className="text-light">External Threat / High-Value Target</span>
              </div>
              <div className="d-flex align-items-center gap-1">
                <span className="badge" style={{ background: '#ff4d6d' }}>&nbsp;</span>
                <span className="text-light">Infected Endpoint</span>
              </div>
              <div className="d-flex align-items-center gap-1">
                <span className="badge" style={{ background: '#ff7b00' }}>&nbsp;</span>
                <span className="text-light">Pivot Node</span>
              </div>
              <div className="d-flex align-items-center gap-1">
                <span className="badge" style={{ background: '#3a86ff' }}>&nbsp;</span>
                <span className="text-light">Perimeter Network Node</span>
              </div>
            </div>
          </div>
        </div>

        {/* Node / Edge Inspector Column */}
        <div className="col-lg-4">
          <div className="cyber-card h-100 d-flex flex-column">
            <div className="cyber-card-header">
              <div className="d-flex align-items-center gap-2">
                <Terminal size={17} className="text-cyan" />
                <h3 className="h6 mb-0 text-light fw-bold">Telemetry Inspector</h3>
              </div>
              <span className="cyber-badge cyber-badge-info" style={{ fontSize: '0.65rem' }}>
                CLICK GRAPH NODE
              </span>
            </div>

            <div className="cyber-card-body d-flex flex-column gap-3 flex-grow-1">
              {selectedNode ? (
                <>
                  <div className="d-flex justify-content-between align-items-start">
                    <div>
                      <div className="h5 text-light fw-bold font-mono mb-0">
                        {selectedNode.label.split('\n')[0]}
                      </div>
                      <div className="text-cyan font-mono" style={{ fontSize: '0.8rem' }}>
                        IP: {selectedNode.ip}
                      </div>
                    </div>
                    <span
                      className="cyber-badge cyber-badge-critical"
                      style={{ fontSize: '0.75rem' }}
                    >
                      RISK {selectedNode.riskScore}/100
                    </span>
                  </div>

                  <div className="p-3 rounded bg-dark border border-secondary border-opacity-25 font-mono" style={{ fontSize: '0.78rem' }}>
                    <div className="d-flex justify-content-between mb-2 pb-1 border-bottom border-secondary border-opacity-25">
                      <span className="text-muted-cyber">Asset Role:</span>
                      <span className="text-light">{selectedNode.role}</span>
                    </div>
                    <div className="d-flex justify-content-between mb-2 pb-1 border-bottom border-secondary border-opacity-25">
                      <span className="text-muted-cyber">Node Classification:</span>
                      <span className="text-cyan">{selectedNode.type}</span>
                    </div>
                    <div className="d-flex justify-content-between mb-2 pb-1 border-bottom border-secondary border-opacity-25">
                      <span className="text-muted-cyber">Compromise Status:</span>
                      <span className="text-crimson fw-bold">{selectedNode.status}</span>
                    </div>
                    <div className="d-flex justify-content-between mb-1">
                      <span className="text-muted-cyber">MITRE Tactic:</span>
                      <span className="text-amber">{selectedNode.tactic}</span>
                    </div>
                  </div>

                  {/* Containment State Status */}
                  <div className="p-3 rounded bg-dark border border-secondary border-opacity-25">
                    <div className="text-muted-cyber font-mono mb-1" style={{ fontSize: '0.72rem' }}>
                      CONTAINMENT CONTROL
                    </div>
                    <div className="d-flex justify-content-between align-items-center">
                      <span className="text-light" style={{ fontSize: '0.82rem' }}>
                        EDR Network Quarantine:
                      </span>
                      <span className={isCurrentQuarantined ? 'text-green font-mono fw-bold' : 'text-crimson font-mono fw-bold'}>
                        {isCurrentQuarantined ? 'ISOLATED' : 'ACTIVE ROUTE'}
                      </span>
                    </div>
                    <button
                      onClick={() => toggleQuarantine(selectedNode.id)}
                      className={`btn w-100 mt-2 btn-sm ${isCurrentQuarantined ? 'btn-outline-success' : 'btn-cyber-danger'}`}
                      style={{ fontSize: '0.78rem' }}
                    >
                      {isCurrentQuarantined ? 'Lift Network Isolation' : 'Isolate Host from Subnet'}
                    </button>
                  </div>

                  <div className="mt-auto pt-3 border-top border-secondary border-opacity-25 d-flex gap-2">
                    <button
                      onClick={() => navigate('/evidence')}
                      className="btn-cyber-outline w-100 justify-content-center"
                      style={{ fontSize: '0.78rem' }}
                    >
                      <span>View Log Excerpts</span>
                      <ArrowRight size={13} />
                    </button>
                  </div>
                </>
              ) : selectedEdge ? (
                <>
                  <div className="h5 text-light fw-bold font-mono mb-1">
                    Edge Connection Details
                  </div>
                  <div className="text-cyan font-mono" style={{ fontSize: '0.85rem' }}>
                    {selectedEdge.label}
                  </div>

                  <div className="p-3 rounded bg-dark border border-secondary border-opacity-25 font-mono" style={{ fontSize: '0.8rem' }}>
                    <div className="d-flex justify-content-between mb-2">
                      <span className="text-muted-cyber">Protocol:</span>
                      <span className="text-light">{selectedEdge.protocol}</span>
                    </div>
                    <div className="d-flex justify-content-between mb-2">
                      <span className="text-muted-cyber">Logged Time:</span>
                      <span className="text-cyan">{selectedEdge.timestamp}</span>
                    </div>
                    <div className="d-flex justify-content-between">
                      <span className="text-muted-cyber">Traffic Direction:</span>
                      <span className="text-crimson">{selectedEdge.from} → {selectedEdge.to}</span>
                    </div>
                  </div>
                </>
              ) : (
                <div className="text-center py-5 text-muted-cyber font-mono" style={{ fontSize: '0.82rem' }}>
                  Click any node or connection arrow in the graph to inspect correlated telemetry.
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
