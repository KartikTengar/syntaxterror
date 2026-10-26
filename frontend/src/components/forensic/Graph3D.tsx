"use client";

import * as React from "react";
import { unstable_batchedUpdates } from "react-dom";
import { Canvas, useFrame, extend } from "@react-three/fiber";
import { OrbitControls, Html, Line } from "@react-three/drei";
import * as THREE from "three";
import {
  forceSimulation,
  forceLink,
  forceManyBody,
  forceCenter,
  forceCollide as d3ForceCollide,
} from "d3-force";
import { useGraph } from "@/lib/api/hooks";
import type { EvidenceLocation } from "@/lib/api/types";

interface GraphNodeData {
  id: string;
  node_type: string;
  label: string;
  indicator_type: string | null;
  artifact_id: string | null;
  analysis_run_id: string | null;
  engine_run_id: string | null;
  finding_id: string | null;
  indicator_digest: string | null;
  attributes: Record<string, unknown>;
  evidence: EvidenceLocation[];
}

interface GraphEdgeData {
  id: string;
  source_node_key: string;
  target_node_key: string;
  edge_type: string;
  relationship_class: string;
  match_method: string;
}

interface Graph3DProps {
  caseId: string;
  className?: string;
}

interface SimulationNodeDatum {
  id: string;
  node_type: string;
  label: string;
  indicator_type: string | null;
  artifact_id: string | null;
  analysis_run_id: string | null;
  engine_run_id: string | null;
  finding_id: string | null;
  indicator_digest: string | null;
  attributes: Record<string, unknown>;
  evidence: EvidenceLocation[];
  x: number;
  y: number;
  z: number;
  vx: number;
  vy: number;
  vz: number;
}

interface NodePosition {
  x: number;
  y: number;
  z: number;
  vx: number;
  vy: number;
  vz: number;
  id: string;
  node_type: string;
  label: string;
  indicator_type: string | null;
  artifact_id: string | null;
  analysis_run_id: string | null;
  engine_run_id: string | null;
  finding_id: string | null;
  indicator_digest: string | null;
  attributes: Record<string, unknown>;
  evidence: EvidenceLocation[];
}

const NODE_TYPE_COLORS: Record<string, string> = {
  indicator: "#3b82f6",
  artifact: "#22c55e",
  observation: "#f59e0b",
  component: "#ef4444",
  permission: "#8b5cf6",
  api: "#ec4899",
  url: "#06b6d4",
  domain: "#84cc16",
  file: "#f97316",
  default: "#6b7280",
};

const NODE_TYPE_SIZES: Record<string, number> = {
  indicator: 0.8,
  artifact: 1.0,
  observation: 0.6,
  component: 0.7,
  permission: 0.6,
  api: 0.7,
  url: 0.7,
  domain: 0.7,
  file: 0.8,
  default: 0.5,
};

function getColor(type: string): string {
  const color = NODE_TYPE_COLORS[type];
  return color !== undefined ? color : NODE_TYPE_COLORS["default"]!;
}

function getSize(type: string): number {
  const size = NODE_TYPE_SIZES[type];
  return size !== undefined ? size : NODE_TYPE_SIZES["default"]!;
}

function GraphNodes({
  nodes,
  selectedNodeId,
  onNodeClick,
  positions,
}: {
  nodes: GraphNodeData[];
  selectedNodeId: string | null;
  onNodeClick: (id: string) => void;
  positions: Map<string, NodePosition>;
}) {
  return (
    <React.Fragment>
      {nodes.map((node) => {
        const pos = positions.get(node.id);
        if (!pos) return null;
        const isSelected = selectedNodeId === node.id;

        return (
          <GraphNode
            key={node.id}
            node={node}
            position={[pos.x, pos.y, pos.z]}
            color={getColor(node.node_type)}
            size={getSize(node.node_type)}
            isSelected={isSelected}
            onClick={() => onNodeClick(node.id)}
          />
        );
      })}
    </React.Fragment>
  );
}

function GraphNode({
  node,
  position,
  color,
  size,
  isSelected,
  onClick,
}: {
  node: GraphNodeData;
  position: [number, number, number];
  color: string;
  size: number;
  isSelected: boolean;
  onClick: () => void;
}) {
  const meshRef = React.useRef<THREE.Mesh>(null);
  const [hovered, setHovered] = React.useState(false);

  useFrame(() => {
    if (meshRef.current) {
      meshRef.current.rotation.y += 0.005;
    }
  });

  return (
    <group
      position={position}
      onClick={onClick}
      onPointerOver={() => setHovered(true)}
      onPointerOut={() => setHovered(false)}
    >
      <mesh ref={meshRef} castShadow receiveShadow>
        <sphereGeometry args={[size, 32, 32]} />
        <meshStandardMaterial
          color={isSelected ? "#fff" : color}
          emissive={isSelected ? color : "#000"}
          emissiveIntensity={isSelected ? 0.5 : hovered ? 0.2 : 0}
          metalness={0.1}
          roughness={0.8}
          transparent
          opacity={0.95}
        />
      </mesh>
      {isSelected && (
        <mesh castShadow>
          <sphereGeometry args={[size * 1.15, 32, 32]} />
          <meshBasicMaterial color={color} transparent opacity={0.2} />
        </mesh>
      )}
      <Html
        position={[0, size + 0.4, 0]}
        style={{
          fontSize: "11px",
          color: "#e5e7eb",
          textAlign: "center",
          whiteSpace: "nowrap",
          textShadow: "0 0 4px #000",
          pointerEvents: "none",
        }}
        className={isSelected ? "font-semibold" : ""}
      >
        {node.label.length > 25 ? node.label.slice(0, 25) + "…" : node.label}
      </Html>
    </group>
  );
}

function GraphEdges({
  edges,
  nodes,
  positions,
}: {
  edges: GraphEdgeData[];
  nodes: GraphNodeData[];
  positions: Map<string, NodePosition>;
}) {
  return (
    <React.Fragment>
      {edges.map((edge) => {
        const sourcePos = positions.get(edge.source_node_key);
        const targetPos = positions.get(edge.target_node_key);
        if (!sourcePos || !targetPos) return null;

        const source = new THREE.Vector3(sourcePos.x, sourcePos.y, sourcePos.z);
        const target = new THREE.Vector3(targetPos.x, targetPos.y, targetPos.z);
        const mid = new THREE.Vector3()
          .addVectors(source, target)
          .multiplyScalar(0.5);

        return (
          <GraphEdge
            key={edge.id}
            source={source}
            target={target}
            color={getColor(edge.edge_type)}
            edge={edge}
            mid={mid}
          />
        );
      })}
    </React.Fragment>
  );
}

function GraphEdge({
  source,
  target,
  color,
  edge,
  mid,
}: {
  source: THREE.Vector3;
  target: THREE.Vector3;
  color: string;
  edge: GraphEdgeData;
  mid: THREE.Vector3;
}) {
  const [hovered, setHovered] = React.useState(false);

  const points = React.useMemo(
    () => [source, target],
    [source.x, source.y, source.z, target.x, target.y, target.z],
  );

  return (
    <group
      onPointerOver={() => setHovered(true)}
      onPointerOut={() => setHovered(false)}
    >
      <Line
        points={points}
        color={hovered ? "#fff" : color}
        lineWidth={hovered ? 4 : 2}
        opacity={0.7}
        dashed={false}
      />
      <Html
        position={[mid.x, mid.y + 0.2, mid.z]}
        style={{
          fontSize: "10px",
          color: "#9ca3af",
          textAlign: "center",
          whiteSpace: "nowrap",
          textShadow: "0 0 4px #000",
          pointerEvents: "none",
          background: "rgba(0,0,0,0.5)",
          padding: "2px 6px",
          borderRadius: "4px",
        }}
      >
        {edge.edge_type}
      </Html>
    </group>
  );
}

function ForceGraphLayout({
  nodes,
  edges,
  width,
  height,
  depth,
}: {
  nodes: GraphNodeData[];
  edges: GraphEdgeData[];
  width: number;
  height: number;
  depth: number;
}) {
  const [positions, setPositions] = React.useState<Map<string, NodePosition>>(
    new Map(),
  );
  const [initialized, setInitialized] = React.useState(false);
  const mountedRef = React.useRef(true);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  React.useEffect(() => {
    if (nodes.length === 0) return;

    const simulationNodes: SimulationNodeDatum[] = nodes.map((n) => ({
      id: n.id,
      node_type: n.node_type,
      label: n.label,
      indicator_type: n.indicator_type,
      artifact_id: n.artifact_id,
      analysis_run_id: n.analysis_run_id,
      engine_run_id: n.engine_run_id,
      finding_id: n.finding_id,
      indicator_digest: n.indicator_digest,
      attributes: n.attributes,
      evidence: n.evidence,
      x: (Math.random() - 0.5) * width,
      y: (Math.random() - 0.5) * height,
      z: (Math.random() - 0.5) * depth,
      vx: 0,
      vy: 0,
      vz: 0,
    }));

    const simulationLinks = edges.map((e) => ({
      source: e.source_node_key,
      target: e.target_node_key,
    }));

    interface LinkDatum {
      source: string | SimulationNodeDatum;
      target: string | SimulationNodeDatum;
    }

    const simulation = forceSimulation<SimulationNodeDatum>(simulationNodes)
      .force(
        "link",
        forceLink<SimulationNodeDatum, LinkDatum>()
          .id((d) => d.id)
          .distance(3)
          .strength(0.3)
          .links(simulationLinks as LinkDatum[]),
      )
      .force("charge", forceManyBody().strength(-50).distanceMax(50))
      .force("center", forceCenter(0, 0))
      .force("collision", d3ForceCollide().radius(1.5).strength(0.5))
      .alphaDecay(0.02)
      .velocityDecay(0.4)
      .on("tick", () => {
        if (!mountedRef.current) return;
        const newPositions = new Map<string, NodePosition>();
        simulation.nodes().forEach((d) => {
          newPositions.set(d.id, {
            x: d.x,
            y: d.y,
            z: d.z,
            vx: d.vx,
            vy: d.vy,
            vz: d.vz,
            id: d.id,
            node_type: d.node_type,
            label: d.label,
            indicator_type: d.indicator_type,
            artifact_id: d.artifact_id,
            analysis_run_id: d.analysis_run_id,
            engine_run_id: d.engine_run_id,
            finding_id: d.finding_id,
            indicator_digest: d.indicator_digest,
            attributes: d.attributes,
            evidence: d.evidence,
          });
        });
        unstable_batchedUpdates(() => {
          setPositions(newPositions);
          if (!initialized) {
            setInitialized(true);
          }
        });
      });

    return () => {
      simulation.stop();
    };
  }, [nodes, edges, width, height, depth, initialized]);

  return { positions, initialized };
}

export function Graph3D({
  caseId,
  className = "h-[600px] w-full",
}: Graph3DProps) {
  const { data: graphData, isPending, error } = useGraph(caseId);
  const [selectedNodeId, setSelectedNodeId] = React.useState<string | null>(
    null,
  );
  const [viewMode, setViewMode] = React.useState<"3d" | "2d">("3d");

  const nodes = (graphData?.nodes.items as GraphNodeData[]) || [];
  const edges = (graphData?.edges.items as GraphEdgeData[]) || [];

  const { positions, initialized } = ForceGraphLayout({
    nodes,
    edges,
    width: 20,
    height: 20,
    depth: 20,
  });

  if (isPending) {
    return (
      <div
        className={className}
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <div className="text-center space-y-2">
          <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-primary mx-auto" />
          <p className="text-muted-foreground">Loading 3D graph…</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div
        className={className}
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <div className="text-center text-destructive">
          <p>Failed to load graph data</p>
        </div>
      </div>
    );
  }

  if (!initialized || nodes.length === 0) {
    return (
      <div
        className={className}
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <div className="text-center text-muted-foreground">
          <p>No graph data to visualize</p>
          <p className="text-sm mt-1">
            Build a graph from the analysis findings first
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className={className} style={{ position: "relative" }}>
      <div className="absolute top-2 left-2 right-2 z-10 flex items-center justify-between p-2">
        <div className="flex items-center gap-2 bg-black/50 backdrop-blur rounded-lg px-3 py-1">
          <span className="text-xs text-muted-foreground">
            {nodes.length} nodes
          </span>
          <span className="text-xs text-muted-foreground">·</span>
          <span className="text-xs text-muted-foreground">
            {edges.length} edges
          </span>
        </div>
        <div className="flex items-center gap-1 bg-black/50 backdrop-blur rounded-lg px-2 py-1">
          <button
            onClick={() => setViewMode("3d")}
            className={`px-2 py-1 text-xs rounded ${viewMode === "3d" ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground"}`}
          >
            3D
          </button>
          <button
            onClick={() => setViewMode("2d")}
            className={`px-2 py-1 text-xs rounded ${viewMode === "2d" ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground"}`}
          >
            2D
          </button>
        </div>
      </div>

      {viewMode === "3d" ? (
        <Canvas
          camera={{ position: [0, 5, 25], fov: 50 }}
          style={{ width: "100%", height: "100%" }}
          onCreated={({ gl }) => {
            gl.setClearColor(0x0a0a0a, 1);
          }}
        >
          <fog attach="fog" args={["#0a0a0a", 10, 50]} />
          <ambientLight intensity={0.6} />
          <directionalLight
            position={[10, 20, 10]}
            intensity={1.5}
            castShadow
          />
          <directionalLight position={[-10, 10, -10]} intensity={0.5} />

          <GridHelper
            size={40}
            divisions={20}
            colorCenterLine="#374151"
            colorGrid="#1f2937"
          />

          <GraphEdges edges={edges} nodes={nodes} positions={positions} />
          <GraphNodes
            nodes={nodes}
            selectedNodeId={selectedNodeId}
            onNodeClick={setSelectedNodeId}
            positions={positions}
          />

          <OrbitControls
            enablePan={true}
            enableZoom={true}
            enableRotate={true}
            minDistance={5}
            maxDistance={80}
            autoRotate={false}
            autoRotateSpeed={0.5}
          />
        </Canvas>
      ) : (
        <ForceGraph2D
          nodes={nodes}
          edges={edges}
          width={800}
          height={600}
          selectedNodeId={selectedNodeId}
          onNodeClick={setSelectedNodeId}
        />
      )}

      {selectedNodeId && (
        <NodeDetailPanel
          node={nodes.find((n) => n.id === selectedNodeId)!}
          edges={edges.filter(
            (e) =>
              e.source_node_key === selectedNodeId ||
              e.target_node_key === selectedNodeId,
          )}
          onClose={() => setSelectedNodeId(null)}
        />
      )}
    </div>
  );
}

function GridHelper({
  size = 40,
  divisions = 20,
  colorCenterLine = "#374151",
  colorGrid = "#1f2937",
}: {
  size?: number;
  divisions?: number;
  colorCenterLine?: string;
  colorGrid?: string;
}) {
  const step = size / divisions;
  const half = size / 2;

  const lines: THREE.Vector3[] = [];

  for (let i = 0; i <= divisions; i++) {
    const pos = -half + i * step;

    lines.push(
      new THREE.Vector3(-half, 0, pos),
      new THREE.Vector3(half, 0, pos),
    );
    lines.push(
      new THREE.Vector3(pos, 0, -half),
      new THREE.Vector3(pos, 0, half),
    );
  }

  const geometry = new THREE.BufferGeometry().setFromPoints(lines);
  const colors = new Float32Array(lines.length * 3);

  lines.forEach((p, i) => {
    const isCenter = Math.abs(p.x) < 0.001 || Math.abs(p.z) < 0.001;
    const c = new THREE.Color(isCenter ? colorCenterLine : colorGrid);
    colors[i * 3] = c.r;
    colors[i * 3 + 1] = c.g;
    colors[i * 3 + 2] = c.b;
  });

  geometry.setAttribute("color", new THREE.Float32BufferAttribute(colors, 3));

  return (
    <lineSegments>
      <bufferGeometry attach="geometry" {...geometry} />
      <lineBasicMaterial
        attach="material"
        vertexColors
        transparent
        opacity={0.3}
      />
    </lineSegments>
  );
}

function ForceGraph2D({
  nodes,
  edges,
  width,
  height,
  selectedNodeId,
  onNodeClick,
}: {
  nodes: GraphNodeData[];
  edges: GraphEdgeData[];
  width: number;
  height: number;
  selectedNodeId: string | null;
  onNodeClick: (id: string) => void;
}) {
  const [positions, setPositions] = React.useState<
    Map<string, { x: number; y: number }>
  >(new Map());
  const [initialized, setInitialized] = React.useState(false);
  const mountedRef = React.useRef(true);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  React.useEffect(() => {
    if (nodes.length === 0) return;

    const simulation = forceSimulation(
      nodes.map((n) => ({
        id: n.id,
        x: width / 2 + (Math.random() - 0.5) * 100,
        y: height / 2 + (Math.random() - 0.5) * 100,
      })),
    )
      .force(
        "link",
        forceLink(
          edges.map((e) => ({
            source: e.source_node_key,
            target: e.target_node_key,
          })),
        )
          .id((d: any) => d.id)
          .distance(80)
          .strength(0.5),
      )
      .force("charge", forceManyBody().strength(-300))
      .force("center", forceCenter(width / 2, height / 2))
      .force("collision", d3ForceCollide().radius(30).strength(0.5))
      .alphaDecay(0.02)
      .velocityDecay(0.4)
      .on("tick", () => {
        if (!mountedRef.current) return;
        const newPositions = new Map();
        simulation.nodes().forEach((d: any) => {
          newPositions.set(d.id, { x: d.x, y: d.y });
        });
        unstable_batchedUpdates(() => {
          setPositions(new Map(newPositions));
          if (!initialized) {
            setInitialized(true);
          }
        });
      });

    return () => {
      simulation.stop();
    };
  }, [nodes, edges, width, height, initialized]);

  if (!initialized) return <div className="h-full" style={{ width, height }} />;

  return (
    <svg
      width={width}
      height={height}
      style={{ background: "#0a0a0a", borderRadius: "8px" }}
    >
      <defs>
        <marker
          id="arrowhead"
          markerWidth="10"
          markerHeight="7"
          refX="9"
          refY="3.5"
          orient="auto"
        >
          <polygon points="0 0, 10 3.5, 0 7" fill="#6b7280" />
        </marker>
      </defs>
      {edges.map((edge) => {
        const source = positions.get(edge.source_node_key);
        const target = positions.get(edge.target_node_key);
        if (!source || !target) return null;
        return (
          <line
            key={edge.id}
            x1={source.x}
            y1={source.y}
            x2={target.x}
            y2={target.y}
            stroke={getColor(edge.edge_type)}
            strokeWidth={1.5}
            strokeOpacity={0.6}
            markerEnd="url(#arrowhead)"
          />
        );
      })}
      {nodes.map((node) => {
        const pos = positions.get(node.id);
        if (!pos) return null;
        const isSelected = selectedNodeId === node.id;
        return (
          <g
            key={node.id}
            onClick={() => onNodeClick(node.id)}
            style={{ cursor: "pointer" }}
          >
            <circle
              cx={pos.x}
              cy={pos.y}
              r={isSelected ? 14 : getSize(node.node_type) * 8 + 4}
              fill={isSelected ? "#fff" : getColor(node.node_type)}
              stroke={isSelected ? getColor(node.node_type) : "none"}
              strokeWidth={isSelected ? 2 : 0}
              filter={isSelected ? "drop-shadow(0 0 8px currentColor)" : "none"}
            />
            <text
              x={pos.x}
              y={pos.y - 18}
              textAnchor="middle"
              fontSize="10"
              fill="#e5e7eb"
              pointerEvents="none"
            >
              {node.label.length > 20
                ? node.label.slice(0, 20) + "…"
                : node.label}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

function NodeDetailPanel({
  node,
  edges,
  onClose,
}: {
  node: GraphNodeData;
  edges: GraphEdgeData[];
  onClose: () => void;
}) {
  return (
    <div className="fixed bottom-4 right-4 z-20 w-80 max-w-xs bg-surface-raised border border-border rounded-lg shadow-xl p-4 animate-slide-up">
      <div className="flex items-start justify-between gap-2">
        <div>
          <h4 className="font-semibold text-sm">{node.label}</h4>
          <p className="text-xs text-muted-foreground dt-mono">{node.id}</p>
        </div>
        <button
          onClick={onClose}
          className="text-muted-foreground hover:text-foreground p-1"
        >
          ✕
        </button>
      </div>
      <div className="mt-3 space-y-1 text-xs">
        <p>
          <span className="font-medium">Type:</span> {node.node_type}
        </p>
        {node.indicator_type && (
          <p>
            <span className="font-medium">Indicator:</span>{" "}
            {node.indicator_type}
          </p>
        )}
        <p>
          <span className="font-medium">Connections:</span> {edges.length}
        </p>
      </div>
      {edges.length > 0 && (
        <div className="mt-3 max-h-40 overflow-y-auto space-y-1">
          <p className="font-medium text-xs">Connected edges:</p>
          {edges.slice(0, 10).map((edge) => (
            <p key={edge.id} className="text-xs text-muted-foreground dt-mono">
              {edge.source_node_key === node.id ? "→" : "←"} {edge.edge_type} (
              {edge.relationship_class})
            </p>
          ))}
          {edges.length > 10 && (
            <p className="text-xs text-muted-foreground">
              … and {edges.length - 10} more
            </p>
          )}
        </div>
      )}
    </div>
  );
}
