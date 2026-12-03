import React, { useEffect, useMemo, useRef, useState } from 'react';
import { GitBranchPlus, Maximize2, RotateCcw, Search, ZoomIn, ZoomOut } from 'lucide-react';
import { CATEGORY_META } from '../data/knownEntities';
import { formatUSD, shortenAddr } from '../services/onchainTracer';
import type { EntityCategory, FlowNode, IncidentTraceData } from '../types/forensics';

interface BubbleClusterMapProps {
  data: IncidentTraceData;
  isSimulating: boolean;
  selectedNodeId?: string | null;
  onSelectNode: (node: FlowNode) => void;
  onExpandNode: (node: FlowNode) => void;
  isExpanding?: boolean;
}

interface SimNode {
  node: FlowNode;
  x: number;
  y: number;
  vx: number;
  vy: number;
  r: number;
  targetX: number;
  targetY: number;
}

const CLUSTER_CENTERS: Record<string, { rx: number; ry: number; title: string; color: string }> = {
  origin: { rx: 0.22, ry: 0.38, title: 'ORIGIN / VICTIM', color: '#94a3b8' },
  'attacker-core': { rx: 0.42, ry: 0.48, title: 'ATTACKER CORE', color: '#fb923c' },
  'dex-cluster': { rx: 0.56, ry: 0.32, title: 'DEX / MEV POOLS', color: '#2dd4bf' },
  'peel-cluster': { rx: 0.56, ry: 0.68, title: 'PEEL SYBIL CLUSTER', color: '#38bdf8' },
  'bridge-cluster': { rx: 0.75, ry: 0.36, title: 'CROSS-CHAIN BRIDGES', color: '#818cf8' },
  'mixer-cluster': { rx: 0.76, ry: 0.70, title: 'MIXER ANONYMIZER', color: '#34d399' },
  'exit-cluster': { rx: 0.78, ry: 0.53, title: 'CEX / EXIT ENDPOINTS', color: '#f43f5e' },
};

export const BubbleClusterMap: React.FC<BubbleClusterMapProps> = ({
  data,
  isSimulating,
  selectedNodeId,
  onSelectNode,
  onExpandNode,
  isExpanding,
}) => {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  const [dims, setDims] = useState({ w: 860, h: 590 });
  const [catFilter, setCatFilter] = useState<'all' | EntityCategory>('all');
  const [maxHop, setMaxHop] = useState<number>(4);
  const [hoveredNode, setHoveredNode] = useState<{ node: FlowNode; sx: number; sy: number } | null>(null);
  const [focusedEntry, setFocusedEntry] = useState<{ incidentId: string; node: FlowNode } | null>(null);
  const focusedBubble = focusedEntry?.incidentId === data.id ? focusedEntry.node : null;
  const setFocusedBubble = (nextNode: FlowNode | null) => {
    setFocusedEntry(nextNode ? { incidentId: data.id, node: nextNode } : null);
  };

  // Camera transform ref (pan + zoom)
  const camRef = useRef({ x: 0, y: 0, scale: 1 });
  const [, forceCamRender] = useState(0);

  // Simulation nodes ref so physics stays smooth across renders
  const simNodesRef = useRef<Map<string, SimNode>>(new Map());
  const dragStateRef = useRef<{
    mode: 'none' | 'node' | 'pan';
    nodeId?: string;
    startX: number;
    startY: number;
    origCamX: number;
    origCamY: number;
    moved: boolean;
  }>({
    mode: 'none',
    startX: 0,
    startY: 0,
    origCamX: 0,
    origCamY: 0,
    moved: false,
  });

  // Measure container
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      for (const e of entries) {
        setDims({
          w: Math.max(460, Math.floor(e.contentRect.width)),
          h: Math.max(520, Math.floor(e.contentRect.height)),
        });
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const filteredGraph = useMemo(() => {
    const visibleNodes = data.nodes.filter((n) => {
      if (n.hopDepth > maxHop) return false;
      if (catFilter === 'all') return true;
      if (catFilter === 'attacker') return n.category === 'attacker' || n.category === 'exploit_contract';
      return n.category === catFilter;
    });
    const idSet = new Set(visibleNodes.map((n) => n.id));
    const visibleEdges = data.edges.filter((e) => idSet.has(e.source) && idSet.has(e.target));
    return { nodes: visibleNodes, edges: visibleEdges };
  }, [data, catFilter, maxHop]);

  // Synchronize physics nodes whenever filteredGraph or dims change
  useEffect(() => {
    const maxVol = Math.max(...data.nodes.map((n) => n.volumeUSD), 1);
    const countScale =
      filteredGraph.nodes.length > 15
        ? Math.max(0.56, Math.sqrt(14 / filteredGraph.nodes.length))
        : 1;
    const nextMap = new Map<string, SimNode>();

    filteredGraph.nodes.forEach((n, idx) => {
      const prev = simNodesRef.current.get(n.id);
      const clusterMeta = CLUSTER_CENTERS[n.clusterId] ?? CLUSTER_CENTERS['peel-cluster'];
      const tx = clusterMeta.rx * dims.w;
      const ty = clusterMeta.ry * dims.h;

      // Radius scaled with density compensation so 35+ live nodes stay crisp & non-crowded
      const norm = Math.pow(Math.max(n.volumeUSD, maxVol * 0.01) / maxVol, 0.28);
      const r = Math.max(15, Math.min(46, (16 + norm * 30) * countScale));

      if (prev) {
        prev.node = n;
        prev.r = r;
        prev.targetX = tx;
        prev.targetY = ty;
        nextMap.set(n.id, prev);
      } else {
        const angle = (idx * 2.39996) % (Math.PI * 2);
        const jitter = 28 + (idx % 4) * 14;
        nextMap.set(n.id, {
          node: n,
          x: tx + Math.cos(angle) * jitter,
          y: ty + Math.sin(angle) * jitter,
          vx: 0,
          vy: 0,
          r,
          targetX: tx,
          targetY: ty,
        });
      }
    });

    simNodesRef.current = nextMap;
  }, [filteredGraph.nodes, data.nodes, dims.w, dims.h]);

  // Reset camera when incident changes
  useEffect(() => {
    camRef.current = { x: 0, y: 0, scale: 1 };
  }, [data.id]);

  // Screen <-> World coordinate helpers
  const screenToWorld = (sx: number, sy: number) => {
    const cam = camRef.current;
    return {
      wx: (sx - cam.x) / cam.scale,
      wy: (sy - cam.y) / cam.scale,
    };
  };

  // Main 60fps Force Simulation + High-DPI Bubble Canvas Renderer
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let raf = 0;
    const t0 = performance.now();

    const stepAndRender = (now: number) => {
      const dpr = window.devicePixelRatio || 1;
      if (canvas.width !== Math.floor(dims.w * dpr) || canvas.height !== Math.floor(dims.h * dpr)) {
        canvas.width = Math.floor(dims.w * dpr);
        canvas.height = Math.floor(dims.h * dpr);
      }

      const simArr = Array.from(simNodesRef.current.values());
      const elapsed = (now - t0) / 1000;

      // 1. Physics forces: Cluster attraction + Edge spring + Bubble collision repulsion
      for (const s of simArr) {
        if (dragStateRef.current.mode === 'node' && dragStateRef.current.nodeId === s.node.id) {
          s.vx = 0;
          s.vy = 0;
          continue;
        }
        // Pull gently toward cluster anchor
        s.vx += (s.targetX - s.x) * 0.018;
        s.vy += (s.targetY - s.y) * 0.018;
      }

      // Link spring tension
      for (const edge of filteredGraph.edges) {
        const a = simNodesRef.current.get(edge.source);
        const b = simNodesRef.current.get(edge.target);
        if (!a || !b) continue;
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const dist = Math.hypot(dx, dy) || 1;
        const desired = a.r + b.r + 74;
        const force = (dist - desired) * 0.0045;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        if (!(dragStateRef.current.mode === 'node' && dragStateRef.current.nodeId === a.node.id)) {
          a.vx += fx;
          a.vy += fy;
        }
        if (!(dragStateRef.current.mode === 'node' && dragStateRef.current.nodeId === b.node.id)) {
          b.vx -= fx;
          b.vy -= fy;
        }
      }

      // Pairwise bubble repulsion & non-overlap
      for (let i = 0; i < simArr.length; i++) {
        for (let j = i + 1; j < simArr.length; j++) {
          const a = simArr[i];
          const b = simArr[j];
          const dx = b.x - a.x;
          const dy = b.y - a.y;
          const dist = Math.hypot(dx, dy) || 0.5;
          const minDist = a.r + b.r + 18;
          if (dist < minDist) {
            const push = ((minDist - dist) / dist) * 0.16;
            const px = dx * push;
            const py = dy * push;
            if (!(dragStateRef.current.mode === 'node' && dragStateRef.current.nodeId === a.node.id)) {
              a.vx -= px;
              a.vy -= py;
            }
            if (!(dragStateRef.current.mode === 'node' && dragStateRef.current.nodeId === b.node.id)) {
              b.vx += px;
              b.vy += py;
            }
          }
        }
      }

      // Integrate velocity with damping
      for (const s of simArr) {
        if (dragStateRef.current.mode === 'node' && dragStateRef.current.nodeId === s.node.id) continue;
        s.vx *= 0.84;
        s.vy *= 0.84;
        s.x += s.vx;
        s.y += s.vy;
        // Soft bounds with generous top toolbar & right margin clearance
        s.x = Math.max(s.r + 24, Math.min(dims.w - s.r - 24, s.x));
        s.y = Math.max(s.r + 76, Math.min(dims.h - s.r - 32, s.y));
      }

      // 2. Render scene
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, dims.w, dims.h);

      // Background subtle dot matrix
      ctx.fillStyle = 'rgba(148, 163, 184, 0.065)';
      for (let gx = 20; gx < dims.w; gx += 28) {
        for (let gy = 20; gy < dims.h; gy += 28) {
          ctx.fillRect(gx, gy, 1, 1);
        }
      }

      const cam = camRef.current;
      ctx.save();
      ctx.translate(cam.x, cam.y);
      ctx.scale(cam.scale, cam.scale);

      // 2A. Draw Cluster Halos (Bubblemaps-style cluster rings!)
      const clusterGroups = new Map<string, SimNode[]>();
      for (const s of simArr) {
        const arr = clusterGroups.get(s.node.clusterId) ?? [];
        arr.push(s);
        clusterGroups.set(s.node.clusterId, arr);
      }

      for (const [cid, members] of clusterGroups.entries()) {
        if (members.length === 0) continue;
        const meta = CLUSTER_CENTERS[cid] ?? CLUSTER_CENTERS['peel-cluster'];
        const avgX = members.reduce((sum, m) => sum + m.x, 0) / members.length;
        const avgY = members.reduce((sum, m) => sum + m.y, 0) / members.length;
        let maxR = 45;
        for (const m of members) {
          const d = Math.hypot(m.x - avgX, m.y - avgY) + m.r + 18;
          if (d > maxR) maxR = d;
        }

        ctx.save();
        ctx.beginPath();
        ctx.arc(avgX, avgY, maxR, 0, Math.PI * 2);
        ctx.fillStyle = `${meta.color}0a`;
        ctx.fill();
        ctx.setLineDash([4, 6]);
        ctx.strokeStyle = `${meta.color}38`;
        ctx.lineWidth = 1;
        ctx.stroke();

        ctx.font = '600 9.5px "JetBrains Mono", monospace';
        ctx.fillStyle = `${meta.color}aa`;
        ctx.textAlign = 'center';
        ctx.fillText(meta.title, avgX, avgY - maxR - 6);
        ctx.restore();
      }

      // 2B. Draw Curved Flow Edges + Volume-Proportional Animated Value Particles
      const maxEdgeUSD = Math.max(...filteredGraph.edges.map((e) => e.amountUSD), 1);
      for (const edge of filteredGraph.edges) {
        const a = simNodesRef.current.get(edge.source);
        const b = simNodesRef.current.get(edge.target);
        if (!a || !b) continue;

        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const mx = (a.x + b.x) / 2 - dy * 0.14;
        const my = (a.y + b.y) / 2 + dx * 0.14;

        const dstMeta = CATEGORY_META[b.node.category];
        const lineColor = edge.edgeType === 'flash_loop' ? '#f59e0b' : dstMeta.color;
        const ratio = Math.max(0.015, Math.min(1, edge.amountUSD / maxEdgeUSD));
        const weight = Math.pow(ratio, 0.42);
        const width = 0.9 + weight * 3.1;

        ctx.save();
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.quadraticCurveTo(mx, my, b.x, b.y);
        ctx.strokeStyle = `${lineColor}58`;
        ctx.lineWidth = width;
        ctx.stroke();

        // Directional arrowhead right at target bubble rim
        const tanX = b.x - mx;
        const tanY = b.y - my;
        const tanLen = Math.hypot(tanX, tanY) || 1;
        const rimX = b.x - (tanX / tanLen) * (b.r + 3);
        const rimY = b.y - (tanY / tanLen) * (b.r + 3);
        const angle = Math.atan2(tanY, tanX);
        const arrowSz = 4.5 + weight * 3.5;
        ctx.translate(rimX, rimY);
        ctx.rotate(angle);
        ctx.fillStyle = lineColor;
        ctx.beginPath();
        ctx.moveTo(0, 0);
        ctx.lineTo(-arrowSz, -arrowSz * 0.55);
        ctx.lineTo(-arrowSz, arrowSz * 0.55);
        ctx.closePath();
        ctx.fill();
        ctx.restore();

        // Volume-scaled particles: bigger & faster for larger USD movements!
        if (edge.amountUSD > 0) {
          const pCount = Math.max(1, Math.round(1 + weight * 4));
          const baseSpeed = 0.13 + weight * 0.65;
          const dotRadius = 1.4 + weight * 4.4;
          const glowRadius = 4.2 + weight * 12.0;

          for (let p = 0; p < pCount; p++) {
            const t = isSimulating
              ? (elapsed * baseSpeed * 1.25 + p / pCount) % 1
              : (p + 0.5) / pCount;
            const omt = 1 - t;
            const px = omt * omt * a.x + 2 * omt * t * mx + t * t * b.x;
            const py = omt * omt * a.y + 2 * omt * t * my + t * t * b.y;

            const glow = ctx.createRadialGradient(px, py, dotRadius * 0.25, px, py, glowRadius);
            glow.addColorStop(0, lineColor);
            glow.addColorStop(0.5, `${lineColor}66`);
            glow.addColorStop(1, 'rgba(0,0,0,0)');
            ctx.fillStyle = glow;
            ctx.beginPath();
            ctx.arc(px, py, glowRadius, 0, Math.PI * 2);
            ctx.fill();

            ctx.fillStyle = '#ffffff';
            ctx.beginPath();
            ctx.arc(px, py, dotRadius, 0, Math.PI * 2);
            ctx.fill();

            ctx.strokeStyle = lineColor;
            ctx.lineWidth = Math.max(1, dotRadius * 0.38);
            ctx.stroke();
          }
        }
      }

      // 2C. Draw Wallet Bubbles
      for (const s of simArr) {
        const meta = CATEGORY_META[s.node.category];
        const isSelected =
          selectedNodeId === s.node.id || focusedBubble?.id === s.node.id;
        const isHovered = hoveredNode?.node.id === s.node.id;

        // Live radar pulse for high-risk attacker / active nodes
        if (s.node.category === 'attacker' || s.node.status === 'active') {
          const pulsePhase = (elapsed * (isSimulating ? 1.4 : 0.7) + s.r * 0.1) % 1;
          const pulseR = s.r + pulsePhase * 18;
          ctx.save();
          ctx.beginPath();
          ctx.arc(s.x, s.y, pulseR, 0, Math.PI * 2);
          ctx.strokeStyle = meta.color;
          ctx.globalAlpha = (1 - pulsePhase) * 0.35;
          ctx.lineWidth = 1.4;
          ctx.stroke();
          ctx.restore();
        }

        // Translucent radial bubble body
        const grad = ctx.createRadialGradient(
          s.x - s.r * 0.28,
          s.y - s.r * 0.28,
          s.r * 0.1,
          s.x,
          s.y,
          s.r
        );
        grad.addColorStop(0, `${meta.color}48`);
        grad.addColorStop(0.7, `${meta.color}22`);
        grad.addColorStop(1, '#0d121c');

        ctx.save();
        ctx.beginPath();
        ctx.arc(s.x, s.y, s.r, 0, Math.PI * 2);
        ctx.fillStyle = grad;
        ctx.fill();

        ctx.lineWidth = isSelected || isHovered ? 2.6 : 1.5;
        ctx.strokeStyle = isSelected ? '#ffffff' : meta.color;
        ctx.stroke();

        // Risk inner arc indicator
        if (s.node.riskScore >= 80) {
          ctx.beginPath();
          ctx.arc(s.x, s.y, s.r - 3.5, -Math.PI * 0.5, -Math.PI * 0.5 + Math.PI * 2 * (s.node.riskScore / 100));
          ctx.strokeStyle = `${meta.color}88`;
          ctx.lineWidth = 1;
          ctx.stroke();
        }

        // Bubble label & volume inside/under bubble
        ctx.fillStyle = '#f8fafc';
        ctx.textAlign = 'center';
        ctx.font = `600 ${s.r > 32 ? 10.5 : 9.5}px "JetBrains Mono", monospace`;
        const shortTitle =
          s.node.label.length > 14 ? `${s.node.label.slice(0, 13)}…` : s.node.label;
        ctx.fillText(shortTitle, s.x, s.y - 2);

        ctx.fillStyle = meta.color;
        ctx.font = '700 9.5px "JetBrains Mono", monospace';
        ctx.fillText(formatUSD(s.node.volumeUSD), s.x, s.y + 11);
        ctx.restore();
      }

      ctx.restore();
      raf = requestAnimationFrame(stepAndRender);
    };

    raf = requestAnimationFrame(stepAndRender);
    return () => cancelAnimationFrame(raf);
  }, [dims, filteredGraph, isSimulating, selectedNodeId, focusedBubble, hoveredNode]);

  // Pointer interaction handlers (Drag Bubble / Pan Canvas / Click Inspect / Hover Tooltip)
  const findBubbleAt = (sx: number, sy: number): SimNode | null => {
    const { wx, wy } = screenToWorld(sx, sy);
    const arr = Array.from(simNodesRef.current.values());
    for (let i = arr.length - 1; i >= 0; i--) {
      const s = arr[i];
      if (Math.hypot(wx - s.x, wy - s.y) <= s.r + 4) {
        return s;
      }
    }
    return null;
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    const hit = findBubbleAt(sx, sy);

    e.currentTarget.setPointerCapture(e.pointerId);
    if (hit) {
      dragStateRef.current = {
        mode: 'node',
        nodeId: hit.node.id,
        startX: sx,
        startY: sy,
        origCamX: camRef.current.x,
        origCamY: camRef.current.y,
        moved: false,
      };
    } else {
      dragStateRef.current = {
        mode: 'pan',
        startX: sx,
        startY: sy,
        origCamX: camRef.current.x,
        origCamY: camRef.current.y,
        moved: false,
      };
    }
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    const st = dragStateRef.current;

    if (st.mode === 'node' && st.nodeId) {
      if (Math.hypot(sx - st.startX, sy - st.startY) > 4) st.moved = true;
      const sim = simNodesRef.current.get(st.nodeId);
      if (sim) {
        const { wx, wy } = screenToWorld(sx, sy);
        sim.x = wx;
        sim.y = wy;
      }
      return;
    }

    if (st.mode === 'pan') {
      if (Math.hypot(sx - st.startX, sy - st.startY) > 4) st.moved = true;
      camRef.current.x = st.origCamX + (sx - st.startX);
      camRef.current.y = st.origCamY + (sy - st.startY);
      return;
    }

    const hit = findBubbleAt(sx, sy);
    if (hit) {
      setHoveredNode({ node: hit.node, sx, sy });
    } else if (hoveredNode) {
      setHoveredNode(null);
    }
  };

  const handlePointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;
    const st = dragStateRef.current;

    if (!st.moved) {
      const hit = findBubbleAt(sx, sy);
      if (hit) {
        setFocusedBubble(hit.node);
      } else {
        setFocusedBubble(null);
      }
    }
    dragStateRef.current.mode = 'none';
  };

  const handleWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    e.preventDefault();
    const rect = e.currentTarget.getBoundingClientRect();
    const sx = e.clientX - rect.left;
    const sy = e.clientY - rect.top;

    const cam = camRef.current;
    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    const nextScale = Math.max(0.55, Math.min(2.4, cam.scale * factor));
    const ratio = nextScale / cam.scale;

    cam.x = sx - (sx - cam.x) * ratio;
    cam.y = sy - (sy - cam.y) * ratio;
    cam.scale = nextScale;
    forceCamRender((v) => v + 1);
  };

  const adjustZoom = (factor: number) => {
    const cam = camRef.current;
    const cx = dims.w / 2;
    const cy = dims.h / 2;
    const nextScale = Math.max(0.55, Math.min(2.4, cam.scale * factor));
    const ratio = nextScale / cam.scale;
    cam.x = cx - (cx - cam.x) * ratio;
    cam.y = cy - (cy - cam.y) * ratio;
    cam.scale = nextScale;
    forceCamRender((v) => v + 1);
  };

  const resetCamera = () => {
    camRef.current = { x: 0, y: 0, scale: 1 };
    forceCamRender((v) => v + 1);
  };

  return (
    <div ref={wrapRef} className="bubble-stage">
      {/* Top Floating Filter & Hop Control Bar */}
      <div className="bubble-toolbar">
        <div className="bubble-filter-pills" role="group" aria-label="버블 엔티티 필터">
          {(
            [
              ['all', 'ALL'],
              ['attacker', 'ATTACKER'],
              ['peel_wallet', 'PEEL'],
              ['dex', 'DEX'],
              ['bridge', 'BRIDGE'],
              ['mixer', 'MIXER'],
              ['cex', 'CEX'],
            ] as const
          ).map(([val, label]) => (
            <button
              key={val}
              type="button"
              onClick={() => setCatFilter(val)}
              className={`pill-btn ${catFilter === val ? 'is-active' : ''}`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="bubble-depth-controls">
          <label htmlFor="hop-depth-range" className="hop-range-label">
            HOP DEPTH ≤ <strong>{maxHop}</strong>
          </label>
          <input
            id="hop-depth-range"
            type="range"
            min={1}
            max={4}
            step={1}
            value={maxHop}
            onChange={(e) => setMaxHop(Number(e.target.value))}
          />

          <div className="zoom-btn-group">
            <button type="button" onClick={() => adjustZoom(1.2)} aria-label="확대" title="확대">
              <ZoomIn size={14} />
            </button>
            <button type="button" onClick={() => adjustZoom(0.84)} aria-label="축소" title="축소">
              <ZoomOut size={14} />
            </button>
            <button type="button" onClick={resetCamera} aria-label="화면 초기화" title="뷰 초기화">
              <RotateCcw size={14} />
            </button>
          </div>
        </div>
      </div>

      <canvas
        ref={canvasRef}
        className="bubble-canvas"
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerLeave={() => setHoveredNode(null)}
        onWheel={handleWheel}
      />

      {/* Hover Tooltip */}
      {hoveredNode && !focusedBubble && (
        <div
          className="bubble-tooltip"
          style={{
            left: Math.min(dims.w - 250, Math.max(12, hoveredNode.sx + 14)),
            top: Math.min(dims.h - 120, Math.max(52, hoveredNode.sy - 16)),
          }}
        >
          <div className="tt-header">
            <span style={{ color: CATEGORY_META[hoveredNode.node.category].color }}>
              ● {CATEGORY_META[hoveredNode.node.category].labelKo}
            </span>
            <span className="tt-risk">RISK {hoveredNode.node.riskScore}</span>
          </div>
          <div className="tt-title">{hoveredNode.node.label}</div>
          <div className="tt-addr">{shortenAddr(hoveredNode.node.address, 6)}</div>
          <div className="tt-metrics">
            <span>VOL: {formatUSD(hoveredNode.node.volumeUSD)}</span>
            <span>TXS: {hoveredNode.node.txCount}</span>
          </div>
          <div className="tt-hint">클릭하여 상세 포렌식 / 2차 추적 확장</div>
        </div>
      )}

      {/* Focused Bubble Action Card */}
      {focusedBubble && (
        <div className="bubble-selected-dock">
          <div className="bsd-info">
            <span
              className="bsd-cat-dot"
              style={{ backgroundColor: CATEGORY_META[focusedBubble.category].color }}
            />
            <div>
              <div className="bsd-name">
                {focusedBubble.label}{' '}
                <code>{shortenAddr(focusedBubble.address, 5)}</code>
              </div>
              <div className="bsd-meta">
                {CATEGORY_META[focusedBubble.category].labelKo} · 거래량{' '}
                <strong>{formatUSD(focusedBubble.volumeUSD)}</strong> · 위험도{' '}
                <strong>{focusedBubble.riskScore}/100</strong>
              </div>
            </div>
          </div>

          <div className="bsd-actions">
            <button
              type="button"
              className="bsd-btn bsd-btn-secondary"
              onClick={() => onSelectNode(focusedBubble)}
            >
              <Search size={13} />
              <span>노드 상세 인스펙터</span>
            </button>
            <button
              type="button"
              className="bsd-btn bsd-btn-primary"
              disabled={isExpanding}
              onClick={() => onExpandNode(focusedBubble)}
            >
              <GitBranchPlus size={13} />
              <span>{isExpanding ? '온체인 확장 중...' : '+ 2차 하위 지갑 추적 확장'}</span>
            </button>
            <button
              type="button"
              className="bsd-btn-close"
              onClick={() => setFocusedBubble(null)}
              aria-label="선택 해제"
            >
              ✕
            </button>
          </div>
        </div>
      )}

      <div className="bubble-corner-hint">
        <Maximize2 size={11} />
        <span>드래그: 버블 물리 이동 / 휠: 줌 / 클릭: 2차 자금 흐름 확장</span>
      </div>
    </div>
  );
};
