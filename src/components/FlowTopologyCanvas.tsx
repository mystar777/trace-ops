import React, { useEffect, useMemo, useRef, useState } from 'react';
import { CATEGORY_META } from '../data/knownEntities';
import { formatUSD, shortenAddr } from '../services/onchainTracer';
import type { FlowNode, IncidentTraceData } from '../types/forensics';

interface FlowTopologyCanvasProps {
  data: IncidentTraceData;
  isSimulating: boolean;
  pulseTick: number;
  selectedNodeId?: string | null;
  onSelectNode: (node: FlowNode) => void;
}

interface Point {
  x: number;
  y: number;
}

interface WireTrack {
  id: string;
  points: Point[];
  color: string;
  flowUSD: number;
  speed: number;
  dotRadius: number;
  glowRadius: number;
  lineWidth: number;
  particleCount: number;
  label?: string;
  labelPoint?: Point;
  dashed?: boolean;
  isActive: boolean;
}

function pointAtProgress(pts: Point[], progress: number): Point {
  if (pts.length === 0) return { x: 0, y: 0 };
  if (pts.length === 1) return pts[0];

  const segLengths: number[] = [];
  let total = 0;
  for (let i = 0; i < pts.length - 1; i++) {
    const dx = pts[i + 1].x - pts[i].x;
    const dy = pts[i + 1].y - pts[i].y;
    const len = Math.hypot(dx, dy);
    segLengths.push(len);
    total += len;
  }
  if (total <= 0) return pts[0];

  const targetDist = (((progress % 1) + 1) % 1) * total;
  let acc = 0;
  for (let i = 0; i < segLengths.length; i++) {
    const seg = segLengths[i];
    if (acc + seg >= targetDist) {
      const t = seg > 0 ? (targetDist - acc) / seg : 0;
      return {
        x: pts[i].x + (pts[i + 1].x - pts[i].x) * t,
        y: pts[i].y + (pts[i + 1].y - pts[i].y) * t,
      };
    }
    acc += seg;
  }
  return pts[pts.length - 1];
}

function scaleFlowPhysics(flowUSD: number, maxFlowUSD: number) {
  if (flowUSD <= 0 || maxFlowUSD <= 0) {
    return {
      isActive: false,
      speed: 0,
      dotRadius: 0,
      glowRadius: 0,
      lineWidth: 1,
      particleCount: 0,
    };
  }
  const ratio = Math.max(0.015, Math.min(1, flowUSD / maxFlowUSD));
  // Perceptual power curve: strong visual separation between dust ($100) and whale ($100M+) flows
  const weight = Math.pow(ratio, 0.42);
  return {
    isActive: true,
    speed: 0.13 + weight * 0.66, // 0.13x slow trickle -> 0.79x rapid surge
    dotRadius: 1.5 + weight * 4.7, // 1.5px tiny dot -> 6.2px large orb
    glowRadius: 4.5 + weight * 13.5, // 4.5px -> 18px halo
    lineWidth: 1.0 + weight * 2.7, // 1.0px -> 3.7px conduit
    particleCount: Math.max(1, Math.round(1 + weight * 4)), // 1 -> 5 particles
  };
}

export const FlowTopologyCanvas: React.FC<FlowTopologyCanvasProps> = ({
  data,
  isSimulating,
  pulseTick,
  selectedNodeId,
  onSelectNode,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [size, setSize] = useState<{ w: number; h: number }>({ w: 860, h: 610 });

  // Derive real nodes & genuine directed flow amounts strictly from data.nodes + data.edges!
  const topologyModel = useMemo(() => {
    const attacker =
      data.nodes.find((n) => n.category === 'attacker') ||
      data.nodes.find((n) => n.category === 'exploit_contract') ||
      data.nodes[0];

    const victim =
      data.nodes.find((n) => n.category === 'victim' && n.id !== attacker?.id) ||
      data.nodes.find((n) => n.hopDepth === 0 && n.id !== attacker?.id);

    const splitNode =
      data.nodes.find((n) => n.category === 'split_router') || attacker;

    // Select real outbound/downstream hop nodes (excluding victim & primary attacker)
    const candidateHops = data.nodes.filter(
      (n) =>
        n.id !== attacker?.id &&
        n.id !== victim?.id &&
        n.id !== splitNode?.id &&
        (n.inboundUSD > 0 || n.hopDepth >= 2)
    );

    const pickedHops: FlowNode[] = [];
    const preferredCats = ['dex', 'bridge', 'mixer', 'peel_wallet', 'exploit_contract'];
    for (const cat of preferredCats) {
      const match = candidateHops
        .filter((n) => n.category === cat && !pickedHops.some((p) => p.id === n.id))
        .sort((a, b) => b.volumeUSD - a.volumeUSD)[0];
      if (match && pickedHops.length < 3) {
        pickedHops.push(match);
      }
    }
    for (const extra of [...candidateHops].sort((a, b) => b.volumeUSD - a.volumeUSD)) {
      if (pickedHops.length >= 3) break;
      if (!pickedHops.some((p) => p.id === extra.id)) pickedHops.push(extra);
    }

    // Distinct sink / terminal exit node (only if another downstream node exists beyond pickedHops)
    const sinkCandidate =
      data.nodes
        .filter(
          (n) =>
            n.id !== attacker?.id &&
            n.id !== victim?.id &&
            n.id !== splitNode?.id &&
            !pickedHops.some((p) => p.id === n.id) &&
            (n.hopDepth >= 3 ||
              n.category === 'cex' ||
              n.category === 'mev_whitehat' ||
              n.category === 'mixer')
        )
        .sort((a, b) => b.volumeUSD - a.volumeUSD)[0] || null;

    // Compute REAL directed USD flows from data.edges
    const inboundEdgesToCore = data.edges.filter(
      (e) =>
        (attacker && e.target === attacker.id) ||
        (splitNode && e.target === splitNode.id)
    );
    const outboundEdgesFromCore = data.edges.filter(
      (e) =>
        (attacker && e.source === attacker.id) ||
        (splitNode && e.source === splitNode.id)
    );

    const originToSplitUSD =
      outboundEdgesFromCore.reduce((s, e) => s + e.amountUSD, 0) ||
      inboundEdgesToCore.reduce((s, e) => s + e.amountUSD, 0) ||
      (data.edges.length > 0 ? data.totalStolenUSD : 0);

    // Per-hop inbound USD & per-hop downstream->sink USD
    const hopFlows = pickedHops.map((hop) => {
      const directIn = data.edges
        .filter((e) => e.target === hop.id)
        .reduce((s, e) => s + e.amountUSD, 0);
      const inUSD = Math.max(directIn, hop.inboundUSD);

      // Downstream flow ONLY exists if hop actually sends funds out (edges from hop.id or hop.outboundUSD > 0)!
      const edgesOutOfHop = data.edges.filter(
        (e) => e.source === hop.id && e.edgeType !== 'flash_loop'
      );
      const directToSink = sinkCandidate
        ? edgesOutOfHop
            .filter((e) => e.target === sinkCandidate.id)
            .reduce((s, e) => s + e.amountUSD, 0)
        : 0;
      const anyOutOfHop = edgesOutOfHop.reduce((s, e) => s + e.amountUSD, 0);
      const outToSinkUSD = sinkCandidate
        ? directToSink > 0
          ? directToSink
          : anyOutOfHop > 0
            ? anyOutOfHop
            : hop.outboundUSD > 0 && sinkCandidate.inboundUSD > 0
              ? Math.min(hop.outboundUSD, sinkCandidate.inboundUSD)
              : 0
        : 0;

      return { hop, inUSD, outToSinkUSD };
    });

    // Check if a REAL flash-loan repayment or circular return edge exists in data.edges!
    const nodeById = new Map(data.nodes.map((n) => [n.id, n]));
    const loopEdges = data.edges.filter((e) => {
      if (e.edgeType === 'flash_loop') return true;
      const sNode = nodeById.get(e.source);
      const tNode = nodeById.get(e.target);
      return Boolean(sNode && tNode && sNode.hopDepth > tNode.hopDepth && tNode.hopDepth <= 1);
    });
    const loopFlowUSD = loopEdges.reduce((s, e) => s + e.amountUSD, 0);

    const maxFlowUSD = Math.max(
      originToSplitUSD,
      ...hopFlows.map((h) => h.inUSD),
      ...hopFlows.map((h) => h.outToSinkUSD),
      loopFlowUSD,
      1
    );

    return {
      attacker,
      victim,
      splitNode,
      hopFlows,
      sinkNode: sinkCandidate,
      originToSplitUSD,
      loopFlowUSD,
      hasFlashLoop: loopEdges.some((e) => e.edgeType === 'flash_loop'),
      maxFlowUSD,
    };
  }, [data]);

  // Measure container dynamically
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = Math.max(540, Math.floor(entry.contentRect.width));
        const h = Math.max(560, Math.floor(entry.contentRect.height));
        setSize({ w, h });
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Compute card coordinates & data-driven wire tracks
  const layout = useMemo(() => {
    const W = size.w;
    const cx = Math.round(W * 0.5);
    const {
      hopFlows,
      sinkNode,
      originToSplitUSD,
      loopFlowUSD,
      maxFlowUSD,
    } = topologyModel;

    const topBox = {
      w: Math.min(340, W * 0.54),
      h: 82,
      x: cx - Math.min(340, W * 0.54) / 2,
      y: 22,
    };

    const splitBox = {
      w: Math.min(384, W * 0.6),
      h: 138,
      x: cx - Math.min(384, W * 0.6) / 2,
      y: 148,
    };

    const hopCount = Math.max(1, hopFlows.length);
    const hopGap = Math.max(14, Math.min(26, W * 0.025));
    const hopW = Math.min(192, Math.floor((W - 96 - hopGap * (hopCount - 1)) / hopCount));
    const hopH = 98;
    const totalHopSpan = hopW * hopCount + hopGap * (hopCount - 1);
    const hopStartX = cx - totalHopSpan / 2;
    const hopY = 352;

    const hopBoxes = hopFlows.map((_, i) => ({
      w: hopW,
      h: hopH,
      x: hopStartX + i * (hopW + hopGap),
      y: hopY,
    }));

    const sinkBox = {
      w: Math.min(324, W * 0.52),
      h: 72,
      x: cx - Math.min(324, W * 0.52) / 2,
      y: 504,
    };

    const splitBottomY = splitBox.y + splitBox.h;
    const busTopY = splitBottomY + 32;
    const hopBottomY = hopY + hopH;
    const busBottomY = hopBottomY + 28;

    const tracks: WireTrack[] = [];

    // 1. Origin -> Split Layer (scaled by actual total drained/routed flow!)
    const originPhys = scaleFlowPhysics(originToSplitUSD, maxFlowUSD);
    tracks.push({
      id: 'origin-to-split',
      points: [
        { x: cx, y: topBox.y + topBox.h },
        { x: cx, y: splitBox.y },
      ],
      color: '#fb923c',
      flowUSD: originToSplitUSD,
      ...originPhys,
      label: originToSplitUSD > 0 ? formatUSD(originToSplitUSD) : undefined,
      labelPoint: { x: cx + 38, y: (topBox.y + topBox.h + splitBox.y) / 2 + 3 },
      dashed: false,
    });

    // 2. Split Layer -> Each Real Hop Cluster (each scaled independently by its real inbound USD!)
    hopFlows.forEach((hf, idx) => {
      const box = hopBoxes[idx];
      const hx = box.x + box.w / 2;
      const catColor = CATEGORY_META[hf.hop.category].color;
      const phys = scaleFlowPhysics(hf.inUSD, maxFlowUSD);

      const pts: Point[] =
        Math.abs(hx - cx) < 6
          ? [
              { x: cx, y: splitBottomY },
              { x: hx, y: hopY },
            ]
          : [
              { x: cx, y: splitBottomY },
              { x: cx, y: busTopY },
              { x: hx, y: busTopY },
              { x: hx, y: hopY },
            ];

      tracks.push({
        id: `split-to-hop-${idx}`,
        points: pts,
        color: catColor,
        flowUSD: hf.inUSD,
        ...phys,
        label: hf.inUSD > 0 ? formatUSD(hf.inUSD) : undefined,
        labelPoint: { x: hx, y: hopY - 11 },
        dashed: true,
      });

      // 3. Hop -> Sink (ONLY rendered/animated if this hop actually sends funds downstream!)
      if (sinkNode && hf.outToSinkUSD > 0) {
        const outPhys = scaleFlowPhysics(hf.outToSinkUSD, maxFlowUSD);
        const outPts: Point[] =
          Math.abs(hx - cx) < 6
            ? [
                { x: hx, y: hopBottomY },
                { x: cx, y: sinkBox.y },
              ]
            : [
                { x: hx, y: hopBottomY },
                { x: hx, y: busBottomY },
                { x: cx, y: busBottomY },
                { x: cx, y: sinkBox.y },
              ];

        tracks.push({
          id: `hop-to-sink-${idx}`,
          points: outPts,
          color: CATEGORY_META[sinkNode.category].color,
          flowUSD: hf.outToSinkUSD,
          ...outPhys,
          label: formatUSD(hf.outToSinkUSD),
          labelPoint: { x: hx, y: hopBottomY + 15 },
          dashed: true,
        });
      }
    });

    // 4. Right-Side Return / Flash-Loan Loop (STRICTLY ONLY when real loop edges exist in data.edges!)
    if (loopFlowUSD > 0) {
      const loopPhys = scaleFlowPhysics(loopFlowUSD, maxFlowUSD);
      const rightEdgeBase =
        hopBoxes.length > 0
          ? hopBoxes[hopBoxes.length - 1].x + hopBoxes[hopBoxes.length - 1].w
          : splitBox.x + splitBox.w;
      const rightLoopX = Math.min(W - 22, Math.max(rightEdgeBase + 26, splitBox.x + splitBox.w + 32));
      const loopOriginY = sinkNode ? sinkBox.y + sinkBox.h / 2 : splitBox.y + splitBox.h / 2;
      const loopOriginX = sinkNode ? sinkBox.x + sinkBox.w : splitBox.x + splitBox.w;

      tracks.push({
        id: 'real-return-loop',
        points: [
          { x: loopOriginX, y: loopOriginY },
          { x: rightLoopX, y: loopOriginY },
          { x: rightLoopX, y: topBox.y + topBox.h / 2 },
          { x: topBox.x + topBox.w, y: topBox.y + topBox.h / 2 },
        ],
        color: '#f59e0b',
        flowUSD: loopFlowUSD,
        ...loopPhys,
        label: `↺ ${formatUSD(loopFlowUSD)}`,
        labelPoint: { x: rightLoopX - 34, y: (loopOriginY + topBox.y) / 2 },
        dashed: true,
      });
    }

    return { topBox, splitBox, hopBoxes, sinkBox, busTopY, tracks };
  }, [size, topologyModel]);

  // 60fps Data-Driven Canvas Animation Loop
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let rafId = 0;
    const startTs = performance.now();

    const draw = (now: number) => {
      const dpr = window.devicePixelRatio || 1;
      if (canvas.width !== Math.floor(size.w * dpr) || canvas.height !== Math.floor(size.h * dpr)) {
        canvas.width = Math.floor(size.w * dpr);
        canvas.height = Math.floor(size.h * dpr);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, size.w, size.h);

      // Subtle coordinate grid dots
      ctx.fillStyle = 'rgba(148, 163, 184, 0.07)';
      for (let gx = 24; gx < size.w; gx += 32) {
        for (let gy = 24; gy < size.h; gy += 32) {
          ctx.fillRect(gx, gy, 1, 1);
        }
      }

      const elapsed = (now - startTs) / 1000;
      const simMultiplier = isSimulating ? 1.35 : 0.0; // Pausing stream freezes motion cleanly!

      for (const track of layout.tracks) {
        const pts = track.points;
        if (pts.length < 2) continue;

        ctx.save();
        ctx.beginPath();
        ctx.moveTo(pts[0].x, pts[0].y);
        for (let i = 1; i < pts.length; i++) {
          ctx.lineTo(pts[i].x, pts[i].y);
        }
        ctx.strokeStyle = track.isActive ? `${track.color}55` : 'rgba(148, 163, 184, 0.16)';
        ctx.lineWidth = track.lineWidth;
        if (track.dashed) {
          ctx.setLineDash([5, 5]);
          if (track.isActive && simMultiplier > 0) {
            ctx.lineDashOffset = -elapsed * (16 + track.speed * 36) * simMultiplier;
          }
        }
        ctx.stroke();
        ctx.restore();

        // Directional arrowhead
        if (track.isActive) {
          const last = pts[pts.length - 1];
          const prev = pts[pts.length - 2];
          const angle = Math.atan2(last.y - prev.y, last.x - prev.x);
          const arrowSize = Math.max(5.5, track.lineWidth * 2.1);
          ctx.save();
          ctx.translate(last.x, last.y);
          ctx.rotate(angle);
          ctx.fillStyle = track.color;
          ctx.beginPath();
          ctx.moveTo(0, 0);
          ctx.lineTo(-arrowSize, -arrowSize * 0.58);
          ctx.lineTo(-arrowSize, arrowSize * 0.58);
          ctx.closePath();
          ctx.fill();
          ctx.restore();
        }

        // Volume-scaled glowing dots marching along real flow direction
        if (track.isActive && track.particleCount > 0) {
          for (let p = 0; p < track.particleCount; p++) {
            const offset = p / track.particleCount;
            const prog =
              simMultiplier > 0
                ? (elapsed * track.speed * simMultiplier + offset) % 1
                : offset;
            const pos = pointAtProgress(pts, prog);

            const grad = ctx.createRadialGradient(
              pos.x,
              pos.y,
              track.dotRadius * 0.25,
              pos.x,
              pos.y,
              track.glowRadius
            );
            grad.addColorStop(0, track.color);
            grad.addColorStop(0.45, `${track.color}66`);
            grad.addColorStop(1, 'rgba(0,0,0,0)');
            ctx.fillStyle = grad;
            ctx.beginPath();
            ctx.arc(pos.x, pos.y, track.glowRadius, 0, Math.PI * 2);
            ctx.fill();

            // Proportional solid core dot
            ctx.fillStyle = '#ffffff';
            ctx.beginPath();
            ctx.arc(pos.x, pos.y, track.dotRadius, 0, Math.PI * 2);
            ctx.fill();

            ctx.strokeStyle = track.color;
            ctx.lineWidth = Math.max(1.2, track.dotRadius * 0.42);
            ctx.stroke();
          }
        }

        // Crisp inline USD flow badge on active tracks
        if (track.label && track.labelPoint) {
          ctx.save();
          ctx.font = '600 9.5px "JetBrains Mono", monospace';
          const tw = ctx.measureText(track.label).width + 8;
          ctx.fillStyle = 'rgba(11, 14, 21, 0.88)';
          ctx.fillRect(track.labelPoint.x - tw / 2, track.labelPoint.y - 8, tw, 13);
          ctx.strokeStyle = `${track.color}55`;
          ctx.lineWidth = 1;
          ctx.strokeRect(track.labelPoint.x - tw / 2, track.labelPoint.y - 8, tw, 13);
          ctx.fillStyle = track.color;
          ctx.textAlign = 'center';
          ctx.fillText(track.label, track.labelPoint.x, track.labelPoint.y + 1.5);
          ctx.restore();
        }
      }

      rafId = requestAnimationFrame(draw);
    };

    rafId = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(rafId);
  }, [size, layout, isSimulating]);

  return (
    <div ref={containerRef} className="topology-stage" style={{ minHeight: 596 }}>
      <canvas ref={canvasRef} className="topology-canvas" aria-hidden="true" />

      {/* 1. TOP ORIGIN / ATTACKER EXECUTION CARD */}
      {topologyModel.attacker && (
        <button
          type="button"
          onClick={() => onSelectNode(topologyModel.attacker!)}
          className={`topo-card topo-card-origin ${selectedNodeId === topologyModel.attacker.id ? 'is-selected' : ''}`}
          style={{
            left: layout.topBox.x,
            top: layout.topBox.y,
            width: layout.topBox.w,
            height: layout.topBox.h,
          }}
        >
          <div className="topo-origin-title">
            <span className="text-orange">{topologyModel.attacker.label}</span>
            <span className="topo-badge-orange">{formatUSD(data.totalStolenUSD)}</span>
          </div>
          <div className="topo-subline">
            {topologyModel.victim ? `${topologyModel.victim.label} → ` : ''}
            <code>{shortenAddr(topologyModel.attacker.address, 5)}</code>
          </div>
          <div className="topo-origin-meta">
            <span>
              risk <strong className="bars-orange">▮▮▮▮</strong> {topologyModel.attacker.riskScore}/100
            </span>
            <span className="muted-code">--chain {data.chain}</span>
          </div>
        </button>
      )}

      {/* 2. MIDDLE SPLIT / LAUNDERING LAYER CARD */}
      <div
        className="topo-card topo-card-split"
        style={{
          left: layout.splitBox.x,
          top: layout.splitBox.y,
          width: layout.splitBox.w,
          height: layout.splitBox.h,
        }}
        onClick={() => topologyModel.splitNode && onSelectNode(topologyModel.splitNode)}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if ((e.key === 'Enter' || e.key === ' ') && topologyModel.splitNode) {
            e.preventDefault();
            onSelectNode(topologyModel.splitNode);
          }
        }}
      >
        <div className="split-header">
          <span className="split-title">SPLIT · laundering layer</span>
          <span className="split-counter">
            edges <strong>{data.edges.length.toLocaleString()}</strong> · hops{' '}
            <strong>{data.hopsCount.toLocaleString()}</strong>
          </span>
        </div>

        <div className="split-rows">
          {data.splitChannels.slice(0, 3).map((ch) => {
            const pctWidth = Math.max(8, Math.round(ch.ratio * 100));
            return (
              <div key={ch.id} className="split-row">
                <span className="split-row-label" title={`${ch.label} (${formatUSD(ch.amountUSD)})`}>
                  {ch.label}
                </span>
                <div className="split-bar-track">
                  <div
                    className="split-bar-fill"
                    style={{
                      width: `${pctWidth}%`,
                      backgroundColor: ch.color,
                    }}
                  />
                  <div
                    className="split-bar-remainder"
                    style={{
                      width: `${100 - pctWidth}%`,
                    }}
                  />
                </div>
                <span className="split-ratio-num">{(ch.ratio * 100).toFixed(0)}%</span>
                <span
                  className={`split-status-tag ${ch.status === 'laundered' ? 'tag-emerald' : ch.status === 'flagged' ? 'tag-rose' : 'tag-orange'}`}
                >
                  {formatUSD(ch.amountUSD)}
                </span>
              </div>
            );
          })}
        </div>

        <div className="split-footer">
          <span>laundered {data.launderedPct.toFixed(1)}%</span>
          <span className="text-orange" data-pulse={pulseTick % 2}>
            실제 온체인 전송 비율 연동됨
          </span>
        </div>
      </div>

      {/* Bus inline label */}
      {topologyModel.hopFlows.length > 0 && (
        <div
          className="topo-bus-caption"
          style={{
            top: layout.busTopY - 21,
            left: '50%',
            transform: 'translateX(-50%)',
          }}
        >
          <span>real outbound flow · </span>
          <strong className="text-cyan">{data.nodes.length} related addresses</strong>
        </div>
      )}

      {/* 3. PARALLEL REAL HOP CLUSTER CARDS */}
      {topologyModel.hopFlows.map(({ hop: hopNode, inUSD, outToSinkUSD }, idx) => {
        const box = layout.hopBoxes[idx];
        const catMeta = CATEGORY_META[hopNode.category];
        const isTerminal = outToSinkUSD <= 0;
        const statusDotClass =
          hopNode.status === 'laundered'
            ? 'dot-emerald'
            : hopNode.status === 'flagged'
              ? 'dot-rose'
              : hopNode.status === 'frozen'
                ? 'dot-yellow'
                : 'dot-cyan';
        return (
          <button
            key={hopNode.id}
            type="button"
            onClick={() => onSelectNode(hopNode)}
            className={`topo-card topo-card-hop ${selectedNodeId === hopNode.id ? 'is-selected' : ''}`}
            style={{
              left: box.x,
              top: box.y,
              width: box.w,
              height: box.h,
              borderColor: catMeta.borderTint,
            }}
          >
            <div className="hop-card-title">{hopNode.label}</div>
            <div className="hop-card-cat" style={{ color: catMeta.color }}>
              {catMeta.labelEn}
            </div>
            <div className="hop-card-vol">
              {inUSD > 0 ? formatUSD(inUSD) : formatUSD(hopNode.volumeUSD)}
            </div>
            <div className="hop-card-status">
              <span className={`status-dot ${statusDotClass}`} />
              <span>
                {hopNode.status === 'frozen'
                  ? 'frozen / held'
                  : isTerminal
                    ? 'terminal hold'
                    : hopNode.status === 'laundered'
                      ? 'mixed -> exit'
                      : 'forwarding'}
              </span>
            </div>
          </button>
        );
      })}

      {/* 4. BOTTOM EXIT / TERMINAL SINK CARD (Rendered when a downstream sink exists!) */}
      {topologyModel.sinkNode && (
        <button
          type="button"
          onClick={() => onSelectNode(topologyModel.sinkNode!)}
          className={`topo-card topo-card-sink ${selectedNodeId === topologyModel.sinkNode.id ? 'is-selected' : ''}`}
          style={{
            left: layout.sinkBox.x,
            top: layout.sinkBox.y,
            width: layout.sinkBox.w,
            height: layout.sinkBox.h,
          }}
        >
          <div className="sink-title">
            <span className="text-orange">{topologyModel.sinkNode.label}</span>
            <span className="sink-vol">{formatUSD(topologyModel.sinkNode.volumeUSD)}</span>
          </div>
          <div className="sink-sub">
            {data.frozenOrRecoveredUSD > 0
              ? `recovered / frozen: ${formatUSD(data.frozenOrRecoveredUSD)} · click to inspect`
              : `${topologyModel.sinkNode.sublabel} · click to trace deeper`}
          </div>
        </button>
      )}

      {/* Flow Physics Scale Legend */}
      <div className="topo-scale-legend" aria-hidden="true">
        <span>FLOW PHYSICS:</span>
        <span className="scale-low">· 소액/저속</span>
        <span className="scale-high">━━●━━ 고액/고속</span>
        {topologyModel.loopFlowUSD > 0 && (
          <span className="text-orange">
            ({topologyModel.hasFlashLoop ? '↺ FlashLoan 상환 감지됨' : '↺ 순환 흐름 감지됨'})
          </span>
        )}
      </div>
    </div>
  );
};
