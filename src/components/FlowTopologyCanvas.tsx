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
  speed: number;
  particleCount: number;
  dashed?: boolean;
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

  const targetDist = ((progress % 1) + 1) % 1 * total;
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

  // Derive representative nodes for each tactical tier of the flow topology
  const topologyNodes = useMemo(() => {
    const attacker =
      data.nodes.find((n) => n.category === 'attacker') ||
      data.nodes.find((n) => n.category === 'exploit_contract') ||
      data.nodes[0];

    const victim =
      data.nodes.find((n) => n.category === 'victim') ||
      data.nodes.find((n) => n.hopDepth === 0 && n.id !== attacker?.id);

    const splitNode =
      data.nodes.find((n) => n.category === 'split_router') || attacker;

    // Pick up to 3 distinct parallel hop cluster representatives (like search / grep / audit in the video!)
    const candidateHops = data.nodes.filter(
      (n) =>
        n.id !== attacker?.id &&
        n.id !== victim?.id &&
        n.id !== splitNode?.id &&
        (n.hopDepth === 2 || n.hopDepth === 3 || ['dex', 'bridge', 'mixer', 'peel_wallet'].includes(n.category))
    );

    // Group or pick top 3 diverse categories
    const pickedHops: FlowNode[] = [];
    const preferredCats = ['dex', 'bridge', 'mixer', 'peel_wallet'];
    for (const cat of preferredCats) {
      const match = candidateHops
        .filter((n) => n.category === cat && !pickedHops.some((p) => p.id === n.id))
        .sort((a, b) => b.volumeUSD - a.volumeUSD)[0];
      if (match && pickedHops.length < 3) {
        pickedHops.push(match);
      }
    }
    for (const extra of candidateHops.sort((a, b) => b.volumeUSD - a.volumeUSD)) {
      if (pickedHops.length >= 3) break;
      if (!pickedHops.some((p) => p.id === extra.id)) pickedHops.push(extra);
    }

    // Fallback if very sparse live wallet (e.g. brand new wallet with 0-1 txs)
    while (pickedHops.length < 3 && attacker) {
      const idx = pickedHops.length;
      const fallbackLabels = ['DEX Liquidity Check', 'Bridge Monitor', 'Peel / Outbound Watch'];
      const fallbackCats = ['dex', 'bridge', 'peel_wallet'] as const;
      pickedHops.push({
        id: `virtual-hop-${idx}`,
        address: attacker.address,
        label: fallbackLabels[idx],
        sublabel: 'Awaiting Outbound Tx',
        category: fallbackCats[idx],
        chain: data.chain,
        volumeUSD: 0,
        balanceUSD: 0,
        inboundUSD: 0,
        outboundUSD: 0,
        txCount: 0,
        riskScore: 20,
        hopDepth: 3,
        clusterId: 'peel-cluster',
        tags: ['WATCHING'],
        status: 'dormant',
      });
    }

    const sinkNode =
      data.nodes
        .filter(
          (n) =>
            n.id !== attacker?.id &&
            !pickedHops.some((p) => p.id === n.id) &&
            (n.hopDepth >= 4 || n.category === 'cex' || n.category === 'mev_whitehat' || n.category === 'mixer')
        )
        .sort((a, b) => b.volumeUSD - a.volumeUSD)[0] || pickedHops[pickedHops.length - 1];

    const hasFlashLoop = data.edges.some((e) => e.edgeType === 'flash_loop');

    return { attacker, victim, splitNode, pickedHops, sinkNode, hasFlashLoop };
  }, [data]);

  // Measure container dynamically
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = Math.max(560, Math.floor(entry.contentRect.width));
        const h = Math.max(560, Math.floor(entry.contentRect.height));
        setSize({ w, h });
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Compute exact card coordinates and orthogonal wire tracks
  const layout = useMemo(() => {
    const W = size.w;
    const cx = Math.round(W * 0.5);

    const topBox = {
      w: Math.min(340, W * 0.52),
      h: 82,
      x: cx - Math.min(340, W * 0.52) / 2,
      y: 22,
    };

    const splitBox = {
      w: Math.min(380, W * 0.58),
      h: 138,
      x: cx - Math.min(380, W * 0.58) / 2,
      y: 146,
    };

    const hopGap = Math.max(14, Math.min(26, W * 0.025));
    const hopW = Math.min(188, Math.floor((W - 96 - hopGap * 2) / 3));
    const hopH = 98;
    const totalHopSpan = hopW * 3 + hopGap * 2;
    const hopStartX = cx - totalHopSpan / 2;
    const hopY = 348;

    const hopBoxes = [0, 1, 2].map((i) => ({
      w: hopW,
      h: hopH,
      x: hopStartX + i * (hopW + hopGap),
      y: hopY,
    }));

    const sinkBox = {
      w: Math.min(320, W * 0.5),
      h: 72,
      x: cx - Math.min(320, W * 0.5) / 2,
      y: 504,
    };

    const splitBottomY = splitBox.y + splitBox.h;
    const busTopY = splitBottomY + 32;
    const hopBottomY = hopY + hopH;
    const busBottomY = hopBottomY + 28;
    const rightLoopX = Math.min(W - 22, Math.max(hopBoxes[2].x + hopW + 22, splitBox.x + splitBox.w + 34));

    const tracks: WireTrack[] = [
      // Forensic advisor inspection link (left edge -> Origin)
      {
        id: 'forensic-top',
        points: [
          { x: 6, y: topBox.y + topBox.h * 0.5 },
          { x: topBox.x, y: topBox.y + topBox.h * 0.5 },
        ],
        color: '#a78bfa',
        speed: 0.24,
        particleCount: 2,
        dashed: true,
      },
      // Origin -> Split Layer
      {
        id: 'origin-to-split',
        points: [
          { x: cx, y: topBox.y + topBox.h },
          { x: cx, y: splitBox.y },
        ],
        color: '#fb923c',
        speed: 0.55,
        particleCount: 3,
        dashed: false,
      },
      // Split Layer -> Hop 0 (left)
      {
        id: 'split-to-hop0',
        points: [
          { x: cx, y: splitBottomY },
          { x: cx, y: busTopY },
          { x: hopBoxes[0].x + hopW / 2, y: busTopY },
          { x: hopBoxes[0].x + hopW / 2, y: hopY },
        ],
        color: '#2dd4bf',
        speed: 0.38,
        particleCount: 3,
        dashed: true,
      },
      // Split Layer -> Hop 1 (center)
      {
        id: 'split-to-hop1',
        points: [
          { x: cx, y: splitBottomY },
          { x: cx, y: hopY },
        ],
        color: '#38bdf8',
        speed: 0.48,
        particleCount: 3,
        dashed: true,
      },
      // Split Layer -> Hop 2 (right)
      {
        id: 'split-to-hop2',
        points: [
          { x: cx, y: splitBottomY },
          { x: cx, y: busTopY },
          { x: hopBoxes[2].x + hopW / 2, y: busTopY },
          { x: hopBoxes[2].x + hopW / 2, y: hopY },
        ],
        color: '#34d399',
        speed: 0.41,
        particleCount: 3,
        dashed: true,
      },
      // Hop 0 -> Sink
      {
        id: 'hop0-to-sink',
        points: [
          { x: hopBoxes[0].x + hopW / 2, y: hopBottomY },
          { x: hopBoxes[0].x + hopW / 2, y: busBottomY },
          { x: cx, y: busBottomY },
          { x: cx, y: sinkBox.y },
        ],
        color: '#38bdf8',
        speed: 0.34,
        particleCount: 2,
        dashed: true,
      },
      // Hop 1 -> Sink
      {
        id: 'hop1-to-sink',
        points: [
          { x: cx, y: hopBottomY },
          { x: cx, y: sinkBox.y },
        ],
        color: '#818cf8',
        speed: 0.42,
        particleCount: 2,
        dashed: true,
      },
      // Hop 2 -> Sink
      {
        id: 'hop2-to-sink',
        points: [
          { x: hopBoxes[2].x + hopW / 2, y: hopBottomY },
          { x: hopBoxes[2].x + hopW / 2, y: busBottomY },
          { x: cx, y: busBottomY },
          { x: cx, y: sinkBox.y },
        ],
        color: '#34d399',
        speed: 0.36,
        particleCount: 2,
        dashed: true,
      },
      // Right-side feedback / flashloan / peel cycle loop (just like the right feedback loop in the video!)
      {
        id: 'right-feedback-loop',
        points: [
          { x: sinkBox.x + sinkBox.w, y: sinkBox.y + sinkBox.h / 2 },
          { x: rightLoopX, y: sinkBox.y + sinkBox.h / 2 },
          { x: rightLoopX, y: topBox.y + topBox.h / 2 },
          { x: topBox.x + topBox.w, y: topBox.y + topBox.h / 2 },
        ],
        color: topologyNodes.hasFlashLoop ? '#f59e0b' : '#fb923c',
        speed: 0.25,
        particleCount: 4,
        dashed: true,
      },
      // Forensic advisor inspection link (left edge -> Sink)
      {
        id: 'forensic-bottom',
        points: [
          { x: 6, y: sinkBox.y + sinkBox.h * 0.5 },
          { x: sinkBox.x, y: sinkBox.y + sinkBox.h * 0.5 },
        ],
        color: '#a78bfa',
        speed: 0.22,
        particleCount: 2,
        dashed: true,
      },
    ];

    return { topBox, splitBox, hopBoxes, sinkBox, busTopY, tracks };
  }, [size, topologyNodes.hasFlashLoop]);

  // 60fps Canvas Wire & Particle Animation Loop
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

      // Subtle tactical coordinate grid dots
      ctx.fillStyle = 'rgba(148, 163, 184, 0.07)';
      for (let gx = 24; gx < size.w; gx += 32) {
        for (let gy = 24; gy < size.h; gy += 32) {
          ctx.fillRect(gx, gy, 1, 1);
        }
      }

      const elapsed = (now - startTs) / 1000;
      const speedMult = isSimulating ? 1.85 : 1.0;

      // Draw tracks & marching glowing particles
      for (const track of layout.tracks) {
        const pts = track.points;
        if (pts.length < 2) continue;

        ctx.save();
        ctx.beginPath();
        ctx.moveTo(pts[0].x, pts[0].y);
        for (let i = 1; i < pts.length; i++) {
          ctx.lineTo(pts[i].x, pts[i].y);
        }
        ctx.strokeStyle = 'rgba(148, 163, 184, 0.26)';
        ctx.lineWidth = 1.25;
        if (track.dashed) {
          ctx.setLineDash([4, 5]);
          ctx.lineDashOffset = -elapsed * 18 * speedMult;
        }
        ctx.stroke();
        ctx.restore();

        // Draw small arrowhead at end of track
        const last = pts[pts.length - 1];
        const prev = pts[pts.length - 2];
        const angle = Math.atan2(last.y - prev.y, last.x - prev.x);
        ctx.save();
        ctx.translate(last.x, last.y);
        ctx.rotate(angle);
        ctx.fillStyle = track.color;
        ctx.beginPath();
        ctx.moveTo(0, 0);
        ctx.lineTo(-6, -3.5);
        ctx.lineTo(-6, 3.5);
        ctx.closePath();
        ctx.fill();
        ctx.restore();

        // Marching particles
        for (let p = 0; p < track.particleCount; p++) {
          const offset = p / track.particleCount;
          const prog = (elapsed * track.speed * speedMult + offset) % 1;
          const pos = pointAtProgress(pts, prog);

          // Outer glow
          const grad = ctx.createRadialGradient(pos.x, pos.y, 0.5, pos.x, pos.y, 8);
          grad.addColorStop(0, track.color);
          grad.addColorStop(1, 'rgba(0,0,0,0)');
          ctx.fillStyle = grad;
          ctx.beginPath();
          ctx.arc(pos.x, pos.y, 8, 0, Math.PI * 2);
          ctx.fill();

          // Crisp core dot
          ctx.fillStyle = '#ffffff';
          ctx.beginPath();
          ctx.arc(pos.x, pos.y, 2.2, 0, Math.PI * 2);
          ctx.fill();

          ctx.strokeStyle = track.color;
          ctx.lineWidth = 1.5;
          ctx.stroke();
        }
      }

      rafId = requestAnimationFrame(draw);
    };

    rafId = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(rafId);
  }, [size, layout, isSimulating]);

  // Subtle dynamic jitter on live split counter & ratios during live simulation
  const animatedHops = data.hopsCount + (isSimulating ? pulseTick * 3 : 0);

  return (
    <div ref={containerRef} className="topology-stage" style={{ minHeight: 596 }}>
      <canvas ref={canvasRef} className="topology-canvas" aria-hidden="true" />

      {/* 1. TOP ORIGIN / ATTACKER EXECUTION CARD (Orange border like Sonnet 5.5 in video) */}
      {topologyNodes.attacker && (
        <button
          type="button"
          onClick={() => onSelectNode(topologyNodes.attacker!)}
          className={`topo-card topo-card-origin ${selectedNodeId === topologyNodes.attacker.id ? 'is-selected' : ''}`}
          style={{
            left: layout.topBox.x,
            top: layout.topBox.y,
            width: layout.topBox.w,
            height: layout.topBox.h,
          }}
        >
          <div className="topo-origin-title">
            <span className="text-orange">{topologyNodes.attacker.label}</span>
            <span className="topo-badge-orange">{formatUSD(data.totalStolenUSD)}</span>
          </div>
          <div className="topo-subline">
            {topologyNodes.victim ? `${topologyNodes.victim.label} → ` : ''}
            <code>{shortenAddr(topologyNodes.attacker.address, 5)}</code>
          </div>
          <div className="topo-origin-meta">
            <span>
              risk <strong className="bars-orange">▮▮▮▮</strong> high
            </span>
            <span className="muted-code">--chain {data.chain}</span>
          </div>
        </button>
      )}

      {/* 2. MIDDLE SPLIT / LAUNDERING LAYER CARD (Exact homage to JEV · fork layer with live bars!) */}
      <div
        className="topo-card topo-card-split"
        style={{
          left: layout.splitBox.x,
          top: layout.splitBox.y,
          width: layout.splitBox.w,
          height: layout.splitBox.h,
        }}
        onClick={() => topologyNodes.splitNode && onSelectNode(topologyNodes.splitNode)}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if ((e.key === 'Enter' || e.key === ' ') && topologyNodes.splitNode) {
            e.preventDefault();
            onSelectNode(topologyNodes.splitNode);
          }
        }}
      >
        <div className="split-header">
          <span className="split-title">SPLIT · laundering layer</span>
          <span className="split-counter">
            hops <strong>{animatedHops.toLocaleString()}</strong>
          </span>
        </div>

        <div className="split-rows">
          {data.splitChannels.slice(0, 3).map((ch, idx) => {
            const dynamicRatio = isSimulating
              ? Math.max(0.05, Math.min(0.95, ch.ratio + Math.sin((pulseTick + idx) * 0.9) * 0.04))
              : ch.ratio;
            const pctWidth = Math.max(12, Math.round(dynamicRatio * 100));
            return (
              <div key={ch.id} className="split-row">
                <span className="split-row-label" title={ch.label}>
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
                <span className="split-ratio-num">{dynamicRatio.toFixed(2)}</span>
                <span
                  className={`split-status-tag ${ch.status === 'laundered' ? 'tag-emerald' : ch.status === 'flagged' ? 'tag-rose' : 'tag-orange'}`}
                >
                  {ch.status}
                </span>
              </div>
            );
          })}
        </div>

        <div className="split-footer">
          <span>laundered {data.launderedPct.toFixed(1)}%</span>
          <span className="text-orange">route → Peel + Bridge + Mixer</span>
        </div>
      </div>

      {/* Bus inline label (matching "delegate to subagents · haiku 5.5" in the video!) */}
      <div
        className="topo-bus-caption"
        style={{
          top: layout.busTopY - 21,
          left: '50%',
          transform: 'translateX(-50%)',
        }}
      >
        <span>disperse to hop clusters · </span>
        <strong className="text-cyan">{data.nodes.length} active endpoints</strong>
      </div>

      {/* 3. PARALLEL HOP CLUSTER CARDS (Cyan bordered like search / grep / audit in the video!) */}
      {topologyNodes.pickedHops.slice(0, 3).map((hopNode, idx) => {
        const box = layout.hopBoxes[idx];
        const catMeta = CATEGORY_META[hopNode.category];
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
              {hopNode.volumeUSD > 0 ? formatUSD(hopNode.volumeUSD) : shortenAddr(hopNode.address, 4)}
            </div>
            <div className="hop-card-status">
              <span className={`status-dot ${statusDotClass}`} />
              <span>
                {hopNode.status === 'laundered'
                  ? 'mixed / exited'
                  : hopNode.status === 'flagged'
                    ? 'AML flagged'
                    : hopNode.status === 'frozen'
                      ? 'frozen'
                      : 'streaming'}
              </span>
            </div>
          </button>
        );
      })}

      {/* 4. BOTTOM EXIT / CEX / RECOVERY ENDPOINT CARD */}
      {topologyNodes.sinkNode && (
        <button
          type="button"
          onClick={() => onSelectNode(topologyNodes.sinkNode!)}
          className={`topo-card topo-card-sink ${selectedNodeId === topologyNodes.sinkNode.id ? 'is-selected' : ''}`}
          style={{
            left: layout.sinkBox.x,
            top: layout.sinkBox.y,
            width: layout.sinkBox.w,
            height: layout.sinkBox.h,
          }}
        >
          <div className="sink-title">
            <span className="text-orange">{topologyNodes.sinkNode.label}</span>
            <span className="sink-vol">{formatUSD(topologyNodes.sinkNode.volumeUSD)}</span>
          </div>
          <div className="sink-sub">
            {data.frozenOrRecoveredUSD > 0
              ? `recovered / frozen: ${formatUSD(data.frozenOrRecoveredUSD)} · click to inspect`
              : `${topologyNodes.sinkNode.sublabel} · click to trace deeper`}
          </div>
        </button>
      )}

      {/* Right loop vertical tag */}
      <div className="topo-loop-badge" title="Flash Loan / Circular Wash Loop">
        {topologyNodes.hasFlashLoop ? '↺ atomic flashLoan loop' : '↺ peel cycle feedback'}
      </div>
    </div>
  );
};
