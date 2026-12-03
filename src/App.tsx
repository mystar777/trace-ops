import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  Check,
  Compass,
  Link2,
  Pause,
  Play,
  Radar,
  RefreshCw,
  Settings,
  ShieldAlert,
  Sparkles,
} from 'lucide-react';
import './App.css';
import { BubbleClusterMap } from './components/BubbleClusterMap';
import { ExploitForensicsPanel } from './components/ExploitForensicsPanel';
import { FlowTopologyCanvas } from './components/FlowTopologyCanvas';
import { ForensicAdvisorSidebar } from './components/ForensicAdvisorSidebar';
import { NodeInspectorDialog, SettingsDialog } from './components/NodeInspectorDialog';
import { SessionLogTerminal } from './components/SessionLogTerminal';
import { CHAINS } from './data/knownEntities';
import { PRESET_INCIDENTS } from './data/presetIncidents';
import {
  buildSharePath,
  classifyInputKind,
  expandWalletHop,
  formatUSD,
  parseLocationRoute,
  shortenAddr,
  startLiveChainMonitor,
  traceAddressOrIncident,
} from './services/onchainTracer';
import type {
  ChainId,
  FlowNode,
  IncidentTraceData,
  SessionLogEntry,
} from './types/forensics';

type ViewTab = 'topology' | 'bubble' | 'dual' | 'forensics';

const STORAGE_KEY_ETHERSCAN = 'traceops_etherscan_v2_key';

export function App() {
  const initialRoute = parseLocationRoute(
    window.location.pathname,
    window.location.search
  );

  const [selectedChain, setSelectedChain] = useState<ChainId>(
    initialRoute.chain ?? PRESET_INCIDENTS[0].chain
  );
  const [walletInput, setWalletInput] = useState<string>(
    initialRoute.target ?? PRESET_INCIDENTS[0].targetAddress
  );
  const [traceData, setTraceData] = useState<IncidentTraceData>(() =>
    structuredClone(PRESET_INCIDENTS[0])
  );
  const [logs, setLogs] = useState<SessionLogEntry[]>(() =>
    structuredClone(PRESET_INCIDENTS[0].logs)
  );

  const [activeTab, setActiveTab] = useState<ViewTab>('dual');
  const [isLoading, setIsLoading] = useState<boolean>(Boolean(initialRoute.target));
  const [isExpanding, setIsExpanding] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedLink, setCopiedLink] = useState<boolean>(false);

  // Live stream simulation + ambient pulse tick
  const [isSimulating, setIsSimulating] = useState<boolean>(true);
  const [pulseTick, setPulseTick] = useState<number>(0);

  // Real-time RPC block monitor state
  const [liveBlock, setLiveBlock] = useState<number>(0);
  const [rpcStatus, setRpcStatus] = useState<'ws-live' | 'rpc-polling' | 'reconnecting'>(
    'rpc-polling'
  );

  // Dialog states
  const [inspectedNode, setInspectedNode] = useState<FlowNode | null>(null);
  const [settingsOpen, setSettingsOpen] = useState<boolean>(false);
  const [etherscanKey, setEtherscanKey] = useState<string>(() => {
    try {
      return localStorage.getItem(STORAGE_KEY_ETHERSCAN) ?? '';
    } catch {
      return '';
    }
  });

  // Panel refs for hidden="until-found" & beforematch sync
  const panelTopologyRef = useRef<HTMLDivElement | null>(null);
  const panelBubbleRef = useRef<HTMLDivElement | null>(null);
  const panelDualRef = useRef<HTMLDivElement | null>(null);
  const panelForensicsRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const map: [ViewTab, HTMLDivElement | null][] = [
      ['topology', panelTopologyRef.current],
      ['bubble', panelBubbleRef.current],
      ['dual', panelDualRef.current],
      ['forensics', panelForensicsRef.current],
    ];
    const cleanups: (() => void)[] = [];
    for (const [tabId, el] of map) {
      if (!el) continue;
      if (activeTab === tabId) {
        el.removeAttribute('hidden');
      } else {
        el.setAttribute('hidden', 'until-found');
      }
      const onBeforeMatch = () => setActiveTab(tabId);
      el.addEventListener('beforematch', onBeforeMatch);
      cleanups.push(() => el.removeEventListener('beforematch', onBeforeMatch));
    }
    return () => cleanups.forEach((fn) => fn());
  }, [activeTab]);

  // Ambient & Live Incident Replay Stream Ticker
  const tickRef = useRef<number>(0);
  const logSeqRef = useRef<number>(1);

  useEffect(() => {
    const intervalMs = isSimulating ? 2400 : 5400;
    const id = window.setInterval(() => {
      tickRef.current += 1;
      const next = tickRef.current;
      setPulseTick(next);

      if (isSimulating && traceData.edges.length > 0) {
        const edges = traceData.edges;
        const sampleEdge = edges[next % edges.length];
        const srcNode = traceData.nodes.find((n) => n.id === sampleEdge.source);
        const dstNode = traceData.nodes.find((n) => n.id === sampleEdge.target);
        const nowStr = new Date().toTimeString().slice(0, 8);
        const uid = ++logSeqRef.current;

        const syntheticEntry: SessionLogEntry =
          next % 3 === 0
            ? {
                id: `sim-adv-${uid}`,
                time: nowStr,
                actor: 'forensic-ai',
                actorColor: 'violet',
                message:
                  traceData.forensics.advisorQuickAdvice[
                    next % traceData.forensics.advisorQuickAdvice.length
                  ].replace(/^>\s*/, ''),
                metric: `conf=${(traceData.forensics.confidence / 100).toFixed(2)}`,
                route: traceData.chain,
              }
            : {
                id: `sim-flow-${uid}`,
                time: nowStr,
                actor:
                  sampleEdge.edgeType === 'mix'
                    ? 'mixer-hop'
                    : sampleEdge.edgeType === 'bridge'
                      ? 'bridge-tx'
                      : 'flow-watch',
                actorColor:
                  sampleEdge.edgeType === 'mix'
                    ? 'emerald'
                    : sampleEdge.edgeType === 'drain'
                      ? 'orange'
                      : 'cyan',
                message: `${sampleEdge.method} · ${sampleEdge.tokenAmount} (${formatUSD(sampleEdge.amountUSD)})`,
                metric: `hop#${sampleEdge.hop}`,
                route: `${shortenAddr(srcNode?.address ?? '', 3)} → ${shortenAddr(dstNode?.address ?? '', 3)}`,
              };

        setLogs((prevLogs) => [syntheticEntry, ...prevLogs].slice(0, 25));
      }
    }, intervalMs);

    return () => window.clearInterval(id);
  }, [isSimulating, traceData]);

  // Real Live Blockchain WebSocket / RPC Monitor!
  useEffect(() => {
    const watched = traceData.nodes.map((n) => n.address);
    const stop = startLiveChainMonitor(traceData.chain, watched, {
      onNewBlock: (blkNum, matched) => {
        setLiveBlock(blkNum);
        if (matched === 0) {
          const uid = ++logSeqRef.current;
          setLogs((prev) => {
            if (prev[0]?.actor === 'rpc-head') return prev;
            return [
              {
                id: `blk-${blkNum}-${uid}`,
                time: new Date().toTimeString().slice(0, 8),
                actor: 'rpc-head',
                actorColor: 'slate' as const,
                message: `Scanned live ${CHAINS[traceData.chain].shortName} block #${blkNum.toLocaleString()} (${watched.length} watched addresses)`,
                metric: '0 new alerts',
                route: 'live-rpc',
              },
              ...prev,
            ].slice(0, 25);
          });
        }
      },
      onConnectionState: (st) => setRpcStatus(st),
      onLiveTransferDetected: (alertLog) => {
        const uid = ++logSeqRef.current;
        setLogs((prev) => [{ ...alertLog, id: `${alertLog.id}-${uid}` }, ...prev].slice(0, 25));
      },
    });

    return stop;
  }, [traceData.chain, traceData.id, traceData.nodes]);

  const executeTrace = useCallback(
    async (
      chainArg: ChainId,
      addressOrTxArg: string,
      opts?: {
        forceLiveFetch?: boolean;
        autoDetectChain?: boolean;
        historyMode?: 'push' | 'replace' | 'none';
      }
    ) => {
      const target = addressOrTxArg.trim();
      if (!target) return;
      const kind = classifyInputKind(target);
      const isTxInput = kind === 'evm_tx' || kind === 'solana_tx';

      setErrorMsg(null);
      setIsLoading(true);
      try {
        const result = await traceAddressOrIncident(chainArg, target, {
          forceLiveFetch: opts?.forceLiveFetch,
          etherscanApiKey: etherscanKey,
          autoDetectChain: opts?.autoDetectChain,
        });
        setTraceData(result);
        setLogs(result.logs);
        setLiveBlock(0);
        setSelectedChain(result.chain);

        // Preserve Tx Hash in input & URL if user searched a Tx Hash; otherwise normalized address
        const canonicalTarget = isTxInput ? target : result.targetAddress;
        setWalletInput(canonicalTarget);

        const mode = opts?.historyMode ?? 'push';
        if (mode !== 'none') {
          const nextUrl = buildSharePath(result.chain, canonicalTarget);
          if (window.location.pathname + window.location.search !== nextUrl) {
            if (mode === 'replace') {
              window.history.replaceState(null, '', nextUrl);
            } else {
              window.history.pushState(null, '', nextUrl);
            }
          }
        }
      } catch (err) {
        const message =
          err instanceof Error ? err.message : '온체인 데이터 조회 중 오류가 발생했습니다.';
        setErrorMsg(message);
      } finally {
        setIsLoading(false);
      }
    },
    [etherscanKey]
  );

  // Auto-run trace when page opens via URL path/query (e.g. /0xHASH or /0xADDRESS) + handle Back/Forward!
  const didInitUrlRef = useRef<boolean>(false);
  useEffect(() => {
    if (!didInitUrlRef.current) {
      didInitUrlRef.current = true;
      const route = parseLocationRoute(window.location.pathname, window.location.search);
      if (route.target) {
        queueMicrotask(() => {
          void executeTrace(route.chain ?? 'ethereum', route.target!, {
            autoDetectChain: !route.explicitChain,
            historyMode: 'replace',
          });
        });
      }
    }

    const onPopState = () => {
      const route = parseLocationRoute(window.location.pathname, window.location.search);
      if (route.target) {
        executeTrace(route.chain ?? 'ethereum', route.target, {
          autoDetectChain: !route.explicitChain,
          historyMode: 'none',
        });
      } else {
        const def = structuredClone(PRESET_INCIDENTS[0]);
        setSelectedChain(def.chain);
        setWalletInput(def.targetAddress);
        setTraceData(def);
        setLogs(def.logs);
      }
    };

    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, [executeTrace]);

  const handleLoadPreset = (presetId: string) => {
    const found = PRESET_INCIDENTS.find((p) => p.id === presetId);
    if (!found) return;
    setErrorMsg(null);
    const cloned = structuredClone(found);
    setSelectedChain(cloned.chain);
    setWalletInput(cloned.targetAddress);
    setLiveBlock(0);
    setTraceData(cloned);
    setLogs(cloned.logs);
    window.history.pushState(null, '', buildSharePath(cloned.chain, cloned.targetAddress));
  };

  const handleCopyShareLink = async () => {
    const currentTarget = walletInput.trim() || traceData.targetAddress;
    const shareUrl = `${window.location.origin}/${currentTarget}?chain=${selectedChain}`;
    await navigator.clipboard.writeText(shareUrl);
    setCopiedLink(true);
    window.setTimeout(() => setCopiedLink(false), 1800);
  };

  const handleExpandNode = async (node: FlowNode) => {
    setIsExpanding(true);
    try {
      const { updated } = await expandWalletHop(traceData, node, etherscanKey);
      setTraceData(updated);
      setLogs(updated.logs);
    } finally {
      setIsExpanding(false);
    }
  };

  const handleCliCommand = (raw: string) => {
    const parts = raw.trim().split(/\s+/);
    const cmd = parts[0]?.toLowerCase();

    if (cmd === 'replay' || cmd === 'live') {
      setIsSimulating((v) => !v);
      return;
    }
    if (cmd === 'forensics' || cmd === 'code') {
      setActiveTab('forensics');
      return;
    }
    if (cmd === 'bubble') {
      setActiveTab('bubble');
      return;
    }
    if (cmd === 'flow' || cmd === 'topology') {
      setActiveTab('topology');
      return;
    }
    if (cmd === 'dual') {
      setActiveTab('dual');
      return;
    }
    if (cmd === 'preset' && parts[1]) {
      const q = parts[1].toLowerCase();
      const match = PRESET_INCIDENTS.find(
        (p) => p.id.includes(q) || p.protocolName.toLowerCase().includes(q)
      );
      if (match) handleLoadPreset(match.id);
      return;
    }
    if (cmd === 'trace') {
      const addrPart = parts.find((p) => p.startsWith('0x') || p.length > 30);
      const chainPart = parts.find((p) =>
        ['eth', 'ethereum', 'arb', 'arbitrum', 'base', 'op', 'optimism', 'bsc', 'polygon', 'avax', 'solana', 'sol'].includes(
          p.toLowerCase()
        )
      );
      const mapChain: Record<string, ChainId> = {
        eth: 'ethereum',
        ethereum: 'ethereum',
        arb: 'arbitrum',
        arbitrum: 'arbitrum',
        base: 'base',
        op: 'optimism',
        optimism: 'optimism',
        bsc: 'bsc',
        polygon: 'polygon',
        avax: 'avalanche',
        sol: 'solana',
        solana: 'solana',
      };
      const nextChain = chainPart ? mapChain[chainPart.toLowerCase()] ?? selectedChain : selectedChain;
      if (addrPart) {
        executeTrace(nextChain, addrPart, {
          forceLiveFetch: parts.includes('--live'),
          autoDetectChain: !chainPart,
        });
      }
      return;
    }

    if (raw.startsWith('0x') || raw.length >= 32) {
      executeTrace(selectedChain, raw.trim(), {
        forceLiveFetch: true,
        autoDetectChain: true,
      });
    }
  };

  const handleSaveApiKey = (key: string) => {
    setEtherscanKey(key);
    try {
      if (key) localStorage.setItem(STORAGE_KEY_ETHERSCAN, key);
      else localStorage.removeItem(STORAGE_KEY_ETHERSCAN);
    } catch {
      // ignore storage restriction
    }
  };

  const inputKind = classifyInputKind(walletInput);
  const inputBadgeText =
    inputKind === 'evm_tx' || inputKind === 'solana_tx'
      ? `TX HASH · ${traceData.nodes.length} 연관 주소`
      : inputKind === 'evm_address' || inputKind === 'solana_address'
        ? `ADDRESS · ${traceData.nodes.length} 노드`
        : traceData.dataSourceLabel;

  const tabsList: { id: ViewTab; label: string }[] = [
    { id: 'dual', label: 'DUAL LIVE (흐름도 + 버블맵)' },
    { id: 'topology', label: 'FLOW TOPOLOGY (애니메이션 흐름도)' },
    { id: 'bubble', label: 'BUBBLE CLUSTER (클러스터 버블맵)' },
    { id: 'forensics', label: 'EXPLOIT FORENSICS (탈취 수법·코드 분석)' },
  ];

  return (
    <div className="app-shell">
      {/* Terminal Window Top Chrome */}
      <header className="window-chrome">
        <div className="chrome-dots" aria-hidden="true">
          <span />
          <span />
          <span />
        </div>

        <div className="chrome-title">
          <Radar size={13} className="text-orange" />
          <span>~/trace-ops — exploit fund-flow &amp; vulnerability forensics</span>
        </div>

        <div className="chrome-right">
          <button
            type="button"
            className="chrome-icon-btn"
            onClick={handleCopyShareLink}
            title="현재 지갑 또는 트랜잭션 해시 직링크 복사 (https://trace.mystar777.xyz/...)"
          >
            {copiedLink ? <Check size={13} className="text-emerald" /> : <Link2 size={13} />}
            <span>{copiedLink ? '직링크 복사됨' : '직링크 복사'}</span>
          </button>

          <span className="live-rpc-badge">
            <span className="status-dot dot-emerald" />
            {CHAINS[traceData.chain].shortName}{' '}
            {liveBlock > 0 ? `#${liveBlock.toLocaleString()}` : 'RPC READY'}
          </span>

          <button
            type="button"
            className="chrome-icon-btn"
            onClick={() => setSettingsOpen(true)}
            title="RPC 및 멀티체인 API 설정"
          >
            <Settings size={13} />
            <span>API 설정</span>
          </button>
        </div>
      </header>

      {/* Chain + Attacker Wallet / Transaction Hash Input Command Bar */}
      <section className="command-search-bar" aria-label="체인 및 지갑·트랜잭션 해시 추적 입력">
        <form
          className="trace-input-form"
          onSubmit={(e) => {
            e.preventDefault();
            executeTrace(selectedChain, walletInput, { forceLiveFetch: false });
          }}
        >
          <div className="field-group">
            <label htmlFor="chain-picker" className="sr-only">
              블록체인 네트워크 선택
            </label>
            <select
              id="chain-picker"
              name="chain"
              className="chain-select"
              value={selectedChain}
              onChange={(e) => setSelectedChain(e.target.value as ChainId)}
            >
              <button type="button">
                {React.createElement('selectedcontent')}
              </button>
              {Object.values(CHAINS).map((c) => (
                <option key={c.id} value={c.id}>
                  [{c.shortName}] {c.name}
                </option>
              ))}
            </select>
          </div>

          <div className="wallet-input-wrap">
            <label htmlFor="attacker-wallet-input" className="sr-only">
              지갑 주소 또는 트랜잭션 해시 입력
            </label>
            <input
              id="attacker-wallet-input"
              type="text"
              required
              minLength={26}
              value={walletInput}
              onChange={(e) => setWalletInput(e.target.value)}
              placeholder="지갑 주소(0x... / SOL) 또는 트랜잭션 해시(0x64자리 / SOL Signature) 입력..."
              className="wallet-input"
              spellCheck={false}
            />
            <span
              className={`datasource-tag ${inputKind === 'evm_tx' || inputKind === 'solana_tx' ? 'is-tx-badge' : ''}`}
            >
              {inputBadgeText}
            </span>
          </div>

          <button type="submit" className="trace-submit-btn" disabled={isLoading}>
            <Compass size={15} />
            <span>{isLoading ? '추적 분석 중...' : '자금 흐름 추적'}</span>
          </button>

          <button
            type="button"
            className="live-fetch-btn"
            disabled={isLoading}
            onClick={() =>
              executeTrace(selectedChain, walletInput, { forceLiveFetch: true })
            }
            title="프리셋 대신 현재 시점의 실제 블록체인 트랜잭션 영수증/지갑 데이터를 직접 조회합니다"
          >
            <RefreshCw size={14} className={isLoading ? 'spin' : ''} />
            <span>실시간 온체인 조회</span>
          </button>
        </form>

        {/* Quick Real-World Exploit Presets + Live Stream Toggle */}
        <div className="preset-strip">
          <span className="preset-label">
            <Sparkles size={12} className="text-orange" /> 주요 해킹 사례 즉시 분석:
          </span>

          <div className="preset-chips">
            {PRESET_INCIDENTS.map((p) => {
              const isCurr = traceData.id === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => handleLoadPreset(p.id)}
                  className={`preset-chip ${isCurr ? 'is-current' : ''}`}
                >
                  <span className="chip-chain">{CHAINS[p.chain].shortName}</span>
                  <span>{p.protocolName.split(' ')[0]}</span>
                  <span className="chip-usd">{formatUSD(p.totalStolenUSD)}</span>
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={() => setIsSimulating((v) => !v)}
            className={`sim-toggle-btn ${isSimulating ? 'is-running' : ''}`}
          >
            {isSimulating ? <Pause size={13} /> : <Play size={13} />}
            <span>{isSimulating ? '실시간 스트림 가동중' : '스트림 일시정지됨'}</span>
          </button>
        </div>

        {errorMsg && (
          <div className="error-banner" role="alert">
            <ShieldAlert size={15} />
            <span>{errorMsg}</span>
          </div>
        )}
      </section>

      {/* Top Navigation Tablist + Color Legend Strip */}
      <div className="tactical-subheader">
        <div
          className="tactical-tablist"
          {...({ focusgroup: 'tablist nomemory' } as React.HTMLAttributes<HTMLDivElement>)}
          role="tablist"
          aria-label="시각화 및 포렌식 뷰 전환"
        >
          {tabsList.map((t) => {
            const selected = activeTab === t.id;
            return (
              <button
                key={t.id}
                id={`tab-${t.id}`}
                type="button"
                role="tab"
                aria-selected={selected}
                {...(selected
                  ? ({ focusgroupstart: '' } as React.ButtonHTMLAttributes<HTMLButtonElement>)
                  : {})}
                onClick={() => setActiveTab(t.id)}
                onFocus={() => setActiveTab(t.id)}
                className="tactical-tab"
              >
                {t.label}
              </button>
            );
          })}
        </div>

        <div className="entity-legend-bar" aria-label="노드 유형 범례">
          <span>
            <i style={{ background: '#fb923c' }} /> attacker · origin
          </span>
          <span>
            <i style={{ background: '#38bdf8' }} /> peel · sybil
          </span>
          <span>
            <i style={{ background: '#2dd4bf' }} /> DEX swap
          </span>
          <span>
            <i style={{ background: '#818cf8' }} /> bridge
          </span>
          <span>
            <i style={{ background: '#34d399' }} /> mixer
          </span>
          <span>
            <i style={{ background: '#f43f5e' }} /> CEX exit
          </span>
          <span>
            <i style={{ background: '#a78bfa' }} /> forensic AI
          </span>
        </div>
      </div>

      {/* Main Tactical Workspace */}
      <main className="workspace-grid">
        <ForensicAdvisorSidebar
          data={traceData}
          pulseTick={pulseTick}
          onOpenForensicsTab={() => setActiveTab('forensics')}
        />

        <div className="panels-host">
          {/* TAB 1: DUAL LIVE VIEW */}
          <div
            ref={panelDualRef}
            role="tabpanel"
            aria-labelledby="tab-dual"
            className="tabpanel-cell"
          >
            <div className="dual-split-grid">
              <div className="viz-card">
                <div className="viz-card-head">
                  <span>
                    <Activity size={13} className="text-orange" /> ANIMATED FLOW TOPOLOGY
                  </span>
                  <span className="viz-card-sub">클릭하여 노드 상세 검사</span>
                </div>
                <FlowTopologyCanvas
                  data={traceData}
                  isSimulating={isSimulating}
                  pulseTick={pulseTick}
                  selectedNodeId={inspectedNode?.id}
                  onSelectNode={(n) => setInspectedNode(n)}
                />
              </div>

              <div className="viz-card">
                <div className="viz-card-head">
                  <span>
                    <Radar size={13} className="text-cyan" /> INTERACTIVE BUBBLE CLUSTER MAP
                  </span>
                  <span className="viz-card-sub">볼륨 비례 클러스터 · 2차 홉 확장</span>
                </div>
                <BubbleClusterMap
                  data={traceData}
                  isSimulating={isSimulating}
                  selectedNodeId={inspectedNode?.id}
                  onSelectNode={(n) => setInspectedNode(n)}
                  onExpandNode={handleExpandNode}
                  isExpanding={isExpanding}
                />
              </div>
            </div>
          </div>

          {/* TAB 2: FULL FLOW TOPOLOGY */}
          <div
            ref={panelTopologyRef}
            role="tabpanel"
            aria-labelledby="tab-topology"
            hidden
            className="tabpanel-cell"
          >
            <div className="viz-card viz-card-single">
              <div className="viz-card-head">
                <span>
                  <Activity size={13} className="text-orange" /> TACTICAL FUND FLOW TOPOLOGY —{' '}
                  {traceData.protocolName}
                </span>
                <span className="viz-card-sub">
                  총 추적 금액 {formatUSD(traceData.totalStolenUSD)} · 세탁률{' '}
                  {traceData.launderedPct.toFixed(1)}%
                </span>
              </div>
              <FlowTopologyCanvas
                data={traceData}
                isSimulating={isSimulating}
                pulseTick={pulseTick}
                selectedNodeId={inspectedNode?.id}
                onSelectNode={(n) => setInspectedNode(n)}
              />
            </div>
          </div>

          {/* TAB 3: FULL BUBBLE CLUSTER MAP */}
          <div
            ref={panelBubbleRef}
            role="tabpanel"
            aria-labelledby="tab-bubble"
            hidden
            className="tabpanel-cell"
          >
            <div className="viz-card viz-card-single">
              <div className="viz-card-head">
                <span>
                  <Radar size={13} className="text-cyan" /> WALLET CLUSTER BUBBLE MAP —{' '}
                  {traceData.nodes.length} NODES / {traceData.edges.length} FLOW LINKS
                </span>
                <span className="viz-card-sub">물리 시뮬레이션 · 드래그 &amp; 줌 지원</span>
              </div>
              <BubbleClusterMap
                data={traceData}
                isSimulating={isSimulating}
                selectedNodeId={inspectedNode?.id}
                onSelectNode={(n) => setInspectedNode(n)}
                onExpandNode={handleExpandNode}
                isExpanding={isExpanding}
              />
            </div>
          </div>

          {/* TAB 4: EXPLOIT FORENSICS */}
          <div
            ref={panelForensicsRef}
            role="tabpanel"
            aria-labelledby="tab-forensics"
            hidden
            className="tabpanel-cell"
          >
            <ExploitForensicsPanel data={traceData} />
          </div>
        </div>
      </main>

      {/* Bottom Live Session Log + CLI Prompt Bar */}
      <SessionLogTerminal
        data={traceData}
        logs={logs}
        liveBlock={liveBlock}
        rpcStatus={rpcStatus}
        isSimulating={isSimulating}
        onExecuteCommand={handleCliCommand}
      />

      {/* Native <dialog closedby="any"> Overlays */}
      <NodeInspectorDialog
        node={inspectedNode}
        data={traceData}
        isExpanding={isExpanding}
        onClose={() => setInspectedNode(null)}
        onExpandNode={handleExpandNode}
        onPivotTarget={(addrOrTx) =>
          executeTrace(selectedChain, addrOrTx, { forceLiveFetch: true })
        }
      />

      <SettingsDialog
        key={etherscanKey}
        open={settingsOpen}
        etherscanKey={etherscanKey}
        onSaveKey={handleSaveApiKey}
        onClose={() => setSettingsOpen(false)}
      />
    </div>
  );
}

export default App;
