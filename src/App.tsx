import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  ArrowRight,
  Check,
  Compass,
  History,
  Link2,
  Pause,
  Play,
  Radar,
  RefreshCw,
  Settings,
  ShieldAlert,
  Sparkles,
  Trash2,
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
  buildShareHash,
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
import {
  loadBrowserApiKey,
  maskApiKeyPreview,
  saveBrowserApiKey,
} from './utils/browserApiKeyStorage';

type ViewTab = 'topology' | 'bubble' | 'dual' | 'forensics';

const STORAGE_KEY_HISTORY = 'traceops_recent_history_v1';

interface TraceHistoryItem {
  key: string;
  chain: ChainId;
  target: string;
  label: string;
  kind: 'tx' | 'address';
  presetId?: string;
  volumeUSD: number;
  visitedAt: string;
}

function makeDefaultHistoryItem(): TraceHistoryItem {
  const p = PRESET_INCIDENTS[0];
  return {
    key: `${p.chain}:${p.targetAddress.toLowerCase()}`,
    chain: p.chain,
    target: p.targetAddress,
    label: p.protocolName,
    kind: 'address',
    presetId: p.id,
    volumeUSD: p.totalStolenUSD,
    visitedAt: new Date().toTimeString().slice(0, 5),
  };
}

function loadSavedHistory(): TraceHistoryItem[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_HISTORY);
    if (!raw) return [makeDefaultHistoryItem()];
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed) && parsed.length > 0) {
      return parsed.slice(0, 15);
    }
  } catch {
    // ignore storage errors
  }
  return [makeDefaultHistoryItem()];
}

function initNavStateFromHistory(
  savedRecent: TraceHistoryItem[],
  routeTarget: string | null,
  routeChain: ChainId | null
): { stack: TraceHistoryItem[]; cursor: number } {
  // Reverse newest-first recentHistory into chronological stack so Back button works even after refresh!
  const chronological = [...savedRecent].reverse();
  if (!routeTarget) {
    return chronological.length > 0
      ? { stack: chronological, cursor: chronological.length - 1 }
      : { stack: [makeDefaultHistoryItem()], cursor: 0 };
  }
  const cleanL = routeTarget.trim().toLowerCase();
  const idx = chronological.findIndex(
    (item) =>
      item.target.toLowerCase() === cleanL &&
      (!routeChain || item.chain === routeChain)
  );
  if (idx >= 0) {
    return { stack: chronological, cursor: idx };
  }
  const kind = classifyInputKind(routeTarget);
  const newItem: TraceHistoryItem = {
    key: `${routeChain ?? 'ethereum'}:${cleanL}`,
    chain: routeChain ?? 'ethereum',
    target: routeTarget.trim(),
    label: shortenAddr(routeTarget.trim(), 5),
    kind: kind === 'evm_tx' || kind === 'solana_tx' ? 'tx' : 'address',
    volumeUSD: 0,
    visitedAt: new Date().toTimeString().slice(0, 5),
  };
  const appended = [...chronological, newItem].slice(-30);
  return { stack: appended, cursor: appended.length - 1 };
}

const LOADING_PHASES = [
  'RPC 엔드포인트 연결 및 체인 상태 검증 중...',
  '트랜잭션 영수증 및 ERC-20 이벤트 로그 디코딩 중...',
  '자금 흐름 토폴로지·버블 클러스터·포렌식 재구성 중...',
];

export function App() {
  const initialSaved = loadSavedHistory();
  const initialRoute = parseLocationRoute(
    window.location.pathname,
    window.location.search,
    window.location.hash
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

  const [navState, setNavState] = useState<{
    stack: TraceHistoryItem[];
    cursor: number;
  }>(() =>
    initNavStateFromHistory(
      initialSaved,
      initialRoute.target,
      initialRoute.chain
    )
  );
  const { stack: navStack, cursor: navCursor } = navState;

  const [recentHistory, setRecentHistory] = useState<TraceHistoryItem[]>(
    () => initialSaved
  );

  const [activeTab, setActiveTab] = useState<ViewTab>('dual');
  const [isLoading, setIsLoading] = useState<boolean>(Boolean(initialRoute.target));
  const [loadingPhaseIdx, setLoadingPhaseIdx] = useState<number>(0);
  const [loadingLabel, setLoadingLabel] = useState<string>(
    initialRoute.target ? shortenAddr(initialRoute.target, 6) : ''
  );
  const [statusAnnouncement, setStatusAnnouncement] = useState<string>('');
  const [isExpanding, setIsExpanding] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedLink, setCopiedLink] = useState<boolean>(false);

  // Cache previously fetched traces so Back/Forward is fast + smooth!
  const traceCacheRef = useRef<Map<string, IncidentTraceData>>(new Map());
  const latestReqIdRef = useRef<number>(0);
  const suppressHashEventRef = useRef<boolean>(false);

  // Live stream simulation + ambient pulse tick
  const [isSimulating, setIsSimulating] = useState<boolean>(true);
  const [pulseTick, setPulseTick] = useState<number>(0);

  // Real-time RPC block monitor state
  const [liveBlock, setLiveBlock] = useState<number>(0);
  const [rpcStatus, setRpcStatus] = useState<'ws-live' | 'rpc-polling' | 'reconnecting'>(
    'rpc-polling'
  );

  // Dialog & Popover refs
  const [inspectedNode, setInspectedNode] = useState<FlowNode | null>(null);
  const [settingsOpen, setSettingsOpen] = useState<boolean>(false);
  const historyPopoverRef = useRef<HTMLDivElement | null>(null);

  const [etherscanKey, setEtherscanKey] = useState<string>(() => loadBrowserApiKey());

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

  // Step through tactical loading phases while isLoading is active
  useEffect(() => {
    if (!isLoading) return;
    const timer = window.setInterval(() => {
      setLoadingPhaseIdx((prev) => (prev + 1) % LOADING_PHASES.length);
    }, 850);
    return () => window.clearInterval(timer);
  }, [isLoading]);

  const setHashWithoutReload = useCallback(
    (chain: ChainId, target: string, mode: 'push' | 'replace') => {
      const hashStr = buildShareHash(chain, target);
      const desiredFull = `/${hashStr}`;
      const currentFull = `${window.location.pathname}${window.location.search}${window.location.hash}`;
      if (currentFull === desiredFull || (window.location.pathname === '/' && window.location.hash === hashStr)) {
        return;
      }
      suppressHashEventRef.current = true;
      if (mode === 'replace') {
        window.history.replaceState(null, '', desiredFull);
      } else {
        window.history.pushState(null, '', desiredFull);
      }
      window.setTimeout(() => {
        suppressHashEventRef.current = false;
      }, 40);
    },
    []
  );

  const recordHistoryVisit = useCallback(
    (entry: TraceHistoryItem, stackAction: 'push' | 'update_current' | 'none') => {
      setRecentHistory((prev) => {
        const deduped = [entry, ...prev.filter((x) => x.key !== entry.key)].slice(0, 15);
        try {
          localStorage.setItem(STORAGE_KEY_HISTORY, JSON.stringify(deduped));
        } catch {
          // ignore
        }
        return deduped;
      });

      if (stackAction === 'push') {
        setNavState((prev) => {
          const currentTop = prev.cursor >= 0 ? prev.stack[prev.cursor] : undefined;
          if (currentTop && currentTop.key === entry.key) {
            const replaced = [...prev.stack];
            replaced[prev.cursor] = entry;
            return { stack: replaced, cursor: prev.cursor };
          }
          const truncated = prev.stack.slice(0, prev.cursor + 1);
          const nextStack = [...truncated, entry].slice(-30);
          return { stack: nextStack, cursor: nextStack.length - 1 };
        });
      } else if (stackAction === 'update_current') {
        setNavState((prev) => {
          if (prev.cursor < 0 || prev.cursor >= prev.stack.length) return prev;
          const copy = [...prev.stack];
          copy[prev.cursor] = entry;
          return { stack: copy, cursor: prev.cursor };
        });
      }
    },
    []
  );

  // Ambient & Live Incident Replay Stream Ticker
  const tickRef = useRef<number>(0);
  const logSeqRef = useRef<number>(1);

  useEffect(() => {
    const intervalMs = isSimulating ? 2400 : 5400;
    const id = window.setInterval(() => {
      tickRef.current += 1;
      const next = tickRef.current;
      setPulseTick(next);

      if (isSimulating && !isLoading && traceData.edges.length > 0) {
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
  }, [isSimulating, isLoading, traceData]);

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
        hashMode?: 'push' | 'replace' | 'none';
        stackAction?: 'push' | 'update_current' | 'none';
      }
    ) => {
      const target = addressOrTxArg.trim();
      if (!target) return;

      const reqId = ++latestReqIdRef.current;
      const kind = classifyInputKind(target);
      const isTxInput = kind === 'evm_tx' || kind === 'solana_tx';
      const immediateChain: ChainId =
        kind === 'solana_tx' || kind === 'solana_address' ? 'solana' : chainArg;

      // 1. IMMEDIATE synchronous UI + Hash URL update (0ms perceived lag, zero page reload!)
      setErrorMsg(null);
      setWalletInput(target);
      setSelectedChain(immediateChain);
      setLoadingPhaseIdx(0);
      setLoadingLabel(`[${CHAINS[immediateChain].shortName}] ${shortenAddr(target, 6)}`);
      setIsLoading(true);
      setStatusAnnouncement(`${shortenAddr(target, 5)} 온체인 데이터를 불러오는 중입니다.`);

      const hashMode = opts?.hashMode ?? 'push';
      if (hashMode !== 'none') {
        setHashWithoutReload(immediateChain, target, hashMode);
      }

      const cacheKey = `${immediateChain}:${target.toLowerCase()}`;
      try {
        let result: IncidentTraceData;
        const cached = !opts?.forceLiveFetch ? traceCacheRef.current.get(cacheKey) : undefined;

        if (cached) {
          // Brief 260ms tactical transition pulse so loading spinner/progress visibly confirms panel switch
          await new Promise((r) => window.setTimeout(r, 260));
          result = structuredClone(cached);
        } else {
          const startedAt = performance.now();
          result = await traceAddressOrIncident(immediateChain, target, {
            forceLiveFetch: opts?.forceLiveFetch,
            etherscanApiKey: etherscanKey,
            autoDetectChain: opts?.autoDetectChain,
          });
          // Ensure at least 260ms even for instant presets so panel loading feedback is clear & smooth
          const elapsed = performance.now() - startedAt;
          if (elapsed < 260) {
            await new Promise((r) => window.setTimeout(r, 260 - elapsed));
          }
          traceCacheRef.current.set(cacheKey, structuredClone(result));
          traceCacheRef.current.set(
            `${result.chain}:${(isTxInput ? target : result.targetAddress).toLowerCase()}`,
            structuredClone(result)
          );
        }

        // Ignore stale response if user clicked another Back/Forward/Search in the meantime
        if (reqId !== latestReqIdRef.current) return;

        setTraceData(result);
        setLogs(result.logs);
        setLiveBlock(0);
        setSelectedChain(result.chain);

        const canonicalTarget = isTxInput ? target : result.targetAddress;
        setWalletInput(canonicalTarget);

        // If auto-chain detection switched chains (e.g. Arbitrum tx), update hash cleanly via replaceState
        if (hashMode !== 'none') {
          setHashWithoutReload(result.chain, canonicalTarget, 'replace');
        }

        const matchedPreset = PRESET_INCIDENTS.find((p) => p.id === result.id);
        recordHistoryVisit(
          {
            key: `${result.chain}:${canonicalTarget.toLowerCase()}`,
            chain: result.chain,
            target: canonicalTarget,
            label: matchedPreset
              ? matchedPreset.protocolName
              : isTxInput
                ? `Tx ${shortenAddr(canonicalTarget, 4)}`
                : result.nodes[0]?.label || shortenAddr(canonicalTarget, 4),
            kind: isTxInput ? 'tx' : 'address',
            presetId: matchedPreset?.id,
            volumeUSD: result.totalStolenUSD,
            visitedAt: new Date().toTimeString().slice(0, 5),
          },
          opts?.stackAction ?? 'push'
        );
        setStatusAnnouncement(`${result.protocolName} 데이터 로딩 완료`);
      } catch (err) {
        if (reqId !== latestReqIdRef.current) return;
        const message =
          err instanceof Error ? err.message : '온체인 데이터 조회 중 오류가 발생했습니다.';
        setErrorMsg(message);
        setStatusAnnouncement(`오류 발생: ${message}`);
      } finally {
        if (reqId === latestReqIdRef.current) {
          setIsLoading(false);
        }
      }
    },
    [etherscanKey, recordHistoryVisit, setHashWithoutReload]
  );

  // Initial URL / Hash load + Hashchange / Popstate listener (Zero page reload!)
  const didInitUrlRef = useRef<boolean>(false);
  useEffect(() => {
    if (!didInitUrlRef.current) {
      didInitUrlRef.current = true;
      const route = parseLocationRoute(
        window.location.pathname,
        window.location.search,
        window.location.hash
      );
      if (route.target) {
        queueMicrotask(() => {
          void executeTrace(route.chain ?? 'ethereum', route.target!, {
            autoDetectChain: !route.explicitChain,
            // Convert legacy /0x... pathname to clean /#/0x... hash URL without reloading!
            hashMode: 'replace',
            stackAction: 'update_current',
          });
        });
      }
    }

    const syncFromBrowserUrl = () => {
      if (suppressHashEventRef.current) return;
      const route = parseLocationRoute(
        window.location.pathname,
        window.location.search,
        window.location.hash
      );
      if (route.target) {
        const cleanL = route.target.toLowerCase();
        setNavState((prev) => {
          const matchIdx = prev.stack.findIndex(
            (x) =>
              x.target.toLowerCase() === cleanL &&
              (!route.chain || x.chain === route.chain)
          );
          return matchIdx >= 0 ? { ...prev, cursor: matchIdx } : prev;
        });
        void executeTrace(route.chain ?? 'ethereum', route.target, {
          autoDetectChain: !route.explicitChain,
          hashMode: route.fromLegacyPath ? 'replace' : 'none',
          stackAction: 'none',
        });
      }
    };

    window.addEventListener('hashchange', syncFromBrowserUrl);
    window.addEventListener('popstate', syncFromBrowserUrl);
    return () => {
      window.removeEventListener('hashchange', syncFromBrowserUrl);
      window.removeEventListener('popstate', syncFromBrowserUrl);
    };
  }, [executeTrace]);

  const closeHistoryPopover = () => {
    const popEl = historyPopoverRef.current as
      | (HTMLDivElement & { hidePopover?: () => void })
      | null;
    if (popEl && typeof popEl.hidePopover === 'function') {
      try {
        popEl.hidePopover();
      } catch {
        // ignore
      }
    }
  };

  const canGoBack = navCursor > 0;
  const canGoForward = navCursor >= 0 && navCursor < navStack.length - 1;

  const handleGoBack = () => {
    if (!canGoBack) return;
    const prevIdx = navCursor - 1;
    const targetItem = navStack[prevIdx];
    if (!targetItem) return;
    setNavState((prev) => ({ ...prev, cursor: prevIdx }));
    void executeTrace(targetItem.chain, targetItem.target, {
      forceLiveFetch: false,
      hashMode: 'push',
      stackAction: 'none',
    });
  };

  const handleGoForward = () => {
    if (!canGoForward) return;
    const nextIdx = navCursor + 1;
    const targetItem = navStack[nextIdx];
    if (!targetItem) return;
    setNavState((prev) => ({ ...prev, cursor: nextIdx }));
    void executeTrace(targetItem.chain, targetItem.target, {
      forceLiveFetch: false,
      hashMode: 'push',
      stackAction: 'none',
    });
  };

  const handleSelectHistoryItem = (item: TraceHistoryItem) => {
    closeHistoryPopover();
    void executeTrace(item.chain, item.target, {
      forceLiveFetch: false,
      hashMode: 'push',
      stackAction: 'push',
    });
  };

  const handleClearRecentHistory = () => {
    const cur = navStack[navCursor] ?? makeDefaultHistoryItem();
    setRecentHistory([cur]);
    setNavState({ stack: [cur], cursor: 0 });
    try {
      localStorage.setItem(STORAGE_KEY_HISTORY, JSON.stringify([cur]));
    } catch {
      // ignore
    }
  };

  const handleLoadPreset = (presetId: string) => {
    const found = PRESET_INCIDENTS.find((p) => p.id === presetId);
    if (!found) return;
    void executeTrace(found.chain, found.targetAddress, {
      forceLiveFetch: false,
      hashMode: 'push',
      stackAction: 'push',
    });
  };

  const handleCopyShareLink = async () => {
    const currentTarget = walletInput.trim() || traceData.targetAddress;
    const shareUrl = `${window.location.origin}${buildSharePath(selectedChain, currentTarget)}`;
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

    if (cmd === 'back') {
      handleGoBack();
      return;
    }
    if (cmd === 'forward') {
      handleGoForward();
      return;
    }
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
        [
          'eth',
          'ethereum',
          'arb',
          'arbitrum',
          'base',
          'op',
          'optimism',
          'bsc',
          'polygon',
          'avax',
          'solana',
          'sol',
        ].includes(p.toLowerCase())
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
      const nextChain = chainPart
        ? mapChain[chainPart.toLowerCase()] ?? selectedChain
        : selectedChain;
      if (addrPart) {
        void executeTrace(nextChain, addrPart, {
          forceLiveFetch: parts.includes('--live'),
          autoDetectChain: !chainPart,
        });
      }
      return;
    }

    if (raw.startsWith('0x') || raw.length >= 32) {
      void executeTrace(selectedChain, raw.trim(), {
        forceLiveFetch: true,
        autoDetectChain: true,
      });
    }
  };

  const handleSaveApiKey = (key: string) => {
    const saved = saveBrowserApiKey(key);
    setEtherscanKey(saved);
    traceCacheRef.current.clear();

    const uid = ++logSeqRef.current;
    const nowStr = new Date().toTimeString().slice(0, 8);
    if (saved) {
      setStatusAnnouncement('개인 브라우저 쿠키에 Etherscan V2 API Key가 저장되었습니다.');
      setLogs((prev) =>
        [
          {
            id: `api-key-${uid}`,
            time: nowStr,
            actor: 'browser-cookie',
            actorColor: 'emerald' as const,
            message: `Saved Etherscan V2 API Key (${maskApiKeyPreview(saved)}) in personal browser cookie`,
            metric: 'SameSite=Lax',
            route: 'local-cookie',
          },
          ...prev,
        ].slice(0, 25)
      );
    } else {
      setStatusAnnouncement('개인 브라우저에서 저장된 Etherscan V2 API Key가 삭제되었습니다.');
      setLogs((prev) =>
        [
          {
            id: `api-key-clr-${uid}`,
            time: nowStr,
            actor: 'browser-cookie',
            actorColor: 'slate' as const,
            message: 'Cleared Etherscan V2 API Key from personal browser cookie & storage',
            metric: 'public-rpc',
            route: 'local-cookie',
          },
          ...prev,
        ].slice(0, 25)
      );
    }
  };

  const inputKind = classifyInputKind(walletInput);
  const inputBadgeText = isLoading
    ? 'SCANNING ON-CHAIN...'
    : inputKind === 'evm_tx' || inputKind === 'solana_tx'
      ? `TX HASH · ${traceData.nodes.length} 연관 주소`
      : inputKind === 'evm_address' || inputKind === 'solana_address'
        ? `ADDRESS · ${traceData.nodes.length} 노드`
        : traceData.dataSourceLabel;

  const activeHistoryKey = `${selectedChain}:${walletInput.trim().toLowerCase()}`;

  const tabsList: { id: ViewTab; label: string }[] = [
    { id: 'dual', label: 'DUAL LIVE (흐름도 + 버블맵)' },
    { id: 'topology', label: 'FLOW TOPOLOGY (애니메이션 흐름도)' },
    { id: 'bubble', label: 'BUBBLE CLUSTER (클러스터 버블맵)' },
    { id: 'forensics', label: 'EXPLOIT FORENSICS (탈취 수법·코드 분석)' },
  ];

  return (
    <div className="app-shell">
      {/* Screen-reader polite status region */}
      <div className="sr-only" role="status" aria-live="polite">
        {statusAnnouncement}
      </div>

      {/* Terminal Window Top Chrome */}
      <header className="window-chrome">
        <div className="chrome-left">
          <div className="chrome-dots" aria-hidden="true">
            <span />
            <span />
            <span />
          </div>

          {/* Back / Forward & Recent History Popover Controls */}
          <div className="nav-history-controls" role="group" aria-label="조회 내역 이동">
            <button
              type="button"
              className="nav-step-btn"
              disabled={!canGoBack}
              onClick={handleGoBack}
              title={
                canGoBack
                  ? `이전 내역으로 뒤로가기: ${navStack[navCursor - 1]?.label}`
                  : '이전 조회 내역 없음'
              }
            >
              <ArrowLeft size={13} />
              <span>뒤로</span>
            </button>

            <button
              type="button"
              className="nav-step-btn"
              disabled={!canGoForward}
              onClick={handleGoForward}
              title={
                canGoForward
                  ? `다음 내역으로 앞으로가기: ${navStack[navCursor + 1]?.label}`
                  : '다음 조회 내역 없음'
              }
            >
              <span>앞으로</span>
              <ArrowRight size={13} />
            </button>

            <button
              type="button"
              {...({
                popovertarget: 'recent-history-popover',
              } as React.ButtonHTMLAttributes<HTMLButtonElement>)}
              className="nav-history-trigger"
              title="최근 추적한 지갑 및 트랜잭션 내역 보기"
            >
              <History size={13} className="text-cyan" />
              <span>최근 내역 ({recentHistory.length})</span>
            </button>

            <div
              ref={historyPopoverRef}
              id="recent-history-popover"
              {...({ popover: 'auto' } as React.HTMLAttributes<HTMLDivElement>)}
              className="history-popover-panel"
            >
              <div className="hp-header">
                <span>최근 조회 히스토리 ({recentHistory.length})</span>
                <button
                  type="button"
                  className="hp-clear-btn"
                  onClick={handleClearRecentHistory}
                >
                  <Trash2 size={12} />
                  <span>비우기</span>
                </button>
              </div>

              <div className="hp-list">
                {recentHistory.map((item) => {
                  const isCurrent = item.key === activeHistoryKey;
                  return (
                    <button
                      key={item.key}
                      type="button"
                      className={`hp-item ${isCurrent ? 'is-active' : ''}`}
                      onClick={() => handleSelectHistoryItem(item)}
                    >
                      <div className="hp-item-top">
                        <span className="hp-chain">{CHAINS[item.chain].shortName}</span>
                        <span className={`hp-kind kind-${item.kind}`}>
                          {item.kind === 'tx' ? 'TX' : 'ADDR'}
                        </span>
                        <strong className="hp-label">{item.label}</strong>
                        <span className="hp-vol">{formatUSD(item.volumeUSD)}</span>
                      </div>
                      <div className="hp-item-sub">
                        <code>{shortenAddr(item.target, 7)}</code>
                        <span>{isCurrent ? '● 현재 선택됨' : item.visitedAt}</span>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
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
            title="현재 지갑 또는 트랜잭션 해시 직링크 복사 (https://trace.mystar777.xyz/#/...)"
          >
            {copiedLink ? <Check size={13} className="text-emerald" /> : <Link2 size={13} />}
            <span>{copiedLink ? '해시링크 복사됨' : '직링크 복사'}</span>
          </button>

          <span className="live-rpc-badge">
            <span className="status-dot dot-emerald" />
            {CHAINS[selectedChain].shortName}{' '}
            {liveBlock > 0 ? `#${liveBlock.toLocaleString()}` : 'RPC READY'}
          </span>

          <button
            type="button"
            className={`chrome-icon-btn ${etherscanKey ? 'has-saved-key' : ''}`}
            onClick={() => setSettingsOpen(true)}
            title={
              etherscanKey
                ? `RPC 및 멀티체인 API 설정 (현재 브라우저 쿠키에 API Key 저장됨: ${maskApiKeyPreview(etherscanKey)})`
                : 'RPC 및 멀티체인 API 설정'
            }
          >
            <Settings size={13} />
            <span>API 설정</span>
            {etherscanKey && <span className="status-dot dot-emerald" aria-hidden="true" />}
          </button>
        </div>
      </header>

      {/* Top Indeterminate Progress Strip During Any Trace / Navigation */}
      {isLoading && (
        <div className="top-scan-strip">
          <progress
            aria-label="온체인 자금 흐름 스캔 진행 중"
            className="tactical-progress-bar top-strip-bar"
          />
        </div>
      )}

      {/* Chain + Attacker Wallet / Transaction Hash Input Command Bar */}
      <section className="command-search-bar" aria-label="체인 및 지갑·트랜잭션 해시 추적 입력">
        <form
          className="trace-input-form"
          onSubmit={(e) => {
            e.preventDefault();
            void executeTrace(selectedChain, walletInput, { forceLiveFetch: false });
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
              <button type="button">{React.createElement('selectedcontent')}</button>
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
              className={`wallet-input ${isLoading ? 'is-scanning' : ''}`}
              spellCheck={false}
            />
            <span
              className={`datasource-tag ${
                isLoading
                  ? 'is-scanning-badge'
                  : inputKind === 'evm_tx' || inputKind === 'solana_tx'
                    ? 'is-tx-badge'
                    : ''
              }`}
            >
              {inputBadgeText}
            </span>
          </div>

          <button type="submit" className="trace-submit-btn" disabled={isLoading}>
            <Compass size={15} className={isLoading ? 'spin' : ''} />
            <span>{isLoading ? '온체인 스캔 중...' : '자금 흐름 추적'}</span>
          </button>

          <button
            type="button"
            className="live-fetch-btn"
            disabled={isLoading}
            onClick={() =>
              void executeTrace(selectedChain, walletInput, { forceLiveFetch: true })
            }
            title="캐시나 프리셋 대신 현재 시점의 실제 블록체인 데이터를 새로 조회합니다"
          >
            <RefreshCw size={14} className={isLoading ? 'spin' : ''} />
            <span>실시간 온체인 조회</span>
          </button>
        </form>

        {/* Quick Real-World Exploit Presets */}
        <div className="preset-strip">
          <span className="preset-label">
            <Sparkles size={12} className="text-orange" /> 주요 해킹 사례:
          </span>

          <div className="preset-chips">
            {PRESET_INCIDENTS.map((p) => {
              const isCurr =
                !isLoading &&
                traceData.id === p.id &&
                walletInput.toLowerCase() === p.targetAddress.toLowerCase();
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

        {/* Inline Recent Trail Strip */}
        {recentHistory.length > 1 && (
          <div className="recent-trail-bar" aria-label="최근 조회 바로가기">
            <span className="trail-label">
              <History size={11} className="text-cyan" /> 이전 조회 내역:
            </span>
            <div className="trail-chips">
              {recentHistory.slice(0, 6).map((item) => {
                const isCurrent = item.key === activeHistoryKey;
                return (
                  <button
                    key={item.key}
                    type="button"
                    onClick={() => handleSelectHistoryItem(item)}
                    className={`trail-chip ${isCurrent ? 'is-active' : ''}`}
                    title={`${item.label} (${item.target})`}
                  >
                    <span className="trail-chain">{CHAINS[item.chain].shortName}</span>
                    <span className="trail-kind">{item.kind === 'tx' ? 'TX' : 'ADDR'}</span>
                    <span>{shortenAddr(item.target, 4)}</span>
                  </button>
                );
              })}
            </div>
          </div>
        )}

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
        {/* Left Forensic AI Sidebar + Themed Loading Overlay */}
        <div className="sidebar-stage-wrap">
          <ForensicAdvisorSidebar
            data={traceData}
            pulseTick={pulseTick}
            onOpenForensicsTab={() => setActiveTab('forensics')}
          />

          {isLoading && (
            <div className="panel-loading-overlay overlay-violet" aria-hidden="true">
              <div className="loading-hud-box hud-compact">
                <progress
                  aria-label="포렌식 분석 로딩 중"
                  className="loading-spinner spinner-violet"
                />
                <div className="hud-tag text-violet">FORENSIC ENGINE SYNC</div>
                <div className="hud-target">{loadingLabel}</div>
                <progress
                  aria-label="포렌식 스캔 진행 바"
                  className="tactical-progress-bar bar-violet"
                />
                <div className="hud-phase">콜트레이스 및 취약점 패턴 분석 중...</div>
              </div>
            </div>
          )}
        </div>

        {/* Right Visualization Panels + Themed Loading Overlay */}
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
                  <span className="viz-card-sub">자금량 비례 속도·Dot 크기 · 클릭 상세</span>
                </div>
                <FlowTopologyCanvas
                  data={traceData}
                  isSimulating={isSimulating && !isLoading}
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
                  <span className="viz-card-sub">볼륨 비례 버블·속도 · 2차 홉 확장</span>
                </div>
                <BubbleClusterMap
                  data={traceData}
                  isSimulating={isSimulating && !isLoading}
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
                isSimulating={isSimulating && !isLoading}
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
                isSimulating={isSimulating && !isLoading}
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

          {/* Cyber-Forensic Loading Spinner & Progress HUD over Main Visualization Panels */}
          {isLoading && (
            <div className="panel-loading-overlay overlay-main" aria-hidden="true">
              <div className="loading-hud-box">
                <progress
                  aria-label="온체인 자금 흐름 그래프 로딩 중"
                  className="loading-spinner"
                />
                <div className="hud-tag text-orange">TRACE//OPS ON-CHAIN TELEMETRY</div>
                <div className="hud-target">{loadingLabel}</div>
                <progress
                  aria-label="트랜잭션 및 클러스터 스캔 진행률"
                  className="tactical-progress-bar"
                />
                <div className="hud-phase">{LOADING_PHASES[loadingPhaseIdx]}</div>
              </div>
            </div>
          )}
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
          void executeTrace(selectedChain, addrOrTx, { forceLiveFetch: true })
        }
      />

      <SettingsDialog
        key={`${settingsOpen ? 'open' : 'closed'}-${etherscanKey}`}
        open={settingsOpen}
        etherscanKey={etherscanKey}
        onSaveKey={handleSaveApiKey}
        onClose={() => setSettingsOpen(false)}
      />
    </div>
  );
}

export default App;
