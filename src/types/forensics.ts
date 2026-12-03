export type ChainId =
  | 'ethereum'
  | 'arbitrum'
  | 'base'
  | 'optimism'
  | 'bsc'
  | 'polygon'
  | 'avalanche'
  | 'solana';

export interface ChainConfig {
  id: ChainId;
  name: string;
  shortName: string;
  evmChainId?: number;
  nativeSymbol: string;
  defaultNativePriceUSD: number;
  explorerUrl: string;
  blockscoutApi?: string;
  routescanApi?: string;
  rpcHttp: string;
  archiveRpcHttp?: string;
  rpcWss?: string;
  blockTimeSec: number;
  accentColor: string;
}

export type EntityCategory =
  | 'victim'
  | 'attacker'
  | 'exploit_contract'
  | 'split_router'
  | 'peel_wallet'
  | 'dex'
  | 'bridge'
  | 'mixer'
  | 'cex'
  | 'mev_whitehat'
  | 'unknown';

export type NodeStatus = 'active' | 'laundered' | 'flagged' | 'dormant' | 'frozen';

export interface FlowNode {
  id: string;
  address: string;
  label: string;
  sublabel: string;
  category: EntityCategory;
  chain: ChainId;
  volumeUSD: number;
  balanceUSD: number;
  inboundUSD: number;
  outboundUSD: number;
  txCount: number;
  riskScore: number; // 0 - 100
  hopDepth: number; // 0 = victim/origin, 1 = attacker primary, 2 = split/router, 3 = hop, 4 = exit
  clusterId: string;
  tags: string[];
  status: NodeStatus;
  tokenHoldings?: { symbol: string; amount: string; usdValue: number }[];
  isExpanded?: boolean;
}

export type EdgeType =
  | 'drain'
  | 'swap'
  | 'bridge'
  | 'mix'
  | 'peel'
  | 'cex_deposit'
  | 'flash_loop';

export interface FlowEdge {
  id: string;
  source: string;
  target: string;
  amountUSD: number;
  tokenAmount: string;
  tokenSymbol: string;
  txHash: string;
  method: string;
  timestamp: string;
  hop: number;
  edgeType: EdgeType;
}

export interface SplitLayerChannel {
  id: string;
  label: string;
  routeTag: string;
  category: EntityCategory;
  ratio: number; // 0.0 to 1.0
  amountUSD: number;
  walletCount: number;
  color: string;
  status: 'streaming' | 'laundered' | 'flagged' | 'frozen';
}

export interface CallTraceStep {
  id: string;
  depth: number;
  op: 'FLASHLOAN' | 'CALL' | 'DELEGATECALL' | 'STATICCALL' | 'CREATE2' | 'EVENT';
  from: string;
  to: string;
  signature: string;
  value: string;
  detailKo: string;
  isVulnerabilityTrigger?: boolean;
}

export interface KillChainStage {
  id: string;
  label: string;
  detailKo: string;
  status: 'done' | 'active' | 'pending';
  timestamp?: string;
}

export interface StolenAssetItem {
  symbol: string;
  amount: string;
  usdValue: number;
  pct: number;
}

export interface ExploitForensicReport {
  attackTitle: string;
  attackCategory: string;
  cweOrSwc: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  confidence: number; // 0 - 100
  advisorQuickAdvice: string[];
  summaryKo: string;
  mechanismStepsKo: {
    step: number;
    title: string;
    description: string;
    txOrSelector: string;
  }[];
  rootCauseKo: string;
  vulnerableCodeTitle: string;
  vulnerableCode: string;
  patchedCodeTitle: string;
  patchedCode: string;
  remediationKo: string[];
  callTrace: CallTraceStep[];
  killChain: KillChainStage[];
  stolenAssets: StolenAssetItem[];
}

export interface SessionLogEntry {
  id: string;
  time: string;
  actor: string;
  actorColor: 'violet' | 'orange' | 'cyan' | 'emerald' | 'rose' | 'slate';
  message: string;
  metric?: string;
  route?: string;
}

export interface IncidentTraceData {
  id: string;
  isLiveOnChain: boolean;
  dataSourceLabel: string;
  chain: ChainId;
  targetAddress: string;
  exploitTxHash?: string;
  protocolName: string;
  incidentDate: string;
  totalStolenUSD: number;
  launderedPct: number;
  frozenOrRecoveredUSD: number;
  hopsCount: number;
  scannedTxCount: number;
  nodes: FlowNode[];
  edges: FlowEdge[];
  splitChannels: SplitLayerChannel[];
  forensics: ExploitForensicReport;
  logs: SessionLogEntry[];
}
