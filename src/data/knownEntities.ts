import type { ChainConfig, ChainId, EntityCategory } from '../types/forensics';

export const CHAINS: Record<ChainId, ChainConfig> = {
  ethereum: {
    id: 'ethereum',
    name: 'Ethereum Mainnet',
    shortName: 'ETH',
    evmChainId: 1,
    nativeSymbol: 'ETH',
    defaultNativePriceUSD: 2450,
    explorerUrl: 'https://etherscan.io',
    blockscoutApi: 'https://eth.blockscout.com/api/v2',
    rpcHttp: 'https://ethereum-rpc.publicnode.com',
    archiveRpcHttp: 'https://cloudflare-eth.com',
    rpcWss: 'wss://ethereum-rpc.publicnode.com',
    blockTimeSec: 12,
    accentColor: '#60a5fa',
  },
  arbitrum: {
    id: 'arbitrum',
    name: 'Arbitrum One',
    shortName: 'ARB',
    evmChainId: 42161,
    nativeSymbol: 'ETH',
    defaultNativePriceUSD: 2450,
    explorerUrl: 'https://arbiscan.io',
    rpcHttp: 'https://arbitrum-one-rpc.publicnode.com',
    archiveRpcHttp: 'https://arb1.arbitrum.io/rpc',
    rpcWss: 'wss://arbitrum-one-rpc.publicnode.com',
    blockTimeSec: 1,
    accentColor: '#38bdf8',
  },
  base: {
    id: 'base',
    name: 'Base Mainnet',
    shortName: 'BASE',
    evmChainId: 8453,
    nativeSymbol: 'ETH',
    defaultNativePriceUSD: 2450,
    explorerUrl: 'https://basescan.org',
    rpcHttp: 'https://base-rpc.publicnode.com',
    archiveRpcHttp: 'https://mainnet.base.org',
    rpcWss: 'wss://base-rpc.publicnode.com',
    blockTimeSec: 2,
    accentColor: '#3b82f6',
  },
  optimism: {
    id: 'optimism',
    name: 'OP Mainnet',
    shortName: 'OP',
    evmChainId: 10,
    nativeSymbol: 'ETH',
    defaultNativePriceUSD: 2450,
    explorerUrl: 'https://optimistic.etherscan.io',
    blockscoutApi: 'https://optimism.blockscout.com/api/v2',
    rpcHttp: 'https://optimism-rpc.publicnode.com',
    archiveRpcHttp: 'https://mainnet.optimism.io',
    rpcWss: 'wss://optimism-rpc.publicnode.com',
    blockTimeSec: 2,
    accentColor: '#f43f5e',
  },
  bsc: {
    id: 'bsc',
    name: 'BNB Smart Chain',
    shortName: 'BSC',
    evmChainId: 56,
    nativeSymbol: 'BNB',
    defaultNativePriceUSD: 610,
    explorerUrl: 'https://bscscan.com',
    rpcHttp: 'https://bsc-rpc.publicnode.com',
    archiveRpcHttp: 'https://bsc-dataseed.binance.org',
    rpcWss: 'wss://bsc-rpc.publicnode.com',
    blockTimeSec: 3,
    accentColor: '#f59e0b',
  },
  polygon: {
    id: 'polygon',
    name: 'Polygon PoS',
    shortName: 'POL',
    evmChainId: 137,
    nativeSymbol: 'POL',
    defaultNativePriceUSD: 0.42,
    explorerUrl: 'https://polygonscan.com',
    rpcHttp: 'https://polygon-bor-rpc.publicnode.com',
    archiveRpcHttp: 'https://polygon-bor-rpc.publicnode.com',
    rpcWss: 'wss://polygon-bor-rpc.publicnode.com',
    blockTimeSec: 2,
    accentColor: '#a855f7',
  },
  avalanche: {
    id: 'avalanche',
    name: 'Avalanche C-Chain',
    shortName: 'AVAX',
    evmChainId: 43114,
    nativeSymbol: 'AVAX',
    defaultNativePriceUSD: 28,
    explorerUrl: 'https://snowtrace.io',
    routescanApi: 'https://api.routescan.io/v2/network/mainnet/evm/43114/etherscan/api',
    rpcHttp: 'https://avalanche-c-chain-rpc.publicnode.com',
    archiveRpcHttp: 'https://api.avax.network/ext/bc/C/rpc',
    rpcWss: 'wss://avalanche-c-chain-rpc.publicnode.com/ext/bc/C/ws',
    blockTimeSec: 2,
    accentColor: '#ef4444',
  },
  solana: {
    id: 'solana',
    name: 'Solana Mainnet',
    shortName: 'SOL',
    nativeSymbol: 'SOL',
    defaultNativePriceUSD: 168,
    explorerUrl: 'https://solscan.io',
    rpcHttp: 'https://solana-rpc.publicnode.com',
    blockTimeSec: 1,
    accentColor: '#14f195',
  },
};

export interface KnownEntityInfo {
  label: string;
  sublabel: string;
  category: EntityCategory;
  riskScore: number;
  tags: string[];
}

// Lowercase address lookup for known Mixers, Bridges, DEXs, Lending Pools, CEXs & Exploiters
export const KNOWN_ENTITIES: Record<string, KnownEntityInfo> = {
  // Privacy Mixers
  '0xd90e2f925da726b50c4ed8d0fb90ad053324f31b': {
    label: 'Tornado Cash Router',
    sublabel: 'Privacy Mixer · OFAC Sanctioned',
    category: 'mixer',
    riskScore: 99,
    tags: ['MIXER', 'OFAC', 'ZK-POOL'],
  },
  '0x722122df12d4e14e13ac3b6895a86e84145b6967': {
    label: 'Tornado Cash Proxy',
    sublabel: 'Privacy Mixer · Router',
    category: 'mixer',
    riskScore: 99,
    tags: ['MIXER', 'OFAC'],
  },
  '0x12d66f87a04a9e220743712ce6d9bb1b5616b8fc': {
    label: 'Tornado Cash: 0.1 ETH',
    sublabel: 'Mixer Pool',
    category: 'mixer',
    riskScore: 98,
    tags: ['MIXER', '0.1_ETH'],
  },
  '0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936': {
    label: 'Tornado Cash: 1 ETH',
    sublabel: 'Mixer Pool',
    category: 'mixer',
    riskScore: 98,
    tags: ['MIXER', '1_ETH'],
  },
  '0x910cbd523d972eb0a6f4cae4618ad62622b39dbf': {
    label: 'Tornado Cash: 10 ETH',
    sublabel: 'Mixer Pool',
    category: 'mixer',
    riskScore: 99,
    tags: ['MIXER', '10_ETH'],
  },
  '0xa160cdab225685da1d56aa342ad8841c3b53f291': {
    label: 'Tornado Cash: 100 ETH',
    sublabel: 'Whale Mixer Pool',
    category: 'mixer',
    riskScore: 100,
    tags: ['MIXER', '100_ETH', 'HIGH_RISK'],
  },
  '0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9': {
    label: 'Railgun Smart Wallet',
    sublabel: 'ZK Shielded Privacy Pool',
    category: 'mixer',
    riskScore: 88,
    tags: ['ZK-SHIELD', 'PRIVACY'],
  },

  // Cross-chain Bridges
  '0xd37bbe5744d730a1d98d8dc97c42f0ca46ad7146': {
    label: 'THORChain Router v4',
    sublabel: 'Cross-Chain Native Swap (ETH -> BTC)',
    category: 'bridge',
    riskScore: 84,
    tags: ['BRIDGE', 'BTC_EXIT', 'CROSS-CHAIN'],
  },
  '0x3624525075b88b24ecc29ce226b0cec1ffcb6976': {
    label: 'THORChain Vault Router',
    sublabel: 'Cross-Chain Liquidity',
    category: 'bridge',
    riskScore: 84,
    tags: ['BRIDGE', 'THORCHAIN'],
  },
  '0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5': {
    label: 'Across Protocol SpokePool',
    sublabel: 'Intent Cross-Chain Bridge',
    category: 'bridge',
    riskScore: 62,
    tags: ['BRIDGE', 'INTENT'],
  },
  '0x8731d54e9d02c286767d56ac03e8037c07e01e98': {
    label: 'Stargate Router',
    sublabel: 'LayerZero Cross-Chain Bridge',
    category: 'bridge',
    riskScore: 60,
    tags: ['BRIDGE', 'LAYERZERO'],
  },
  '0x3ee18b2214aff97000d974cf647e7c347e8fa585': {
    label: 'Wormhole Token Bridge',
    sublabel: 'Cross-Chain Messaging & Assets',
    category: 'bridge',
    riskScore: 65,
    tags: ['BRIDGE', 'WORMHOLE'],
  },
  '0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae': {
    label: 'LI.FI Diamond Router',
    sublabel: 'Multi-Bridge Aggregator',
    category: 'bridge',
    riskScore: 68,
    tags: ['BRIDGE_AGG', 'CROSS-CHAIN'],
  },

  // DEX & Aggregators
  '0x7a250d5630b4cf539739df2c5dacb4c659f2488d': {
    label: 'Uniswap V2 Router',
    sublabel: 'AMM DEX Swap',
    category: 'dex',
    riskScore: 35,
    tags: ['DEX', 'AMM'],
  },
  '0xe592427a0aece92de3edee1f18e0157c05861564': {
    label: 'Uniswap V3 SwapRouter',
    sublabel: 'Concentrated Liquidity DEX',
    category: 'dex',
    riskScore: 35,
    tags: ['DEX', 'UNISWAP_V3'],
  },
  '0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad': {
    label: 'Uniswap Universal Router',
    sublabel: 'Permit2 DEX Router',
    category: 'dex',
    riskScore: 35,
    tags: ['DEX', 'UNIVERSAL_ROUTER'],
  },
  '0x1111111254eeb25477b68fb85ed929f73a960582': {
    label: '1inch Aggregation Router V5',
    sublabel: 'DEX Meta-Aggregator',
    category: 'dex',
    riskScore: 42,
    tags: ['DEX_AGG', '1INCH'],
  },
  '0x111111125421ca6dc452d289314280a0f8842a65': {
    label: '1inch Aggregation Router V6',
    sublabel: 'DEX Meta-Aggregator',
    category: 'dex',
    riskScore: 42,
    tags: ['DEX_AGG', '1INCH_V6'],
  },
  '0x9008d19f58aabd9ed0d60971565aa8510560ab41': {
    label: 'CoW Protocol Settlement',
    sublabel: 'Intent Batch Auction DEX',
    category: 'dex',
    riskScore: 40,
    tags: ['DEX', 'COWSWAP'],
  },
  '0xdef171fe48cf0115b1d80b88dc8eab59176fee57': {
    label: 'ParaSwap Augustus Swapper',
    sublabel: 'DEX Liquidity Aggregator',
    category: 'dex',
    riskScore: 42,
    tags: ['DEX_AGG', 'PARASWAP'],
  },

  // Flashloan / Lending Pools
  '0xba12222222228d8ba445958a75a0704d566bf2c8': {
    label: 'Balancer V2 Vault',
    sublabel: '0-Fee Flash Loan & AMM Pool',
    category: 'dex',
    riskScore: 45,
    tags: ['FLASHLOAN_SOURCE', 'BALANCER'],
  },
  '0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2': {
    label: 'Aave V3 Pool',
    sublabel: 'Flash Loan & Lending Market',
    category: 'dex',
    riskScore: 40,
    tags: ['FLASHLOAN_SOURCE', 'AAVE_V3'],
  },
  '0x7d2768de32b0b80b7a3454c06bdac94a69ddc7a9': {
    label: 'Aave V2 LendingPool',
    sublabel: 'Flash Loan & Lending Market',
    category: 'dex',
    riskScore: 40,
    tags: ['FLASHLOAN_SOURCE', 'AAVE_V2'],
  },

  // CEX Hot Wallets & Custodians
  '0x28c6c06298d514db089934071355e5743bf21d60': {
    label: 'Binance Hot Wallet 14',
    sublabel: 'Centralized Exchange · KYC Endpoint',
    category: 'cex',
    riskScore: 25,
    tags: ['CEX', 'BINANCE', 'FREEZE_POSSIBLE'],
  },
  '0xdfd5293d8e347dfe59e90efd55b2956a1343963d': {
    label: 'Binance Hot Wallet 16',
    sublabel: 'Centralized Exchange · KYC Endpoint',
    category: 'cex',
    riskScore: 25,
    tags: ['CEX', 'BINANCE'],
  },
  '0xf89d7b9c864f589bbf53a82105107622b35eaa40': {
    label: 'Bybit Hot Wallet',
    sublabel: 'Centralized Exchange',
    category: 'cex',
    riskScore: 25,
    tags: ['CEX', 'BYBIT'],
  },
  '0x6cc5f688a315f3dc28a7781717a9a798a59fda7b': {
    label: 'OKX Exchange Wallet',
    sublabel: 'Centralized Exchange · KYC Endpoint',
    category: 'cex',
    riskScore: 25,
    tags: ['CEX', 'OKX'],
  },
  '0xa9d1e08c7793af67e9d92fe308d5697fb81d3e43': {
    label: 'Coinbase 10',
    sublabel: 'Centralized Exchange · US Regulated',
    category: 'cex',
    riskScore: 15,
    tags: ['CEX', 'COINBASE', 'COMPLIANCE'],
  },

  // Famous Real Exploit Wallets
  '0x47666fab8bd0ac7003bce3f5c3585383f09486e2': {
    label: 'Bybit Exploiter (Lazarus)',
    sublabel: 'Primary Attacker EOA · Safe Hijack',
    category: 'attacker',
    riskScore: 100,
    tags: ['EXPLOITER', 'LAZARUS', 'OFAC', 'SAFE_HIJACK'],
  },
  '0x1db92e2eebc8e0c075a02bea49a2935bcd2dfcf4': {
    label: 'Bybit Cold Multisig (Victim)',
    sublabel: 'Compromised Safe 3-of-N Vault',
    category: 'victim',
    riskScore: 95,
    tags: ['VICTIM_VAULT', 'MULTISIG'],
  },
  '0xb66cd966670d962c227b3eaba30a872dbfb995db': {
    label: 'Euler Finance Exploiter',
    sublabel: 'Flash Loan Attacker EOA',
    category: 'attacker',
    riskScore: 99,
    tags: ['EXPLOITER', 'FLASH_LOAN', 'EULER_HACK'],
  },
  '0x098b716b8aaf21512996dc57eb0615e2383e2f96': {
    label: 'Ronin Bridge Exploiter',
    sublabel: 'Validator Key Compromise · Lazarus',
    category: 'attacker',
    riskScore: 100,
    tags: ['EXPLOITER', 'BRIDGE_HACK', 'OFAC'],
  },
};

export function classifyNameHeuristic(
  nameOrTag: string | null | undefined,
  methodName?: string | null
): { category: EntityCategory; tags: string[]; riskScore: number } | null {
  const raw = `${nameOrTag ?? ''} ${methodName ?? ''}`.toLowerCase();
  if (!raw.trim()) return null;

  if (raw.includes('tornado') || raw.includes('railgun') || raw.includes('mixer') || raw.includes('exch')) {
    return { category: 'mixer', tags: ['MIXER', 'PRIVACY'], riskScore: 96 };
  }
  if (
    raw.includes('thorchain') ||
    raw.includes('bridge') ||
    raw.includes('stargate') ||
    raw.includes('across') ||
    raw.includes('wormhole') ||
    raw.includes('layerzero') ||
    raw.includes('synapse') ||
    raw.includes('celer')
  ) {
    return { category: 'bridge', tags: ['BRIDGE', 'CROSS-CHAIN'], riskScore: 74 };
  }
  if (
    raw.includes('uniswap') ||
    raw.includes('1inch') ||
    raw.includes('curve') ||
    raw.includes('sushi') ||
    raw.includes('pancake') ||
    raw.includes('swap') ||
    raw.includes('paraswap') ||
    raw.includes('cow') ||
    raw.includes('balancer') ||
    raw.includes('settler') ||
    raw.includes('odos') ||
    raw.includes('kyber') ||
    raw.includes('aerodrome') ||
    raw.includes('velodrome') ||
    raw.includes('camelot') ||
    raw.includes('bebop') ||
    raw.includes('aggregator')
  ) {
    return { category: 'dex', tags: ['DEX', 'SWAP'], riskScore: 40 };
  }
  if (
    raw.includes('binance') ||
    raw.includes('coinbase') ||
    raw.includes('bybit') ||
    raw.includes('okx') ||
    raw.includes('kraken') ||
    raw.includes('huobi') ||
    raw.includes('htx') ||
    raw.includes('kucoin') ||
    raw.includes('upbit') ||
    raw.includes('bithumb')
  ) {
    return { category: 'cex', tags: ['CEX', 'KYC_EXIT'], riskScore: 28 };
  }
  if (raw.includes('exploiter') || raw.includes('hacker') || raw.includes('heist') || raw.includes('phish')) {
    return { category: 'attacker', tags: ['FLAGGED_ATTACKER'], riskScore: 99 };
  }
  return null;
}

export const CATEGORY_META: Record<
  EntityCategory,
  { labelKo: string; labelEn: string; color: string; bgTint: string; borderTint: string }
> = {
  victim: {
    labelKo: '피해 프로토콜/금고',
    labelEn: 'VICTIM VAULT',
    color: '#e2e8f0',
    bgTint: 'rgba(226, 232, 240, 0.09)',
    borderTint: '#64748b',
  },
  attacker: {
    labelKo: '해커 메인 지갑',
    labelEn: 'ATTACKER EOA',
    color: '#fb923c',
    bgTint: 'rgba(251, 146, 60, 0.13)',
    borderTint: '#fb923c',
  },
  exploit_contract: {
    labelKo: '익스플로잇 컨트랙트',
    labelEn: 'EXPLOIT CONTRACT',
    color: '#f97316',
    bgTint: 'rgba(249, 115, 22, 0.13)',
    borderTint: '#f97316',
  },
  split_router: {
    labelKo: '분산·세탁 라우터',
    labelEn: 'SPLIT LAYER',
    color: '#a78bfa',
    bgTint: 'rgba(167, 139, 250, 0.12)',
    borderTint: '#a78bfa',
  },
  peel_wallet: {
    labelKo: '필체인 경유 지갑',
    labelEn: 'PEEL / SYBIL HOP',
    color: '#38bdf8',
    bgTint: 'rgba(56, 189, 248, 0.11)',
    borderTint: '#38bdf8',
  },
  dex: {
    labelKo: 'DEX 스왑 풀',
    labelEn: 'DEX LIQUIDITY',
    color: '#2dd4bf',
    bgTint: 'rgba(45, 212, 191, 0.11)',
    borderTint: '#2dd4bf',
  },
  bridge: {
    labelKo: '크로스체인 브릿지',
    labelEn: 'CROSS-CHAIN BRIDGE',
    color: '#818cf8',
    bgTint: 'rgba(129, 140, 248, 0.13)',
    borderTint: '#818cf8',
  },
  mixer: {
    labelKo: '프라이버시 믹서',
    labelEn: 'PRIVACY MIXER',
    color: '#34d399',
    bgTint: 'rgba(52, 211, 153, 0.13)',
    borderTint: '#34d399',
  },
  cex: {
    labelKo: '중앙화 거래소 (CEX)',
    labelEn: 'CEX DEPOSIT',
    color: '#f43f5e',
    bgTint: 'rgba(244, 63, 94, 0.13)',
    borderTint: '#f43f5e',
  },
  mev_whitehat: {
    labelKo: 'MEV / 화이트햇 회수',
    labelEn: 'MEV / RECOVERY',
    color: '#facc15',
    bgTint: 'rgba(250, 204, 21, 0.12)',
    borderTint: '#facc15',
  },
  unknown: {
    labelKo: '미식별 컨트랙트/지갑',
    labelEn: 'UNLABELED EOA',
    color: '#94a3b8',
    bgTint: 'rgba(148, 163, 184, 0.09)',
    borderTint: '#475569',
  },
};
