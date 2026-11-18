# TRACE//OPS — On-Chain Exploit Fund-Flow & Vulnerability Forensics Platform

온체인 익스플로잇(해킹) 발생 시 **체인(Chain)**과 **공격자 지갑 주소(또는 트랜잭션 해시)**를 입력하면 자금 세탁 흐름을 **실시간 파티클 애니메이션 흐름도(Flow Topology)**와 **인터랙티브 클러스터 버블맵(Bubble Cluster Map)**으로 시각화하고, **어떤 취약점·메커니즘으로 자금을 탈취했는지** 역분석해 주는 포렌식 플랫폼입니다.

---

## 주요 기능 (Key Features)

1. **멀티체인 실시간 온체인 추적 (Zero-Config On-Chain Indexing & Live Watch)**
   - **지원 네트워크**: Ethereum, Arbitrum One, Base, OP Mainnet, BNB Smart Chain, Polygon PoS, Avalanche C-Chain, Solana Mainnet.
   - **무설정 즉시 실행**: Blockscout v2, Routescan, PublicNode JSON-RPC 및 WebSocket(`newHeads`)과 직접 통신하여 별도 API 키 없이도 트랜잭션·내부 호출(Internal Call)·토큰 전송 내역 조회 및 실시간 블록 감시를 수행합니다.
   - **선택적 아카이브 확장**: 우측 상단 `API 설정`에서 Etherscan V2 API Key를 등록하면 L2/EVM 전 체인 과거 아카이브 내역까지 깊게 인덱싱합니다.

2. **실시간 애니메이션 자금 흐름도 (`FLOW TOPOLOGY`)**
   - 공격 원점(`Origin / Victim`) → 분산 세탁 계층(`SPLIT · laundering layer`, 채널별 실시간 비율 바 및 홉 카운터) → 병렬 경유 클러스터(`DEX`, `Bridge`, `Mixer`, `Peel Chain`) → 최종 종착지(`CEX / Recovery`) 및 플래시론·순환 루프를 60fps 직교 파티클 애니메이션으로 표시합니다.

3. **인터랙티브 클러스터 버블맵 (`BUBBLE CLUSTER MAP`)**
   - 지갑 거래 규모(USD)에 비례하는 물리 엔진 버블, 엔티티 군집 궤도 링, 곡선 자금 이동 입자 애니메이션, 마우스 휠 줌/패닝/개별 버블 드래그 및 `HOP DEPTH` 필터를 제공합니다.
   - 버블 클릭 후 **`+ 2차 하위 지갑 추적 확장`**을 실행하면 해당 경유 지갑의 하위 온체인 트랜잭션을 재귀 조회해 그래프에 즉시 추가합니다.

4. **탈취 수법 및 근본 취약점 역분석 (`FORENSIC AI` & `EXPLOIT FORENSICS`)**
   - 좌측 `FORENSIC AI` 사이드바에서 공격 벡터 분류, 핵심 메커니즘 요약, 공격 킬체인 진행 단계를 실시간으로 표시합니다.
   - `EXPLOIT FORENSICS` 탭에서 단계별 공격 시나리오, 내부 콜 트레이스(`DELEGATECALL`, `FLASHLOAN`, `CALL` 및 취약점 트리거 지점), **취약 컨트랙트 코드 vs 보안 패치 코드 비교**, 탈취 자산 포트폴리오 및 대응 가이드를 제공합니다.

5. **실제 대형 해킹 프리셋 & 하단 터미널 CLI 제어**
   - Bybit Safe 멀티시그 슬롯 덮어쓰기, Euler 플래시론 자기청산, Radiant 무한 승인 드레인, Curve Vyper 컴파일러 재진입, Solana 브릿지 Sysvar 위조 등 대표 사례를 원클릭으로 분석할 수 있습니다.
   - 하단 `~/trace-ops $` 프롬프트에서 `trace eth 0x4766...`, `preset euler`, `live`, `bubble`, `forensics` 명령어로 빠른 제어가 가능합니다.

---

## 시작하기 (Getting Started)

```bash
# 의존성 설치
npm install

# 개발 서버 실행 (http://127.0.0.1:5173)
npm run dev

# 린트 검사 및 프로덕션 빌드 검증
npm run lint
npm run build
```

---

## 프로젝트 구조 (Directory Structure)

```text
exploit-trace-ops/
├─ public/
│  └─ favicon.svg
├─ src/
│  ├─ components/
│  │  ├─ FlowTopologyCanvas.tsx      # 60fps 파티클 애니메이션 자금 흐름도
│  │  ├─ BubbleClusterMap.tsx        # 물리 엔진 클러스터 버블맵 & 2차 홉 확장
│  │  ├─ ForensicAdvisorSidebar.tsx  # 좌측 실시간 포렌식 요약 & 킬체인 패널
│  │  ├─ ExploitForensicsPanel.tsx   # 탈취 메커니즘·콜트레이스·취약/패치 코드 비교
│  │  ├─ NodeInspectorDialog.tsx     # 노드 상세 인스펙터 및 멀티체인 API 설정 모달
│  │  └─ SessionLogTerminal.tsx      # 실시간 세션 로그 스트림 & CLI 명령줄
│  ├─ data/
│  │  ├─ knownEntities.ts            # 체인 RPC/인덱서 설정 및 믹서·브릿지·DEX·CEX 엔티티 DB
│  │  └─ presetIncidents.ts          # 주요 실제 해킹 사례 포렌식 데이터셋
│  ├─ services/
│  │  └─ onchainTracer.ts            # 실시간 온체인 인덱싱, 2차 홉 확장, WebSocket 블록 워처
│  ├─ types/
│  │  └─ forensics.ts                # 포렌식 그래프·트레이스 도메인 타입 정의
│  ├─ App.tsx
│  ├─ App.css
│  ├─ index.css
│  └─ main.tsx
├─ index.html
├─ package.json
└─ vite.config.ts
```

---

## 기술 스택 (Tech Stack)

- **Frontend**: React 19, TypeScript, Vite 8
- **Visualization**: High-DPI HTML5 2D Canvas (Orthogonal Particle Router + Custom Force-Directed Cluster Physics Engine)
- **On-Chain Data**: Blockscout REST API v2, Routescan API, Solana/EVM JSON-RPC & WebSocket (`newHeads`), Optional Etherscan V2 API
