import React, { useEffect, useRef, useState } from 'react';
import {
  Copy,
  Check,
  Cookie,
  ExternalLink,
  Eye,
  EyeOff,
  GitBranchPlus,
  KeyRound,
  MonitorSmartphone,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { CATEGORY_META, CHAINS } from '../data/knownEntities';
import { formatUSD, shortenAddr } from '../services/onchainTracer';
import type { FlowNode, IncidentTraceData } from '../types/forensics';
import { maskApiKeyPreview } from '../utils/browserApiKeyStorage';

function useDialogLightDismissFallback(dialogRef: React.RefObject<HTMLDialogElement | null>) {
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if ('closedBy' in HTMLDialogElement.prototype) return;

    const outside = (e: PointerEvent) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };

    let pressedOutside = false;
    const onDown = (e: PointerEvent) => {
      pressedOutside = outside(e);
    };
    const onUp = (e: PointerEvent) => {
      if (pressedOutside && outside(e)) dialog.close();
    };

    dialog.addEventListener('pointerdown', onDown);
    dialog.addEventListener('pointerup', onUp);
    return () => {
      dialog.removeEventListener('pointerdown', onDown);
      dialog.removeEventListener('pointerup', onUp);
    };
  }, [dialogRef]);
}

interface NodeInspectorDialogProps {
  node: FlowNode | null;
  data: IncidentTraceData;
  isExpanding: boolean;
  onClose: () => void;
  onExpandNode: (node: FlowNode) => void;
  onPivotTarget: (address: string) => void;
}

export const NodeInspectorDialog: React.FC<NodeInspectorDialogProps> = ({
  node,
  data,
  isExpanding,
  onClose,
  onExpandNode,
  onPivotTarget,
}) => {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const [copied, setCopied] = useState(false);

  useDialogLightDismissFallback(dialogRef);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (node) {
      if (!dlg.open) dlg.showModal();
    } else if (dlg.open) {
      dlg.close();
    }
  }, [node]);

  const relatedEdges = node
    ? data.edges.filter((e) => e.source === node.id || e.target === node.id)
    : [];

  const chainCfg = CHAINS[data.chain];
  const catMeta = node ? CATEGORY_META[node.category] : null;

  const copyAddr = async () => {
    if (!node) return;
    await navigator.clipboard.writeText(node.address);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  return (
    <dialog
      ref={dialogRef}
      {...({ closedby: 'any' } as React.DialogHTMLAttributes<HTMLDialogElement>)}
      aria-labelledby="inspector-dialog-title"
      className="tactical-dialog"
      onClose={() => {
        if (dialogRef.current) dialogRef.current.returnValue = '';
        onClose();
      }}
    >
      {node && catMeta && (
        <div className="dlg-inner">
          <div className="dlg-header">
            <div>
              <div className="dlg-cat" style={{ color: catMeta.color }}>
                ● {catMeta.labelKo} ({catMeta.labelEn})
              </div>
              <h2 id="inspector-dialog-title" className="dlg-title">
                {node.label}
              </h2>
            </div>
            <form method="dialog">
              <button type="submit" className="dlg-close-btn" aria-label="창 닫기" autoFocus>
                <X size={16} />
              </button>
            </form>
          </div>

          <div className="dlg-address-bar">
            <code>{node.address}</code>
            <div className="dlg-addr-btns">
              <button type="button" onClick={copyAddr} className="mini-icon-btn">
                {copied ? <Check size={13} className="text-emerald" /> : <Copy size={13} />}
                <span>{copied ? '복사됨' : '주소 복사'}</span>
              </button>
              <a
                href={`${chainCfg.explorerUrl}/address/${node.address}`}
                target="_blank"
                rel="noreferrer"
                className="mini-icon-btn"
              >
                <ExternalLink size={13} />
                <span>익스플로러</span>
              </a>
            </div>
          </div>

          <div className="dlg-kpi-row">
            <div className="dlg-kpi">
              <span>총 거래 볼륨</span>
              <strong className="text-orange">{formatUSD(node.volumeUSD)}</strong>
            </div>
            <div className="dlg-kpi">
              <span>현재 추정 잔고</span>
              <strong>{formatUSD(node.balanceUSD)}</strong>
            </div>
            <div className="dlg-kpi">
              <span>위험도 스코어</span>
              <strong className="text-rose">{node.riskScore} / 100</strong>
            </div>
            <div className="dlg-kpi">
              <span>추적 홉 깊이</span>
              <strong>HOP {node.hopDepth}</strong>
            </div>
          </div>

          {node.tags.length > 0 && (
            <div className="dlg-tags">
              {node.tags.map((t) => (
                <span key={t} className="dlg-tag">
                  #{t}
                </span>
              ))}
            </div>
          )}

          <div className="dlg-edges-section">
            <h3>연결된 자금 흐름 내역 ({relatedEdges.length}건)</h3>
            <div className="dlg-edges-table-wrap">
              <table className="dlg-edges-table">
                <thead>
                  <tr>
                    <th>구분</th>
                    <th>상대방 노드</th>
                    <th>메서드</th>
                    <th>금액</th>
                    <th>트랜잭션</th>
                  </tr>
                </thead>
                <tbody>
                  {relatedEdges.map((edge) => {
                    const isOut = edge.source === node.id;
                    const peerId = isOut ? edge.target : edge.source;
                    const peer = data.nodes.find((n) => n.id === peerId);
                    return (
                      <tr key={edge.id}>
                        <td>
                          <span className={isOut ? 'dir-out' : 'dir-in'}>
                            {isOut ? 'OUT →' : '← IN'}
                          </span>
                        </td>
                        <td>{peer?.label ?? shortenAddr(peerId)}</td>
                        <td>
                          <code>{edge.method}</code>
                        </td>
                        <td>
                          <strong>{formatUSD(edge.amountUSD)}</strong>{' '}
                          <span className="muted-code">({edge.tokenAmount})</span>
                        </td>
                        <td>
                          {/^0x[a-fA-F0-9]{64}$/.test(edge.txHash) ? (
                            <span className="flex-row-gap">
                              <button
                                type="button"
                                className="mini-icon-btn"
                                onClick={() => {
                                  onPivotTarget(edge.txHash);
                                  onClose();
                                }}
                                title="이 트랜잭션 해시의 전체 연관 주소 추적"
                              >
                                Tx 추적
                              </button>
                              <a
                                href={`${chainCfg.explorerUrl}/tx/${edge.txHash}`}
                                target="_blank"
                                rel="noreferrer"
                                className="tx-link"
                              >
                                {shortenAddr(edge.txHash, 4)} ↗
                              </a>
                            </span>
                          ) : edge.txHash.startsWith('0x') && edge.txHash.length > 24 ? (
                            <a
                              href={`${chainCfg.explorerUrl}/tx/${edge.txHash}`}
                              target="_blank"
                              rel="noreferrer"
                              className="tx-link"
                            >
                              {shortenAddr(edge.txHash, 4)} ↗
                            </a>
                          ) : (
                            <code>{shortenAddr(edge.txHash, 4)}</code>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          <div className="dlg-footer-actions">
            <button
              type="button"
              className="bsd-btn bsd-btn-secondary"
              onClick={() => {
                onPivotTarget(node.address);
                onClose();
              }}
            >
              이 주소를 메인 타겟으로 온체인 재추적
            </button>

            <button
              type="button"
              className="bsd-btn bsd-btn-primary"
              disabled={isExpanding}
              onClick={() => onExpandNode(node)}
            >
              <GitBranchPlus size={14} />
              <span>{isExpanding ? '하위 흐름 조회 중...' : '+ 하위 자금 2차 추적 확장'}</span>
            </button>
          </div>
        </div>
      )}
    </dialog>
  );
};

interface SettingsDialogProps {
  open: boolean;
  etherscanKey: string;
  onSaveKey: (key: string) => void;
  onClose: () => void;
}

export const SettingsDialog: React.FC<SettingsDialogProps> = ({
  open,
  etherscanKey,
  onSaveKey,
  onClose,
}) => {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const [draft, setDraft] = useState(etherscanKey);
  const [showKey, setShowKey] = useState(false);

  useDialogLightDismissFallback(dialogRef);

  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (open) {
      if (!dlg.open) dlg.showModal();
    } else if (dlg.open) {
      dlg.close();
    }
  }, [open]);

  const hasSavedKey = Boolean(etherscanKey.trim());

  return (
    <dialog
      ref={dialogRef}
      {...({ closedby: 'any' } as React.DialogHTMLAttributes<HTMLDialogElement>)}
      aria-labelledby="settings-dialog-title"
      className="tactical-dialog tactical-dialog-md"
      onClose={() => {
        if (dialogRef.current) dialogRef.current.returnValue = '';
        onClose();
      }}
    >
      <div className="dlg-inner">
        <div className="dlg-header">
          <div className="flex-row-gap">
            <KeyRound size={16} className="text-orange" />
            <h2 id="settings-dialog-title" className="dlg-title">
              RPC &amp; 멀티체인 API 설정
            </h2>
          </div>
          <form method="dialog">
            <button type="submit" className="dlg-close-btn" aria-label="닫기">
              <X size={16} />
            </button>
          </form>
        </div>

        <p className="dlg-desc">
          Ethereum, Optimism, Avalanche, Solana는 <strong>별도 API 키 없이도</strong>{' '}
          Blockscout·Routescan·PublicNode 실시간 RPC/WebSocket으로 즉시 온체인 조회가 작동합니다.
          Arbitrum, Base, BSC, Polygon의 과거 아카이브 전체 내역까지 깊게 인덱싱하려면 선택적으로
          Etherscan V2 API Key를 입력할 수 있습니다.
        </p>

        <div
          className={`api-storage-status ${hasSavedKey ? 'is-saved' : 'is-empty'}`}
          role="status"
          aria-live="polite"
        >
          <ShieldCheck size={14} className={hasSavedKey ? 'text-emerald' : 'text-muted'} />
          {hasSavedKey ? (
            <span>
              현재 개인 브라우저(쿠키)에 키 저장됨:{' '}
              <code>{maskApiKeyPreview(etherscanKey)}</code>
            </span>
          ) : (
            <span>현재 브라우저에 저장된 API Key 없음 · 기본 공개 RPC 모드 동작 중</span>
          )}
        </div>

        <form
          aria-labelledby="settings-dialog-title"
          onSubmit={(e) => {
            e.preventDefault();
            onSaveKey(draft.trim());
            onClose();
          }}
          className="dlg-form"
        >
          <label htmlFor="etherscan-v2-key">
            Etherscan V2 Multichain API Key (선택사항)
          </label>

          <div className="api-key-input-group">
            <input
              id="etherscan-v2-key"
              name="etherscan_v2_key"
              type={showKey ? 'text' : 'password'}
              placeholder="예: YourEtherscanV2ApiKeyToken..."
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              aria-describedby="etherscan-cookie-notice"
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              enterKeyHint="done"
              autoFocus
            />
            <button
              type="button"
              className="api-key-visibility-btn"
              aria-pressed={showKey}
              aria-label={showKey ? 'API Key 숨기기' : 'API Key 화면에 표시'}
              aria-describedby="etherscan-toggle-warning"
              onClick={() => setShowKey((prev) => !prev)}
              title={showKey ? '숨기기' : '입력값 보기'}
            >
              {showKey ? <EyeOff size={15} /> : <Eye size={15} />}
              <span>{showKey ? '숨김' : '보기'}</span>
            </button>
            <span id="etherscan-toggle-warning" className="sr-only">
              주의: 활성화하면 입력한 API Key가 화면에 평문으로 표시됩니다.
            </span>
          </div>

          <aside
            id="etherscan-cookie-notice"
            className="browser-cookie-notice"
            aria-label="개인 브라우저 저장 및 쿠키 사용 안내"
          >
            <div className="cookie-notice-title">
              <Cookie size={14} className="text-cyan" />
              <strong>개인 브라우저 저장 및 쿠키(Cookie) 사용 안내</strong>
            </div>
            <ul className="cookie-notice-list">
              <li>
                입력하신 API Key는 외부 서버로 전송·저장되지 않으며,{' '}
                <strong>현재 접속 중인 개인 브라우저에만 저장되고 쿠키(Cookie) 및 로컬 스토리지를 사용</strong>
                하여 설정을 유지합니다.
              </li>
              <li>
                <MonitorSmartphone size={12} className="inline-notice-icon" /> 계정 간 서버 동기화를
                하지 않으므로,{' '}
                <strong>다른 디바이스(PC·모바일) 또는 다른 브라우저에서 접속할 경우 새로 입력</strong>
                해야 할 수 있습니다.
              </li>
              <li>
                브라우저의 쿠키·사이트 데이터를 삭제하거나 시크릿(프라이빗) 창을 닫으면 저장된 키도
                함께 초기화됩니다.
              </li>
            </ul>
          </aside>

          <div className="dlg-footer-actions dlg-footer-between">
            <div>
              {(hasSavedKey || draft.trim().length > 0) && (
                <button
                  type="button"
                  className="bsd-btn bsd-btn-danger-ghost"
                  onClick={() => {
                    setDraft('');
                    onSaveKey('');
                    onClose();
                  }}
                >
                  <Trash2 size={13} />
                  <span>브라우저 저장 키 삭제</span>
                </button>
              )}
            </div>
            <div className="dlg-footer-right">
              <button type="button" className="bsd-btn bsd-btn-secondary" onClick={onClose}>
                취소
              </button>
              <button type="submit" className="bsd-btn bsd-btn-primary">
                개인 브라우저에 저장
              </button>
            </div>
          </div>
        </form>
      </div>
    </dialog>
  );
};
