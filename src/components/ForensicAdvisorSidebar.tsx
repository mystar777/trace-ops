import React from 'react';
import { Code2, ShieldAlert } from 'lucide-react';
import { formatUSD } from '../services/onchainTracer';
import type { IncidentTraceData } from '../types/forensics';

interface ForensicAdvisorSidebarProps {
  data: IncidentTraceData;
  pulseTick: number;
  onOpenForensicsTab: () => void;
}

export const ForensicAdvisorSidebar: React.FC<ForensicAdvisorSidebarProps> = ({
  data,
  pulseTick,
  onOpenForensicsTab,
}) => {
  const { forensics } = data;
  const adviceIndex =
    forensics.advisorQuickAdvice.length > 0
      ? pulseTick % forensics.advisorQuickAdvice.length
      : 0;
  const activeFinding = forensics.advisorQuickAdvice[adviceIndex] ?? '> analyzing call trace...';

  return (
    <aside className="advisor-sidebar" aria-label="포렌식 탈취 분석 엔진">
      <div className="advisor-header">
        <div className="advisor-title-row">
          <span className="status-dot dot-violet" />
          <span className="advisor-title">FORENSIC AI</span>
        </div>
        <div className="advisor-subtitle">exploit analyzer · on-call</div>
      </div>

      <div className="advisor-divider" />

      <div className="advisor-vector-block">
        <div className="advisor-section-label">detected vector:</div>
        <div className="advisor-vector-title">{forensics.attackTitle}</div>
        <div className="advisor-badges">
          <span className={`sev-badge sev-${forensics.severity.toLowerCase()}`}>
            {forensics.severity}
          </span>
          <span className="conf-badge">conf {forensics.confidence}%</span>
        </div>
      </div>

      <div className="advisor-finding-block">
        <div className="advisor-section-label">key mechanism:</div>
        <div className="advisor-typewriter" key={adviceIndex}>
          {activeFinding}
        </div>
      </div>

      <div className="advisor-stats-block">
        <div className="advisor-stat-row">
          <span>drained</span>
          <strong className="text-orange">{formatUSD(data.totalStolenUSD)}</strong>
        </div>
        <div className="advisor-stat-row">
          <span>txs read</span>
          <strong>{data.scannedTxCount.toLocaleString()}</strong>
        </div>
        <div className="advisor-stat-row">
          <span>hops traced</span>
          <strong>{data.hopsCount.toLocaleString()}</strong>
        </div>
        <div className="advisor-stat-row">
          <span>laundered</span>
          <strong className="text-emerald">{data.launderedPct.toFixed(1)}%</strong>
        </div>
      </div>

      <div className="advisor-divider" />

      <div className="advisor-killchain" aria-label="공격 킬체인 단계">
        {forensics.killChain.map((stage, idx) => {
          const isHighlighted =
            stage.status === 'active' ||
            (pulseTick % forensics.killChain.length === idx && stage.status === 'done');
          return (
            <div
              key={stage.id}
              className={`kc-item ${isHighlighted ? 'kc-highlighted' : ''} kc-${stage.status}`}
            >
              <span className="kc-bullet">
                {stage.status === 'done' || isHighlighted ? '●' : '○'}
              </span>
              <div className="kc-text">
                <div className="kc-label">{stage.label}</div>
                <div className="kc-detail">{stage.detailKo}</div>
              </div>
            </div>
          );
        })}
      </div>

      <div className="advisor-footer">
        <p className="advisor-note">
          콜트레이스·내부호출·이벤트 로그를 역분석해 정확한 탈취 수법을 도출합니다.
        </p>
        <button
          type="button"
          className="advisor-cta-btn"
          onClick={onOpenForensicsTab}
        >
          <Code2 size={14} />
          <span>탈취 수법 & 취약 코드 상세보기</span>
          <ShieldAlert size={13} />
        </button>
      </div>
    </aside>
  );
};
