import React, { useState } from 'react';
import { CHAINS } from '../data/knownEntities';
import type { ChainId, IncidentTraceData, SessionLogEntry } from '../types/forensics';

interface SessionLogTerminalProps {
  data: IncidentTraceData;
  logs: SessionLogEntry[];
  liveBlock: number;
  rpcStatus: 'ws-live' | 'rpc-polling' | 'reconnecting';
  isSimulating: boolean;
  onExecuteCommand: (rawCmd: string) => void;
}

export const SessionLogTerminal: React.FC<SessionLogTerminalProps> = ({
  data,
  logs,
  liveBlock,
  rpcStatus,
  isSimulating,
  onExecuteCommand,
}) => {
  const [cmdInput, setCmdInput] = useState('');
  const chainCfg = CHAINS[data.chain as ChainId];

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!cmdInput.trim()) return;
    onExecuteCommand(cmdInput.trim());
    setCmdInput('');
  };

  return (
    <footer className="terminal-footer" aria-label="실시간 추적 세션 로그 및 명령줄">
      {/* Scrolling 4-line Session Log (exact tribute to "session log" in the attached video!) */}
      <div className="session-log-box">
        <div className="session-log-heading">
          <span>session log · live stream</span>
          <span className="session-log-hint">
            명령어 예시: <code>trace eth 0x4766...</code> · <code>replay</code> · <code>preset euler</code> ·{' '}
            <code>live</code>
          </span>
        </div>

        <div className="session-log-rows">
          {logs.slice(0, 5).map((entry) => (
            <div key={entry.id} className="slog-row">
              <span className="slog-time">{entry.time}</span>
              <span className={`slog-actor actor-${entry.actorColor}`}>{entry.actor}</span>
              <span className="slog-msg">{entry.message}</span>
              {entry.metric && <span className="slog-metric">{entry.metric}</span>}
              {entry.route && <span className="slog-route">{entry.route}</span>}
            </div>
          ))}
        </div>
      </div>

      {/* Interactive CLI Prompt Bar (exact tribute to "/app $ claude --model..." in the attached video!) */}
      <form className="cli-prompt-bar" onSubmit={handleSubmit}>
        <span className="cli-cwd">~/trace-ops</span>
        <span className="cli-dollar">$</span>
        <input
          type="text"
          value={cmdInput}
          onChange={(e) => setCmdInput(e.target.value)}
          placeholder={`trace --chain ${data.chain} --wallet ${data.targetAddress.slice(0, 14)}... --follow`}
          aria-label="CLI 명령어 입력"
          className="cli-input"
        />
        <span className="cli-block-cursor" aria-hidden="true">
          █
        </span>
      </form>

      {/* Bottom Telemetry Status Strip */}
      <div className="cli-status-strip">
        <span>
          chain <strong className="text-cyan">[{chainCfg.shortName}]</strong>
        </span>
        <span>
          rpc{' '}
          <strong className={rpcStatus === 'ws-live' ? 'text-emerald' : 'text-orange'}>
            [{rpcStatus === 'ws-live' ? 'wss-streaming' : 'http-polling'}
            {liveBlock > 0 ? ` · #${liveBlock.toLocaleString()}` : ''}]
          </strong>
        </span>
        <span>
          clusters <strong>[{data.nodes.length} nodes / {data.edges.length} edges]</strong>
        </span>
        <span>
          forensic <strong className="text-violet">[{data.forensics.severity}]</strong>
        </span>
        <span>
          stream{' '}
          <strong className={isSimulating ? 'text-orange' : 'text-emerald'}>
            [{isSimulating ? 'live-replay-active' : 'monitoring'}]
          </strong>
        </span>
      </div>
    </footer>
  );
};
