import type { AnalysisSummary } from '../types';
import { formatBytes } from '../utils/format';

interface StatsStripProps {
  summary: AnalysisSummary | null;
}

export function StatsStrip({ summary }: StatsStripProps) {
  const totalPackets = summary ? summary.total_packets : 0;
  const totalFlows = summary ? summary.total_flows : 0;
  const totalBytes = summary ? summary.total_bytes : 0;
  const blockedFlows = summary ? summary.blocked_flows : 0;
  const blockedPackets = summary ? summary.blocked_packets : 0;

  return (
    <section className="stats-grid" aria-label="Capture statistics">
      <div className="stat-cell">
        <div className="stat-label">Total Packets</div>
        <div className="stat-value mono">{totalPackets.toLocaleString()}</div>
      </div>
      <div className="stat-cell">
        <div className="stat-label">Total Flows</div>
        <div className="stat-value mono">{totalFlows.toLocaleString()}</div>
      </div>
      <div className="stat-cell">
        <div className="stat-label">Total Bytes</div>
        <div className="stat-value mono">{formatBytes(totalBytes)}</div>
      </div>
      <div className="stat-cell">
        <div className="stat-label">Blocked Flows</div>
        <div className={`stat-value mono ${blockedFlows > 0 ? 'tone-danger' : ''}`}>
          {blockedFlows.toLocaleString()}
          {blockedPackets > 0 && (
            <span className="stat-sub"> ({blockedPackets.toLocaleString()} pkts)</span>
          )}
        </div>
      </div>
    </section>
  );
}
