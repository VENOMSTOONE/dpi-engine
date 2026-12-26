import { useMemo } from 'react';
import type { AnalysisReport } from '../types';
import { formatBytes } from '../utils/format';

interface AnalyticsViewProps {
  report: AnalysisReport | null;
  hasReport: boolean;
  hasFilteredPcap: boolean;
  onExportJson: () => void;
  onExportPcap: () => void;
}

export function AnalyticsView({
  report,
  hasReport,
  hasFilteredPcap,
  onExportJson,
  onExportPcap,
}: AnalyticsViewProps) {
  const maxAppBytes = useMemo(() => {
    if (!report || report.apps.length === 0) return 1;
    return Math.max(...report.apps.map((a) => a.bytes), 1);
  }, [report]);

  const protocolStats = useMemo(() => {
    if (!report) return [];
    const map = new Map<string, { protocol: string; flows: number; packets: number; bytes: number }>();
    for (const f of report.flows) {
      const cur = map.get(f.protocol) || { protocol: f.protocol, flows: 0, packets: 0, bytes: 0 };
      cur.flows += 1;
      cur.packets += f.total_packets;
      cur.bytes += f.total_bytes;
      map.set(f.protocol, cur);
    }
    return Array.from(map.values()).sort((a, b) => b.bytes - a.bytes);
  }, [report]);

  const totalBytes = report ? report.summary.total_bytes : 0;
  const allowedBytes = report ? report.summary.allowed_bytes : 0;
  const blockedBytes = report ? report.summary.blocked_bytes : 0;
  const allowedPct = totalBytes > 0 ? Math.round((allowedBytes / totalBytes) * 100) : 0;
  const blockedPct = totalBytes > 0 ? 100 - allowedPct : 0;

  return (
    <div className="analytics-stack">
      <div className="analytics-grid">
        <section className="panel" aria-label="Application traffic distribution">
          <div className="panel-header">
            <h2 className="panel-title">Traffic by Application</h2>
            <span className="panel-count mono">
              {report ? `${report.apps.length} apps` : '0 apps'}
            </span>
          </div>
          <div className="panel-body">
            {!report || report.apps.length === 0 ? (
              <p className="muted-note">No application data available.</p>
            ) : (
              <div className="bar-list">
                {report.apps.map((a) => {
                  const pct = Math.max(2, Math.round((a.bytes / maxAppBytes) * 100));
                  const share = totalBytes > 0 ? ((a.bytes / totalBytes) * 100).toFixed(1) : '0.0';
                  return (
                    <div className="bar-row" key={a.app}>
                      <span className="bar-name">{a.app}</span>
                      <div className="bar-track">
                        <div className="bar-fill" style={{ width: `${pct}%` }} />
                      </div>
                      <span className="bar-meta mono">
                        {`${formatBytes(a.bytes)} (${share}%) · ${a.flows}f`}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </section>

        <div className="analytics-side">
          <section className="panel" aria-label="Allowed vs blocked traffic">
            <div className="panel-header">
              <h2 className="panel-title">Allowed vs Blocked</h2>
              <span className="panel-count mono">{formatBytes(totalBytes)}</span>
            </div>
            <div className="panel-body">
              {!report || totalBytes === 0 ? (
                <p className="muted-note">No traffic data available.</p>
              ) : (
                <>
                  <div className="split-bar" role="img" aria-label={`Allowed ${allowedPct}%, Blocked ${blockedPct}%`}>
                    <div className="split-bar-allow" style={{ width: `${allowedPct}%` }} />
                    <div className="split-bar-block" style={{ width: `${blockedPct}%` }} />
                  </div>
                  <div className="split-legend">
                    <div className="legend-item">
                      <span className="legend-swatch is-allow" />
                      <span>Allowed</span>
                      <span className="mono">{`${formatBytes(allowedBytes)} · ${report.summary.allowed_packets.toLocaleString()} pkts (${allowedPct}%)`}</span>
                    </div>
                    <div className="legend-item">
                      <span className="legend-swatch is-block" />
                      <span>Blocked</span>
                      <span className="mono">{`${formatBytes(blockedBytes)} · ${report.summary.blocked_packets.toLocaleString()} pkts (${blockedPct}%)`}</span>
                    </div>
                  </div>
                </>
              )}
            </div>
          </section>

          <section className="panel" aria-label="Protocol distribution">
            <div className="panel-header">
              <h2 className="panel-title">Protocol Distribution</h2>
              <span className="panel-count mono">
                {`${protocolStats.length} protocols`}
              </span>
            </div>
            <div className="panel-body">
              {protocolStats.length === 0 ? (
                <p className="muted-note">No protocol data available.</p>
              ) : (
                <div className="bar-list">
                  {protocolStats.map((p) => {
                    const share = totalBytes > 0 ? Math.round((p.bytes / totalBytes) * 100) : 0;
                    return (
                      <div className="bar-row bar-row-compact" key={p.protocol}>
                        <span className="mono bar-name">{p.protocol}</span>
                        <div className="bar-track">
                          <div className="bar-fill" style={{ width: `${Math.max(2, share)}%` }} />
                        </div>
                        <span className="bar-meta mono">
                          {`${formatBytes(p.bytes)} · ${p.flows}f`}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </section>
        </div>
      </div>

      <section className="panel" aria-label="Export capture outputs">
        <div className="panel-header">
          <h2 className="panel-title">Export Outputs</h2>
          <span className="panel-count mono">Offline artifacts</span>
        </div>
        <div className="export-row">
          <p className="muted-note">
            Download the deterministic JSON flow report or a filtered classic PCAP containing only
            allowed packets.
          </p>
          <div className="export-row-actions">
            <button type="button" className="btn" disabled={!hasReport} onClick={onExportJson}>
              Download JSON Report
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={!hasFilteredPcap}
              onClick={onExportPcap}
            >
              Download Filtered PCAP
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
