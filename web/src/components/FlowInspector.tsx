import type { FlowRecord } from '../types';
import {
  formatBytes,
  formatDomainSource,
  formatTcpFlags,
  formatTimestamp,
} from '../utils/format';

interface FlowInspectorProps {
  flow: FlowRecord | null;
  busy: boolean;
  isExactDomainBlocked: boolean;
  onBlockDomain: (domain: string) => void;
  onUnblockDomain: (domain: string) => void;
}

export function FlowInspector({
  flow,
  busy,
  isExactDomainBlocked,
  onBlockDomain,
  onUnblockDomain,
}: FlowInspectorProps) {
  return (
    <aside className="panel inspector-panel" aria-label="Selected flow inspector">
      <div className="panel-header">
        <h2 className="panel-title">Flow Inspector</h2>
        {flow && (
          <span className={`status-tag ${flow.blocked ? 'is-blocked' : 'is-allowed'}`}>
            {flow.blocked ? 'Blocked' : 'Allowed'}
          </span>
        )}
      </div>

      <div className="inspector-body">
        {!flow ? (
          <p className="muted-note">Select a flow row to inspect packet metadata and policy.</p>
        ) : (
          <>
            <div className="inspector-section">
              <div className="inspector-section-label">Endpoints</div>
              <dl className="kv-list">
                <dt>Client</dt>
                <dd className="mono">{`${flow.client_ip}:${flow.client_port}`}</dd>
                <dt>Server</dt>
                <dd className="mono">{`${flow.server_ip}:${flow.server_port}`}</dd>
                <dt>Protocol</dt>
                <dd className="mono">{flow.protocol}</dd>
              </dl>
            </div>

            <div className="inspector-section">
              <div className="inspector-section-label">Identification</div>
              <dl className="kv-list">
                <dt>Domain</dt>
                <dd className="mono">{flow.domain || '—'}</dd>
                <dt>Method</dt>
                <dd>{formatDomainSource(flow.domain_source)}</dd>
                <dt>Application</dt>
                <dd>{flow.app}</dd>
              </dl>
            </div>

            <div className="inspector-section">
              <div className="inspector-section-label">Traffic</div>
              <dl className="kv-list">
                <dt>Forward</dt>
                <dd className="mono">{`${flow.packets_fwd} pkts · ${formatBytes(flow.bytes_fwd)}`}</dd>
                <dt>Reverse</dt>
                <dd className="mono">{`${flow.packets_rev} pkts · ${formatBytes(flow.bytes_rev)}`}</dd>
                <dt>TCP Flags</dt>
                <dd className="mono">
                  {flow.protocol === 'TCP' ? formatTcpFlags(flow.tcp_flags) : '—'}
                </dd>
                <dt>First Seen</dt>
                <dd className="mono">{formatTimestamp(flow.first_ts_sec, flow.first_ts_subsec)}</dd>
                <dt>Last Seen</dt>
                <dd className="mono">{formatTimestamp(flow.last_ts_sec, flow.last_ts_subsec)}</dd>
              </dl>
            </div>

            <div className="inspector-section inspector-policy">
              <div className="inspector-section-label">Policy</div>
              <dl className="kv-list">
                <dt>Decision</dt>
                <dd className={`mono ${flow.blocked ? 'tone-danger' : 'tone-success'}`}>
                  {flow.block_reason || 'allowed'}
                </dd>
              </dl>

              {flow.domain && (
                <div className="inspector-action-row">
                  {isExactDomainBlocked ? (
                    <button
                      type="button"
                      className="btn btn-subtle"
                      disabled={busy}
                      onClick={() => onUnblockDomain(flow.domain)}
                    >
                      Unblock domain
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-danger-outline"
                      disabled={busy}
                      onClick={() => onBlockDomain(flow.domain)}
                    >
                      Block domain
                    </button>
                  )}
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </aside>
  );
}
