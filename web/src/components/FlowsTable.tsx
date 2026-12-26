import React from 'react';
import type { FlowRecord } from '../types';
import { formatBytes } from '../utils/format';

interface FlowsTableProps {
  flows: FlowRecord[];
  totalFlows: number;
  truncated: boolean;
  hasReport: boolean;
  search: string;
  onSearchChange: (val: string) => void;
  protoFilter: string;
  onProtoFilterChange: (val: string) => void;
  appFilter: string;
  onAppFilterChange: (val: string) => void;
  appOptions: string[];
  statusFilter: string;
  onStatusFilterChange: (val: string) => void;
  selectedIndex: number;
  onSelectIndex: (idx: number) => void;
}

export function FlowsTable({
  flows,
  totalFlows,
  truncated,
  hasReport,
  search,
  onSearchChange,
  protoFilter,
  onProtoFilterChange,
  appFilter,
  onAppFilterChange,
  appOptions,
  statusFilter,
  onStatusFilterChange,
  selectedIndex,
  onSelectIndex,
}: FlowsTableProps) {
  const handleKeyDown = (e: React.KeyboardEvent<HTMLTableRowElement>, idx: number) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      onSelectIndex(Math.min(idx + 1, flows.length - 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      onSelectIndex(Math.max(idx - 1, 0));
    }
  };

  const hasFilters =
    search.trim() !== '' ||
    protoFilter !== 'ALL' ||
    appFilter !== 'ALL' ||
    statusFilter !== 'ALL';

  const clearFilters = () => {
    onSearchChange('');
    onProtoFilterChange('ALL');
    onAppFilterChange('ALL');
    onStatusFilterChange('ALL');
  };

  return (
    <section className="panel" aria-label="Network flows">
      <div className="panel-header">
        <div className="panel-title-group">
          <h2 className="panel-title">Network Flows</h2>
          <span className="panel-count mono">
            {`${flows.length} / ${totalFlows}`}
            {truncated ? ' · truncated' : ''}
          </span>
        </div>
        {hasFilters && (
          <button type="button" className="btn-link" onClick={clearFilters}>
            Clear filters
          </button>
        )}
      </div>

      <div className="filter-bar">
        <input
          type="text"
          className="ctrl-input filter-search"
          placeholder="Search IP, port, domain, or application..."
          aria-label="Search flows"
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
        />
        <select
          className="ctrl-select"
          aria-label="Filter by protocol"
          value={protoFilter}
          onChange={(e) => onProtoFilterChange(e.target.value)}
        >
          <option value="ALL">All protocols</option>
          <option value="TCP">TCP</option>
          <option value="UDP">UDP</option>
        </select>
        <select
          className="ctrl-select"
          aria-label="Filter by application"
          value={appFilter}
          onChange={(e) => onAppFilterChange(e.target.value)}
        >
          <option value="ALL">All applications</option>
          {appOptions.map((app) => (
            <option key={app} value={app}>
              {app}
            </option>
          ))}
        </select>
        <select
          className="ctrl-select"
          aria-label="Filter by status"
          value={statusFilter}
          onChange={(e) => onStatusFilterChange(e.target.value)}
        >
          <option value="ALL">All status</option>
          <option value="ALLOWED">Allowed</option>
          <option value="BLOCKED">Blocked</option>
        </select>
      </div>

      <div className="table-scroll">
        <table className="data-table">
          <thead>
            <tr>
              <th>Source</th>
              <th>Destination</th>
              <th>Protocol</th>
              <th>Domain</th>
              <th>Application</th>
              <th className="col-num">Packets</th>
              <th className="col-num">Bytes</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {flows.length === 0 ? (
              <tr>
                <td colSpan={8} className="empty-state">
                  {hasReport
                    ? 'No flows match the active search or filters.'
                    : 'Loading sample capture...'}
                </td>
              </tr>
            ) : (
              flows.map((f, idx) => {
                const isSelected = idx === selectedIndex;
                return (
                  <tr
                    key={`${f.protocol}-${f.client_ip}:${f.client_port}-${f.server_ip}:${f.server_port}`}
                    className={isSelected ? 'is-selected' : ''}
                    tabIndex={0}
                    aria-selected={isSelected}
                    onClick={() => onSelectIndex(idx)}
                    onKeyDown={(e) => handleKeyDown(e, idx)}
                  >
                    <td className="mono">{`${f.client_ip}:${f.client_port}`}</td>
                    <td className="mono">{`${f.server_ip}:${f.server_port}`}</td>
                    <td className="mono muted">{f.protocol}</td>
                    <td className="mono">{f.domain || '—'}</td>
                    <td>{f.app}</td>
                    <td className="col-num mono">{f.total_packets.toLocaleString()}</td>
                    <td className="col-num mono">{formatBytes(f.total_bytes)}</td>
                    <td>
                      <span className={`status-tag ${f.blocked ? 'is-blocked' : 'is-allowed'}`}>
                        {f.blocked ? 'Blocked' : 'Allowed'}
                      </span>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
