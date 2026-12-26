import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  DEFAULT_RULES_JSON,
  GITHUB_URL,
  MAX_PCAP_BYTES,
  NATIVE_BENCHMARKS,
} from './constants';
import type { AnalysisReport, FlowRecord, WorkerResponse } from './types';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function formatTcpFlags(mask: number): string {
  if (mask === 0) return '-';
  const names: string[] = [];
  if (mask & 0x01) names.push('FIN');
  if (mask & 0x02) names.push('SYN');
  if (mask & 0x04) names.push('RST');
  if (mask & 0x08) names.push('PSH');
  if (mask & 0x10) names.push('ACK');
  if (mask & 0x20) names.push('URG');
  return names.join(' ');
}

function formatTimestamp(sec: number, subsec: number): string {
  const date = new Date(sec * 1000);
  const iso = Number.isNaN(date.getTime())
    ? String(sec)
    : date.toISOString().replace('T', ' ').replace('Z', '');
  return `${iso} (+${subsec}us)`;
}

function downloadBlob(data: BlobPart, filename: string, mime: string) {
  const blob = new Blob([data], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

interface EditableRules {
  app_rules?: Array<{ pattern: string; app: string }>;
  block_ips?: string[];
  block_domains?: string[];
  block_apps?: string[];
}

const SAMPLES = [
  { id: 'sample_dpi.pcap', label: 'sample_dpi.pcap' },
];

export function App() {
  const workerRef = useRef<Worker | null>(null);
  const reqIdRef = useRef(0);
  const exportRef = useRef<HTMLDivElement | null>(null);

  const [sampleId, setSampleId] = useState<string>(SAMPLES[0].id);
  const [pcapBytes, setPcapBytes] = useState<Uint8Array | null>(null);
  const [sourceName, setSourceName] = useState<string>('');
  const [rulesText, setRulesText] = useState<string>(DEFAULT_RULES_JSON);
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [reportJson, setReportJson] = useState<string>('');
  const [filteredPcap, setFilteredPcap] = useState<Uint8Array | null>(null);
  const [status, setStatus] = useState<string>('Loading sample...');
  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string>('');
  const [exportOpen, setExportOpen] = useState<boolean>(false);

  // Filters
  const [search, setSearch] = useState<string>('');
  const [protoFilter, setProtoFilter] = useState<string>('ALL');
  const [appFilter, setAppFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [selectedIndex, setSelectedIndex] = useState<number>(0);

  const runAnalysis = useCallback((bytes: Uint8Array, rules: string, label: string) => {
    if (!workerRef.current) return;
    setBusy(true);
    setError('');
    setStatus(`Analyzing ${label}...`);
    const id = ++reqIdRef.current;
    const copy = bytes.slice();
    workerRef.current.postMessage({ id, pcapBytes: copy, rulesJson: rules }, [copy.buffer]);
  }, []);

  const loadSample = useCallback(
    async (filename: string, rules: string) => {
      try {
        setError('');
        setStatus(`Loading ${filename}...`);
        const base = import.meta.env.BASE_URL || './';
        const resp = await fetch(`${base}samples/${filename}`);
        if (!resp.ok) {
          throw new Error(`Failed to fetch ${filename} (HTTP ${resp.status})`);
        }
        const buf = new Uint8Array(await resp.arrayBuffer());
        setPcapBytes(buf);
        setSourceName(filename);
        runAnalysis(buf, rules, filename);
      } catch (e) {
        setError(e instanceof Error ? e.message : 'Failed to load sample.');
        setStatus('Error');
      }
    },
    [runAnalysis]
  );

  // Initialize Web Worker and auto-load default sample on first visit.
  useEffect(() => {
    const worker = new Worker(new URL('./dpi.worker.ts', import.meta.url), {
      type: 'module',
    });
    workerRef.current = worker;

    worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
      const msg = event.data;
      if (msg.id !== reqIdRef.current) return;
      setBusy(false);

      if (msg.error) {
        setError(msg.error);
        setStatus('Error');
        return;
      }

      try {
        const parsed = JSON.parse(msg.reportJson) as AnalysisReport;
        setReport(parsed);
        setReportJson(msg.reportJson);
        setFilteredPcap(msg.filteredPcap);
        setSelectedIndex((prev) =>
          parsed.flows.length === 0 ? 0 : Math.min(prev, parsed.flows.length - 1)
        );
        if (!parsed.ok) {
          setError(parsed.error || 'Analysis failed.');
          setStatus('Error');
        } else {
          setError('');
          setStatus('Ready');
        }
      } catch (e) {
        setError(e instanceof Error ? e.message : 'Failed to parse report JSON.');
        setStatus('Error');
      }
    };

    worker.onerror = (err) => {
      setBusy(false);
      setError(err.message || 'Web Worker error.');
      setStatus('Error');
    };

    void loadSample(SAMPLES[0].id, DEFAULT_RULES_JSON);

    return () => {
      worker.terminate();
      workerRef.current = null;
    };
  }, [loadSample]);

  // Close export menu when clicking outside
  useEffect(() => {
    if (!exportOpen) return;
    const onDown = (e: MouseEvent) => {
      if (exportRef.current && !exportRef.current.contains(e.target as Node)) {
        setExportOpen(false);
      }
    };
    document.addEventListener('mousedown', onDown);
    return () => document.removeEventListener('mousedown', onDown);
  }, [exportOpen]);

  const handleSampleChange = (e: React.ChangeEvent<HTMLSelectElement>) => {
    const id = e.target.value;
    setSampleId(id);
    if (id) {
      void loadSample(id, rulesText);
    }
  };

  const handleUpload = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;

    if (file.size > MAX_PCAP_BYTES) {
      setError(`File "${file.name}" is ${formatBytes(file.size)}, exceeding the 20 MB limit.`);
      return;
    }

    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      setSampleId('');
      setPcapBytes(buf);
      setSourceName(file.name);
      runAnalysis(buf, rulesText, file.name);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to read file.');
    }
  };

  const handleApplyRules = () => {
    if (!pcapBytes) {
      setError('Load a sample or upload a PCAP first.');
      return;
    }
    runAnalysis(pcapBytes, rulesText, sourceName || 'capture.pcap');
  };

  const handleResetRules = () => {
    setRulesText(DEFAULT_RULES_JSON);
    if (pcapBytes) {
      runAnalysis(pcapBytes, DEFAULT_RULES_JSON, sourceName || 'capture.pcap');
    }
  };

  const handleBlockDomain = (domain: string) => {
    const clean = domain.trim().toLowerCase();
    if (!clean) return;

    let parsed: EditableRules;
    try {
      parsed = JSON.parse(rulesText) as EditableRules;
    } catch {
      setError('Fix JSON syntax in the rules editor before using quick block.');
      return;
    }

    const list = Array.isArray(parsed.block_domains) ? [...parsed.block_domains] : [];
    if (!list.some((d) => d.toLowerCase() === clean)) {
      list.push(clean);
    }
    parsed.block_domains = list;
    const nextJson = JSON.stringify(parsed, null, 2);
    setRulesText(nextJson);
    if (pcapBytes) {
      runAnalysis(pcapBytes, nextJson, sourceName || 'capture.pcap');
    }
  };

  const handleUnblockDomain = (domain: string) => {
    const clean = domain.trim().toLowerCase();
    if (!clean) return;

    let parsed: EditableRules;
    try {
      parsed = JSON.parse(rulesText) as EditableRules;
    } catch {
      setError('Fix JSON syntax in the rules editor before updating rules.');
      return;
    }

    const list = Array.isArray(parsed.block_domains) ? parsed.block_domains : [];
    parsed.block_domains = list.filter((d) => d.toLowerCase() !== clean);
    const nextJson = JSON.stringify(parsed, null, 2);
    setRulesText(nextJson);
    if (pcapBytes) {
      runAnalysis(pcapBytes, nextJson, sourceName || 'capture.pcap');
    }
  };

  const appOptions = useMemo(() => {
    if (!report) return [];
    const set = new Set<string>();
    for (const f of report.flows) set.add(f.app);
    return Array.from(set).sort();
  }, [report]);

  const filteredFlows = useMemo<FlowRecord[]>(() => {
    if (!report) return [];
    const q = search.trim().toLowerCase();
    return report.flows.filter((f) => {
      if (protoFilter !== 'ALL' && f.protocol !== protoFilter) return false;
      if (appFilter !== 'ALL' && f.app !== appFilter) return false;
      if (statusFilter === 'ALLOWED' && f.blocked) return false;
      if (statusFilter === 'BLOCKED' && !f.blocked) return false;
      if (q) {
        const hay = `${f.client_ip}:${f.client_port} ${f.server_ip}:${f.server_port} ${f.domain} ${f.app} ${f.protocol}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [report, search, protoFilter, appFilter, statusFilter]);

  const safeSelectedIndex =
    filteredFlows.length > 0 ? Math.min(selectedIndex, filteredFlows.length - 1) : 0;
  const selectedFlow: FlowRecord | null =
    filteredFlows.length > 0 ? filteredFlows[safeSelectedIndex] : null;

  const isExactDomainBlocked = useMemo(() => {
    if (!selectedFlow?.domain) return false;
    try {
      const parsed = JSON.parse(rulesText) as EditableRules;
      const list = Array.isArray(parsed.block_domains) ? parsed.block_domains : [];
      return list.some((d) => d.toLowerCase() === selectedFlow.domain.toLowerCase());
    } catch {
      return false;
    }
  }, [selectedFlow, rulesText]);

  const maxAppBytes = useMemo(() => {
    if (!report || report.apps.length === 0) return 1;
    return Math.max(...report.apps.map((a) => a.bytes), 1);
  }, [report]);

  const handleRowKeyDown = (e: React.KeyboardEvent<HTMLTableRowElement>, idx: number) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex(Math.min(idx + 1, filteredFlows.length - 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex(Math.max(idx - 1, 0));
    }
  };

  return (
    <div className="shell">
      <div className="topbar-outer">
        <header className="topbar">
          <div className="topbar-left">
            <span className="brand">DPI Engine</span>
            <span className="brand-sep">/</span>
            <span className="brand-tag">Offline Packet Inspector</span>
          </div>

          <div className="topbar-actions">
            <select
              className="control-select"
              aria-label="Select sample PCAP"
              value={sampleId}
              onChange={handleSampleChange}
              disabled={busy}
            >
              {!sampleId && <option value="">Uploaded file</option>}
              {SAMPLES.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </select>

            <label className="btn btn-primary">
              Upload PCAP
              <input
                type="file"
                className="file-input"
                accept=".pcap,.cap"
                onChange={handleUpload}
                disabled={busy}
              />
            </label>

            <div className="export-menu" ref={exportRef}>
              <button
                type="button"
                className="btn"
                aria-haspopup="menu"
                aria-expanded={exportOpen}
                onClick={() => setExportOpen((o) => !o)}
              >
                Export
              </button>
              {exportOpen && (
                <div className="export-dropdown" role="menu">
                  <button
                    type="button"
                    role="menuitem"
                    className="export-item"
                    disabled={!reportJson}
                    onClick={() => {
                      downloadBlob(reportJson, 'dpi_report.json', 'application/json');
                      setExportOpen(false);
                    }}
                  >
                    Export JSON report
                  </button>
                  <button
                    type="button"
                    role="menuitem"
                    className="export-item"
                    disabled={!filteredPcap}
                    onClick={() => {
                      if (!filteredPcap) return;
                      downloadBlob(
                        filteredPcap.buffer.slice(
                          filteredPcap.byteOffset,
                          filteredPcap.byteOffset + filteredPcap.byteLength
                        ) as ArrayBuffer,
                        'filtered.pcap',
                        'application/vnd.tcpdump.pcap'
                      );
                      setExportOpen(false);
                    }}
                  >
                    Export filtered PCAP
                  </button>
                </div>
              )}
            </div>

            <a className="topbar-link" href={GITHUB_URL} target="_blank" rel="noreferrer">
              GitHub
            </a>
          </div>
        </header>
      </div>

      <div className="container">
        <div className="summary-strip">
          <div className="summary-stats">
            <div className="stat-item">
              <span className="stat-label">Packets</span>
              <span className="stat-value">
                {report ? report.summary.total_packets.toLocaleString() : '0'}
              </span>
            </div>
            <div className="stat-item">
              <span className="stat-label">Flows</span>
              <span className="stat-value">
                {report ? report.summary.total_flows.toLocaleString() : '0'}
              </span>
            </div>
            <div className="stat-item">
              <span className="stat-label">Bytes</span>
              <span className="stat-value">
                {report ? formatBytes(report.summary.total_bytes) : '0 B'}
              </span>
            </div>
            <div className="stat-item">
              <span className="stat-label">Blocked</span>
              <span
                className={`stat-value ${
                  report && report.summary.blocked_packets > 0 ? 'is-blocked' : ''
                }`}
              >
                {report ? report.summary.blocked_packets.toLocaleString() : '0'}
              </span>
            </div>
          </div>

          <div className="summary-meta">
            <span>Local WebAssembly worker · files never leave your browser · offline only</span>
            <span className="status-pill">{sourceName ? `${sourceName} (${status})` : status}</span>
          </div>
        </div>

        {error && <div className="error-banner">{error}</div>}

        <main className="workspace">
          <section className="panel" aria-label="Flow table">
            <div className="panel-header">
              <span>Flows</span>
              <span className="panel-header-muted">
                {`${filteredFlows.length} shown${report?.summary.truncated ? ' · truncated' : ''}`}
              </span>
            </div>

            <div className="filter-bar">
              <input
                type="text"
                className="input filter-search"
                placeholder="Search IP, port, domain, app..."
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setSelectedIndex(0);
                }}
              />
              <select
                className="select"
                aria-label="Filter by protocol"
                value={protoFilter}
                onChange={(e) => {
                  setProtoFilter(e.target.value);
                  setSelectedIndex(0);
                }}
              >
                <option value="ALL">All protos</option>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
              </select>
              <select
                className="select"
                aria-label="Filter by application"
                value={appFilter}
                onChange={(e) => {
                  setAppFilter(e.target.value);
                  setSelectedIndex(0);
                }}
              >
                <option value="ALL">All apps</option>
                {appOptions.map((app) => (
                  <option key={app} value={app}>
                    {app}
                  </option>
                ))}
              </select>
              <select
                className="select"
                aria-label="Filter by status"
                value={statusFilter}
                onChange={(e) => {
                  setStatusFilter(e.target.value);
                  setSelectedIndex(0);
                }}
              >
                <option value="ALL">All status</option>
                <option value="ALLOWED">Allowed</option>
                <option value="BLOCKED">Blocked</option>
              </select>
            </div>

            <div className="table-scroll">
              <table className="flow-table">
                <thead>
                  <tr>
                    <th>Source</th>
                    <th>Destination</th>
                    <th>Proto</th>
                    <th>Domain</th>
                    <th>App</th>
                    <th className="num">Packets</th>
                    <th className="num">Bytes</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFlows.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="empty-cell">
                        {report
                          ? 'No flows match the active filters.'
                          : 'Loading sample capture...'}
                      </td>
                    </tr>
                  ) : (
                    filteredFlows.map((f, idx) => {
                      const isSelected = idx === safeSelectedIndex;
                      return (
                        <tr
                          key={`${f.protocol}-${f.client_ip}:${f.client_port}-${f.server_ip}:${f.server_port}`}
                          className={isSelected ? 'is-selected' : ''}
                          tabIndex={0}
                          aria-selected={isSelected}
                          onClick={() => setSelectedIndex(idx)}
                          onKeyDown={(e) => handleRowKeyDown(e, idx)}
                        >
                          <td className="mono">{`${f.client_ip}:${f.client_port}`}</td>
                          <td className="mono">{`${f.server_ip}:${f.server_port}`}</td>
                          <td className="mono">{f.protocol}</td>
                          <td className="mono">{f.domain || '-'}</td>
                          <td>{f.app}</td>
                          <td className="num">{f.total_packets}</td>
                          <td className="num">{formatBytes(f.total_bytes)}</td>
                          <td>
                            <span
                              className={`status-label ${
                                f.blocked ? 'status-block' : 'status-allow'
                              }`}
                            >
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

          <aside className="side-stack">
            <section className="panel" aria-label="Selected flow details">
              <div className="panel-header">
                <span>Selected Flow</span>
                {selectedFlow && (
                  <span
                    className={`status-label ${
                      selectedFlow.blocked ? 'status-block' : 'status-allow'
                    }`}
                  >
                    {selectedFlow.blocked ? 'Blocked' : 'Allowed'}
                  </span>
                )}
              </div>

              <div className="detail-body">
                {selectedFlow ? (
                  <>
                    {selectedFlow.domain && (
                      <div className="detail-actions">
                        <span className="mono" style={{ fontSize: 12 }}>
                          {selectedFlow.domain}
                        </span>
                        {isExactDomainBlocked ? (
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy}
                            onClick={() => handleUnblockDomain(selectedFlow.domain)}
                          >
                            Unblock domain
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={busy}
                            onClick={() => handleBlockDomain(selectedFlow.domain)}
                          >
                            Block this domain
                          </button>
                        )}
                      </div>
                    )}

                    <div className="kv-grid">
                      <div className="kv-k">Client</div>
                      <div className="kv-v mono">{`${selectedFlow.client_ip}:${selectedFlow.client_port}`}</div>
                      <div className="kv-k">Server</div>
                      <div className="kv-v mono">{`${selectedFlow.server_ip}:${selectedFlow.server_port}`}</div>
                      <div className="kv-k">Protocol</div>
                      <div className="kv-v mono">{selectedFlow.protocol}</div>
                      <div className="kv-k">Domain</div>
                      <div className="kv-v mono">{selectedFlow.domain || '-'}</div>
                      <div className="kv-k">Identified by</div>
                      <div className="kv-v mono">{selectedFlow.domain_source}</div>
                      <div className="kv-k">Application</div>
                      <div className="kv-v">{selectedFlow.app}</div>
                      <div className="kv-k">Fwd (C → S)</div>
                      <div className="kv-v mono">{`${selectedFlow.packets_fwd} pkts / ${formatBytes(selectedFlow.bytes_fwd)}`}</div>
                      <div className="kv-k">Rev (S → C)</div>
                      <div className="kv-v mono">{`${selectedFlow.packets_rev} pkts / ${formatBytes(selectedFlow.bytes_rev)}`}</div>
                      <div className="kv-k">TCP Flags</div>
                      <div className="kv-v mono">
                        {selectedFlow.protocol === 'TCP'
                          ? formatTcpFlags(selectedFlow.tcp_flags)
                          : '-'}
                      </div>
                      <div className="kv-k">First Seen</div>
                      <div className="kv-v mono">
                        {formatTimestamp(selectedFlow.first_ts_sec, selectedFlow.first_ts_subsec)}
                      </div>
                      <div className="kv-k">Last Seen</div>
                      <div className="kv-v mono">
                        {formatTimestamp(selectedFlow.last_ts_sec, selectedFlow.last_ts_subsec)}
                      </div>
                      <div className="kv-k">Policy</div>
                      <div
                        className={`kv-v mono ${selectedFlow.blocked ? 'status-block' : ''}`}
                      >
                        {selectedFlow.block_reason || 'allowed'}
                      </div>
                    </div>
                  </>
                ) : (
                  <div className="kv-k">Select a flow to inspect details.</div>
                )}
              </div>
            </section>

            <section className="panel" aria-label="Block rules editor">
              <div className="panel-header">
                <span>Block Rules</span>
                <span className="panel-header-muted">JSON</span>
              </div>
              <textarea
                className="rules-textarea"
                value={rulesText}
                onChange={(e) => setRulesText(e.target.value)}
                spellCheck={false}
                aria-label="Editable rules JSON"
              />
              <div className="rules-footer">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={handleApplyRules}
                  disabled={busy || !pcapBytes}
                >
                  Apply rules
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={handleResetRules}
                  disabled={busy}
                >
                  Reset default
                </button>
              </div>
            </section>
          </aside>
        </main>

        <div className="sections">
          <section className="section-panel" id="traffic-by-app">
            <h2>Traffic by Application</h2>
            {!report || report.apps.length === 0 ? (
              <p className="section-copy">Load a capture to display application totals.</p>
            ) : (
              <div className="bar-list">
                {report.apps.map((a) => {
                  const pct = Math.max(2, Math.round((a.bytes / maxAppBytes) * 100));
                  return (
                    <div className="bar-row" key={a.app}>
                      <span>{a.app}</span>
                      <div className="bar-track">
                        <div className="bar-fill" style={{ width: `${pct}%` }} />
                      </div>
                      <span className="bar-meta">{`${formatBytes(a.bytes)} · ${a.flows} flows`}</span>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="section-panel" id="how-it-works">
            <h2>How It Works</h2>
            <p className="section-copy">
              The same dependency-free C++17 engine compiles natively (CLI with optional sharded
              worker threads) and to single-threaded WebAssembly running inside a browser Web
              Worker. Every packet read uses overflow-safe bounds checks with zero unaligned struct
              casts.
            </p>
            <div className="diagram-scroll">
              <svg width="780" height="64" viewBox="0 0 780 64" role="img" aria-label="DPI pipeline diagram">
                <defs>
                  <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                    <path d="M0,1 L7,4 L0,7 Z" fill="#8B949E" />
                  </marker>
                </defs>
                {[
                  { x: 4, w: 108, label: 'Classic PCAP' },
                  { x: 132, w: 118, label: 'L2-L4 Parser' },
                  { x: 270, w: 124, label: '5-Tuple Flows' },
                  { x: 414, w: 126, label: 'SNI / Host / DNS' },
                  { x: 560, w: 96, label: 'Rules' },
                  { x: 676, w: 100, label: 'PCAP + JSON' },
                ].map((b, i, arr) => (
                  <g key={b.label}>
                    <rect
                      x={b.x}
                      y="12"
                      width={b.w}
                      height="40"
                      rx="4"
                      fill="#161B22"
                      stroke="#2D3440"
                      strokeWidth="1"
                    />
                    <text
                      x={b.x + b.w / 2}
                      y="36"
                      textAnchor="middle"
                      fill="#E6EDF3"
                      fontSize="12"
                      fontFamily="Inter, sans-serif"
                      fontWeight="500"
                    >
                      {b.label}
                    </text>
                    {i < arr.length - 1 && (
                      <line
                        x1={b.x + b.w}
                        y1="32"
                        x2={arr[i + 1].x - 2}
                        y2="32"
                        stroke="#8B949E"
                        strokeWidth="1.2"
                        markerEnd="url(#arrow)"
                      />
                    )}
                  </g>
                ))}
              </svg>
            </div>
          </section>

          <section className="section-panel" id="benchmarks">
            <h2>Benchmarks (Native Release -O3)</h2>
            <p className="section-copy">
              GCC 16.2.0 on Windows 11, AMD Ryzen 5 5500U (12 logical CPUs, 15.3 GB RAM). Dataset:
              100,000 synthetic packets (14.7 MiB, 2,000 flows), median of 3 runs.
            </p>
            <div className="bench-wrap">
              <table className="flow-table">
                <thead>
                  <tr>
                    <th>Threads</th>
                    <th className="num">Median Time (ms)</th>
                    <th className="num">Packets / sec</th>
                    <th className="num">MB / sec</th>
                    <th className="num">Speedup vs 1T</th>
                  </tr>
                </thead>
                <tbody>
                  {NATIVE_BENCHMARKS.map((r) => (
                    <tr key={r.threads}>
                      <td className="mono">{r.threads}</td>
                      <td className="num">{r.medianMs.toFixed(1)}</td>
                      <td className="num">{r.packetsPerSec.toLocaleString()}</td>
                      <td className="num">{r.mbPerSec.toFixed(1)}</td>
                      <td className="num">{r.speedup}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="section-copy" style={{ marginTop: 10, marginBottom: 0 }}>
              1 thread outperformed 2, 4, and 8 threads because per-packet inspection takes ~500
              ns — per-packet mutex/condition-variable queue overhead exceeds the inspection work.
            </p>
          </section>

          <section className="section-panel" id="limitations">
            <h2>Limitations</h2>
            <ul className="limit-list">
              <li>
                <strong>IPv6:</strong> EtherType <code className="mono">0x86DD</code> frames are
                counted as unsupported and skipped.
              </li>
              <li>
                <strong>PCAPNG:</strong> Only classic PCAP (<code className="mono">0xa1b2c3d4</code>{' '}
                / <code className="mono">0xd4c3b2a1</code>) is supported.
              </li>
              <li>
                <strong>QUIC / HTTP/3:</strong> Encrypted UDP transport headers are not inspected.
              </li>
              <li>
                <strong>Encrypted Client Hello (ECH):</strong> Inner SNI is encrypted and cannot be
                read passively.
              </li>
              <li>
                <strong>Offline filtering only:</strong> Analyzes recorded captures; not a live
                inline firewall.
              </li>
            </ul>
          </section>
        </div>

        <footer className="footer">
          <span>DPI Engine · MIT License · max upload 20 MB</span>
          <a href={GITHUB_URL} target="_blank" rel="noreferrer">
            Source on GitHub
          </a>
        </footer>
      </div>
    </div>
  );
}

export default App;
