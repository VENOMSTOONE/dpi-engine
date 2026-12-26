import React, { useEffect, useMemo, useRef, useState } from 'react';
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
  const iso = Number.isNaN(date.getTime()) ? String(sec) : date.toISOString().replace('T', ' ').replace('Z', '');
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

export function App() {
  const workerRef = useRef<Worker | null>(null);
  const reqIdRef = useRef(0);

  const [pcapBytes, setPcapBytes] = useState<Uint8Array | null>(null);
  const [sourceName, setSourceName] = useState<string>('');
  const [rulesText, setRulesText] = useState<string>(DEFAULT_RULES_JSON);
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [reportJson, setReportJson] = useState<string>('');
  const [filteredPcap, setFilteredPcap] = useState<Uint8Array | null>(null);
  const [status, setStatus] = useState<string>('Ready');
  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string>('');

  // Filters
  const [search, setSearch] = useState<string>('');
  const [protoFilter, setProtoFilter] = useState<string>('ALL');
  const [appFilter, setAppFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [selectedIndex, setSelectedIndex] = useState<number>(0);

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
        setSelectedIndex(0);
        if (!parsed.ok) {
          setError(parsed.error || 'Analysis failed.');
          setStatus('Error');
        } else {
          setError('');
          setStatus(
            `Analyzed ${parsed.summary.total_packets} packets / ${parsed.summary.total_flows} flows`
          );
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

    return () => {
      worker.terminate();
      workerRef.current = null;
    };
  }, []);

  const runAnalysis = (bytes: Uint8Array, rules: string, label: string) => {
    if (!workerRef.current) return;
    setBusy(true);
    setError('');
    setStatus(`Analyzing ${label}...`);
    const id = ++reqIdRef.current;
    // Clone bytes so pcapBytes state remains reusable when rules are edited.
    const copy = bytes.slice();
    workerRef.current.postMessage({ id, pcapBytes: copy, rulesJson: rules }, [copy.buffer]);
  };

  const handleLoadSample = async () => {
    try {
      setError('');
      setStatus('Loading sample PCAP...');
      const base = import.meta.env.BASE_URL || './';
      const resp = await fetch(`${base}samples/sample_dpi.pcap`);
      if (!resp.ok) {
        throw new Error(`Failed to fetch sample_dpi.pcap (HTTP ${resp.status})`);
      }
      const buf = new Uint8Array(await resp.arrayBuffer());
      setPcapBytes(buf);
      setSourceName('sample_dpi.pcap');
      runAnalysis(buf, rulesText, 'sample_dpi.pcap');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to load sample.');
      setStatus('Error');
    }
  };

  const handleUpload = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;

    if (file.size > MAX_PCAP_BYTES) {
      setError(`File "${file.name}" is ${formatBytes(file.size)}, which exceeds the 20 MB limit.`);
      return;
    }

    try {
      const buf = new Uint8Array(await file.arrayBuffer());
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

  const selectedFlow: FlowRecord | null =
    filteredFlows.length > 0
      ? filteredFlows[Math.min(selectedIndex, filteredFlows.length - 1)]
      : null;

  const maxAppBytes = useMemo(() => {
    if (!report || report.apps.length === 0) return 1;
    return Math.max(...report.apps.map((a) => a.bytes), 1);
  }, [report]);

  return (
    <div className="page">
      <header className="header">
        <div className="header-title">
          <h1>DPI Engine</h1>
          <span className="header-sub">Offline classic PCAP inspector · C++17 / WebAssembly</span>
        </div>
        <nav className="header-links">
          <a href="#how-it-works">How it works</a>
          <a href="#benchmarks">Benchmarks</a>
          <a href="#limitations">Limitations</a>
          <a href={GITHUB_URL} target="_blank" rel="noreferrer">
            GitHub
          </a>
        </nav>
      </header>

      <div className="notice-bar">
        <span>
          <strong>Privacy:</strong> Files never leave your browser. Parsing runs locally inside a
          single-threaded WebAssembly Web Worker.
        </span>
        <span>
          <strong>Scope:</strong> Offline filtering only, not a live firewall.
        </span>
      </div>

      <div className="toolbar">
        <button className="btn btn-primary" onClick={handleLoadSample} disabled={busy}>
          Load sample PCAP
        </button>
        <label className="btn file-label">
          Upload PCAP (max 20 MB)
          <input type="file" accept=".pcap,.cap" onChange={handleUpload} disabled={busy} />
        </label>
        <button
          className="btn"
          disabled={!reportJson}
          onClick={() => downloadBlob(reportJson, 'dpi_report.json', 'application/json')}
        >
          Download JSON
        </button>
        <button
          className="btn"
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
          }}
        >
          Download Filtered PCAP
        </button>
        <span className="status-text">{sourceName ? `${sourceName} · ${status}` : status}</span>
      </div>

      {error && <div className="error-box">{error}</div>}

      <div className="metrics">
        <div className="metric">
          <div className="metric-label">Packets</div>
          <div className="metric-value">{report ? report.summary.total_packets.toLocaleString() : '0'}</div>
        </div>
        <div className="metric">
          <div className="metric-label">Bytes</div>
          <div className="metric-value">{report ? formatBytes(report.summary.total_bytes) : '0 B'}</div>
        </div>
        <div className="metric">
          <div className="metric-label">Flows</div>
          <div className="metric-value">{report ? report.summary.total_flows.toLocaleString() : '0'}</div>
        </div>
        <div className="metric">
          <div className="metric-label">Allowed</div>
          <div className="metric-value">{report ? report.summary.allowed_packets.toLocaleString() : '0'}</div>
        </div>
        <div className="metric">
          <div className="metric-label">Blocked</div>
          <div className="metric-value">{report ? report.summary.blocked_packets.toLocaleString() : '0'}</div>
        </div>
      </div>

      <main className="workspace">
        <section className="panel" aria-label="Flow table">
          <div className="panel-header">
            <span>Flows ({filteredFlows.length})</span>
            {report?.summary.truncated && (
              <span className="badge badge-block">Truncated PCAP</span>
            )}
          </div>

          <div className="filter-bar">
            <input
              type="text"
              className="input filter-search"
              placeholder="Filter IP, port, domain, app..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setSelectedIndex(0);
              }}
            />
            <select
              className="select"
              value={protoFilter}
              onChange={(e) => {
                setProtoFilter(e.target.value);
                setSelectedIndex(0);
              }}
            >
              <option value="ALL">All protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
            </select>
            <select
              className="select"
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

          <div className="table-wrap">
            <table className="dense-table">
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
                    <td colSpan={8} className="empty-row">
                      {report ? 'No flows match the current filter.' : 'Load the sample PCAP or upload a classic .pcap file to inspect flows.'}
                    </td>
                  </tr>
                ) : (
                  filteredFlows.map((f, idx) => {
                    const isSelected = idx === Math.min(selectedIndex, filteredFlows.length - 1);
                    return (
                      <tr
                        key={`${f.protocol}-${f.client_ip}:${f.client_port}-${f.server_ip}:${f.server_port}`}
                        className={isSelected ? 'selected' : ''}
                        onClick={() => setSelectedIndex(idx)}
                      >
                        <td className="mono">{`${f.client_ip}:${f.client_port}`}</td>
                        <td className="mono">{`${f.server_ip}:${f.server_port}`}</td>
                        <td>{f.protocol}</td>
                        <td className="mono">{f.domain || '-'}</td>
                        <td>{f.app}</td>
                        <td className="num">{f.total_packets}</td>
                        <td className="num">{formatBytes(f.total_bytes)}</td>
                        <td>
                          <span className={`badge ${f.blocked ? 'badge-block' : 'badge-allow'}`}>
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
              <span>Flow Detail</span>
              {selectedFlow && (
                <span className={`badge ${selectedFlow.blocked ? 'badge-block' : 'badge-allow'}`}>
                  {selectedFlow.blocked ? 'Blocked' : 'Allowed'}
                </span>
              )}
            </div>
            <div className="detail-body">
              {selectedFlow ? (
                <div className="kv-grid">
                  <div className="kv-key">Client</div>
                  <div className="kv-val mono">{`${selectedFlow.client_ip}:${selectedFlow.client_port}`}</div>
                  <div className="kv-key">Server</div>
                  <div className="kv-val mono">{`${selectedFlow.server_ip}:${selectedFlow.server_port}`}</div>
                  <div className="kv-key">Protocol</div>
                  <div className="kv-val">{selectedFlow.protocol}</div>
                  <div className="kv-key">Domain</div>
                  <div className="kv-val mono">{selectedFlow.domain || '-'}</div>
                  <div className="kv-key">Source</div>
                  <div className="kv-val mono">{selectedFlow.domain_source}</div>
                  <div className="kv-key">Application</div>
                  <div className="kv-val">{selectedFlow.app}</div>
                  <div className="kv-key">Fwd (C → S)</div>
                  <div className="kv-val mono">{`${selectedFlow.packets_fwd} pkts / ${formatBytes(selectedFlow.bytes_fwd)}`}</div>
                  <div className="kv-key">Rev (S → C)</div>
                  <div className="kv-val mono">{`${selectedFlow.packets_rev} pkts / ${formatBytes(selectedFlow.bytes_rev)}`}</div>
                  <div className="kv-key">TCP Flags</div>
                  <div className="kv-val mono">{selectedFlow.protocol === 'TCP' ? formatTcpFlags(selectedFlow.tcp_flags) : '-'}</div>
                  <div className="kv-key">First Seen</div>
                  <div className="kv-val mono">{formatTimestamp(selectedFlow.first_ts_sec, selectedFlow.first_ts_subsec)}</div>
                  <div className="kv-key">Last Seen</div>
                  <div className="kv-val mono">{formatTimestamp(selectedFlow.last_ts_sec, selectedFlow.last_ts_subsec)}</div>
                  <div className="kv-key">Rule Match</div>
                  <div className="kv-val mono">{selectedFlow.block_reason || 'none (allowed)'}</div>
                </div>
              ) : (
                <div className="kv-key">Select a flow row to inspect bidirectional counters and policy decisions.</div>
              )}
            </div>
          </section>

          <section className="panel" aria-label="Rule editor">
            <div className="panel-header">
              <span>Rules (JSON)</span>
            </div>
            <textarea
              className="rules-textarea"
              value={rulesText}
              onChange={(e) => setRulesText(e.target.value)}
              spellCheck={false}
              aria-label="Editable rules JSON"
            />
            <div className="rules-actions">
              <button className="btn btn-primary" onClick={handleApplyRules} disabled={busy || !pcapBytes}>
                Apply rules
              </button>
              <button className="btn" onClick={handleResetRules} disabled={busy}>
                Reset default
              </button>
            </div>
          </section>
        </aside>
      </main>

      <div className="sections">
        <section className="section-block" id="traffic-by-app">
          <h2>Traffic by Application</h2>
          {!report || report.apps.length === 0 ? (
            <p className="section-copy">Load a PCAP above to view application byte totals.</p>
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
                    <span className="bar-meta">{`${formatBytes(a.bytes)} · ${a.flows}f`}</span>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="section-block" id="how-it-works">
          <h2>How It Works</h2>
          <p className="section-copy">
            The same dependency-free C++17 engine runs natively on the command line (single- or
            multi-threaded with sharded flow ownership) and in the browser via single-threaded
            WebAssembly inside a Web Worker. Every integer read uses overflow-safe bounds checks
            with no unaligned struct casts.
          </p>
          <div className="diagram-wrap">
            <svg width="780" height="72" viewBox="0 0 780 72" role="img" aria-label="DPI pipeline diagram">
              <defs>
                <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                  <path d="M0,1 L7,4 L0,7 Z" fill="#4B5563" />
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
                    y="16"
                    width={b.w}
                    height="40"
                    rx="4"
                    fill="#FFFFFF"
                    stroke="#E3E6EA"
                    strokeWidth="1"
                  />
                  <text
                    x={b.x + b.w / 2}
                    y="40"
                    textAnchor="middle"
                    fill="#111827"
                    fontSize="12"
                    fontFamily="Inter, sans-serif"
                    fontWeight="500"
                  >
                    {b.label}
                  </text>
                  {i < arr.length - 1 && (
                    <line
                      x1={b.x + b.w}
                      y1="36"
                      x2={arr[i + 1].x - 2}
                      y2="36"
                      stroke="#4B5563"
                      strokeWidth="1.2"
                      markerEnd="url(#arrow)"
                    />
                  )}
                </g>
              ))}
            </svg>
          </div>
        </section>

        <section className="section-block" id="benchmarks">
          <h2>Measured Native Benchmarks</h2>
          <p className="section-copy">
            Release (<code>-O3</code>) build, GCC 16.2.0 on Windows 11, AMD Ryzen 5 5500U (12
            logical CPUs, 15.3 GB RAM). Dataset: 100,000 synthetic packets (14.7 MiB, 2,000 flows),
            median of 3 runs.
          </p>
          <div className="table-wrap" style={{ maxWidth: 680, border: '1px solid #E3E6EA', borderRadius: 4 }}>
            <table className="dense-table">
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
          <p className="section-copy" style={{ marginTop: 10 }}>
            <strong>Honest finding:</strong> 1 thread outperformed 2, 4, and 8 threads. Because the
            per-packet inspection work is only ~500 ns, pushing individual packets through a
            mutex/condition-variable bounded queue costs more than the inspection itself.
          </p>
        </section>

        <section className="section-block" id="limitations">
          <h2>Limitations</h2>
          <ul className="limit-list">
            <li>
              <strong>IPv6:</strong> Ethernet frames with EtherType <code>0x86DD</code> are counted
              as unsupported and skipped.
            </li>
            <li>
              <strong>PCAPNG:</strong> Only classic PCAP (<code>0xa1b2c3d4</code> /{' '}
              <code>0xd4c3b2a1</code>, usec &amp; nsec) is supported; PCAPNG is rejected cleanly.
            </li>
            <li>
              <strong>QUIC / HTTP/3:</strong> Encrypted UDP transport headers are not inspected.
            </li>
            <li>
              <strong>Encrypted Client Hello (ECH):</strong> Inner SNI is encrypted and cannot be
              read passively.
            </li>
            <li>
              <strong>Offline filtering only:</strong> Processes recorded PCAP files; does not act
              as a live inline firewall.
            </li>
          </ul>
        </section>
      </div>

      <footer className="footer">
        <span>DPI Engine — MIT License</span>
        <a href={GITHUB_URL} target="_blank" rel="noreferrer">
          Source on GitHub
        </a>
      </footer>
    </div>
  );
}
export default App;
