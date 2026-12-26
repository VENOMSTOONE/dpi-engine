import { GITHUB_URL, NATIVE_BENCHMARKS } from '../constants';

const PIPELINE_STEPS = [
  { label: 'Classic PCAP', sub: 'LE / BE · uS / nS' },
  { label: 'L2–L4 Parser', sub: 'Eth · IPv4 · TCP/UDP' },
  { label: '5-Tuple Flows', sub: 'Bidirectional hash' },
  { label: 'SNI / Host / DNS', sub: 'TCP reassembly' },
  { label: 'Rules', sub: 'IP · Domain · App' },
  { label: 'PCAP + JSON', sub: 'Deterministic out' },
];

export function DocsSection() {
  return (
    <div className="docs-grid" aria-label="Technical documentation">
      <section className="panel docs-wide" id="how-it-works">
        <div className="panel-header">
          <h2 className="panel-title">How It Works & Processing Architecture</h2>
          <span className="panel-count mono">C++17 / WebAssembly</span>
        </div>
        <div className="panel-body">
          <p className="docs-copy">
            The same dependency-free C++17 core compiles natively (CLI with optional sharded worker
            threads) and to single-threaded WebAssembly inside a Web Worker. Every header read uses
            overflow-safe bounds checks with zero unaligned struct casts. Files uploaded in the
            browser never leave your device.
          </p>
          <div className="pipeline-scroll">
            <div className="pipeline-row">
              {PIPELINE_STEPS.map((step, i) => (
                <div className="pipeline-node-wrap" key={step.label}>
                  <div className="pipeline-node">
                    <div className="pipeline-node-title">{step.label}</div>
                    <div className="pipeline-node-sub mono">{step.sub}</div>
                  </div>
                  {i < PIPELINE_STEPS.length - 1 && (
                    <span className="pipeline-arrow" aria-hidden="true">
                      →
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      <section className="panel" id="benchmarks">
        <div className="panel-header">
          <h2 className="panel-title">Performance Benchmarks</h2>
          <span className="panel-count mono">Release -O3</span>
        </div>
        <div className="panel-body">
          <p className="docs-copy">
            GCC 16.2.0, Windows 11, AMD Ryzen 5 5500U (12 logical CPUs, 15.3 GB RAM). 100,000
            synthetic packets (14.7 MiB, 2,000 flows), median of 3 runs.
          </p>
          <div className="bench-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Threads</th>
                  <th className="col-num">Median (ms)</th>
                  <th className="col-num">Packets / sec</th>
                  <th className="col-num">MB / sec</th>
                  <th className="col-num">Speedup</th>
                </tr>
              </thead>
              <tbody>
                {NATIVE_BENCHMARKS.map((r) => (
                  <tr key={r.threads}>
                    <td className="mono">{r.threads}</td>
                    <td className="col-num mono">{r.medianMs.toFixed(1)}</td>
                    <td className="col-num mono">{r.packetsPerSec.toLocaleString()}</td>
                    <td className="col-num mono">{r.mbPerSec.toFixed(1)}</td>
                    <td className="col-num mono">{r.speedup}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="docs-footnote">
            Single-threaded execution outperformed 2/4/8 threads because per-packet inspection
            takes ~500 ns — mutex/condition-variable queue overhead dominates per-packet work.
          </p>
        </div>
      </section>

      <section className="panel" id="limitations">
        <div className="panel-header">
          <h2 className="panel-title">Limitations & Project Info</h2>
          <span className="panel-count mono">MIT License</span>
        </div>
        <div className="panel-body">
          <ul className="limit-list">
            <li>
              <strong>IPv6:</strong> EtherType <code className="mono">0x86DD</code> frames are
              counted as unsupported and skipped.
            </li>
            <li>
              <strong>PCAPNG:</strong> Only classic PCAP (<code className="mono">0xa1b2c3d4</code> /{' '}
              <code className="mono">0xd4c3b2a1</code>) is supported.
            </li>
            <li>
              <strong>QUIC / HTTP/3:</strong> Encrypted UDP transport headers are not inspected.
            </li>
            <li>
              <strong>Encrypted Client Hello (ECH):</strong> Inner SNI is encrypted and cannot be
              read passively.
            </li>
            <li>
              <strong>Offline filtering only:</strong> Analyzes recorded captures (max 20 MB in
              browser); not a live inline firewall.
            </li>
          </ul>
          <p className="docs-footnote">
            Source, CMake build instructions, sanitizers, and libFuzzer suite:{' '}
            <a href={GITHUB_URL} target="_blank" rel="noreferrer">
              github.com/VENOMSTOONE/dpi-engine
            </a>
          </p>
        </div>
      </section>
    </div>
  );
}
