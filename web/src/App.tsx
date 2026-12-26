import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AnalyticsView } from './components/AnalyticsView';
import { DocsSection } from './components/DocsSection';
import { FlowInspector } from './components/FlowInspector';
import { FlowsTable } from './components/FlowsTable';
import { Header, type NavTab, type SampleOption } from './components/Header';
import { RulesView } from './components/RulesView';
import { StatsStrip } from './components/StatsStrip';
import { DEFAULT_RULES_JSON, MAX_PCAP_BYTES } from './constants';
import type { AnalysisReport, FlowRecord, WorkerResponse } from './types';
import { downloadBlob, formatBytes } from './utils/format';

interface EditableRules {
  app_rules?: Array<{ pattern: string; app: string }>;
  block_ips?: string[];
  block_domains?: string[];
  block_apps?: string[];
}

const SAMPLES: SampleOption[] = [
  { id: 'sample_dpi.pcap', label: 'sample_dpi.pcap' },
];

export function App() {
  const workerRef = useRef<Worker | null>(null);
  const reqIdRef = useRef(0);

  const [activeTab, setActiveTab] = useState<NavTab>('analysis');
  const [sampleId, setSampleId] = useState<string>(SAMPLES[0].id);
  const [pcapBytes, setPcapBytes] = useState<Uint8Array | null>(null);
  const [sourceName, setSourceName] = useState<string>('');
  const [rulesText, setRulesText] = useState<string>(DEFAULT_RULES_JSON);
  const [report, setReport] = useState<AnalysisReport | null>(null);
  const [reportJson, setReportJson] = useState<string>('');
  const [filteredPcap, setFilteredPcap] = useState<Uint8Array | null>(null);
  const [status, setStatus] = useState<string>('Loading');
  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string>('');

  // Flow filters
  const [search, setSearch] = useState<string>('');
  const [protoFilter, setProtoFilter] = useState<string>('ALL');
  const [appFilter, setAppFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [selectedIndex, setSelectedIndex] = useState<number>(0);

  const runAnalysis = useCallback((bytes: Uint8Array, rules: string, label: string) => {
    if (!workerRef.current) return;
    setBusy(true);
    setError('');
    setStatus(`Analyzing ${label}`);
    const id = ++reqIdRef.current;
    const copy = bytes.slice();
    workerRef.current.postMessage({ id, pcapBytes: copy, rulesJson: rules }, [copy.buffer]);
  }, []);

  const loadSample = useCallback(
    async (filename: string, rules: string) => {
      try {
        setError('');
        setStatus(`Loading ${filename}`);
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

  const handleSampleChange = (id: string) => {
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
      setActiveTab('analysis');
      runAnalysis(buf, rulesText, file.name);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to read file.');
    }
  };

  const updateRules = (mutator: (draft: EditableRules) => void) => {
    let parsed: EditableRules;
    try {
      parsed = JSON.parse(rulesText) as EditableRules;
    } catch {
      setError('Fix JSON syntax in the Rules editor before updating rules.');
      return;
    }
    mutator(parsed);
    const nextJson = JSON.stringify(parsed, null, 2);
    setRulesText(nextJson);
    if (pcapBytes) {
      runAnalysis(pcapBytes, nextJson, sourceName || 'capture.pcap');
    }
  };

  const handleBlockDomain = (domain: string) => {
    const clean = domain.trim().toLowerCase();
    if (!clean) return;
    updateRules((draft) => {
      const list = Array.isArray(draft.block_domains) ? [...draft.block_domains] : [];
      if (!list.some((d) => d.toLowerCase() === clean)) list.push(clean);
      draft.block_domains = list;
    });
  };

  const handleUnblockDomain = (domain: string) => {
    const clean = domain.trim().toLowerCase();
    if (!clean) return;
    updateRules((draft) => {
      const list = Array.isArray(draft.block_domains) ? draft.block_domains : [];
      draft.block_domains = list.filter((d) => d.toLowerCase() !== clean);
    });
  };

  const handleRemoveBlockIp = (ip: string) => {
    updateRules((draft) => {
      const list = Array.isArray(draft.block_ips) ? draft.block_ips : [];
      draft.block_ips = list.filter((entry) => entry !== ip);
    });
  };

  const handleRemoveBlockApp = (app: string) => {
    const lower = app.toLowerCase();
    updateRules((draft) => {
      const list = Array.isArray(draft.block_apps) ? draft.block_apps : [];
      draft.block_apps = list.filter((entry) => entry.toLowerCase() !== lower);
    });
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

  const handleExportJson = () => {
    if (!reportJson) return;
    downloadBlob(reportJson, 'dpi_report.json', 'application/json');
  };

  const handleExportPcap = () => {
    if (!filteredPcap) return;
    downloadBlob(
      filteredPcap.buffer.slice(
        filteredPcap.byteOffset,
        filteredPcap.byteOffset + filteredPcap.byteLength
      ) as ArrayBuffer,
      'filtered.pcap',
      'application/vnd.tcpdump.pcap'
    );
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

  const pageHeading =
    activeTab === 'analysis'
      ? {
          title: 'Packet Analysis',
          desc: 'Inspect bidirectional flows, extracted SNI / HTTP Host / DNS metadata, and offline policy decisions.',
        }
      : activeTab === 'rules'
        ? {
            title: 'Rules Management',
            desc: 'Edit domain-to-application classifications and IP, domain, or application block lists.',
          }
        : {
            title: 'Traffic Reports',
            desc: 'Application, protocol, and policy breakdowns derived directly from the active capture.',
          };

  return (
    <div className="app-shell">
      <Header
        activeTab={activeTab}
        onTabChange={setActiveTab}
        samples={SAMPLES}
        sampleId={sampleId}
        onSampleChange={handleSampleChange}
        onUpload={handleUpload}
        busy={busy}
        status={status}
        hasReport={Boolean(reportJson)}
        hasFilteredPcap={Boolean(filteredPcap)}
        onExportJson={handleExportJson}
        onExportPcap={handleExportPcap}
      />

      <main className="app-main">
        <div className="page-header">
          <div className="page-header-left">
            <h1 className="page-title">{pageHeading.title}</h1>
            <p className="page-desc">{pageHeading.desc}</p>
          </div>
          <div className="page-header-meta mono">
            <span className="meta-file">{sourceName || 'No capture loaded'}</span>
            <span className="meta-sep" aria-hidden="true">·</span>
            <span className="meta-state">{status}</span>
          </div>
        </div>

        {error && (
          <div className="error-banner mono" role="alert">
            {error}
          </div>
        )}

        <StatsStrip summary={report ? report.summary : null} />

        {activeTab === 'analysis' && (
          <div className="workspace-grid">
            <FlowsTable
              flows={filteredFlows}
              totalFlows={report ? report.summary.total_flows : 0}
              truncated={Boolean(report?.summary.truncated)}
              hasReport={Boolean(report)}
              search={search}
              onSearchChange={(val) => {
                setSearch(val);
                setSelectedIndex(0);
              }}
              protoFilter={protoFilter}
              onProtoFilterChange={(val) => {
                setProtoFilter(val);
                setSelectedIndex(0);
              }}
              appFilter={appFilter}
              onAppFilterChange={(val) => {
                setAppFilter(val);
                setSelectedIndex(0);
              }}
              appOptions={appOptions}
              statusFilter={statusFilter}
              onStatusFilterChange={(val) => {
                setStatusFilter(val);
                setSelectedIndex(0);
              }}
              selectedIndex={safeSelectedIndex}
              onSelectIndex={setSelectedIndex}
            />

            <FlowInspector
              flow={selectedFlow}
              busy={busy}
              isExactDomainBlocked={isExactDomainBlocked}
              onBlockDomain={handleBlockDomain}
              onUnblockDomain={handleUnblockDomain}
            />
          </div>
        )}

        {activeTab === 'rules' && (
          <RulesView
            rulesText={rulesText}
            onRulesChange={setRulesText}
            onApply={handleApplyRules}
            onReset={handleResetRules}
            busy={busy}
            hasPcap={Boolean(pcapBytes)}
            onRemoveBlockIp={handleRemoveBlockIp}
            onRemoveBlockDomain={handleUnblockDomain}
            onRemoveBlockApp={handleRemoveBlockApp}
          />
        )}

        {activeTab === 'reports' && (
          <AnalyticsView
            report={report}
            hasReport={Boolean(reportJson)}
            hasFilteredPcap={Boolean(filteredPcap)}
            onExportJson={handleExportJson}
            onExportPcap={handleExportPcap}
          />
        )}

        <div className="supporting-area">
          <DocsSection />
        </div>
      </main>
    </div>
  );
}

export default App;
