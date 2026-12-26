import React, { useEffect, useRef, useState } from 'react';
import { GITHUB_URL } from '../constants';

export type NavTab = 'analysis' | 'rules' | 'reports';

export interface SampleOption {
  id: string;
  label: string;
}

interface HeaderProps {
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
  samples: SampleOption[];
  sampleId: string;
  onSampleChange: (id: string) => void;
  onUpload: (event: React.ChangeEvent<HTMLInputElement>) => void;
  busy: boolean;
  status: string;
  hasReport: boolean;
  hasFilteredPcap: boolean;
  onExportJson: () => void;
  onExportPcap: () => void;
}

export function Header({
  activeTab,
  onTabChange,
  samples,
  sampleId,
  onSampleChange,
  onUpload,
  busy,
  status,
  hasReport,
  hasFilteredPcap,
  onExportJson,
  onExportPcap,
}: HeaderProps) {
  const [exportOpen, setExportOpen] = useState(false);
  const exportRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!exportOpen) return;
    const onDown = (e: MouseEvent) => {
      if (exportRef.current && !exportRef.current.contains(e.target as Node)) {
        setExportOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setExportOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [exportOpen]);

  const statusKind = busy ? 'busy' : status === 'Error' ? 'error' : 'ready';

  return (
    <header className="app-header-outer">
      <div className="app-header">
        <div className="header-brand-group">
          <div className="brand-mark" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <rect x="1.5" y="2.5" width="13" height="11" rx="2" stroke="#568BFA" strokeWidth="1.4" />
              <line x1="4" y1="6" x2="12" y2="6" stroke="#E8EDF5" strokeWidth="1.2" />
              <line x1="4" y1="8.5" x2="9.5" y2="8.5" stroke="#568BFA" strokeWidth="1.2" />
              <line x1="4" y1="11" x2="7.5" y2="11" stroke="#929EAE" strokeWidth="1.2" />
            </svg>
          </div>
          <span className="brand-name">DPI Engine</span>

          <nav className="header-nav" aria-label="Primary navigation">
            <button
              type="button"
              className={`nav-tab ${activeTab === 'analysis' ? 'is-active' : ''}`}
              aria-current={activeTab === 'analysis' ? 'page' : undefined}
              onClick={() => onTabChange('analysis')}
            >
              Analysis
            </button>
            <button
              type="button"
              className={`nav-tab ${activeTab === 'rules' ? 'is-active' : ''}`}
              aria-current={activeTab === 'rules' ? 'page' : undefined}
              onClick={() => onTabChange('rules')}
            >
              Rules
            </button>
            <button
              type="button"
              className={`nav-tab ${activeTab === 'reports' ? 'is-active' : ''}`}
              aria-current={activeTab === 'reports' ? 'page' : undefined}
              onClick={() => onTabChange('reports')}
            >
              Reports
            </button>
          </nav>
        </div>

        <div className="header-actions">
          <span className={`local-status status-${statusKind}`} title="All parsing runs locally in a WebAssembly Web Worker">
            <span className="status-dot" aria-hidden="true" />
            <span>{busy ? 'Processing' : status === 'Error' ? 'Error' : 'Local WASM'}</span>
          </span>

          <select
            className="ctrl-select header-sample"
            aria-label="Select sample PCAP"
            value={sampleId}
            onChange={(e) => onSampleChange(e.target.value)}
            disabled={busy}
          >
            {!sampleId && <option value="">Uploaded file</option>}
            {samples.map((s) => (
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
              onChange={onUpload}
              disabled={busy}
            />
          </label>

          <div className="dropdown-wrap" ref={exportRef}>
            <button
              type="button"
              className="btn"
              aria-haspopup="menu"
              aria-expanded={exportOpen}
              onClick={() => setExportOpen((v) => !v)}
            >
              Export
            </button>
            {exportOpen && (
              <div className="dropdown-menu" role="menu">
                <button
                  type="button"
                  role="menuitem"
                  className="dropdown-item"
                  disabled={!hasReport}
                  onClick={() => {
                    onExportJson();
                    setExportOpen(false);
                  }}
                >
                  JSON Report (.json)
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="dropdown-item"
                  disabled={!hasFilteredPcap}
                  onClick={() => {
                    onExportPcap();
                    setExportOpen(false);
                  }}
                >
                  Filtered PCAP (.pcap)
                </button>
              </div>
            )}
          </div>

          <a className="header-github" href={GITHUB_URL} target="_blank" rel="noreferrer">
            GitHub
          </a>
        </div>
      </div>
    </header>
  );
}
