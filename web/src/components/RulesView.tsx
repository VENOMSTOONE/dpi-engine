import { useMemo } from 'react';

interface EditableRules {
  app_rules?: Array<{ pattern: string; app: string }>;
  block_ips?: string[];
  block_domains?: string[];
  block_apps?: string[];
}

interface RulesViewProps {
  rulesText: string;
  onRulesChange: (next: string) => void;
  onApply: () => void;
  onReset: () => void;
  busy: boolean;
  hasPcap: boolean;
  onRemoveBlockIp: (ip: string) => void;
  onRemoveBlockDomain: (domain: string) => void;
  onRemoveBlockApp: (app: string) => void;
}

export function RulesView({
  rulesText,
  onRulesChange,
  onApply,
  onReset,
  busy,
  hasPcap,
  onRemoveBlockIp,
  onRemoveBlockDomain,
  onRemoveBlockApp,
}: RulesViewProps) {
  const { parsed, parseError, lineCount } = useMemo(() => {
    const lines = rulesText.split('\n').length;
    try {
      const obj = JSON.parse(rulesText) as EditableRules;
      if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) {
        return { parsed: null, parseError: 'Root value must be a JSON object.', lineCount: lines };
      }
      return { parsed: obj, parseError: '', lineCount: lines };
    } catch (e) {
      return {
        parsed: null,
        parseError: e instanceof Error ? e.message : 'Invalid JSON syntax.',
        lineCount: lines,
      };
    }
  }, [rulesText]);

  const handleFormat = () => {
    if (!parsed) return;
    onRulesChange(JSON.stringify(parsed, null, 2));
  };

  const appRules = Array.isArray(parsed?.app_rules) ? parsed.app_rules : [];
  const blockIps = Array.isArray(parsed?.block_ips) ? parsed.block_ips : [];
  const blockDomains = Array.isArray(parsed?.block_domains) ? parsed.block_domains : [];
  const blockApps = Array.isArray(parsed?.block_apps) ? parsed.block_apps : [];

  return (
    <div className="rules-layout">
      <section className="panel" aria-label="Rules JSON editor">
        <div className="panel-header">
          <div className="panel-title-group">
            <h2 className="panel-title">Policy & Classification Rules</h2>
            <span className="panel-count mono">{`${lineCount} lines`}</span>
          </div>
          <span className={`status-tag ${parseError ? 'is-blocked' : 'is-allowed'}`}>
            {parseError ? 'Invalid JSON' : 'Valid JSON'}
          </span>
        </div>

        <textarea
          className="code-editor"
          value={rulesText}
          onChange={(e) => onRulesChange(e.target.value)}
          spellCheck={false}
          aria-label="Rules JSON editor"
        />

        {parseError && (
          <div className="editor-error mono" role="alert">
            {parseError}
          </div>
        )}

        <div className="editor-toolbar">
          <div className="editor-toolbar-left">
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy || !hasPcap || Boolean(parseError)}
              onClick={onApply}
            >
              Apply Rules
            </button>
            <button type="button" className="btn" disabled={busy} onClick={onReset}>
              Reset Default
            </button>
          </div>
          <button type="button" className="btn" disabled={Boolean(parseError)} onClick={handleFormat}>
            Format JSON
          </button>
        </div>
      </section>

      <aside className="panel rules-summary-panel" aria-label="Active rule summary">
        <div className="panel-header">
          <h2 className="panel-title">Rule Summary</h2>
          <span className="panel-count mono">
            {`${appRules.length + blockIps.length + blockDomains.length + blockApps.length} total`}
          </span>
        </div>

        <div className="inspector-body">
          <div className="inspector-section">
            <div className="inspector-section-label">Blocked IPs ({blockIps.length})</div>
            {blockIps.length === 0 ? (
              <p className="muted-note">No IP block entries.</p>
            ) : (
              <ul className="rule-list">
                {blockIps.map((ip) => (
                  <li key={ip} className="rule-list-item">
                    <span className="mono">{ip}</span>
                    <button
                      type="button"
                      className="btn-link"
                      disabled={busy}
                      onClick={() => onRemoveBlockIp(ip)}
                    >
                      Remove
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="inspector-section">
            <div className="inspector-section-label">Blocked Domains ({blockDomains.length})</div>
            {blockDomains.length === 0 ? (
              <p className="muted-note">No domain block entries.</p>
            ) : (
              <ul className="rule-list">
                {blockDomains.map((d) => (
                  <li key={d} className="rule-list-item">
                    <span className="mono">{d}</span>
                    <button
                      type="button"
                      className="btn-link"
                      disabled={busy}
                      onClick={() => onRemoveBlockDomain(d)}
                    >
                      Remove
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="inspector-section">
            <div className="inspector-section-label">Blocked Applications ({blockApps.length})</div>
            {blockApps.length === 0 ? (
              <p className="muted-note">No application block entries.</p>
            ) : (
              <ul className="rule-list">
                {blockApps.map((app) => (
                  <li key={app} className="rule-list-item">
                    <span>{app}</span>
                    <button
                      type="button"
                      className="btn-link"
                      disabled={busy}
                      onClick={() => onRemoveBlockApp(app)}
                    >
                      Remove
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="inspector-section">
            <div className="inspector-section-label">Application Rules ({appRules.length})</div>
            <p className="muted-note">
              Supports exact matches and <code className="mono">*.suffix</code> wildcards with dot
              boundary enforcement. Block priority: IP → domain → application.
            </p>
          </div>
        </div>
      </aside>
    </div>
  );
}
