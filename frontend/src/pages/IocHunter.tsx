import React, { useState, useCallback } from 'react';
import { getBackendBase, IocEntry, IocResult, parseIocInput, lookupIocVt } from '../services/api';
import { SEO } from '../components/SEO';
import { PageHeader } from '../components/PageHeader';

async function unwrapProxyJson(res: Response): Promise<any> {
  const wrapper = await res.json();
  if (wrapper && typeof wrapper.body === 'string') {
    return JSON.parse(wrapper.body);
  }
  return wrapper;
}

async function lookupUrlhaus(ioc: IocEntry): Promise<Partial<IocResult>> {
  if (ioc.type !== 'url' && ioc.type !== 'domain' && ioc.type !== 'ip') return {};
  try {
    const endpoint = ioc.type === 'url' ? 'https://urlhaus-api.abuse.ch/v1/url/' : 'https://urlhaus-api.abuse.ch/v1/host/';
    const formData = new URLSearchParams();
    if (ioc.type === 'url') formData.append('url', ioc.ioc);
    else formData.append('host', ioc.ioc);

    const res = await fetch(`${getBackendBase()}/api/proxy?url=${encodeURIComponent(endpoint)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: formData.toString(),
    });
    if (!res.ok) return {};
    const data = await unwrapProxyJson(res);
    return { urlhausStatus: data?.query_status || '—' };
  } catch {
    return {};
  }
}

async function lookupMalwareBazaar(ioc: IocEntry): Promise<Partial<IocResult>> {
  if (ioc.type !== 'hash') return {};
  try {
    const formData = new URLSearchParams();
    formData.append('query', 'get_info');
    formData.append('hash', ioc.ioc);

    const res = await fetch(`${getBackendBase()}/api/proxy?url=${encodeURIComponent('https://mb-api.abuse.ch/api/v1/')}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: formData.toString(),
    });
    if (!res.ok) return {};
    const data = await unwrapProxyJson(res);
    return { mbStatus: data?.query_status || '—' };
  } catch {
    return {};
  }
}

const VerdictBadge: React.FC<{ verdict: IocResult['verdict'] }> = ({ verdict }) => {
  const map: Record<string, { label: string; cls: string }> = {
    malicious: { label: 'MALICIOUS', cls: 'verdict-malicious' },
    suspicious: { label: 'SUSPICIOUS', cls: 'verdict-suspicious' },
    clean:      { label: 'CLEAN', cls: 'verdict-clean' },
    unknown:    { label: 'UNKNOWN', cls: 'verdict-unknown' },
    error:      { label: 'ERROR', cls: 'verdict-unknown' },
  };
  const v = map[verdict] || map.unknown;
  return <span className={`verdict-badge ${v.cls}`}>{v.label}</span>;
};

export const IocHunter: React.FC = () => {
  const [iocInput, setIocInput] = useState('');
  const [results, setResults] = useState<IocResult[]>([]);
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [totalCount, setTotalCount] = useState(0);
  const [scanned, setScanned] = useState(false);
  const [filter, setFilter] = useState<'all' | 'malicious' | 'clean' | 'unknown'>('all');

  const handleScan = useCallback(async () => {
    const iocs = parseIocInput(iocInput).slice(0, 50); // limit 50
    if (iocs.length === 0) return;

    setLoading(true);
    setScanned(false);
    setResults([]);
    setProgress(0);
    setTotalCount(iocs.length);

    const batchResults: IocResult[] = [];

    for (let i = 0; i < iocs.length; i++) {
      const ioc = iocs[i];
      // Rate limit: wait between requests
      if (i > 0) await new Promise(r => setTimeout(r, 500));

      const [vtData, urlhausData, mbData] = await Promise.all([
        lookupIocVt(ioc),
        lookupUrlhaus(ioc),
        lookupMalwareBazaar(ioc),
      ]);

      batchResults.push({
        ioc: ioc.ioc,
        type: ioc.type,
        verdict: vtData.verdict || 'unknown',
        maliciousEngines: vtData.maliciousEngines,
        totalEngines: vtData.totalEngines,
        lastAnalysis: vtData.lastAnalysis,
        tags: vtData.tags || [],
        urlhausStatus: urlhausData.urlhausStatus,
        mbStatus: mbData.mbStatus,
        error: vtData.error,
      });

      setProgress(i + 1);
      setResults([...batchResults]);
    }

    setScanned(true);
    setLoading(false);
  }, [iocInput]);

  const exportCsv = () => {
    const headers = ['IOC', 'Type', 'Verdict', 'Malicious Engines', 'Total Engines', 'Last Analysis', 'URLhaus', 'MalwareBazaar', 'Tags'];
    const rows = results.map(r => [
      r.ioc, r.type, r.verdict,
      r.maliciousEngines ?? '', r.totalEngines ?? '',
      r.lastAnalysis ?? '',
      r.urlhausStatus ?? '',
      r.mbStatus ?? '',
      (r.tags || []).join(';'),
    ]);
    const csv = [headers, ...rows].map(r => r.map(c => `"${String(c).replace(/"/g, '""')}"`).join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objectUrl;
    a.download = `threatatlas-ioc-hunt-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  };

  const filteredResults = results.filter(r =>
    filter === 'all' ? true :
    filter === 'malicious' ? (r.verdict === 'malicious' || r.verdict === 'suspicious') :
    r.verdict === filter
  );

  const maliciousCount = results.filter(r => r.verdict === 'malicious' || r.verdict === 'suspicious').length;

  return (
    <>
      <SEO 
        title="Bulk IOC Hunter"
        description="Scan hundreds of IPs, Domains, Hashes, and URLs concurrently against multi-engine threat feeds."
        path="/ioc-hunter"
      />
    <div className="module-page">
      <div className="container" style={{ position: 'relative', zIndex: 10, maxWidth: '1200px', width: '100%' }}>

        {/* Hero */}
        <PageHeader
          badge="BULK IOC INTELLIGENCE"
          badgeIcon="travel_explore"
          preTitleHighlight="IOC"
          title="HUNTER"
          description="Paste IPs, domains, URLs, or file hashes — cross-reference against multi-engine threat feeds simultaneously."
        />

        <div className="ioc-layout">

          {/* Left — Input */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
            <div className="glass-card" style={{ padding: '20px' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                <div className="font-label-caps" style={{ color: 'var(--module-ioc)' }}>IOC List</div>
                <span className="font-code-sm text-on-surface-variant">
                  {parseIocInput(iocInput).length} IOCs (max 50)
                </span>
              </div>
              <textarea
                value={iocInput}
                onChange={e => setIocInput(e.target.value)}
                style={{
                  width: '100%', minHeight: '340px', background: 'rgba(0,0,0,0.5)',
                  border: '1px solid rgba(251,146,60,0.2)', borderRadius: '8px',
                  color: 'var(--on-surface)', fontFamily: 'var(--font-mono)', fontSize: '12px',
                  padding: '14px', resize: 'vertical', outline: 'none', lineHeight: '1.7',
                }}
                onFocus={e => (e.target.style.borderColor = 'rgba(251,146,60,0.5)')}
                onBlur={e => (e.target.style.borderColor = 'rgba(251,146,60,0.2)')}
                placeholder="Paste IOCs here — IPs, domains, URLs, hashes..."
              />

              {loading && (
                <div style={{ marginTop: '12px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '6px' }}>
                    <span className="font-code-sm text-on-surface-variant">Scanning IOCs...</span>
                    <span className="font-code-sm" style={{ color: 'var(--module-ioc)' }}>{progress}/{totalCount}</span>
                  </div>
                  <div className="score-bar-track">
                    <div className="score-bar-fill" style={{ width: `${(progress / totalCount) * 100}%`, background: 'var(--module-ioc)' }} />
                  </div>
                </div>
              )}

              <button
                onClick={handleScan}
                disabled={loading}
                style={{
                  marginTop: '16px', width: '100%', padding: '14px', borderRadius: '8px',
                  background: loading ? 'rgba(251,146,60,0.08)' : 'rgba(251,146,60,0.15)',
                  border: '1px solid rgba(251,146,60,0.4)', color: 'var(--module-ioc)',
                  fontFamily: 'var(--font-mono)', fontSize: '13px', fontWeight: 700, cursor: loading ? 'not-allowed' : 'pointer',
                  letterSpacing: '0.1em',
                }}
              >
                {loading ? `⟳ SCANNING ${progress}/${totalCount}...` : '▶ HUNT IOCs'}
              </button>
            </div>

            {/* Data Sources */}
            <div className="glass-card" style={{ padding: '20px' }}>
              <div className="font-label-caps text-on-surface-variant" style={{ marginBottom: '12px' }}>Intelligence Sources</div>
              {[
                { name: 'VirusTotal', desc: '70+ Security Engines', color: 'var(--primary)', icon: 'security' },
                { name: 'abuse.ch URLhaus', desc: 'Malicious URL database', color: 'var(--module-ioc)', icon: 'link_off' },
                { name: 'MalwareBazaar', desc: 'Malware sample intelligence', color: 'var(--module-ioc)', icon: 'bug_report' },
              ].map(src => (
                <div key={src.name} style={{ display: 'flex', alignItems: 'center', gap: '10px', padding: '10px', borderRadius: '6px', background: 'rgba(255,255,255,0.02)', marginBottom: '6px' }}>
                  <span className="material-symbols-outlined" style={{ fontSize: '18px', color: src.color }}>{src.icon}</span>
                  <div>
                    <div className="font-data-mono text-on-surface" style={{ fontSize: '13px' }}>{src.name}</div>
                    <div className="font-code-sm text-on-surface-variant">{src.desc}</div>
                  </div>
                  <span style={{ marginLeft: 'auto', width: '8px', height: '8px', background: 'var(--success)', borderRadius: '50%', boxShadow: '0 0 6px var(--success)' }} />
                </div>
              ))}
            </div>
          </div>

          {/* Right — Results */}
          <div>
            {scanned && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
                {/* Stats Row */}
                <div className="stats-four-grid">
                  {[
                    { label: 'Total', value: results.length, color: 'var(--primary)' },
                    { label: 'Malicious', value: maliciousCount, color: 'var(--secondary)' },
                    { label: 'Clean', value: results.filter(r => r.verdict === 'clean').length, color: 'var(--success)' },
                    { label: 'Unknown', value: results.filter(r => r.verdict === 'unknown' || r.verdict === 'error').length, color: 'var(--on-surface-variant)' },
                  ].map(stat => (
                    <div key={stat.label} className="glass-card animate-fade-in-up" style={{ padding: '16px', textAlign: 'center' }}>
                      <div style={{ fontSize: '28px', fontWeight: 800, color: stat.color, fontFamily: 'var(--font-mono)' }}>{stat.value}</div>
                      <div className="font-label-caps text-on-surface-variant" style={{ marginTop: '4px' }}>{stat.label}</div>
                    </div>
                  ))}
                </div>

                {/* Filter + Export */}
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px' }}>
                  <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
                    {(['all', 'malicious', 'clean', 'unknown'] as const).map(f => (
                      <button
                        key={f}
                        onClick={() => setFilter(f)}
                        style={{
                          padding: '6px 14px', borderRadius: '6px',
                          background: filter === f ? 'rgba(255, 107, 53,0.15)' : 'rgba(255,255,255,0.04)',
                          border: `1px solid ${filter === f ? 'var(--border-accent)' : 'var(--border)'}`,
                          color: filter === f ? 'var(--primary)' : 'var(--on-surface-variant)',
                          fontFamily: 'var(--font-mono)', fontSize: '11px', fontWeight: 700, cursor: 'pointer',
                          textTransform: 'uppercase',
                        }}
                      >
                        {f}
                      </button>
                    ))}
                  </div>
                  <button
                    onClick={exportCsv}
                    style={{
                      display: 'flex', alignItems: 'center', gap: '6px', padding: '7px 16px', borderRadius: '6px',
                      background: 'rgba(0,255,163,0.08)', border: '1px solid rgba(0,255,163,0.25)', color: 'var(--success)',
                      fontFamily: 'var(--font-mono)', fontSize: '12px', cursor: 'pointer', fontWeight: 700,
                    }}
                  >
                    <span className="material-symbols-outlined" style={{ fontSize: '16px' }}>download</span>
                    Export CSV
                  </button>
                </div>

                {/* Results Table */}
                <div className="glass-card animate-fade-in-up" style={{ padding: '0', overflow: 'hidden' }}>
                  <div style={{ overflowX: 'auto' }}>
                    <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                      <thead>
                        <tr style={{ background: 'rgba(0,0,0,0.4)' }}>
                          {['IOC', 'Type', 'Verdict', 'Engines', 'URLhaus', 'MalwareBazaar', 'Last Seen'].map(h => (
                            <th key={h} className="font-label-caps text-on-surface-variant" style={{ padding: '14px 16px', textAlign: 'left', whiteSpace: 'nowrap' }}>{h}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {filteredResults.map((r, i) => (
                          <tr key={i} style={{ borderBottom: '1px solid rgba(255,255,255,0.04)', transition: 'background 0.15s' }}
                            onMouseEnter={e => (e.currentTarget.style.background = 'rgba(255,255,255,0.02)')}
                            onMouseLeave={e => (e.currentTarget.style.background = 'transparent')}
                          >
                            <td style={{ padding: '12px 16px', maxWidth: '260px' }}>
                              <div className="font-data-mono text-primary" style={{ fontSize: '12px', wordBreak: 'break-all', overflow: 'hidden', textOverflow: 'ellipsis', maxWidth: '240px', whiteSpace: 'nowrap' }} title={r.ioc}>
                                {r.ioc}
                              </div>
                              {r.error && <div className="font-code-sm" style={{ color: 'var(--secondary)', fontSize: '10px', marginTop: '2px' }}>{r.error}</div>}
                            </td>
                            <td style={{ padding: '12px 16px' }}>
                              <span style={{ padding: '2px 8px', borderRadius: '4px', background: 'rgba(255,255,255,0.05)', fontFamily: 'var(--font-mono)', fontSize: '11px', color: 'var(--on-surface-variant)', textTransform: 'uppercase' }}>
                                {r.type}
                              </span>
                            </td>
                            <td style={{ padding: '12px 16px' }}>
                              <VerdictBadge verdict={r.verdict} />
                            </td>
                            <td style={{ padding: '12px 16px' }}>
                              {r.totalEngines !== undefined ? (
                                <span className="font-data-mono" style={{ color: (r.maliciousEngines || 0) > 0 ? 'var(--secondary)' : 'var(--success)', fontSize: '13px', fontWeight: 700 }}>
                                  {r.maliciousEngines}/{r.totalEngines}
                                </span>
                              ) : '—'}
                            </td>
                            <td style={{ padding: '12px 16px' }}>
                              <span className="font-code-sm" style={{ color: (r.urlhausStatus === 'is_host' || r.urlhausStatus === 'ok') ? 'var(--secondary)' : 'var(--on-surface-variant)' }}>
                                {r.urlhausStatus || '—'}
                              </span>
                            </td>
                            <td style={{ padding: '12px 16px' }}>
                              <span className="font-code-sm" style={{ color: r.mbStatus === 'ok' ? 'var(--secondary)' : 'var(--on-surface-variant)' }}>
                                {r.mbStatus || '—'}
                              </span>
                            </td>
                            <td style={{ padding: '12px 16px' }}>
                              <span className="font-code-sm text-on-surface-variant">{r.lastAnalysis || '—'}</span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            )}

            {!scanned && !loading && (
              <div className="glass-card" style={{ padding: '64px', textAlign: 'center' }}>
                <span className="material-symbols-outlined" style={{ fontSize: '64px', color: 'var(--module-ioc)', marginBottom: '16px', display: 'block', opacity: 0.5 }}>travel_explore</span>
                <h3 className="font-headline-sm text-on-surface" style={{ marginBottom: '8px' }}>Ready to Hunt</h3>
                <p className="font-body-md text-on-surface-variant">Paste your IOC list on the left and click HUNT IOCs to start bulk threat intelligence lookups.</p>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
    </>
  );
};
