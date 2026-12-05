import { useState, useEffect } from 'react';
import { useSearchParams } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { findingsAPI, domainAPI, Finding } from '../lib/api';
import { ExternalLink, Check, X, Search, Filter, Download, ChevronDown, ChevronUp, Building2 } from 'lucide-react';
import { getMacroCategory, MACRO_CATEGORIES, ALL_KNOWN_TYPES } from '../utils/macroCategories';
import { useOrgFilter, ORGANIZATIONS_QUERY_KEY } from '../contexts/OrgFilterContext';

// Badge styles per criticality — using inline styles to bypass all Tailwind/Vite caching issues
const CRITICALITY_BADGE_STYLES: Record<string, React.CSSProperties> = {
  CRITICAL: { backgroundColor: 'rgba(239,68,68,0.2)', color: '#fca5a5', borderColor: 'rgba(239,68,68,0.6)' },
  HIGH: { backgroundColor: 'rgba(249,115,22,0.2)', color: '#fdba74', borderColor: 'rgba(249,115,22,0.6)' },
  MEDIUM: { backgroundColor: 'rgba(234,179,8,0.2)', color: '#fde047', borderColor: 'rgba(234,179,8,0.6)' },
  LOW: { backgroundColor: 'rgba(6,182,212,0.2)', color: '#93C5FD', borderColor: 'rgba(6,182,212,0.6)' },
  INFO: { backgroundColor: 'rgba(55,65,81,0.3)', color: '#d1d5db', borderColor: 'rgba(107,114,128,0.3)' },
};

// Card styles per criticality — uniform background, only border color changes
const CRITICALITY_CARD_STYLES: Record<string, React.CSSProperties> = {
  CRITICAL: { borderColor: 'rgba(239,68,68,0.4)' },
  HIGH: { borderColor: 'rgba(249,115,22,0.4)' },
  MEDIUM: { borderColor: 'rgba(234,179,8,0.3)' },
  LOW: { borderColor: 'rgba(6,182,212,0.3)' },
  INFO: { borderColor: 'rgba(107,114,128,0.3)' },
};

// Helper function to highlight search terms safely using React nodes (zero HTML injection risk)
const highlightText = (text: string | null | undefined, searchTerm: string): React.ReactNode => {
  if (!text) return '';
  if (!searchTerm) return text;

  const escapedSearch = searchTerm.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const parts = text.split(new RegExp(`(${escapedSearch})`, 'gi'));
  return (
    <>
      {parts.map((part, index) =>
        part.toLowerCase() === searchTerm.toLowerCase() ? (
          <mark key={index} className="bg-yellow-400 text-black font-bold px-1 rounded">
            {part}
          </mark>
        ) : (
          part
        )
      )}
    </>
  );
};

// Helper function to resolve file URL with line anchor (e.g. #L46)
function getFileUrlWithLine(fileUrl?: string | null, lineNumber?: number | null): string {
  if (!fileUrl) return '';
  if (!lineNumber || lineNumber <= 0) return fileUrl;
  const baseUrl = fileUrl.split('#')[0];
  return `${baseUrl}#L${lineNumber}`;
}

/**
 * True when the email belongs to the domain or one of its subdomains
 * (someone@fao.org or someone@hq.fao.org for fao.org). Mirrors the backend's
 * "Only committers from the scanned domain" filter.
 */
function isEmailInDomain(email: string | null | undefined, domain: string | null | undefined): boolean {
  if (!email || !domain) return false;
  const e = email.toLowerCase();
  const d = domain.toLowerCase();
  return e.endsWith(`@${d}`) || e.endsWith(`.${d}`);
}

/** Every filter that round-trips through the URL, in display order. */
const FILTER_KEYS = [
  'criticality', 'type', 'domain', 'search', 'repository', 'scanId', 'status',
  'committer', 'committerInDomain', 'dateField', 'dateRange', 'dateFrom', 'dateTo',
] as const;
type FilterKey = typeof FILTER_KEYS[number];
type Filters = Record<FilterKey, string>;

/**
 * Status shown when the URL names none. False positives were triaged away, so
 * they stay hidden unless asked for with status=all (or status=false_positive).
 */
const DEFAULT_STATUS = 'open';

/** Time filters apply to the file's last commit unless the URL asks for dateField=detected. */
const DEFAULT_DATE_FIELD = 'modified';

const readFilters = (params: URLSearchParams): Filters => {
  const filters = Object.fromEntries(FILTER_KEYS.map(k => [k, params.get(k) || ''])) as Filters;
  filters.status ||= DEFAULT_STATUS;
  return filters;
};

/** Relative time windows; 'custom' uses the dateFrom / dateTo pickers instead. */
const DATE_RANGES: { value: string; label: string; ms?: number }[] = [
  { value: '', label: 'Any time' },
  { value: '24h', label: 'Last 24 hours', ms: 24 * 3600_000 },
  { value: '7d', label: 'Last 7 days', ms: 7 * 86400_000 },
  { value: '30d', label: 'Last 30 days', ms: 30 * 86400_000 },
  { value: '90d', label: 'Last 90 days', ms: 90 * 86400_000 },
  { value: '1y', label: 'Last 12 months', ms: 365 * 86400_000 },
  { value: 'custom', label: 'Custom range…' },
];

/** Local calendar day (YYYY-MM-DD) → ISO instant at its first or last millisecond. */
const dayBoundary = (day: string, end: boolean) => {
  const [y, m, d] = day.split('-').map(Number);
  return end ? new Date(y, m - 1, d, 23, 59, 59, 999).toISOString() : new Date(y, m - 1, d).toISOString();
};

/** Translate the UI filters into GET /api/findings query parameters. */
function buildFindingParams(filters: Filters, orgId: string): Record<string, string> {
  const params: Record<string, string> = {};
  for (const key of ['criticality', 'type', 'domain', 'search', 'repository', 'scanId', 'committer', 'committerInDomain'] as const) {
    if (filters[key]) params[key] = filters[key];
  }
  if (orgId) params.orgId = orgId;

  // Status filter → maps to verified / falsePositive boolean params
  if (filters.status === 'verified') { params.verified = 'true'; params.falsePositive = 'false'; }
  if (filters.status === 'false_positive') { params.falsePositive = 'true'; }
  if (filters.status === 'unreviewed') { params.verified = 'false'; params.falsePositive = 'false'; }
  if (filters.status === 'open') { params.falsePositive = 'false'; }

  const range = DATE_RANGES.find(r => r.value === filters.dateRange);
  if (range?.ms) {
    params.dateFrom = new Date(Date.now() - range.ms).toISOString();
  } else if (filters.dateRange === 'custom') {
    if (filters.dateFrom) params.dateFrom = dayBoundary(filters.dateFrom, false);
    if (filters.dateTo) params.dateTo = dayBoundary(filters.dateTo, true);
  }
  if (params.dateFrom || params.dateTo) params.dateField = filters.dateField || DEFAULT_DATE_FIELD;

  return params;
}

export default function Findings() {
  const queryClient = useQueryClient();
  const { orgId, setOrgId, organizations } = useOrgFilter();
  const [searchParams, setSearchParams] = useSearchParams();
  const [page, setPage] = useState(1);
  // status: 'open' (default) | 'all' | 'verified' | 'false_positive' | 'unreviewed'
  // dateField: '' (= modified, the default) | 'modified' | 'detected'; dateRange: see DATE_RANGES
  const [filters, setFilters] = useState<Filters>(() => readFilters(searchParams));
  const [searchInput, setSearchInput] = useState(searchParams.get('search') || '');
  const [committerInput, setCommitterInput] = useState(searchParams.get('committer') || '');

  /** Set one or more filters and mirror them into the URL, keeping the rest. */
  const applyFilters = (changes: Partial<Filters>) => {
    setFilters(f => ({ ...f, ...changes }));
    setPage(1);
    const newParams = new URLSearchParams(searchParams);
    for (const [key, val] of Object.entries(changes)) {
      if (val) newParams.set(key, val);
      else newParams.delete(key);
    }
    setSearchParams(newParams);
  };
  const [exporting, setExporting] = useState<'csv' | 'json' | null>(null);
  const [expandedFindings, setExpandedFindings] = useState<Set<string>>(new Set());

  const toggleExpand = (findingId: string) => {
    setExpandedFindings(prev => {
      const next = new Set(prev);
      if (next.has(findingId)) {
        next.delete(findingId);
      } else {
        next.add(findingId);
      }
      return next;
    });
  };

  // Sync ALL URL param changes (e.g. when navigating from Dashboard)
  useEffect(() => {
    const next = readFilters(searchParams);
    setFilters(next);
    if (next.search) setSearchInput(next.search);
    setCommitterInput(next.committer);
    setPage(1);

    // A deep link from the Dashboard's per-organization breakdown carries
    // ?orgId= — adopt it into the shared org switcher and drop it from the URL.
    const urlOrgId = searchParams.get('orgId');
    if (urlOrgId) {
      setOrgId(urlOrgId);
      const next = new URLSearchParams(searchParams);
      next.delete('orgId');
      setSearchParams(next, { replace: true });
    }
  }, [searchParams]);

  // Fetch domains for filter dropdown, narrowed to the selected organization
  const { data: domainsData } = useQuery({
    queryKey: ['domains', orgId],
    queryFn: async () => {
      const response = await domainAPI.getAll(orgId ? { orgId } : undefined);
      return response.data;
    },
  });

  // Suggestions for the committer filter, narrowed to the selected org/domain
  const { data: committersData } = useQuery({
    queryKey: ['finding-committers', orgId, filters.domain],
    queryFn: async () => {
      const params: { orgId?: string; domain?: string } = {};
      if (orgId) params.orgId = orgId;
      if (filters.domain) params.domain = filters.domain;
      return (await findingsAPI.getCommitters(params)).data;
    },
  });

  const { data, isLoading } = useQuery({
    queryKey: ['findings', page, filters, orgId],
    queryFn: async () => {
      const response = await findingsAPI.getAll({ page, limit: 20, ...buildFindingParams(filters, orgId) });
      return response.data;
    },
    // Keep the list on screen while a new filter loads instead of blanking the page
    placeholderData: (prev) => prev,
  });

  const exportData = async (format: 'csv' | 'json') => {
    try {
      setExporting(format);

      // Fetch all data matching current filters, ignoring pagination
      const params = { limit: 10000, ...buildFindingParams(filters, orgId) };

      const response = await findingsAPI.getAll(params);
      const findings = response.data.findings || [];

      let blob;
      if (format === 'json') {
        blob = new Blob([JSON.stringify(findings, null, 2)], { type: 'application/json' });
      } else {
        // CSV encoding
        const escapeCsv = (str: string | number | null | undefined) => {
          if (str === null || str === undefined) return '""';
          const stringified = String(str);
          // If contains comma, newline, or double quote, wrap in quotes and escape internal quotes
          if (/[,"\n\r]/.test(stringified)) {
            return `"${stringified.replace(/"/g, '""')}"`;
          }
          return stringified;
        };

        const headers = ['organization', 'scanId', 'findingId', 'secretId', 'type', 'criticality', 'content', 'repository', 'repositoryUrl', 'fileUrl', 'commitDate', 'Status', 'score'];
        const csvRows = [headers.join(',')];

        for (const f of findings) {
          let status = 'Unreviewed';
          if (f.verified) status = 'Verified';
          if (f.falsePositive) status = 'False Positive';

          for (const s of f.secrets || []) {
            const row = [
              (f.scan?.domain as any)?.organization?.name || '',
              f.scanId,
              f.id,
              s.id,
              s.type,
              s.criticality,
              s.content || '',
              f.repository,
              f.repositoryUrl || '',
              f.fileUrl || '',
              f.commitDate ? new Date(f.commitDate).toLocaleString() : '',
              status,
              f.score
            ].map(escapeCsv);

            csvRows.push(row.join(','));
          }
        }

        blob = new Blob([csvRows.join('\n')], { type: 'text/csv;charset=utf-8;' });
      }

      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `github-recon-findings-${new Date().toISOString().split('T')[0]}.${format}`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch (error) {
      console.error('Failed to export data', error);
      alert('Failed to export data. Check console for details.');
    } finally {
      setExporting(null);
    }
  };

  // Helper to clear a specific URL param filter
  const clearUrlFilter = (key: string) => {
    const newParams = new URLSearchParams(searchParams);
    newParams.delete(key);
    setSearchParams(newParams);
  };

  // Active URL-driven filters (repository and scanId shown as dismissible chips)
  const activeRepository = filters.repository;
  const activeScanId = filters.scanId;

  const handleSearch = () => {
    setFilters({ ...filters, search: searchInput });
    setPage(1);
    // Keep URL in sync — preserve other params
    const newParams = new URLSearchParams(searchParams);
    if (searchInput) newParams.set('search', searchInput);
    else newParams.delete('search');
    setSearchParams(newParams);
  };

  const updateMutation = useMutation({
    mutationFn: ({ id, data }: { id: string; data: Partial<Finding> }) =>
      findingsAPI.update(id, data),
    onSuccess: () => {
      // Triage changes every count that leaves out false positives: the
      // Dashboard's stats and top list, and scan totals on Dashboard/Domains.
      for (const key of ['findings', 'stats', 'critical-high-findings', 'scans', 'domains', 'domains-list', 'finding-committers']) {
        queryClient.invalidateQueries({ queryKey: [key] });
      }
      queryClient.invalidateQueries({ queryKey: ORGANIZATIONS_QUERY_KEY });
    },
  });

  const handleMarkFalsePositive = (finding: Finding) => {
    updateMutation.mutate({
      id: finding.id,
      data: { falsePositive: !finding.falsePositive },
    });
  };

  const handleMarkVerified = (finding: Finding) => {
    updateMutation.mutate({
      id: finding.id,
      data: { verified: !finding.verified },
    });
  };

  const getCriticalityIcon = (criticality: string) => {
    switch (criticality) {
      case 'CRITICAL':
        return '🔴';
      case 'HIGH':
        return '🟠';
      case 'MEDIUM':
        return '🟡';
      case 'LOW':
        return '🔵';
      default:
        return '⚪';
    }
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-lg text-gray-400 animate-subtle-pulse">Loading findings...</div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-3xl font-bold mb-1 page-title">Findings</h2>
        <p className="text-gray-400 text-sm">Discovered security findings from GitHub scans</p>
      </div>

      {/* Filters */}
      <div className="card" style={{ borderColor: 'rgba(59,130,246,0.15)' }}>
        {/* Active URL-driven filter chips */}
        {(activeRepository || activeScanId || filters.search) && (
          <div className="flex flex-wrap gap-2 mb-4">
            <span className="flex items-center text-gray-500 text-xs uppercase tracking-wider mr-1">
              <Filter className="w-3 h-3 mr-1" /> Active filters:
            </span>
            {activeRepository && (
              <span className="flex items-center gap-1 px-2 py-1 rounded-md text-xs text-gray-300 font-mono" style={{ background: 'rgba(59,130,246,0.08)', border: '1px solid rgba(59,130,246,0.15)' }}>
                📂 {activeRepository.length > 35 ? `...${activeRepository.slice(-32)}` : activeRepository}
                <button onClick={() => clearUrlFilter('repository')} className="ml-1 text-gray-400 hover:text-white transition-colors">×</button>
              </span>
            )}
            {activeScanId && (
              <span className="flex items-center gap-1 px-2 py-1 rounded-md text-xs text-gray-300 font-mono" style={{ background: 'rgba(59,130,246,0.08)', border: '1px solid rgba(59,130,246,0.15)' }}>
                🔍 Scan filter
                <button onClick={() => clearUrlFilter('scanId')} className="ml-1 text-gray-400 hover:text-white transition-colors">×</button>
              </span>
            )}
            {filters.search && (
              <span className="flex items-center gap-1 px-2 py-1 rounded-md text-xs text-gray-300 font-mono" style={{ background: 'rgba(139,92,246,0.08)', border: '1px solid rgba(139,92,246,0.15)' }}>
                🔎 "{filters.search.length > 30 ? filters.search.substring(0, 30) + '…' : filters.search}"
                <button onClick={() => { clearUrlFilter('search'); setFilters(f => ({ ...f, search: '' })); setSearchInput(''); }} className="ml-1 text-gray-400 hover:text-white transition-colors">×</button>
              </span>
            )}
          </div>
        )}

        <div className={`grid grid-cols-1 md:grid-cols-2 ${organizations.length > 0 ? 'lg:grid-cols-6' : 'lg:grid-cols-5'} gap-4 mb-4`}>
          {organizations.length > 0 && (
            <div>
              <label className="block text-xs text-gray-400 mb-2 uppercase tracking-wider font-semibold">Organization</label>
              <select
                className="input"
                value={orgId}
                onChange={(e) => { setOrgId(e.target.value); setPage(1); }}
              >
                <option value="">All Organizations</option>
                {organizations.map((org) => (
                  <option key={org.id} value={org.id}>{org.name}</option>
                ))}
              </select>
            </div>
          )}
          <div>
            <label className="block text-xs text-gray-400 mb-2 uppercase tracking-wider font-semibold">Criticality</label>
            <select
              className="input"
              value={filters.criticality}
              onChange={(e) => {
                const val = e.target.value;
                setFilters({ ...filters, criticality: val });
                setPage(1);
                // Keep URL in sync — preserve other params (repository, scanId, search)
                const newParams = new URLSearchParams(searchParams);
                if (val) newParams.set('criticality', val);
                else newParams.delete('criticality');
                setSearchParams(newParams);
              }}
            >
              <option value="">All</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
              <option value="INFO">Info</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-gray-400 mb-2 uppercase tracking-wider font-semibold">Type</label>
            <select
              className="input"
              value={filters.type}
              onChange={(e) => {
                const val = e.target.value;
                setFilters({ ...filters, type: val });
                setPage(1);
                const newParams = new URLSearchParams(searchParams);
                if (val) newParams.set('type', val);
                else newParams.delete('type');
                setSearchParams(newParams);
              }}
            >
              <option value="">All Types</option>
              <optgroup label="Macro Category Filters (Select All)">
                {Object.entries(MACRO_CATEGORIES).map(([id, category]) => (
                  <option key={`macro-${id}`} value={`MACRO_${id}`}>
                    {category.name} (All)
                  </option>
                ))}
              </optgroup>
              {(() => {
                const groupedTypes: Record<string, typeof ALL_KNOWN_TYPES> = {};
                for (const t of ALL_KNOWN_TYPES) {
                  const category = getMacroCategory(t.value);
                  if (!groupedTypes[category.id]) {
                    groupedTypes[category.id] = [];
                  }
                  groupedTypes[category.id].push(t);
                }
                
                return Object.entries(groupedTypes).map(([categoryId, types]) => {
                  const category = MACRO_CATEGORIES[categoryId];
                  return (
                    <optgroup key={categoryId} label={category.name}>
                      {types.map(t => (
                        <option key={t.value} value={t.value}>
                          {t.label}
                        </option>
                      ))}
                    </optgroup>
                  );
                });
              })()}
            </select>
          </div>
          <div>
            <label className="block text-xs text-gray-400 mb-2 uppercase tracking-wider font-semibold">Domain</label>
            <select
              className="input"
              value={filters.domain}
              onChange={(e) => {
                const val = e.target.value;
                setFilters({ ...filters, domain: val });
                setPage(1);
                const newParams = new URLSearchParams(searchParams);
                if (val) newParams.set('domain', val);
                else newParams.delete('domain');
                setSearchParams(newParams);
              }}
            >
              <option value="">All Domains</option>
              {domainsData?.map((domain) => (
                <option key={domain.id} value={domain.name}>{domain.name}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs text-gray-400 mb-2 uppercase tracking-wider font-semibold">Status</label>
            <select
              className="input"
              value={filters.status}
              onChange={(e) => {
                const val = e.target.value;
                setFilters({ ...filters, status: val });
                setPage(1);
                // The default needs no URL param; anything else (including "all") is spelled out
                const newParams = new URLSearchParams(searchParams);
                if (val !== DEFAULT_STATUS) newParams.set('status', val);
                else newParams.delete('status');
                setSearchParams(newParams);
              }}
            >
              <option value="all">All (including false positives)</option>
              <option value="open">🟢 Open (all except false positives)</option>
              <option value="unreviewed">🔲 To triage (unreviewed)</option>
              <option value="verified">✅ Verified</option>
              <option value="false_positive">❌ False positive</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-gray-400 mb-2 uppercase tracking-wider font-semibold">Search</label>
            <div className="flex space-x-2">
              <input
                type="text"
                className="input flex-1"
                placeholder="Search repository, file..."
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                onKeyPress={(e) => e.key === 'Enter' && handleSearch()}
              />
              <button
                onClick={handleSearch}
                className="btn btn-primary flex items-center space-x-1 px-4"
              >
                <Search className="w-4 h-4" />
                <span>Search</span>
              </button>
            </div>
          </div>
        </div>

        {/* Committer + time window */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-6 gap-4">
          <div className="lg:col-span-2">
            <label className="block text-xs text-gray-400 mb-2 uppercase tracking-wider font-semibold">Committer</label>
            <div className="flex space-x-2">
              <input
                type="text"
                list="finding-committers"
                className="input flex-1"
                placeholder="Email or part of it…"
                value={committerInput}
                onChange={(e) => {
                  const val = e.target.value;
                  setCommitterInput(val);
                  // Picking a suggestion applies it straight away; typed text waits for Enter
                  if (committersData?.some(c => c.email === val)) applyFilters({ committer: val });
                }}
                onKeyDown={(e) => e.key === 'Enter' && applyFilters({ committer: committerInput.trim() })}
              />
              {filters.committer && (
                <button
                  onClick={() => { setCommitterInput(''); applyFilters({ committer: '' }); }}
                  className="btn btn-secondary px-3"
                  title="Clear committer filter"
                >
                  <X className="w-4 h-4" />
                </button>
              )}
            </div>
            <datalist id="finding-committers">
              {committersData?.map(c => (
                <option key={c.email} value={c.email}>{`${c.count} finding${c.count === 1 ? '' : 's'}`}</option>
              ))}
            </datalist>
            <label
              className="flex items-center gap-2 mt-2 text-xs text-gray-300 cursor-pointer select-none"
              title="Committer email on the scanned domain or a subdomain, e.g. someone@fao.org or someone@hq.fao.org for fao.org"
            >
              <input
                type="checkbox"
                className="accent-blue-500"
                checked={filters.committerInDomain === 'true'}
                onChange={(e) => applyFilters({ committerInDomain: e.target.checked ? 'true' : '' })}
              />
              Only committers from the scanned domain
            </label>
          </div>
          <div>
            <label className="block text-xs text-gray-400 mb-2 uppercase tracking-wider font-semibold">Date Based On</label>
            <select
              className="input"
              value={filters.dateField || DEFAULT_DATE_FIELD}
              onChange={(e) => applyFilters({ dateField: e.target.value === DEFAULT_DATE_FIELD ? '' : e.target.value })}
            >
              <option value="modified">File modified (last commit)</option>
              <option value="detected">Detected (found by scan)</option>
            </select>
          </div>
          <div>
            <label className="block text-xs text-gray-400 mb-2 uppercase tracking-wider font-semibold">Time Range</label>
            <select
              className="input"
              value={filters.dateRange}
              onChange={(e) => {
                const val = e.target.value;
                // Leaving "custom" drops its dates so they don't linger in the URL
                applyFilters(val === 'custom' ? { dateRange: val } : { dateRange: val, dateFrom: '', dateTo: '' });
              }}
            >
              {DATE_RANGES.map(r => <option key={r.value} value={r.value}>{r.label}</option>)}
            </select>
          </div>
          {filters.dateRange === 'custom' && (
            <>
              <div>
                <label className="block text-xs text-gray-400 mb-2 uppercase tracking-wider font-semibold">From</label>
                <input
                  type="date"
                  className="input"
                  value={filters.dateFrom}
                  max={filters.dateTo || undefined}
                  onChange={(e) => applyFilters({ dateFrom: e.target.value })}
                />
              </div>
              <div>
                <label className="block text-xs text-gray-400 mb-2 uppercase tracking-wider font-semibold">To</label>
                <input
                  type="date"
                  className="input"
                  value={filters.dateTo}
                  min={filters.dateFrom || undefined}
                  onChange={(e) => applyFilters({ dateTo: e.target.value })}
                />
              </div>
            </>
          )}
        </div>
      </div>

      {/* Findings List */}
      <div className="card">
        {/* Results count & Export buttons */}
        {data && (
          <div className="flex items-center justify-between mb-4 pb-3 border-b border-gray-700">
            <div>
              <span className="text-sm text-gray-400 block sm:inline">
                <span className="text-base font-bold text-white">{data.pagination.total}</span> {data.pagination.total === 1 ? 'result' : 'results'} found
              </span>
              {data.pagination.pages > 1 && (
                <span className="text-xs text-gray-500 sm:ml-4 block sm:inline font-mono">
                  Showing {((page - 1) * 20) + 1}–{Math.min(page * 20, data.pagination.total)} of {data.pagination.total}
                </span>
              )}
            </div>
            {/* Export Actions */}
            <div className="flex items-center space-x-2">
              <button
                onClick={() => exportData('csv')}
                disabled={exporting !== null || data.pagination.total === 0}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs text-gray-300 transition-colors font-semibold disabled:opacity-50 disabled:cursor-not-allowed"
                style={{ background: 'rgba(59,130,246,0.08)', border: '1px solid rgba(59,130,246,0.15)' }}
              >
                {exporting === 'csv' ? (
                  <span className="w-3.5 h-3.5 border-2 border-blue-400 border-t-transparent rounded-full animate-spin" />
                ) : (
                  <Download className="w-3.5 h-3.5" />
                )}
                CSV
              </button>
              <button
                onClick={() => exportData('json')}
                disabled={exporting !== null || data.pagination.total === 0}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs text-gray-300 transition-colors font-semibold disabled:opacity-50 disabled:cursor-not-allowed"
                style={{ background: 'rgba(139,92,246,0.08)', border: '1px solid rgba(139,92,246,0.15)' }}
              >
                {exporting === 'json' ? (
                  <span className="w-3.5 h-3.5 border-2 border-violet-400 border-t-transparent rounded-full animate-spin" />
                ) : (
                  <Download className="w-3.5 h-3.5" />
                )}
                JSON
              </button>
            </div>
          </div>
        )}
        <div className="space-y-4">
          {data?.findings.map((finding) => {
            const crit = finding.criticality?.toUpperCase() || 'INFO';
            const cardStyle = CRITICALITY_CARD_STYLES[crit] || CRITICALITY_CARD_STYLES.INFO;
            const badgeStyle = CRITICALITY_BADGE_STYLES[crit] || CRITICALITY_BADGE_STYLES.INFO;
            const allSecrets = [...(finding.secrets || [])].sort((a, b) => {
              const order: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
              return (order[a.criticality] ?? 5) - (order[b.criticality] ?? 5);
            });
            const primarySecret = allSecrets[0];
            return (
              <div
                key={finding.id}
                className="rounded-sm p-4 transition-all"
                style={{ border: '1px solid', ...cardStyle }}
              >
                <div className="flex items-start justify-between">
                  <div className="flex-1">
                    <div className="flex items-center space-x-3 mb-2">
                      <span className="text-2xl">{getCriticalityIcon(finding.criticality)}</span>
                      <span
                        className="px-3 py-1 rounded-sm text-xs font-bold uppercase tracking-wider"
                        style={{ border: '1px solid', ...badgeStyle }}
                      >
                        {finding.criticality}
                      </span>
                      <span
                        onClick={() => {
                          const newParams = new URLSearchParams(searchParams);
                          newParams.set('type', finding.primaryType);
                          setSearchParams(newParams);
                        }}
                        title={`Filter by ${finding.primaryType.replace(/_/g, ' ')}`}
                        className="px-3 py-1 rounded-sm text-xs uppercase tracking-wider cursor-pointer hover:bg-blue-900/40 hover:border-blue-400 transition-colors"
                        style={{ border: '1px solid rgba(59,130,246,0.2)', backgroundColor: 'rgba(30,58,138,0.1)', color: '#93C5FD', cursor: 'pointer' }}
                      >
                        {finding.primaryType.replace(/_/g, ' ')}
                      </span>
                      {finding.scan?.domain?.name && (
                        <span
                          className="px-3 py-1 rounded-sm text-xs"
                          style={{ border: '1px solid rgba(59,130,246,0.3)', backgroundColor: 'rgba(30,58,138,0.2)', color: '#93c5fd' }}
                        >
                          🌐 {finding.scan.domain.name}
                        </span>
                      )}
                      {organizations.length > 0 && (finding.scan?.domain as any)?.organization?.name && (
                        <span
                          className="px-3 py-1 rounded-sm text-xs flex items-center gap-1"
                          style={{ border: '1px solid rgba(139,92,246,0.3)', backgroundColor: 'rgba(76,29,149,0.15)', color: '#c4b5fd' }}
                        >
                          <Building2 className="w-3 h-3" />
                          {(finding.scan!.domain as any).organization.name}
                        </span>
                      )}
                      <span className="text-sm font-bold" style={{ color: '#60A5FA' }}>
                        Score: {finding.score.toFixed(1)}
                      </span>
                    </div>

                    <div className="space-y-2">
                      <div className="flex items-center gap-2 text-sm text-gray-400 font-mono flex-wrap">
                        <a
                          href={finding.repositoryUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="hover:text-blue-400 flex items-center gap-1 transition-all"
                          
                        >
                          <span>{highlightText(finding.repository, filters.search)}</span>
                          <ExternalLink className="w-4 h-4" />
                        </a>
                        <span className="text-gray-500">•</span>
                        {(() => {
                          // Legacy findings used filePath='issue', newer ones use 'issue-12'. Handle both.
                          const isIssue = finding.filePath?.startsWith('issue-') || (finding.filePath === 'issue' && finding.repositoryUrl?.includes('/issues/'));
                          const targetFileUrl = getFileUrlWithLine(finding.fileUrl, primarySecret?.lineNumber);
                          const href = targetFileUrl || (isIssue ? finding.repositoryUrl : `${finding.repositoryUrl}/blob/HEAD/${finding.filePath}`);

                          let displayFile = finding.filePath;
                          if (isIssue) {
                            if (finding.filePath === 'issue') {
                              const issueNum = finding.repositoryUrl?.split('/').pop() || '';
                              displayFile = `Issue #${issueNum}`;
                            } else {
                              displayFile = `Issue #${finding.filePath.replace('issue-', '')}`;
                            }
                          }

                          const titleText = isIssue ? "View issue on GitHub" : (finding.filePath === finding.commitSha ? "View commit on GitHub" : (primarySecret?.lineNumber ? `View file at line ${primarySecret.lineNumber} on GitHub` : "View file on GitHub"));

                          return (
                            <a
                              href={href}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-gray-400 hover:text-gray-200 hover:text-blue-400 flex items-center gap-1 transition-all"
                              title={titleText}
                            >
                              <span>{highlightText(displayFile, filters.search)}</span>
                              {primarySecret?.lineNumber && (
                                <span className="text-xs text-blue-400 font-mono font-normal">
                                  :L{primarySecret.lineNumber}
                                </span>
                              )}
                              <ExternalLink className="w-3 h-3 flex-shrink-0" />
                            </a>
                          );
                        })()}
                      </div>

                      {(() => {
                        const isExpanded = expandedFindings.has(finding.id);
                        const displaySecrets = isExpanded ? allSecrets : allSecrets.slice(0, 1);
                        const hasMore = allSecrets.length > 1;

                        return (
                          <>
                            {displaySecrets.map((secret) => (
                              <div key={secret.id} className="mt-4 p-4 rounded-md transition-all" style={{ border: '1px solid rgba(255,255,255,0.06)', backgroundColor: 'rgba(0,0,0,0.25)' }}>
                                <div className="flex items-center gap-3 mb-2 flex-wrap">
                                  <span
                                    className="px-2 py-0.5 rounded-sm text-xs uppercase tracking-wider font-bold"
                                    style={{ ...CRITICALITY_BADGE_STYLES[secret.criticality] }}
                                  >{secret.criticality}</span>
                                  <span
                                    onClick={() => {
                                      const newParams = new URLSearchParams(searchParams);
                                      newParams.set('type', secret.type);
                                      setSearchParams(newParams);
                                    }}
                                    title={`Filter by ${secret.type.replace(/_/g, ' ')}`}
                                    className="text-blue-400 font-bold text-xs uppercase cursor-pointer hover:underline"
                                  >
                                    {secret.type.replace(/_/g, ' ')}
                                  </span>
                                  {secret.lineNumber && finding.fileUrl && (
                                    <a
                                      href={getFileUrlWithLine(finding.fileUrl, secret.lineNumber)}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="flex items-center gap-1 px-2 py-0.5 rounded text-xs font-mono text-cyan-400 hover:text-cyan-300 hover:bg-cyan-500/10 transition-colors ml-auto border border-cyan-500/30 bg-cyan-950/20"
                                      title={`Open line ${secret.lineNumber} on GitHub`}
                                    >
                                      <span>Line {secret.lineNumber}</span>
                                      <ExternalLink className="w-3 h-3" />
                                    </a>
                                  )}
                                </div>

                                <div className="mb-3 p-3 rounded-sm font-mono text-sm" style={{ border: '1px solid rgba(139,92,246,0.15)', backgroundColor: 'rgba(0,0,0,0.3)' }}>
                                  <div className="text-xs mb-1 uppercase tracking-wider font-bold" style={{ color: '#A78BFA' }}>🔐 Secret Match:</div>
                                  <div
                                    className="break-all select-all"
                                    style={{ color: '#C4B5FD' }}
                                  >
                                    {highlightText(secret.content, filters.search)}
                                  </div>
                                </div>

                                <div className="p-3 rounded-sm font-mono text-sm max-h-64 overflow-y-auto" style={{ border: '1px solid rgba(6,182,212,0.2)', backgroundColor: 'rgba(0,0,0,0.5)' }}>
                                  <div className="text-xs mb-1 uppercase tracking-wider" style={{ color: 'rgba(156,163,175,0.5)' }}>📄 Context:</div>
                                  <pre
                                    className="text-xs whitespace-pre-wrap break-all"
                                    style={{ color: '#93C5FD' }}
                                  >
                                    {highlightText(secret.context, filters.search)}
                                  </pre>
                                </div>
                              </div>
                            ))}

                            {hasMore && (
                              <div className="mt-2 text-center">
                                <button
                                  onClick={() => toggleExpand(finding.id)}
                                  className="mx-auto flex items-center gap-2 px-6 py-2 bg-cyan-900/10 hover:bg-cyan-900/30 border border-gray-700 hover:border-cyan-500/50 rounded-full text-xs text-blue-400 font-bold uppercase tracking-widest transition-all"
                                  
                                >
                                  {isExpanded ? (
                                    <>
                                      Collapse <ChevronUp className="w-4 h-4" />
                                    </>
                                  ) : (
                                    <>
                                      Show {allSecrets.length - 1} more secrets <ChevronDown className="w-4 h-4" />
                                    </>
                                  )}
                                </button>
                              </div>
                            )}
                          </>
                        );
                      })()}

                      <div className="flex items-center gap-4 text-sm flex-wrap mt-4">
                        {finding.fileUrl && (() => {
                          const primarySecret = allSecrets[0];
                          const targetUrl = getFileUrlWithLine(finding.fileUrl, primarySecret?.lineNumber);
                          return (
                            <a
                              href={targetUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-blue-400 hover:text-blue-300 flex items-center space-x-1.5 transition-all group"
                              title={primarySecret?.lineNumber ? `View file at line ${primarySecret.lineNumber} on GitHub` : "View file on GitHub"}
                            >
                              <span>View File</span>
                              {primarySecret?.lineNumber && (
                                <span className="text-xs px-1.5 py-0.5 rounded font-mono text-blue-300 bg-blue-900/30 border border-blue-500/30">
                                  #L{primarySecret.lineNumber}
                                </span>
                              )}
                              <ExternalLink className="w-4 h-4 group-hover:translate-x-0.5 group-hover:-translate-y-0.5 transition-transform" />
                            </a>
                          );
                        })()}
                        {finding.commitUrl && (
                          <a
                            href={finding.commitUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-blue-400 hover:text-blue-300 hover:text-blue-400 flex items-center space-x-1 transition-all"
                            
                          >
                            <span>View Commit</span>
                            <ExternalLink className="w-4 h-4" />
                          </a>
                        )}
                      </div>

                      <div className="flex items-center gap-4 text-xs flex-wrap" >
                        {finding.committerEmail && (
                          <span
                            className="flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-mono transition-colors cursor-pointer hover:border-violet-500/50"
                            style={{ background: 'rgba(139,92,246,0.1)', border: '1px solid rgba(139,92,246,0.25)', color: '#C4B5FD' }}
                            title="Committer email from git history (Click to filter)"
                            onClick={() => {
                              setFilters({ ...filters, search: finding.committerEmail! });
                              setPage(1);
                              const newParams = new URLSearchParams(searchParams);
                              newParams.set('search', finding.committerEmail!);
                              setSearchParams(newParams);
                            }}
                          >
                            <span className="text-violet-400 font-bold">👤 Last committer:</span>
                            <span className="font-semibold">{finding.committerEmail}</span>
                            {isEmailInDomain(finding.committerEmail, finding.scan?.domain?.name) && (
                              <span title={`Email on ${finding.scan?.domain?.name}`}>🏢</span>
                            )}
                          </span>
                        )}
                        {(() => {
                          // Earlier committers on the scanned domain: the reason a finding
                          // matches "Only committers from the scanned domain" when the last
                          // committer is an outsider.
                          const domainName = finding.scan?.domain?.name;
                          const insiders = (finding.committers || []).filter(c =>
                            isEmailInDomain(c.email, domainName) &&
                            c.email.toLowerCase() !== finding.committerEmail?.toLowerCase()
                          );
                          if (insiders.length === 0) return null;
                          return (
                            <span
                              className="flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-mono flex-wrap"
                              style={{ background: 'rgba(16,185,129,0.1)', border: '1px solid rgba(16,185,129,0.3)', color: '#6EE7B7' }}
                              title={`Earlier committers to this file with an email on ${domainName} (Click an email to filter)`}
                            >
                              <span className="text-emerald-400 font-bold">🏢 {domainName} committer{insiders.length > 1 ? 's' : ''}:</span>
                              {insiders.map((c, i) => (
                                <span key={c.id} className="flex items-center">
                                  <span
                                    className="font-semibold cursor-pointer hover:underline"
                                    onClick={() => {
                                      setCommitterInput(c.email);
                                      applyFilters({ committer: c.email });
                                    }}
                                  >
                                    {c.email}
                                  </span>
                                  {i < insiders.length - 1 && <span className="text-emerald-600">,</span>}
                                </span>
                              ))}
                            </span>
                          );
                        })()}
                        {finding.commitDate ? (
                          <span className="flex items-center gap-1 text-gray-300" title="Date of the last commit that modified this file on GitHub">
                            <span className="text-gray-500 uppercase tracking-wider" >File modified:</span>
                            <span className="font-bold">📅 {new Date(finding.commitDate).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' })}</span>
                          </span>
                        ) : (
                          <span className="flex items-center gap-1 text-gray-500 italic" title="File modification date not yet available — will be fetched on next scan">
                            <span className="text-gray-600 uppercase tracking-wider" >File modified:</span>
                            <span>N/A</span>
                          </span>
                        )}
                        <span className="flex items-center gap-1 text-gray-500" title="Date when this finding was detected by the scanner">
                          <span className="text-gray-600 uppercase tracking-wider" >Detected:</span>
                          <span>{new Date(finding.createdAt).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' })}</span>
                        </span>
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-col space-y-2 ml-4">
                    <button
                      onClick={() => handleMarkVerified(finding)}
                      className="px-3 py-2 rounded-sm text-xs uppercase tracking-wider font-bold flex items-center space-x-1 transition-all"
                      style={finding.verified
                        ? { color: '#93C5FD', border: '1px solid rgba(16,185,129,0.35)', background: 'rgba(16,185,129,0.12)' }
                        : { color: '#60A5FA', border: '1px solid rgba(59,130,246,0.2)', backgroundColor: 'rgba(30,58,138,0.1)' }
                      }
                    >
                      <Check className="w-4 h-4" />
                      <span>{finding.verified ? 'Verified' : 'Verify'}</span>
                    </button>

                    <button
                      onClick={() => handleMarkFalsePositive(finding)}
                      className="px-3 py-2 rounded-sm text-xs uppercase tracking-wider font-bold flex items-center space-x-1 transition-all"
                      style={finding.falsePositive
                        ? { color: '#C4B5FD', border: '1px solid rgba(239,68,68,0.35)', background: 'rgba(239,68,68,0.12)' }
                        : { color: '#A78BFA', border: '1px solid rgba(239,68,68,0.2)', backgroundColor: 'rgba(127,29,29,0.08)' }
                      }
                    >
                      <X className="w-4 h-4" />
                      <span>{finding.falsePositive ? 'False +' : 'Mark FP'}</span>
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>

        {/* Pagination */}
        {data && data.pagination.pages > 1 && (
          <div className="flex items-center justify-center space-x-2 mt-6">
            <button
              onClick={() => setPage(page - 1)}
              disabled={page === 1}
              className="btn btn-secondary disabled:opacity-50 disabled:cursor-not-allowed"
            >
              Previous
            </button>
            <span className="text-gray-400">
              Page {page} of {data.pagination.pages}
            </span>
            <button
              onClick={() => setPage(page + 1)}
              disabled={page === data.pagination.pages}
              className="btn btn-secondary disabled:opacity-50 disabled:cursor-not-allowed"
            >
              Next
            </button>
          </div>
        )}
      </div>

    </div>
  );
}
