'use client';

import { useEffect, useState, useCallback, useRef } from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { Pagination } from '@/components/ui/Pagination';
import { alertsAPI, agentsAPI } from '@/lib/api';
import { Alert, Agent } from '@/types';
import { sevClass, timeAgo } from '@/lib/utils';
import Link from 'next/link';
import { AlertDetailDrawer } from '@/components/alerts/AlertDetailDrawer';
import { alertCsvCell, alertStatus, downloadAlertFile } from '@/components/alerts/alertPresentation';
import { Check } from '@/lib/icon-stubs';
import { useUser } from '@/context/UserContext';

const SEVERITIES = ['all', 'critical', 'high', 'medium', 'low', 'other'];
const STATUSES = ['open', 'snoozed', 'acknowledged', 'resolved', 'all'];
const EMPTY_DATES = { from: '', to: '' };
const PER_PAGE = 50;
const ALERT_COLUMNS = '20px 90px minmax(160px, 1fr) 85px 90px 80px 96px 92px 16px';

// SLA thresholds (hours until critical/high should be acknowledged)
const SLA_HOURS: Record<string, number> = { critical: 1, high: 4, medium: 24, low: 72 };


function isSlaBreach(a: Alert): boolean {
  if (alertStatus(a) !== 'open') return false;
  const slaH = SLA_HOURS[a.severity];
  if (!slaH) return false;
  const ageH = (Date.now() - new Date(a.created_at).getTime()) / 3_600_000;
  return ageH > slaH;
}

function exportCSV(alerts: Alert[]) {
  const header = ['id','agent','rule','severity','tactic','technique','status','created_at'].join(',');
  const rows = alerts.map(a => [
    a.id, a.hostname || a.agent_id || '', a.rule_name, a.severity,
    a.mitre_tactic || '', a.mitre_technique || '', alertStatus(a), a.created_at,
  ].map(alertCsvCell).join(','));
  downloadAlertFile([header, ...rows].join('\n'), 'text/csv', `xcloak-alerts-${Date.now()}.csv`);
}

interface PagedResult {
  alerts: Alert[];
  total: number;
  page: number;
  per_page: number;
  pages: number;
}


export default function AlertsPage() {
  const { profile } = useUser();
  const canWrite = profile ? profile.role !== 'viewer' : false;
  const [result, setResult]       = useState<PagedResult | null>(null);
  const [page, setPage]           = useState(1);
  const [severity, setSeverity]   = useState(() => {
    if (typeof window === 'undefined') return '';
    const v = new URLSearchParams(window.location.search).get('severity') || '';
    return SEVERITIES.includes(v) && v !== 'all' ? v : '';
  });
  const [statusFilter, setStatusFilter] = useState(() => {
    if (typeof window === 'undefined') return 'open';
    const v = new URLSearchParams(window.location.search).get('status') || '';
    return STATUSES.includes(v) ? v : 'open';
  });
  const [agentId, setAgentId]     = useState('');
  const [agents, setAgents]       = useState<Agent[]>([]);
  const [search, setSearch]       = useState(() => {
    if (typeof window === 'undefined') return '';
    return (new URLSearchParams(window.location.search).get('q') || '').slice(0, 160);
  });
  const [query, setQuery]         = useState(() => {
    if (typeof window === 'undefined') return '';
    return (new URLSearchParams(window.location.search).get('q') || '').slice(0, 160);
  });
  const [dates, setDates]         = useState(EMPTY_DATES);
  const invalidDates = Boolean(dates.from && dates.to && dates.to < dates.from);
  const [loadError, setLoadError] = useState(false);
  const [loading, setLoading]     = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [bulking, setBulking]     = useState(false);
  const [reload, setReload]       = useState(0);

  // Detail drawer
  const [selected, setSelected] = useState<Alert | null>(null);
  const [toast, setToast]       = useState<string | null>(null);

  const notify = (m: string) => { setToast(m); setTimeout(() => setToast(null), 3000); };

  // Guards against an in-flight request from a previous filter/page landing
  // AFTER a newer one and clobbering it — e.g. clicking a status tab before
  // the initial load finishes lets the two requests resolve out of order.
  const requestSeq = useRef(0);

  const load = useCallback(async (spin = false) => {
    if (spin) setRefreshing(true);
    setLoading(true);
    setLoadError(false);
    const seq = ++requestSeq.current;
    if (invalidDates) {
      setResult(null);
      setLoading(false);
      setRefreshing(false);
      return;
    }
    try {
      const res = await alertsAPI.getPaginated(page, PER_PAGE, severity, agentId, statusFilter, query, dates);
      if (seq === requestSeq.current) setResult(res.data);
    } catch {
      if (seq === requestSeq.current) {
        setResult(null);
        setLoadError(true);
      }
    } finally {
      if (seq === requestSeq.current) { setLoading(false); setRefreshing(false); }
    }
  }, [page, severity, agentId, statusFilter, query, dates, invalidDates]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setQuery(search.trim());
      setPage(1);
    }, 250);
    return () => window.clearTimeout(timer);
  }, [search]);

  useEffect(() => {
    setSelectedIds(new Set());
    void load();
  }, [load, reload]);

  useEffect(() => {
    agentsAPI.getAll().then(r => setAgents(r.data || [])).catch(() => {});
  }, []);

  const changeSev    = (s: string) => { setSeverity(s); setPage(1); };
  const changeAgent  = (id: string) => { setAgentId(id); setPage(1); };
  const changeStatus = (s: string) => { setStatusFilter(s); setPage(1); };
  const changePage   = (p: number) => { setPage(p); window.scrollTo(0, 0); };
  const changeDate   = (bound: keyof typeof EMPTY_DATES, value: string) => { setDates(previous => ({ ...previous, [bound]: value })); setPage(1); };

  const openAlert = (a: Alert) => setSelected(a);

  const toggleSelect = (id: number, e: React.MouseEvent) => {
    e.stopPropagation();
    setSelectedIds(prev => {
      const next = new Set(prev);
      next.has(id) ? next.delete(id) : next.add(id);
      return next;
    });
  };

  const toggleAll = () => {
    if (selectedIds.size === filtered.length) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(filtered.map(a => a.id)));
    }
  };

  const filtered = result?.alerts || [];
  const listPending = loading || search.trim() !== query;
  const selectedAlerts = filtered.filter(alert => selectedIds.has(alert.id));
  const acknowledgeable = selectedAlerts.some(alert => ['open', 'snoozed'].includes(alertStatus(alert)));
  const resolvable = selectedAlerts.some(alert => ['open', 'snoozed', 'acknowledged'].includes(alertStatus(alert)));

  const bulkAck = async (action: 'acknowledge' | 'resolve') => {
    const ids = filtered.filter(alert => selectedIds.has(alert.id)).map(alert => alert.id);
    if (ids.length === 0) return;
    setBulking(true);
    try {
      const { data } = action === 'acknowledge'
        ? await alertsAPI.bulkAcknowledge(ids)
        : await alertsAPI.bulkResolve(ids);
      const count = action === 'acknowledge' ? data.acknowledged : data.resolved;
      setSelectedIds(new Set());
      setReload(n => n + 1);
      notify(`${count} of ${ids.length} alerts ${action === 'acknowledge' ? 'acknowledged' : 'resolved'}`);
    } catch { notify('Bulk action failed'); }
    finally { setBulking(false); }
  };

  return (
    <RootLayout title="Alerts" subtitle={result ? `${result.total} total alerts` : ''}
      onRefresh={() => load(true)} refreshing={refreshing}>

      {toast && (
        <div role="status" className="fixed bottom-5 right-5 z-50 g-panel px-4 py-3 text-sm" style={{ color: 'var(--text-1)' }}>
          {toast}
        </div>
      )}

      <div className="space-y-4">
        {/* Status tabs */}
        <div role="group" aria-label="Alert status" className="xc-tabs">
          {STATUSES.map(s => (
            <button key={s} aria-pressed={statusFilter === s} onClick={() => changeStatus(s)}
              className={`xc-tab capitalize ${statusFilter === s ? 'xc-tab-active' : ''}`}>
              {s}
            </button>
          ))}
        </div>

        {/* Filters */}
        <div className="xc-toolbar">
          <div className="relative flex-1 min-w-[180px] max-w-xs">
            <input id="alerts-search" name="q" value={search} onChange={e => setSearch(e.target.value)}
              aria-label="Search alerts" maxLength={160}
              placeholder="Search rule, message, MITRE…" className="g-input" />
          </div>

          {/* Agent picker */}
          {agents.length > 0 && (
            <div className="relative">
              <select id="alerts-agent" name="agent_id" aria-label="Alert agent" value={agentId} onChange={e => changeAgent(e.target.value)}
                className="g-select text-xs" style={{ minWidth: 160 }}>
                <option value="">All Agents</option>
                {agents.map(a => (
                  <option key={a.id} value={String(a.id)}>{a.hostname}</option>
                ))}
              </select>
            </div>
          )}

          <div role="group" aria-label="Alert severity" className="flex flex-wrap rounded-md overflow-hidden" style={{ border: '1px solid var(--border)', background: 'var(--bg-0)' }}>
            {SEVERITIES.map(s => {
              const active = severity === s || (s === 'all' && !severity);
              return (
                <button key={s} onClick={() => changeSev(s === 'all' ? '' : s)}
                  aria-pressed={active}
                  className="px-2.5 py-1.5 text-[11px] font-medium capitalize transition-colors"
                  style={{
                    background: active ? 'var(--accent)' : 'transparent',
                    color: active ? '#fff' : 'var(--text-3)',
                  }}>
                  {s}
                </button>
              );
            })}
          </div>

          {/* Active filter chips */}
          {(agentId || severity || search || dates.from || dates.to) && (
            <button onClick={() => { setAgentId(''); setSeverity(''); setSearch(''); setQuery(''); setDates(EMPTY_DATES); setPage(1); }}
              className="g-btn g-btn-danger text-xs">
              × Clear filters
            </button>
          )}

          {/* Export */}
          <button onClick={() => exportCSV(filtered)} disabled={listPending || filtered.length === 0 || invalidDates}
            className="g-btn g-btn-ghost text-xs ml-auto">
            Export page
          </button>
        </div>

        <div className="flex flex-wrap items-end gap-3">
          <div className="flex flex-col gap-1 text-xs">
            <label htmlFor="alerts-from">From (UTC)</label>
            <input id="alerts-from" className="g-input" type="date" value={dates.from} onChange={e => changeDate('from', e.target.value)} />
          </div>
          <div className="flex flex-col gap-1 text-xs">
            <label htmlFor="alerts-to">Through (UTC)</label>
            <input id="alerts-to" className="g-input" type="date" value={dates.to} onChange={e => changeDate('to', e.target.value)} />
          </div>
          {invalidDates && <p role="alert" className="text-xs" style={{ color: 'var(--red)' }}>The end date must be on or after the start date.</p>}
        </div>

        {/* Bulk action bar */}
        {canWrite && selectedIds.size > 0 && (
          <div className="flex items-center gap-3 px-4 py-2.5 rounded-xl"
            style={{ background: 'var(--accent-glow)', border: '1px solid var(--accent-border)' }}>
            <span className="text-xs font-medium" style={{ color: 'var(--accent)' }}>
              {selectedIds.size} selected
            </span>
            <button onClick={() => bulkAck('acknowledge')} disabled={bulking || listPending || !acknowledgeable}
              className="g-btn g-btn-ghost text-xs">
              {bulking ? 'Working…' : 'Acknowledge selected'}
            </button>
            <button onClick={() => bulkAck('resolve')} disabled={bulking || listPending || !resolvable}
              className="g-btn text-xs"
              style={{ background: 'rgba(52,211,153,0.1)', color: 'var(--green)', border: '1px solid rgba(52,211,153,0.3)' }}>
              Resolve selected
            </button>
            <button aria-label="Clear selection" onClick={() => setSelectedIds(new Set())}
              className="ml-auto" style={{ color: 'var(--text-3)' }}>
              ×
            </button>
          </div>
        )}

        {/* Table */}
        <div className="overflow-x-auto">
        <div className="g-table min-w-[865px]" aria-busy={listPending}>
          <div className="g-thead grid gap-3 px-4 items-center" style={{ gridTemplateColumns: ALERT_COLUMNS }}>
            {canWrite ? <button onClick={toggleAll} disabled={listPending || filtered.length === 0}
              aria-label="Select alerts on this page" aria-pressed={selectedIds.size > 0 && selectedIds.size === filtered.length}
              className="flex h-4 w-4 items-center justify-center rounded"
              style={{
                background: selectedIds.size > 0 && selectedIds.size === filtered.length ? 'var(--accent-glow)' : 'transparent',
                border: `1px solid ${selectedIds.size > 0 ? 'var(--accent)' : 'var(--border-md)'}`,
              }}>
              {selectedIds.size > 0 && selectedIds.size === filtered.length && (
                <span style={{ color: 'var(--accent)', fontSize: 10 }}>✓</span>
              )}
            </button> : <span />}
            <span>Agent</span><span>Rule / Message</span>
            <span>MITRE</span><span>Tactic</span>
            <span>Severity</span><span>Status</span><span>Time</span><span></span>
          </div>

          {listPending ? (
            <div className="py-16 text-center text-sm animate-pulse" style={{ color: 'var(--text-3)' }}>Loading…</div>
          ) : filtered.length === 0 ? (
            <div className="py-16 text-center">
              <p className="text-sm" style={{ color: 'var(--text-2)' }}>
                {loadError ? 'Alerts could not be loaded. Use Refresh to retry.' : invalidDates ? 'Enter a valid date range to load alerts.' : 'No alerts match the current filters.'}
              </p>
            </div>
          ) : filtered.map(a => (
            <div key={a.id}
              className="g-tr grid gap-3 items-center px-4 cursor-pointer"
              style={{
                gridTemplateColumns: ALERT_COLUMNS,
                opacity: a.status === 'acknowledged' ? 0.6 : 1,
              }}
              onClick={() => openAlert(a)}>
              {canWrite ? <button onClick={e => toggleSelect(a.id, e)}
                aria-label={`Select alert ${a.id}`} aria-pressed={selectedIds.has(a.id)}
                className="flex h-4 w-4 items-center justify-center rounded shrink-0"
                style={{
                  background: selectedIds.has(a.id) ? 'var(--accent-glow)' : 'transparent',
                  border: `1px solid ${selectedIds.has(a.id) ? 'var(--accent)' : 'var(--border-md)'}`,
                }}>
                {selectedIds.has(a.id) && <Check className="h-2.5 w-2.5" style={{ color: 'var(--accent)' }} />}
              </button> : <span />}
              {a.agent_id > 0 ? <Link href={`/agents/${a.agent_id}`}
                onClick={e => e.stopPropagation()}
                className="mono text-xs truncate hover:underline"
                style={{ color: 'var(--accent)' }}>
                {a.hostname || `#${a.agent_id}`}
              </Link> : <span className="text-xs">—</span>}
              <div className="min-w-0">
                <button type="button" onClick={event => { event.stopPropagation(); openAlert(a); }}
                  className="block max-w-full text-left text-xs font-medium truncate" style={{
                  color: 'var(--text-1)',
                  textDecoration: a.status === 'resolved' ? 'line-through' : undefined,
                }}>{a.rule_name || `Alert ${a.id}`}</button>
                <p className="text-[10px] truncate" style={{ color: 'var(--text-3)' }}>{a.log_message}</p>
              </div>
              <span className="mono text-[10px] rounded px-1.5 py-0.5 w-fit"
                style={{ background: 'var(--accent-glow)', color: 'var(--accent)', border: '1px solid var(--accent-border)' }}>
                {a.mitre_technique && a.mitre_technique !== 'T0000' ? a.mitre_technique : '—'}
              </span>
              <span className="text-[10px] truncate" style={{ color: 'var(--text-3)' }}>
                {a.mitre_tactic && a.mitre_tactic !== 'Unknown' ? a.mitre_tactic : '—'}
              </span>
              <span className={sevClass(a.severity)}>{a.severity}</span>
              <span className="text-xs capitalize" title={alertStatus(a) === 'snoozed' ? `Snoozed through ${a.suppressed_until}` : undefined}>{alertStatus(a)}</span>
              <span className="flex items-center gap-1 text-[11px]" style={{ color: isSlaBreach(a) ? 'var(--red)' : 'var(--text-3)' }}>
                {isSlaBreach(a) && <span title={`Open for more than ${SLA_HOURS[a.severity]} hours`} style={{ color: '#dc2626', fontWeight: 700 }}>!</span>}
                <time dateTime={a.created_at} title={a.created_at}>{timeAgo(a.created_at)}</time>
              </span>
              <span style={{ color: 'var(--text-3)', fontSize: 12 }}>›</span>
            </div>
          ))}
        </div>
        </div>

        {result && !listPending && (
          <Pagination
            page={result.page} totalPages={result.pages}
            total={result.total} perPage={result.per_page}
            onPage={changePage}
          />
        )}
      </div>

      {/* ── Alert detail drawer ──────────────────────────────── */}
      {selected && (
        <AlertDetailDrawer
          key={selected.id}
          alert={selected}
          onClose={() => setSelected(null)}
          onToast={notify}
          onReload={() => setReload(n => n + 1)}
        />
      )}
    </RootLayout>
  );
}

