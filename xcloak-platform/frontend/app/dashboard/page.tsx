'use client';

import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Activity, AlertTriangle, Bell, BookOpen, Cpu, Shield } from 'lucide-react';
import { RootLayout } from '@/components/layout/RootLayout';
import { GettingStartedCard } from '@/components/GettingStartedCard';
import { MetricCard, SectionCard, StatusBadge } from '@/components/design-system';
import { agentsAPI, dashboardAPI } from '@/lib/api';
import type { DashboardFilters, DashboardHealth, DashboardRange, DashboardSnapshot, FleetHealthSnapshot } from '@/types';

const RANGES: Record<DashboardRange, string> = { '1h': '1 hour', '24h': '24 hours', '7d': '7 days', '30d': '30 days' };
const DEMO_ONLY = process.env.NEXT_PUBLIC_DEMO_ONLY === 'true';
const EMPTY_FILTERS: DashboardFilters = { q: '', severity: '', status: '' };
const SEVERITIES = [
  { key: 'critical', label: 'Critical', color: '#f85149' },
  { key: 'high', label: 'High', color: '#fb923c' },
  { key: 'medium', label: 'Medium', color: '#fbbf24' },
  { key: 'low', label: 'Low', color: '#38bdf8' },
  { key: 'other', label: 'Other', color: '#a78bfa' },
] as const;
const CLOCK = new Intl.DateTimeFormat('en', { timeZone: 'UTC', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
const DATE = new Intl.DateTimeFormat('en', { timeZone: 'UTC', month: 'short', day: 'numeric' });
const TIMESTAMP = new Intl.DateTimeFormat('en', {
  timeZone: 'UTC', month: 'short', day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23',
});

function timestamp(value: string) {
  return TIMESTAMP.format(new Date(value)) + ' UTC';
}

function bucketLabel(value: string, range: DashboardRange) {
  const time = new Date(value);
  if (range === '30d') return DATE.format(time);
  if (range === '7d') return DATE.format(time) + ' ' + CLOCK.format(time);
  return CLOCK.format(time);
}

function NumberValue({ value }: { value: number }) {
  return <span className="tabular-nums">{value.toLocaleString('en')}</span>;
}

function Panel({ title, href, link, children }: { title: string; href?: string; link?: string; children: ReactNode }) {
  return (
    <SectionCard
      title={title}
      actions={href ? <Link href={href} className="text-[11.5px] font-medium hover:underline" style={{ color: 'var(--accent)' }}>{link}</Link> : undefined}
    >
      <div className="space-y-3">{children}</div>
    </SectionCard>
  );
}

function ActivityChart({ data, range }: { data: DashboardSnapshot; range: DashboardRange }) {
  const [showCounts, setShowCounts] = useState(false);
  return (
    <Panel title="Alert activity">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p className="text-sm"><strong className="text-2xl"><NumberValue value={data.alert_count} /></strong> alerts in the last {RANGES[range]}</p>
        <button type="button" className="g-btn g-btn-ghost text-xs" aria-expanded={showCounts} aria-controls="dashboard-counts"
          onClick={() => setShowCounts(value => !value)}>
          {showCounts ? 'Hide counts' : 'View counts'}
        </button>
      </div>
      {data.alert_count === 0 ? (
        <p className="py-6 text-sm" style={{ color: 'var(--text-3)' }}>No alerts were recorded in this time range.</p>
      ) : (
        <>
          <div className="h-52 w-full" aria-hidden="true">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.alert_trend} margin={{ left: -10, right: 12, top: 4 }}>
                <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="4 4" />
                <XAxis dataKey="starts_at" tickFormatter={value => bucketLabel(value, range)} minTickGap={22}
                  tick={{ fill: 'var(--text-3)', fontSize: 11 }} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: 'var(--text-3)', fontSize: 11 }} tickLine={false} />
                <Tooltip labelFormatter={value => timestamp(value)} contentStyle={{ background: 'var(--glass-modal)', border: '1px solid var(--border)' }} />
                {SEVERITIES.map(severity => (
                  <Bar key={severity.key} dataKey={severity.key} stackId="alerts" name={severity.label} fill={severity.color} isAnimationActive={false} />
                ))}
              </BarChart>
            </ResponsiveContainer>
          </div>
          <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
            {SEVERITIES.map(severity => (
              <li key={severity.key} className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-sm" style={{ background: severity.color }} />
                {severity.label}
              </li>
            ))}
          </ul>
        </>
      )}
      <div id="dashboard-counts" hidden={!showCounts}>
        {showCounts && (
          <div className="max-h-64 overflow-auto">
            <table className="w-full text-left text-xs">
              <thead><tr><th scope="col" className="py-2 pr-3">Interval starts (UTC)</th>
                {SEVERITIES.map(severity => <th key={severity.key} scope="col" className="px-2">{severity.label}</th>)}
              </tr></thead>
              <tbody className="divide-y divide-[var(--border)]">
                {data.alert_trend.map(point => (
                  <tr key={point.starts_at}>
                    <td className="py-2 pr-3 whitespace-nowrap"><time dateTime={point.starts_at}>{timestamp(point.starts_at)}</time></td>
                    {SEVERITIES.map(severity => <td key={severity.key} className="px-2 tabular-nums">{point[severity.key]}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </Panel>
  );
}

function AlertPreview({ data, draft, pending, onDraft, onApply, onClear }: {
  data: DashboardSnapshot | null;
  draft: DashboardFilters;
  pending: boolean;
  onDraft: (value: DashboardFilters) => void;
  onApply: (event: FormEvent<HTMLFormElement>) => void;
  onClear: () => void;
}) {
  const router = useRouter();
  return (
    <Panel title="Alert preview" href="/alerts" link="View alerts">
      <form onSubmit={onApply} className="flex flex-wrap items-end gap-2">
        <label htmlFor="dashboard-alert-search" className="flex min-w-[180px] flex-1 flex-col gap-1 text-xs">
          Search alerts
          <input id="dashboard-alert-search" name="q" className="g-input w-full" value={draft.q} maxLength={160}
            placeholder="Rule, log message, technique or host"
            onChange={event => onDraft({ ...draft, q: event.target.value })} />
        </label>
        <div className="flex flex-col gap-1 text-xs">
          <label htmlFor="dashboard-alert-severity">Severity</label>
          <select id="dashboard-alert-severity" className="g-select" value={draft.severity} onChange={event => onDraft({ ...draft, severity: event.target.value })}>
            <option value="">All severities</option>
            {SEVERITIES.map(severity => <option key={severity.key} value={severity.key}>{severity.label}</option>)}
          </select>
        </div>
        <div className="flex flex-col gap-1 text-xs">
          <label htmlFor="dashboard-alert-status">Status</label>
          <select id="dashboard-alert-status" className="g-select" value={draft.status} onChange={event => onDraft({ ...draft, status: event.target.value })}>
            <option value="">All statuses</option>
            <option value="open">Open</option>
            <option value="snoozed">Snoozed</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="resolved">Resolved</option>
          </select>
        </div>
        <button type="submit" disabled={pending} className="g-btn g-btn-primary text-xs">Apply filters</button>
        <button type="button" disabled={pending} className="g-btn g-btn-ghost text-xs" onClick={onClear}>Clear filters</button>
      </form>
      {data && (
        <>
          <p role="status" className="text-xs" style={{ color: 'var(--text-3)' }}>
            {data.matching_alerts === 0 ? 'No matching alerts in this time range.' :
              `Showing ${data.alert_preview.length} of ${data.matching_alerts.toLocaleString('en')} matching alerts.`}
          </p>
          {data.alert_preview.length > 0 && (
            <div className="g-table overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="g-thead">
                    {['Rule', 'Endpoint', 'Severity', 'Status', 'Recorded (UTC)'].map(label => (
                      <th key={label} scope="col" className="whitespace-nowrap px-3.5 py-2.5 text-[10.5px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>{label}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {data.alert_preview.map(alert => (
                    <tr
                      key={alert.id}
                      className="g-tr cursor-pointer hover:bg-[var(--bg-2)]"
                      onClick={() => router.push(`/alerts?q=${encodeURIComponent(alert.rule_name || '')}&status=${alert.snoozed ? 'snoozed' : alert.status}`)}
                    >
                      <td className="px-3.5 py-2.5 font-medium break-words" style={{ color: 'var(--text-1)' }}>
                        <Link
                          href={`/alerts?q=${encodeURIComponent(alert.rule_name || '')}&status=${alert.snoozed ? 'snoozed' : alert.status}`}
                          className="hover:underline"
                          onClick={e => e.stopPropagation()}
                        >
                          {alert.rule_name || 'Unnamed rule'}
                        </Link>
                      </td>
                      <td className="px-3.5 py-2.5 mono break-words" style={{ color: 'var(--text-2)' }}>{alert.hostname || '—'}</td>
                      <td className="px-3.5 py-2.5"><StatusBadge status={alert.severity || 'info'} size="sm" /></td>
                      <td className="px-3.5 py-2.5 capitalize" style={{ color: 'var(--text-2)' }}>{alert.snoozed ? 'Snoozed' : alert.status}</td>
                      <td className="px-3.5 py-2.5 mono whitespace-nowrap" style={{ color: 'var(--text-3)' }}><time dateTime={alert.created_at}>{timestamp(alert.created_at)}</time></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </Panel>
  );
}

export default function DashboardPage() {
  const [range, setRange] = useState<DashboardRange>('24h');
  const [draft, setDraft] = useState<DashboardFilters>(EMPTY_FILTERS);
  const [filters, setFilters] = useState<DashboardFilters>(EMPTY_FILTERS);
  const key = JSON.stringify([range, filters.severity, filters.status, filters.q]);
  const [snapshot, setSnapshot] = useState<{ key: string; data: DashboardSnapshot | null; failed: boolean } | null>(null);
  const [fleet, setFleet] = useState<FleetHealthSnapshot | null>(null);
  const [health, setHealth] = useState<DashboardHealth | null>(null);
  const [refreshing, setRefreshing] = useState(true);
  const currentRequest = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    currentRequest.current?.abort();
    const request = new AbortController();
    currentRequest.current = request;
    setRefreshing(true);
    const [activity, endpoints, platform] = await Promise.allSettled([
      dashboardAPI.getSnapshot(range, filters, request.signal),
      agentsAPI.getFleetHealth(request.signal),
      dashboardAPI.getHealth(request.signal),
    ]);
    if (request.signal.aborted) return;

    setSnapshot(prev => ({
      key,
      data: activity.status === 'fulfilled' ? activity.value.data : (prev?.data ?? null),
      failed: activity.status !== 'fulfilled',
    }));
    setFleet(endpoints.status === 'fulfilled' ? endpoints.value?.data ?? null : null);
    const healthResult = platform.status === 'fulfilled' ? platform.value?.data : null;
    setHealth(healthResult?.primary && healthResult.status ? healthResult : null);
    setRefreshing(false);
  }, [key, range, filters]);

  useEffect(() => {
    void load();
    const interval = DEMO_ONLY ? undefined : window.setInterval(load, 30_000);
    return () => {
      currentRequest.current?.abort();
      window.clearInterval(interval);
    };
  }, [load]);

  const activity = snapshot?.data ?? null;
  const loadFailed = Boolean(snapshot?.key === key && snapshot.failed);
  const pending = snapshot?.key !== key || refreshing;
  const queue = activity?.queue;
  const count = (value: number | undefined) => value?.toLocaleString('en') ?? '—';

  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setFilters({ ...draft, q: draft.q.trim() });
  }

  return (
    <RootLayout title="Dashboard" subtitle={DEMO_ONLY ? 'Demo sample data' : undefined} onRefresh={load} refreshing={refreshing}>
      <div className="space-y-4">
        <GettingStartedCard />
        <div className="xc-toolbar">
          <div role="group" aria-label="Activity time range" className="flex flex-wrap gap-1">
            {(Object.keys(RANGES) as DashboardRange[]).map(value => (
              <button type="button" key={value} aria-pressed={range === value} onClick={() => setRange(value)}
                className={`g-btn text-xs ${range === value ? 'g-btn-primary' : 'g-btn-ghost'}`}>{RANGES[value]}</button>
            ))}
          </div>
          <span role="status" className="text-[11.5px] mono" style={{ color: 'var(--text-3)' }}>
            {pending ? 'Updating Dashboard…' : activity ? `${DEMO_ONLY ? 'Sample through' : 'Updated'} ${timestamp(activity.as_of)}` : 'Dashboard data unavailable'}
          </span>
        </div>
        {!pending && loadFailed && <p role="alert" className="g-card p-4 text-sm">Dashboard data could not be loaded. Use Refresh to retry.</p>}

        <section aria-label="Current queue" className="space-y-2">
          <h2 className="text-sm font-semibold">Current queue</h2>
          <div className="grid gap-3 grid-cols-2 lg:grid-cols-5">
            <MetricCard label="Open alerts" value={count(queue?.open_alerts)} sub={queue ? `${queue.snoozed_alerts} snoozed` : undefined} icon={Bell} href="/alerts?status=open" />
            <MetricCard label="Open critical alerts" value={count(queue?.open_critical_alerts)} icon={AlertTriangle} href="/alerts?severity=critical&status=open" />
            <MetricCard label="Active incidents" value={count(queue?.active_incidents)} icon={Activity} href="/incidents" />
            <MetricCard label="Active cases" value={count(queue?.active_cases)} icon={BookOpen} href="/cases" />
            <MetricCard label="Critical findings" value={count(queue?.critical_findings)} icon={Shield} href="/vulnerabilities" />
          </div>
        </section>

        <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
          {activity ? <ActivityChart data={activity} range={range} /> : (
            <Panel title="Alert activity"><p className="text-sm">{pending ? 'Loading alert activity…' : 'Alert activity is unavailable.'}</p></Panel>
          )}
          <Panel title="Endpoint check-ins" href="/agents" link="View agents">
            {fleet ? (
              <>
                <p className="text-xs" style={{ color: 'var(--text-3)' }}>{fleet.total} enrolled endpoints</p>
                <dl className="grid grid-cols-2 gap-2 text-xs">
                  {([
                    ['Current', fleet.current, 'var(--green)'],
                    ['Delayed', fleet.delayed, 'var(--yellow)'],
                    ['Offline', fleet.offline, 'var(--text-3)'],
                    ['Low storage', fleet.low_storage, 'var(--orange)'],
                    ['Low battery', fleet.low_battery, 'var(--orange)'],
                  ] as const).map(([label, value, dotColor]) => (
                    <div key={label} className="rounded-md px-2.5 py-2" style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>
                      <dt className="flex items-center gap-1.5 text-[11px]" style={{ color: 'var(--text-3)' }}>
                        <span className="h-1.5 w-1.5 rounded-full shrink-0" style={{ background: dotColor }} />
                        {label}
                      </dt>
                      <dd className="text-base font-semibold mt-0.5" style={{ color: 'var(--text-1)' }}><NumberValue value={value} /></dd>
                    </div>
                  ))}
                </dl>
              </>
            ) : <p className="text-sm">{pending ? 'Checking fleet…' : 'Fleet data is unavailable.'}</p>}
          </Panel>
        </div>

        <AlertPreview data={activity} draft={draft} pending={pending} onDraft={setDraft} onApply={apply} onClear={() => {
          setDraft(EMPTY_FILTERS);
          setFilters(EMPTY_FILTERS);
        }} />

        {activity && (
          <>
            <div className="grid gap-4 lg:grid-cols-2">
              <Panel title="Incidents in range" href="/incidents" link="View incidents">
                <p className="text-sm"><strong><NumberValue value={activity.incidents_created} /></strong> created in this time range</p>
                {activity.recent_incidents.length > 0 ? (
                  <ul className="space-y-2 text-xs">
                    {activity.recent_incidents.map(incident => (
                      <li key={incident.id} className="py-1">
                        <Link href={`/incidents?id=${incident.id}`} className="flex flex-wrap justify-between gap-2 hover:underline">
                          <span className="break-words">{incident.title || 'Untitled incident'}</span>
                          <span className="capitalize" style={{ color: 'var(--text-3)' }}>{incident.severity || 'Unknown'} · {incident.status}</span>
                        </Link>
                      </li>
                    ))}
                  </ul>
                ) : <p className="text-xs">No incidents were recorded in this time range.</p>}
              </Panel>
              <Panel title="Observed MITRE tactics" href="/threat-detection" link="View detections">
                {activity.top_tactics.length > 0 ? (
                  <dl className="space-y-2 text-xs">
                    {activity.top_tactics.map(tactic => (
                      <div key={tactic.label} className="flex justify-between gap-3"><dt>{tactic.label}</dt><dd><NumberValue value={tactic.count} /></dd></div>
                    ))}
                  </dl>
                ) : <p className="text-xs">No alerts in this range have a recorded tactic.</p>}
              </Panel>
            </div>
            <div className="grid gap-4 lg:grid-cols-2">
              <Panel title="Detection rules" href="/threat-detection" link="View rules">
                <dl className="space-y-2 text-xs">
                  <div className="flex justify-between gap-3"><dt>Sigma</dt><dd>{activity.rule_inventory.sigma_enabled} of {activity.rule_inventory.sigma_total} enabled</dd></div>
                  <div className="flex justify-between gap-3"><dt>YARA</dt><dd>{activity.rule_inventory.yara_enabled} of {activity.rule_inventory.yara_total} enabled</dd></div>
                </dl>
              </Panel>
              <Panel title="Threat feeds" href="/threat-intel" link="View threat intelligence">
                {activity.feeds.length > 0 ? (
                  <>
                    <p className="text-xs">Showing {activity.feeds.length} of {activity.feed_count} configured feeds.</p>
                    <ul className="space-y-2 text-xs">
                      {activity.feeds.map(feed => (
                        <li key={feed.id} className="flex flex-wrap justify-between gap-2">
                          <span>{feed.name || 'Unnamed feed'} · {feed.enabled ? 'Enabled' : 'Disabled'}</span>
                          <span style={{ color: 'var(--text-3)' }}>{feed.last_sync ? `Last recorded sync ${timestamp(feed.last_sync)}` : 'No recorded sync'}</span>
                        </li>
                      ))}
                    </ul>
                  </>
                ) : <p className="text-xs">No threat feeds are configured.</p>}
              </Panel>
            </div>
          </>
        )}

        <div className="grid gap-4 lg:grid-cols-2">
          <Panel title="Platform checks">
            {health ? (
              <dl className="space-y-2 text-xs">
                <div className="flex justify-between gap-2"><dt>Backend health</dt><dd className="capitalize">{health.status}</dd></div>
                <div className="flex justify-between gap-2"><dt>PostgreSQL probe</dt>
                  <dd>{health.primary.reachable ? `Reachable · ${health.primary.latency_ms.toFixed(1)} ms` : 'Unreachable'}</dd>
                </div>
              </dl>
            ) : <p className="text-xs">{pending ? 'Checking platform…' : 'Platform checks are unavailable.'}</p>}
          </Panel>
          <Panel title="Go to">
            <nav aria-label="Dashboard shortcuts" className="flex flex-wrap gap-2">
              <Link className="g-btn g-btn-ghost text-xs" href="/log-search">Search logs</Link>
              <Link className="g-btn g-btn-ghost text-xs" href="/agents/onboard"><Cpu className="h-3.5 w-3.5" /> Agent enrollment</Link>
              <Link className="g-btn g-btn-ghost text-xs" href="/soc-metrics">SOC metrics</Link>
              <Link className="g-btn g-btn-ghost text-xs" href="/compliance">Compliance</Link>
            </nav>
          </Panel>
        </div>
      </div>
    </RootLayout>
  );
}
