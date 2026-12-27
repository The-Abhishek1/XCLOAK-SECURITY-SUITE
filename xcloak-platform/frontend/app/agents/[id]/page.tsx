'use client';

import { FileMonitoringPanel } from './FileMonitoringPanel';
import { AnomalyAssessmentPanel } from './AnomalyAssessmentPanel';
import { SecurityStatusPanel } from './SecurityStatusPanel';
import { ControlAssessmentPanel } from './ControlAssessmentPanel';
import { useEffect, useState, useCallback, useRef } from 'react';
import { useParams } from 'next/navigation';
import Link from 'next/link';
import { AgentCredentialRotation } from '@/components/agents/AgentCredentialRotation';
import { CollectorHealth } from '@/components/agents/CollectorHealth';
import { useInventorySnapshot } from '@/components/agents/useInventorySnapshot';
import { InventoryPagination } from '@/components/agents/InventoryPagination';
import { RootLayout } from '@/components/layout/RootLayout';
import { agentsAPI, alertsAPI, tasksAPI, fimAPI, aiAPI, authAPI } from '@/lib/api';
import {
  Agent, AgentLoginRecord, AgentSummary, AgentControlAssessment, AgentSecurityStatus, AnomalyAssessmentView, AgentUSBEvent, DesktopAgentPolicy, PackageAdvisoryView, PackageAdvisoryScan, TimelineEvent,
  Alert, FIMAlert, FIMBaselineView, IndexedFileHash, AgentAuditEntry, AgentProcess, Connection, InstalledPackage, EndpointServiceRecord, EndpointStartupRecord, EndpointDriverRecord, EndpointScheduledTaskRecord, CollectorStatus,
} from '@/types';
import { sevClass, formatDate, timeAgo, formatUptime } from '@/lib/utils';
import { Activity, AlertCircle, ArrowLeft, Bell, BookOpen, Brain, Bug, CalendarClock, Check, Clock, Database, FileCode, FileSearch, FolderOpen, Gauge, Globe, Layers, ListChecks, LogIn, MemoryStick, Network, Package, Play, Radio, RefreshCw, Search, Settings, Shield, ShieldAlert, ShieldCheck, Terminal, TrendingDown, TrendingUp, Usb, Users, Wifi, WifiOff, X, Zap } from 'lucide-react';

const loginDateFormat = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric',
  hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
});

function loginTime(value?: string) {
  const date = value ? new Date(value) : null;
  if (!date || Number.isNaN(date.getTime())) return 'Unknown';
  return <time dateTime={value} title={value}>{loginDateFormat.format(date)}</time>;
}

function processMetric(value: unknown) {
  if (typeof value !== 'string' || value.trim() === '') return '—';
  const metric = Number(value);
  return Number.isFinite(metric) && metric >= 0 ? metric.toFixed(1) : '—';
}

function loginOutcome(status: string) {
  switch (status) {
    case 'success': return { label: 'Success', color: 'var(--green)' };
    case 'failed':
    case 'failure': return { label: 'Failed', color: 'var(--red)' };
    case 'explicit': return { label: 'Explicit credentials', color: 'var(--text-2)' };
    case 'logoff': return { label: 'Logoff', color: 'var(--text-2)' };
    default: return { label: status || 'Unclassified', color: 'var(--text-3)' };
  }
}

// ── Tab definitions ────────────────────────────────────────────────────────────

const TAB_GROUPS = [
  {
    label: 'Detection',
    tabs: [
      { id: 'alerts',          label: 'Alerts',           icon: Bell },
      { id: 'timeline',        label: 'Timeline',         icon: Clock },
      { id: 'vulnerabilities', label: 'Vulnerabilities',  icon: Bug },
      { id: 'fim',             label: 'File Monitoring',  icon: FileSearch },
      { id: 'ai_analysis',     label: 'AI Analysis',      icon: Brain },
    ],
  },
  {
    label: 'Monitoring',
    tabs: [
      { id: 'processes',       label: 'Processes',        icon: Activity },
      { id: 'network',         label: 'Network',          icon: Network },
      { id: 'users',           label: 'User Activity',    icon: Users },
      { id: 'device_control',  label: 'Device Control',   icon: Usb },
      { id: 'performance',     label: 'Performance',      icon: Gauge },
    ],
  },
  {
    label: 'Inventory',
    tabs: [
      { id: 'software',        label: 'Software',         icon: Package },
      { id: 'registry',        label: 'Registry',         icon: Database },
      { id: 'security',        label: 'Security Status',  icon: Shield },
      { id: 'compliance',      label: 'Compliance',       icon: ShieldCheck },
    ],
  },
  {
    label: 'Response',
    tabs: [
      { id: 'live_response',   label: 'Live Response',    icon: Terminal },
      { id: 'remote_actions',  label: 'Remote Actions',   icon: Zap },
      { id: 'policies',        label: 'Policies',         icon: Settings },
      { id: 'tasks',           label: 'Task History',     icon: ListChecks },
      { id: 'audit_history',   label: 'Audit History',    icon: BookOpen },
    ],
  },
];

const ALL_TABS = TAB_GROUPS.flatMap(g => g.tabs);

const INVENTORY_ACTIONS = [
  { task: 'collect_processes', label: 'Collect Processes', tab: 'processes', icon: Activity },
  { task: 'collect_connections', label: 'Collect Connections', tab: 'network', icon: Network },
  { task: 'collect_users', label: 'Collect Users', tab: 'users', icon: Users },
  { task: 'collect_auth_logs', label: 'Collect Auth Logs', tab: 'users', icon: LogIn },
  { task: 'collect_packages', label: 'Collect Packages', tab: 'software', icon: Package },
  { task: 'collect_services', label: 'Collect Services', tab: 'software', icon: ListChecks },
  { task: 'collect_startup', label: 'Collect Startup Programs', tab: 'software', icon: ListChecks },
  { task: 'collect_drivers', label: 'Collect Drivers', tab: 'software', icon: ListChecks },
  { task: 'collect_scheduled_tasks', label: 'Collect Endpoint Scheduled Tasks', tab: 'software', icon: CalendarClock },
];

const COLLECTION_RECEIPTS = [
  ...INVENTORY_ACTIONS,
  { task: 'collect_file_hashes', label: 'Collect Hashes', tab: 'fim' },
  { task: 'fim_scan', label: 'File Integrity Scan', tab: 'fim' },
];

const desktopPolicyLabels: Record<string, string> = {
  monitoring: 'Monitoring',
  configured: 'Windows write-deny setting verified',
  externally_configured: 'Write denial reported from an existing Windows policy',
  local_opt_in_required: 'Local opt-in required',
  secure_transport_required: 'Verified HTTPS required',
  conflict: 'Conflicting Windows policy',
  unsupported: 'Setting unsupported',
  error: 'Endpoint could not verify the setting',
};

function desktopPolicyStatus(policy: DesktopAgentPolicy | null) {
  const observation = policy?.observation;
  if (!policy || !observation || observation.revision !== policy.revision) return 'Awaiting report for this revision';
  const label = desktopPolicyLabels[observation.state] ?? 'Unknown';
  return Date.now() - Date.parse(observation.reported_at) > 4 * 60 * 1000
    ? `Stale · last report was ${label}`
    : label;
}

function requestError(error: unknown, fallback: string) {
  const body = (error as { response?: { data?: { error?: string } } })?.response?.data;
  return typeof body?.error === 'string' ? body.error : fallback;
}

// Timeline event icon + color map
const TL_ICONS: Record<string, { icon: React.FC<any>; color: string }> = {
  process_start:     { icon: Activity,   color: 'var(--accent)' },
  process_end:       { icon: X,          color: 'var(--text-3)' },
  file_create:       { icon: FileCode,   color: 'var(--green)' },
  registry_change:   { icon: Database,   color: 'var(--yellow)' },
  dns_query:         { icon: Globe,      color: '#38bdf8' },
  network:           { icon: Network,    color: '#38bdf8' },
  login:             { icon: LogIn,      color: 'var(--accent)' },
  usb:               { icon: Usb,        color: 'var(--orange)' },
  powershell:        { icon: Terminal,   color: '#a78bfa' },
  scheduled_task:    { icon: CalendarClock, color: 'var(--orange)' },
  alert:             { icon: Bell,       color: 'var(--red)' },
  response:          { icon: Zap,        color: 'var(--yellow)' },
  default:           { icon: Clock,      color: 'var(--text-3)' },
};

// ── Small helpers ─────────────────────────────────────────────────────────────

function EmptyState({ msg, action }: { msg: string; action?: React.ReactNode }) {
  return (
    <div className="py-12 text-center space-y-3">
      <p className="text-sm" style={{ color: 'var(--text-2)' }}>{msg}</p>
      {action && <div>{action}</div>}
    </div>
  );
}

function TabLoader() {
  return <div className="py-12 text-center text-sm animate-pulse" style={{ color: 'var(--text-3)' }}>Loading…</div>;
}

function SevDot({ sev }: { sev: string }) {
  const c: Record<string, string> = { critical: 'var(--red)', high: 'var(--orange)', medium: 'var(--yellow)', low: 'var(--blue)' };
  return <span className="h-2 w-2 rounded-full shrink-0 mt-1" style={{ background: c[sev] ?? 'var(--text-3)' }} />;
}

function MitreBadge({ tactic, technique }: { tactic?: string; technique?: string }) {
  if (!tactic && !technique) return null;
  return (
    <span className="text-[9px] font-mono px-1.5 py-0.5 rounded" style={{ background: 'var(--accent-glow)', color: 'var(--accent)', border: '1px solid var(--accent-border)' }}>
      {technique || tactic}
    </span>
  );
}

interface Column { key: string; label: string; width?: string; mono?: boolean; upper?: boolean; badge?: boolean; fmt?: (v: any, row: any) => React.ReactNode; }

function packageAdvisoryStatus(scan: PackageAdvisoryScan): string {
  const messages: Record<string, string> = {
    no_inventory: 'Collect packages on the Software tab before checking advisories.',
    ecosystem_unsupported: 'Package advisories currently cover Debian 11, 12, and 13.',
    inventory_incomplete: 'Refresh package inventory and check that dpkg collected successfully.',
    inventory_stale: 'The dpkg inventory is overdue. Collect packages before checking again.',
    source_metadata_missing: 'Update the desktop agent and collect packages again to obtain Debian source versions.',
    advisory_unavailable: 'OSV could not finish the advisory lookup. Stored findings are still shown.',
    advisory_incomplete: 'OSV advisory details were incomplete. Stored findings are still shown.',
    inventory_changed: 'Package inventory changed during the scan. Run the check again.',
    superseded: 'A newer advisory check already finished. Its results are shown below.',
  };
  if (scan.coverage === 'advisory') {
    const skipped = scan.packages - scan.checked;
    return `Checked ${scan.checked} dpkg entries · ${scan.matches} advisory findings${skipped > 0 ? ` · ${skipped} entries outside scan coverage` : ''}.`;
  }
  return messages[scan.coverage] ?? 'Advisory coverage could not be confirmed.';
}

const softwareSourceLabels: Record<string, string> = {
  systemd: 'systemd units',
  'xdg-system': 'System desktop autostart',
  'windows-logon': 'Windows logon programs',
  'cron-system': 'System crontab',
  'cron-drop-ins': 'System cron directory',
  'cron-spool': 'User crontabs',
  'windows-scheduler': 'Windows Task Scheduler',
};

function SoftwareSection<T extends { collected_at: string }>({ label, noun, scope, inventory, health, columns, onCollect, busy }: {
  label: string;
  noun: string;
  scope: string;
  inventory: ReturnType<typeof useInventorySnapshot<T>>;
  health?: CollectorStatus;
  columns: Column[];
  onCollect?: () => void;
  busy: boolean;
}) {
  const { snapshot, loading, failed, notice, refresh, search, updateSearch, navigate } = inventory;
  const sources = Object.entries(snapshot?.sources ?? {}).sort(([a], [b]) => a.localeCompare(b));
  const partial = sources.some(([, report]) => report.state !== 'collected');
  const paged = Boolean(snapshot?.snapshot && snapshot.limit && snapshot.matched != null);
  let empty = 'Awaiting an accepted collection from the endpoint.';
  if (failed) empty = 'The inventory could not be loaded.';
  else if (partial && !snapshot?.received_at) empty = 'No source has reported a successful collection yet.';
  else if (snapshot?.received_at) {
    if (snapshot.total === 0 && partial) empty = 'No records are available from the sources collected so far.';
    else if (snapshot.total === 0) empty = `The endpoint reported no ${noun} in this scope.`;
    else empty = `No ${noun} match this search.`;
  }
  return (
    <section className="space-y-3" aria-label={label}>
      <h2 className="text-xs font-semibold" style={{ color: 'var(--text-2)' }}>
        {label}{snapshot?.total != null ? ` (${snapshot.total})` : ''}
      </h2>
      <p className="text-xs" style={{ color: 'var(--text-2)' }}>{scope}</p>
      {failed && (
        <div className="flex items-center gap-2 text-xs" role="alert">
          <span>Could not refresh {noun}. Any visible records are from an earlier read.</span>
          <button className="g-btn g-btn-ghost text-xs" onClick={() => void refresh()}>Retry {noun}</button>
        </div>
      )}
      {notice && <p role="status" className="text-xs">{notice}</p>}
      {snapshot?.received_at && (
        <p className="text-xs" style={{ color: 'var(--text-2)' }}>
          Latest receipt{' '}<time dateTime={snapshot.received_at} title={snapshot.received_at}>{formatDate(snapshot.received_at)}</time>
          {snapshot.status === 'stale' && ' · Stale'}
        </p>
      )}
      {health?.status === 'failed' && (
        <p className="text-xs" role="status">The latest reported scheduled collection failed.</p>
      )}
      {partial && <p className="text-xs" role="status">Partial survey. Previously accepted records are retained for sources that could not be read.</p>}
      {sources.length > 0 && (
        <ul className="space-y-1 text-xs">
          {sources.map(([source, report]) => (
            <li key={source}>
              <strong>{softwareSourceLabels[source] ?? source}</strong>
              {' · '}{report.state === 'collected' ? 'Collected' : report.state === 'failed' ? 'Read failed' : 'Unavailable'}
              {' · Checked '}{formatDate(report.checked_at)}
              {report.state !== 'collected' && report.last_success_at && (
                <> · Last successful read <time dateTime={report.last_success_at}>{formatDate(report.last_success_at)}</time></>
              )}
            </li>
          ))}
        </ul>
      )}
      <DataTable
        data={snapshot?.rows ?? null} loading={loading} search={search} setSearch={updateSearch}
        searchLabel={`Search ${noun}`} searchMaxLength={128} searchKeys={paged ? undefined : columns.map(column => column.key)}
        columns={columns} emptyMessage={empty} onCollect={onCollect} collectLabel={`Collect ${label}`} dispatching={busy}
        footer={paged && snapshot ? (
          <InventoryPagination snapshot={snapshot} displayed={snapshot.rows.length} searching={Boolean(search.trim())}
            disabled={loading || failed} label={`${label} snapshot pages`} noun={noun} navigate={navigate} />
        ) : undefined}
      />
    </section>
  );
}

function DataTable({ data, loading, search, setSearch, onCollect, dispatching, collectLabel, searchKeys, columns, rowStyle, emptyMessage, totalCount, searchLabel, searchMaxLength, footer }: {
  data: any[] | null; loading: boolean; search: string; setSearch?: (s: string) => void;
  onCollect?: () => void; dispatching?: boolean; collectLabel?: string;
  searchKeys?: string[]; columns: Column[]; rowStyle?: (row: any) => React.CSSProperties;
  emptyMessage?: string; totalCount?: number | null; searchLabel?: string; searchMaxLength?: number; footer?: React.ReactNode;
}) {
  const rows = data || [];
  const filtered = search && searchKeys
    ? rows.filter(r => searchKeys.some(k => String(r[k] ?? '').toLowerCase().includes(search.toLowerCase())))
    : rows;
  const gridCols = columns.map(c => c.width || '1fr').join(' ');

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3 flex-wrap">
        {setSearch && <div className="relative flex-1 min-w-[180px] max-w-xs">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5" style={{ color: 'var(--text-3)' }} />
          <input id={searchLabel ? `filter-${searchLabel.toLowerCase().replace(/[^a-z0-9]+/g, '-')}` : 'table-filter'} name="filter" value={search} onChange={e => setSearch(e.target.value)} placeholder="Filter…" aria-label={searchLabel} maxLength={searchMaxLength}
            className="g-input pl-8" style={{ height: 32, fontSize: 12 }} />
        </div>}
        {onCollect && (
          <button onClick={onCollect} disabled={dispatching} className="g-btn g-btn-primary text-xs">
            <Play className="h-3 w-3" /> {dispatching ? 'Dispatching…' : collectLabel}
          </button>
        )}
      </div>
      {loading ? <TabLoader /> : rows.length === 0 ? (
        <EmptyState msg={emptyMessage ?? 'No records have been received.'} />
      ) : (
        <div className="rounded-xl overflow-hidden" style={{ border: '1px solid var(--border)' }}>
          <div className="g-thead grid gap-3 px-3" style={{ gridTemplateColumns: gridCols }}>
            {columns.map(c => <span key={c.key}>{c.label}</span>)}
          </div>
          <div className="max-h-[480px] overflow-y-auto">
            {filtered.length === 0 ? (
              <div className="py-8 text-center text-xs" style={{ color: 'var(--text-3)' }}>No matches for &quot;{search}&quot;</div>
            ) : filtered.map((row, i) => (
              <div key={i} className="g-tr grid gap-3 items-center px-3 py-2"
                style={{ gridTemplateColumns: gridCols, ...(rowStyle?.(row) ?? {}) }}>
                {columns.map(c => {
                  if (c.fmt) return <div key={c.key} className="min-w-0">{c.fmt(row[c.key], row)}</div>;
                  const val = row[c.key];
                  if (c.badge) return (
                    <span key={c.key} className={['running', 'active', 'started'].includes(String(val).toLowerCase()) ? 's-online' : 's-offline'}>{val}</span>
                  );
                  return (
                    <span key={c.key} className={`text-xs truncate ${c.mono ? 'mono' : ''} ${c.upper ? 'uppercase' : ''}`}
                      style={{ color: c.mono ? 'var(--text-2)' : 'var(--text-1)' }}>
                      {val ?? '—'}
                    </span>
                  );
                })}
              </div>
            ))}
          </div>
        </div>
      )}
      {footer ?? (rows.length > 0 && (
        <p className="text-[11px]" style={{ color: 'var(--text-3)' }}>
          Showing {filtered.length} of {rows.length}
          {totalCount != null && totalCount > rows.length ? ` loaded rows · ${totalCount} sockets in the snapshot` : ''}
        </p>
      ))}
    </div>
  );
}

// ── Main page component ────────────────────────────────────────────────────────

export default function AgentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const agentId = /^[1-9][0-9]*$/.test(id) ? Number(id) : NaN;
  if (!Number.isSafeInteger(agentId)) {
    return <RootLayout title="Invalid agent ID"><Link href="/agents">Back to agents</Link></RootLayout>;
  }
  return <AgentDetail key={agentId} agentId={agentId} />;
}

function AgentDetail({ agentId }: { agentId: number }) {
  const [agent, setAgent]       = useState<Agent | null>(null);
  const [summary, setSummary]   = useState<AgentSummary | null>(null);
  const [advisoryView, setAdvisoryView] = useState<PackageAdvisoryView | null>(null);
  const [advisoryRunning, setAdvisoryRunning] = useState(false);
  const vulns = advisoryView?.findings ?? [];
  const [timeline, setTimeline] = useState<TimelineEvent[]>([]);
  const [agentAlerts, setAgentAlerts] = useState<Alert[]>([]);
  const [alertTotal, setAlertTotal] = useState<number | null>(null);
  const [openAlertCount, setOpenAlertCount] = useState<number | null>(null);
  const [riskScore, setRiskScore] = useState<number | null>(null);
  const [activeTab, setActiveTab] = useState('alerts');
  const network = useInventorySnapshot<Connection>(agentId, activeTab === 'network', 'connection', agentsAPI.getConnections);
  const processInventory = useInventorySnapshot<AgentProcess>(agentId, activeTab === 'processes', 'process', agentsAPI.getProcessSnapshot);
  const packageInventory = useInventorySnapshot<InstalledPackage>(agentId, activeTab === 'software', 'package', agentsAPI.getPackageSnapshot);
  const { snapshot: packageSnapshot, refresh: refreshPackages } = packageInventory;
  const softwareActive = activeTab === 'software' && ['linux', 'windows'].includes(agent?.platform_category ?? '');
  const serviceInventory = useInventorySnapshot<EndpointServiceRecord>(agentId, softwareActive, 'service', agentsAPI.getServices);
  const startupInventory = useInventorySnapshot<EndpointStartupRecord>(agentId, softwareActive, 'startup', agentsAPI.getStartup);
  const driverInventory = useInventorySnapshot<EndpointDriverRecord>(agentId, softwareActive, 'driver', agentsAPI.getDrivers);
  const scheduledInventory = useInventorySnapshot<EndpointScheduledTaskRecord>(agentId, softwareActive, 'scheduled_task', agentsAPI.getScheduledTasks);
  const { refresh: refreshScheduledTasks } = scheduledInventory;
  const { refresh: refreshServices } = serviceInventory;
  const { refresh: refreshStartup } = startupInventory;
  const { refresh: refreshDrivers } = driverInventory;
  const { snapshot: connectionSnapshot, refresh: refreshConnections } = network;
  const { snapshot: processSnapshot, refresh: refreshProcesses } = processInventory;
  const [canReadProcessDetails, setCanReadProcessDetails] = useState(false);
  const [loading, setLoading]   = useState(true);
  const [agentError, setAgentError] = useState('');
  const [canManage, setCanManage] = useState(false);
  const [canReviewFIM, setCanReviewFIM] = useState(false);
  const [fimReviewBusy, setFIMReviewBusy] = useState(false);
  const [canRequestLiveResponse, setCanRequestLiveResponse] = useState(false);
  const [issues, setIssues] = useState<Record<string, string>>({});
  const [receipt, setReceipt] = useState<{ id: number; label: string; tab: string; task: string } | null>(null);
  const toastTimer = useRef<ReturnType<typeof setTimeout>>();
  const tabRequests = useRef<Record<string, number>>({});
  const pageRequest = useRef(0);
  const [dispatching, setDispatching] = useState(false);
  const [toast, setToast]       = useState<string | null>(null);
  const [loadingTabs, setLoadingTabs] = useState<Record<string, boolean>>({});
  const tabLoading = loadingTabs[activeTab] ?? false;
  const [search, setSearch]     = useState('');
  const [tlFilter, setTlFilter] = useState('');
  const [alertFilter, setAlertFilter] = useState<'all' | 'open' | 'resolved'>('all');

  // Tab data (lazy-loaded)
  const [users,          setUsers]          = useState<any[] | null>(null);
  const [fimBaseline, setFimBaseline] = useState<{ agentId: number; view: FIMBaselineView } | null>(null);
  const [anomalyAssessment, setAnomalyAssessment] = useState<{ agentId: number; view: AnomalyAssessmentView } | null>(null);
  const [runningAnomalyFor, setRunningAnomalyFor] = useState<number | null>(null);
  const [canRunAIAnalysis, setCanRunAIAnalysis] = useState(false);
  const anomalyView = anomalyAssessment?.agentId === agentId ? anomalyAssessment.view : null;
  const [taskHistory,    setTaskHistory]    = useState<any[] | null>(null);
  const [fileHashes, setFileHashes] = useState<{ agentId: number; hashes: IndexedFileHash[] } | null>(null);
  const [usbHistory,     setUsbHistory]     = useState<AgentUSBEvent[] | null>(null);
  const [loginHistory,   setLoginHistory]   = useState<AgentLoginRecord[] | null>(null);
  const [collectorReportError, setCollectorReportError] = useState(false);
  const [registry,      setRegistry]      = useState<any[] | null>(null);
  const [policies, setPolicies] = useState<DesktopAgentPolicy | null>(null);
  const [diskWrite, setDiskWrite] = useState<'monitor' | 'deny'>('monitor');
  const [policySaving, setPolicySaving] = useState(false);
  const [security, setSecurity] = useState<{ agentId: number; view: AgentSecurityStatus } | null>(null);
  const secStatus = security?.agentId === agentId ? security.view : null;
  const [controlAssessment, setControlAssessment] = useState<AgentControlAssessment | null>(null);
  const [evaluatingControls, setEvaluatingControls] = useState(false);
  const [auditHistory,   setAuditHistory]   = useState<AgentAuditEntry[] | null>(null);
  const [diskUsage,      setDiskUsage]      = useState<{ mount_point: string; device: string; fs_type: string; total_gb: number; used_gb: number; free_gb: number; used_pct: number }[] | null>(null);
  const [suidBinaries,   setSuidBinaries]   = useState<{ file_path: string; mode: string; uid: number; gid: number }[] | null>(null);

  // Live Response state
  const [lrHistory, setLrHistory] = useState<{ cmd: string; output: string; ts: string }[]>([]);
  const [lrInput,   setLrInput]   = useState('');
  const [lrRunning, setLrRunning] = useState(false);
  const lrBottomRef = useRef<HTMLDivElement>(null);

  const showToast = useCallback((msg: string) => {
    clearTimeout(toastTimer.current);
    setToast(msg);
    toastTimer.current = setTimeout(() => setToast(null), 6000);
  }, []);

  useEffect(() => () => clearTimeout(toastTimer.current), []);

  const load = useCallback(async () => {
    const request = ++pageRequest.current;
    try {
      const { data } = await agentsAPI.getById(agentId);
      if (pageRequest.current !== request) return;
      setAgent(data);
      setAgentError('');
      setCollectorReportError(false);
    } catch (error) {
      if (pageRequest.current === request) {
        setAgentError(requestError(error, 'Unable to load this agent.'));
        setLoading(false);
      }
      return;
    }
    const results = await Promise.allSettled([
      agentsAPI.getSummary(agentId),
      agentsAPI.getRisk(agentId),
      authAPI.getProfile(),
      alertsAPI.getByAgent(agentId, 'open', 1),
    ]);
    if (pageRequest.current !== request) return;
    const [snapshot, risk, profile, openAlerts] = results;
    setSummary(snapshot.status === 'fulfilled' ? snapshot.value.data : null);
    setRiskScore(risk.status === 'fulfilled' ? risk.value.data?.risk_score ?? null : null);
    setOpenAlertCount(openAlerts.status === 'fulfilled' ? openAlerts.value.data?.total ?? null : null);
    setCanManage(profile.status === 'fulfilled' && profile.value.data?.can_manage_agents === true);
    setCanReviewFIM(profile.status === 'fulfilled' && profile.value.data?.can_review_fim === true);
    setCanRunAIAnalysis(profile.status === 'fulfilled' && profile.value.data?.can_run_ai_analysis === true);
    setCanReadProcessDetails(profile.status === 'fulfilled' && typeof profile.value.data?.role === 'string' && profile.value.data.role !== 'viewer');
    setCanRequestLiveResponse(profile.status === 'fulfilled' && profile.value.data?.can_request_live_response === true);
    setIssues(previous => ({
      ...previous,
      overview: [snapshot.status === 'rejected' && 'Inventory counts', risk.status === 'rejected' && 'Risk score', openAlerts.status === 'rejected' && 'Open alert count']
        .filter(Boolean).join(', '),
    }));
    setLoading(false);
  }, [agentId]);

  const loadTabData = useCallback(async (tab: string, status: 'all' | 'open' | 'resolved' = 'all') => {
    const request = (tabRequests.current[tab] ?? 0) + 1;
    tabRequests.current[tab] = request;
    setLoadingTabs(previous => ({ ...previous, [tab]: true }));
    const errors: string[] = [];
    const read = async <T,>(label: string, response: Promise<{ data: T }>, receive: (data: T) => void) => {
      try {
        const { data } = await response;
        if (tabRequests.current[tab] === request) receive(data);
      } catch {
        errors.push(label);
      }
    };
    switch (tab) {
      case 'alerts':
        await read('Alerts', alertsAPI.getByAgent(agentId, status), data => {
          setAgentAlerts(data.alerts ?? []);
          if (status === 'all') setAlertTotal(data.total ?? null);
        });
        break;
      case 'timeline':
        await read('Timeline', agentsAPI.getTimeline(agentId), data => setTimeline(data ?? []));
        break;
      case 'vulnerabilities':
        await read('Vulnerabilities', agentsAPI.getPackageAdvisories(agentId), setAdvisoryView);
        break;
      case 'users':
        await Promise.all([
          read('System users', agentsAPI.getUsers(agentId), data => setUsers(data ?? [])),
          read('Login history', agentsAPI.getLoginHistory(agentId), data => setLoginHistory(data ?? [])),
        ]);
        break;
      case 'fim':
        await Promise.all([
          read('Scan receipt, baseline, and changes', fimAPI.getBaseline(agentId), view => setFimBaseline({ agentId, view })),
          read('File hashes', agentsAPI.getFileHashes(agentId), hashes => setFileHashes({ agentId, hashes: hashes ?? [] })),
        ]);
        break;
      case 'device_control':
        await Promise.all([
          read('Device events', agentsAPI.getUsbHistory(agentId), setUsbHistory),
          read('USB report status', agentsAPI.getPolicies(agentId), setPolicies),
        ]);
        break;
      case 'registry':
        await read('Registry', agentsAPI.getRegistry(agentId), data => setRegistry(data ?? []));
        break;
      case 'ai_analysis':
        await read('AI assessment', aiAPI.getAnomalyAssessment(agentId), view => setAnomalyAssessment({ agentId, view }));
        break;
      case 'tasks':
        await read('Task history', agentsAPI.getTasks(agentId), data => setTaskHistory(data ?? []));
        break;
      case 'performance':
        await read('Disk usage', agentsAPI.getDiskUsage(agentId), data => setDiskUsage(Array.isArray(data) ? data : []));
        break;
      case 'security':
        await Promise.all([
          read('Security status', agentsAPI.getSecurityStatus(agentId), view => setSecurity({ agentId, view })),
          read('SUID binaries', agentsAPI.getSuidBinaries(agentId), data => setSuidBinaries(Array.isArray(data) ? data : [])),
        ]);
        break;
      case 'compliance':
        await read('Endpoint control assessment', agentsAPI.getCISFindings(agentId), setControlAssessment);
        break;
      case 'policies':
        await read('Policy assignment', agentsAPI.getPolicies(agentId), data => {
          setPolicies(data);
          setDiskWrite(data?.removable_disk_write ?? 'monitor');
        });
        break;
      case 'audit_history':
        await read('Audit history', agentsAPI.getAuditHistory(agentId), data => setAuditHistory(data ?? []));
        break;
    }
    if (tabRequests.current[tab] !== request) return;
    setIssues(previous => ({ ...previous, [tab]: errors.join(', ') }));
    setLoadingTabs(previous => ({ ...previous, [tab]: false }));
  }, [agentId]);

  useEffect(() => {
    void load();
    for (const tab of ['alerts', 'vulnerabilities', 'security']) void loadTabData(tab);
  }, [load, loadTabData]);

  const canReportCollectorHealth = agent?.platform_category === 'linux' || agent?.platform_category === 'windows';
  useEffect(() => {
    if (activeTab !== 'performance' || !canReportCollectorHealth) return;
    let stopped = false;
    let timeout: ReturnType<typeof setTimeout>;
    const refresh = async () => {
      if (document.visibilityState === 'visible') {
        const request = pageRequest.current;
        try {
          const { data } = await agentsAPI.getById(agentId);
          if (!stopped && request === pageRequest.current) {
            setAgent(data);
            setCollectorReportError(false);
          }
        } catch {
          if (!stopped && request === pageRequest.current) setCollectorReportError(true);
        }
      }
      if (!stopped) timeout = setTimeout(refresh, 30000);
    };
    timeout = setTimeout(refresh, 30000);
    return () => { stopped = true; clearTimeout(timeout); };
  }, [activeTab, agentId, canReportCollectorHealth]);

  const selectTab = (tab: string) => {
    setSearch('');
    setActiveTab(tab);
    if (tab === 'performance') void load();
    if (tab === 'network' || tab === 'processes' || (tab === 'registry' && agent?.platform_category !== 'windows')) return;
    void loadTabData(tab, alertFilter);
  };

  const dispatch = async (taskType: string) => {
    if (!canManage || dispatching || receipt) return;
    setDispatching(true);
    try {
      const { data } = await tasksAPI.create({ agent_id: agentId, task_type: taskType, payload: {} });
      const action = COLLECTION_RECEIPTS.find(item => item.task === taskType);
      if (action && data.id && data.status === 'pending') {
        setReceipt({ id: data.id, label: action.label, tab: action.tab, task: taskType });
      }
      showToast(data.status === 'pending_approval' ? 'Task is awaiting approval.' : 'Task queued. See Task History for its status.');
    } catch (error) {
      showToast(requestError(error, 'Unable to queue the task.'));
    } finally {
      setDispatching(false);
    }
  };

  useEffect(() => {
    if (!receipt) return;
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    const deadline = Date.now() + (['fim_scan', 'collect_scheduled_tasks'].includes(receipt.task) ? 120000 : 60000);
    async function check() {
      if (!receipt || stopped) return;
      try {
        const { data } = await agentsAPI.getTasks(agentId);
        if (stopped) return;
        const task = (data ?? []).find((entry: { id: number }) => entry.id === receipt.id);
        if (task && ['completed', 'failed', 'rejected', 'cancelled'].includes(task.status)) {
          setTaskHistory(data);
          showToast(`${receipt.label} #${receipt.id}: ${task.status}${task.result ? ' · ' + task.result : ''}`);
          setReceipt(null);
          if (receipt.tab === 'software' && (task.status === 'completed' || task.status === 'failed')) {
            if (receipt.task === 'collect_packages') void refreshPackages();
            if (receipt.task === 'collect_services') void refreshServices();
            if (receipt.task === 'collect_startup') void refreshStartup();
            if (receipt.task === 'collect_drivers') void refreshDrivers();
            if (receipt.task === 'collect_scheduled_tasks') void refreshScheduledTasks();
          }
          if (receipt.task === 'fim_scan' && task.status === 'failed') void loadTabData('fim');
          if (task.status === 'completed') {
            if (receipt.tab === 'network') void refreshConnections();
            else if (receipt.tab === 'processes') void refreshProcesses();
            else if (receipt.tab !== 'software') void loadTabData(receipt.tab);
            void load();
          }
          return;
        }
      } catch {
        if (stopped) return;
      }
      if (Date.now() >= deadline) {
        showToast(`Waiting for task #${receipt.id}. Check Task History for updates.`);
        setReceipt(null);
        return;
      }
      timer = setTimeout(check, 2000);
    }
    timer = setTimeout(check, 1500);
    return () => { stopped = true; clearTimeout(timer); };
  }, [agentId, load, loadTabData, receipt, refreshConnections, refreshProcesses, refreshPackages, refreshServices, refreshStartup, refreshDrivers, refreshScheduledTasks, showToast]);

  useEffect(() => {
    if (activeTab !== 'security') return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') void loadTabData('security');
    }, 30000);
    return () => window.clearInterval(timer);
  }, [activeTab, loadTabData]);

  useEffect(() => {
    if (activeTab !== 'ai_analysis' || anomalyView?.last_attempt?.status !== 'running' || runningAnomalyFor === agentId || issues.ai_analysis) return;
    const timer = window.setTimeout(() => { void loadTabData('ai_analysis'); }, 5000);
    return () => window.clearTimeout(timer);
  }, [activeTab, agentId, anomalyView, issues.ai_analysis, loadTabData, runningAnomalyFor]);

  const acceptFIMBaseline = async (change: FIMAlert) => {
    if (!canReviewFIM || fimReviewBusy) return;
    setFIMReviewBusy(true);
    try {
      await fimAPI.acceptBaseline(agentId, change);
      showToast('Accepted change to ' + change.file_path);
    } catch (error) {
      showToast(requestError(error, 'Unable to accept the file change.'));
    } finally {
      await loadTabData('fim');
      setFIMReviewBusy(false);
    }
  };

  // Live Response submits an approval request.
  const runLRCommand = async () => {
    const cmd = lrInput.trim();
    if (!canRequestLiveResponse || !cmd || lrRunning) return;
    setLrInput('');
    setLrRunning(true);
    const ts = new Date().toLocaleTimeString();
    try {
      // Wire format is { script, shell, label } — see ExecuteScriptPayload in
      // the Go agent (agent/execute_script.go). This used to send `command`,
      // which doesn't match any field on that struct, so json.Unmarshal left
      // Script empty and every dispatched command silently ran as a no-op.
      const shell = agent?.os?.toLowerCase().includes('windows') ? 'powershell' : 'bash';
      const res = await tasksAPI.create({ agent_id: agentId, task_type: 'execute_script', payload: { script: cmd, shell } });
      const output = res.data?.status === 'pending_approval'
        ? `Task #${res.data.id} awaits review by another authorized operator. See Task History.`
        : 'Request submitted. Check Task History for its status.';
      setLrHistory(h => [...h, { cmd, output, ts }]);
    } catch {
      setLrHistory(h => [...h, { cmd, output: 'Error dispatching command', ts }]);
    } finally {
      setLrRunning(false);
      setTimeout(() => lrBottomRef.current?.scrollIntoView({ behavior: 'smooth' }), 100);
    }
  };

  // Derived stats
  const critAlerts  = agentAlerts.filter(a => a.severity === 'critical').length;
  const critVulns   = vulns.filter(v => v.severity === 'critical').length;

  const kpiCards = [
    { label: 'Processes',   val: summary?.processes   ?? '—', icon: Activity,   tab: 'processes' },
    { label: 'Connections', val: summary?.connections ?? '—', icon: Network,    tab: 'network' },
    { label: 'Alerts',      val: alertTotal ?? '—',          icon: Bell,        tab: 'alerts',  warn: critAlerts > 0 },
    { label: 'Vulns',       val: !loadingTabs.vulnerabilities && !issues.vulnerabilities ? vulns.length : '—',                icon: Bug,         tab: 'vulnerabilities', warn: critVulns > 0 },
    { label: 'Users',       val: summary?.users       ?? '—', icon: Users,       tab: 'users' },
    { label: 'Risk Score',  val: riskScore !== null ? riskScore : '—', icon: ShieldAlert, tab: 'security', warn: (riskScore ?? 0) > 70 },
  ];

  if (loading) return (
    <RootLayout title="Loading agent…">
      <div className="flex h-64 items-center justify-center text-sm animate-pulse" style={{ color: 'var(--text-3)' }}>Loading agent…</div>
    </RootLayout>
  );
  if (agentError || !agent) return (
    <RootLayout title="Agent unavailable">
      <div className="flex flex-col items-center justify-center h-64 gap-3">
        <ShieldAlert className="h-10 w-10" style={{ color: 'var(--text-3)' }} />
        <p className="text-sm" style={{ color: 'var(--text-2)' }}>{agentError || 'Unable to load this agent.'}</p>
        <Link href="/agents" className="text-xs" style={{ color: 'var(--accent)' }}>← Back to agents</Link>
      </div>
    </RootLayout>
  );

  const isWindows = agent.platform_category === 'windows';
  const isLinux = agent.platform_category === 'linux';
  const isMobile = agent.platform_category === 'android' || agent.platform_category === 'ios';

  const canCollect = canManage && (isWindows || isLinux);
  const taskBusy = dispatching || receipt !== null;
  const activeIssue = activeTab === 'network' ? (network.failed ? 'Connections' : '')
    : activeTab === 'processes' ? (processInventory.failed ? 'Processes' : '') : issues[activeTab];
  const hasConnectionPaging = Boolean(connectionSnapshot?.snapshot && connectionSnapshot.limit && connectionSnapshot.matched != null);
  const hasPackagePaging = Boolean(packageSnapshot?.snapshot && packageSnapshot.limit && packageSnapshot.matched != null);
  const incompletePackageSources = Object.entries(packageSnapshot?.sources ?? {}).filter(([, report]) =>
    report.state === 'failed' || (report.state === 'unavailable' && report.last_success_at));
  const hasProcessPaging = Boolean(processSnapshot?.snapshot && processSnapshot.limit && processSnapshot.matched != null);
  const showProcessDetails = canReadProcessDetails && !processSnapshot?.metadata_only;
  const hasLoginMessages = loginHistory?.some(log => log.message) ?? false;
  const heartbeat = agent.heartbeat_state ?? 'unavailable';
  const vulnsKnown = !loadingTabs.vulnerabilities && !issues.vulnerabilities;

  const MOBILE_TABS = new Set(['alerts', 'timeline', 'network', 'performance', 'software', 'security', 'tasks', 'audit_history']);
  const visibleTabGroups = TAB_GROUPS
    .map(g => ({
      ...g,
      tabs: g.tabs.filter(t => {
        if (t.id === 'registry' && !isWindows) return false;
        if (isMobile && !MOBILE_TABS.has(t.id)) return false;
        return true;
      }),
    }))
    .filter(g => g.tabs.length > 0);

  return (
    <RootLayout title={agent.hostname} subtitle={[agent.os, agent.ip_address].filter(Boolean).join(' · ') || undefined} onRefresh={() => {
      void load();
      for (const tab of new Set(['alerts', ...(isMobile ? [] : ['vulnerabilities']), 'security', activeTab])) {
        if (tab === 'network') void refreshConnections();
        else if (tab === 'processes') void refreshProcesses();
        else if (tab === 'software') {
          void Promise.all([refreshPackages(), refreshServices(), refreshStartup(), refreshDrivers(), refreshScheduledTasks()]);
        } else if (tab !== 'registry' || isWindows) void loadTabData(tab, alertFilter);
      }
    }}
      actions={
        <div className="flex items-center gap-2">
          {isMobile && (
            <Link href="/mdm" className="g-btn g-btn-primary text-xs flex items-center gap-1.5">
              <Shield className="h-3.5 w-3.5" /> Manage in Mobile (MDM)
            </Link>
          )}
          <Link href="/agents" className="g-btn g-btn-ghost text-xs flex items-center gap-1.5">
            <ArrowLeft className="h-3.5 w-3.5" /> All Agents
          </Link>
        </div>
      }>

      {toast && (
        <div role="status" className="fixed bottom-5 right-5 z-50 g-panel px-4 py-3 text-sm" style={{ color: 'var(--text-1)' }}>
          {toast}
        </div>
      )}

      <div className="space-y-4">

        {/* ── Status badge ─────────────────────────────────────────── */}
        <div className="flex items-center justify-end flex-wrap gap-2">
          <span className={heartbeat === 'current' ? 's-online' : 's-offline'}>
            {heartbeat === 'awaiting_reconnect' ? 'Awaiting reconnect' : heartbeat}
          </span>
        </div>

        {canManage && (isWindows || isLinux) && !agent.machine_id?.startsWith('logsource-') && (
          <AgentCredentialRotation agentId={agentId} windows={isWindows} rotatedAt={agent.credential_rotated_at} onRotate={at => {
            setAgent(current => current ? {
              ...current, credential_rotated_at: at, heartbeat_state: 'awaiting_reconnect',
            } : current);
            setAuditHistory(null);
            setSecurity(null);
            void loadTabData('security');
          }} />
        )}

        {/* ── 3-column info cards ──────────────────────────────────── */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">

          {/* Basic Information */}
          <div className="g-card p-4 space-y-2">
            <p className="text-[10px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>Basic Information</p>
            <div className="grid grid-cols-2 gap-2 text-xs">
              {[
                { l: 'Agent ID',       v: String(agent.id) },
                { l: 'Hostname',       v: agent.hostname },
                { l: 'Host UUID',      v: agent.machine_id ? agent.machine_id : '—' },
                { l: 'IP Address',     v: agent.ip_address || '—' },
                { l: 'OS',             v: agent.os },
                { l: 'Platform',       v: agent.platform_category || '—' },
                { l: 'Agent Version',  v: agent.version || '—' },
                { l: 'Last Seen',      v: timeAgo(agent.last_seen) },
                { l: 'Installed',      v: agent.created_at ? formatDate(agent.created_at) : agent.created_At ? formatDate(agent.created_At) : '—' },
                { l: 'Uptime',         v: isMobile && !agent.uptime_seconds ? '—' : formatUptime(agent.uptime_seconds) },
              ].map(({ l, v }) => (
                <div key={l}>
                  <p style={{ color: 'var(--text-3)' }}>{l}</p>
                  <p className="mt-0.5 font-medium mono truncate" title={v} style={{ color: 'var(--text-1)' }}>{v}</p>
                </div>
              ))}
            </div>
          </div>

          {/* Hardware Info */}
          <div className="g-card p-4 space-y-2">
            <p className="text-[10px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>Hardware</p>
            <div className="grid grid-cols-2 gap-2 text-xs">
              {[
                ...(!isMobile ? [
                  { l: 'Agent Memory',   v: agent.mem_alloc_mb != null ? `${agent.mem_alloc_mb} MB` : '—' },
                  { l: 'Goroutines',     v: agent.goroutines ?? '—' },
                  { l: 'Load (1m)',      v: agent.load_avg_1m != null ? agent.load_avg_1m.toFixed(2) : '—' },
                  { l: 'Load (5m)',      v: agent.load_avg_5m != null ? agent.load_avg_5m.toFixed(2) : '—' },
                  { l: 'Load (15m)',     v: agent.load_avg_15m != null ? agent.load_avg_15m.toFixed(2) : '—' },
                  { l: 'Open FDs',       v: agent.open_fds ?? '—' },
                ] : []),
                { l: 'Storage Free',   v: agent.storage_free_gb != null ? `${agent.storage_free_gb.toFixed(1)} GB` : '—' },
                { l: 'Storage Total',  v: agent.storage_total_gb != null ? `${agent.storage_total_gb.toFixed(1)} GB` : '—' },
                ...(isMobile ? [
                  { l: 'Battery',      v: agent.battery_level != null ? `${agent.battery_level}%${agent.battery_charging ? ' (Charging)' : ''}` : '—' },
                  { l: 'Network Type', v: agent.network_type || '—' },
                  { l: 'VPN',          v: agent.vpn_active == null ? '—' : agent.vpn_active ? 'Active' : 'Inactive' },
                ] : []),
              ].map(({ l, v }) => (
                <div key={l}>
                  <p style={{ color: 'var(--text-3)' }}>{l}</p>
                  <p className="mt-0.5 font-medium mono truncate" style={{ color: 'var(--text-1)' }}>{String(v)}</p>
                </div>
              ))}
            </div>
          </div>

          {/* Security Quick Status */}
          <div className="g-card p-4 space-y-2">
            <div className="flex items-center justify-between">
              <p className="text-[10px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>Security Status</p>
              <button onClick={() => selectTab('security')} className="text-[10px]" style={{ color: 'var(--accent)' }}>Details →</button>
            </div>
            <div className="space-y-1.5">
              <p className="text-xs capitalize">Agent check-in · {heartbeat}</p>
              {secStatus?.posture_state === 'current' && !issues.security && (
                <p className="text-xs">Security checks observed · {secStatus.checks.filter(check => check.state === 'current').length}</p>
              )}
              {secStatus?.posture_state === 'stale' && !issues.security && <p className="text-xs" style={{ color: 'var(--orange)' }}>Security measurements are stale</p>}
              <p className="text-xs">Open alerts · {openAlertCount ?? 'Unknown'}</p>
              <p className="text-xs">Stored critical findings · {vulnsKnown ? critVulns : 'Unknown'}</p>
            </div>
          </div>
        </div>

        {/* ── KPI stat cards ──────────────────────────────────────── */}
        <div className="grid grid-cols-3 gap-3 sm:grid-cols-6">
          {kpiCards.map(({ label, val, icon: Icon, tab, warn }) => (
            <button key={label} onClick={() => selectTab(tab)}
              className="g-card p-3 flex flex-col gap-1 text-left transition-all hover:opacity-90"
              style={{ border: warn ? '1px solid rgba(248,81,73,.3)' : undefined }}>
              <div className="flex items-center gap-1.5">
                <Icon className="h-3.5 w-3.5 shrink-0" style={{ color: warn ? 'var(--red)' : 'var(--accent)' }} />
                <p className="text-[10px]" style={{ color: 'var(--text-3)' }}>{label}</p>
              </div>
              <p className="text-xl font-semibold tabular-nums" style={{ color: warn ? 'var(--red)' : 'var(--text-1)' }}>{val}</p>
            </button>
          ))}
        </div>

        {/* ── Tab navigation ──────────────────────────────────────── */}
        <div className="g-card overflow-hidden">
          <nav aria-label="Agent detail tabs" style={{ borderBottom: '1px solid var(--border)', background: 'var(--bg-1)' }}>
            {visibleTabGroups.map(group => (
              <div key={group.label}>
                <div className="px-4 pt-2 pb-0.5">
                  <p className="text-[9px] font-semibold uppercase tracking-widest" style={{ color: 'var(--text-3)' }}>{group.label}</p>
                </div>
                <div className="xc-tabs border-b-0 px-2">
                  {group.tabs.map(tab => {
                    const Icon = tab.icon;
                    return (
                      <button key={tab.id} aria-pressed={activeTab === tab.id} onClick={() => selectTab(tab.id)}
                        className={`xc-tab ${activeTab === tab.id ? 'xc-tab-active' : ''}`}>
                        <Icon className="h-3.5 w-3.5 shrink-0" />
                        <span>{tab.label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </nav>

          {/* ── Tab Content ───────────────────────────────────────── */}
          <div role="region" aria-label={ALL_TABS.find(tab => tab.id === activeTab)?.label} className="p-4 overflow-y-auto" style={{ maxHeight: 'calc(100vh - 400px)', minHeight: 300 }}>

            {issues.overview && <p className="mb-3 text-xs" role="alert">Overview unavailable · {issues.overview}</p>}
            {activeIssue && (
              <div className="mb-3 flex items-center gap-2 text-xs" role="alert">
                <span>Could not load {activeIssue}. Any visible records may be from an earlier request.</span>
                <button className="g-btn g-btn-ghost text-xs" onClick={() => {
                  if (activeTab === 'network') void refreshConnections();
                  else if (activeTab === 'processes') void refreshProcesses();
                  else void loadTabData(activeTab, alertFilter);
                }}>Retry</button>
              </div>
            )}
            {receipt && <p className="mb-3 text-xs" role="status">Waiting for task #{receipt.id} · {receipt.label}</p>}
            {tabLoading && ['alerts', 'timeline', 'vulnerabilities'].includes(activeTab) && <TabLoader />}

            {/* ── Alerts ──────────────────────────────────────────── */}
            {activeTab === 'alerts' && !tabLoading && !issues[activeTab] && (
              <div className="space-y-3">
                <div className="flex items-center gap-2 flex-wrap">
                  {(['all', 'open', 'resolved'] as const).map(f => (
                    <button key={f} aria-pressed={alertFilter === f} onClick={() => { setAlertFilter(f); void loadTabData('alerts', f); }}
                      className="text-xs px-3 py-1 rounded-lg capitalize"
                      style={{ background: alertFilter === f ? 'var(--accent-glow)' : 'var(--bg-0)', color: alertFilter === f ? 'var(--accent)' : 'var(--text-2)', border: `1px solid ${alertFilter === f ? 'var(--accent-border)' : 'var(--border)'}` }}>
                      {f}
                    </button>
                  ))}
                </div>
                {agentAlerts.length === 200 && <p className="text-xs">Showing the latest 200 matching alerts.</p>}
                {agentAlerts.length === 0 ? <EmptyState msg="No alerts match the selected filter." /> :
                  agentAlerts.map(a => (
                      <div key={a.id} className="flex items-start gap-3 rounded-lg p-3" style={{ background: 'var(--glass-bg-2)', border: '1px solid var(--border)' }}>
                        <SevDot sev={a.severity} />
                        <div className="flex-1 min-w-0">
                          <div className="flex items-center gap-2 flex-wrap">
                            <p className="text-sm font-medium" style={{ color: 'var(--text-1)' }}>{a.rule_name}</p>
                            <MitreBadge tactic={a.mitre_tactic} technique={a.mitre_technique} />
                          </div>
                          <p className="text-xs mt-0.5 truncate" style={{ color: 'var(--text-2)' }}>{a.log_message}</p>
                          {a.ai_summary && <p className="text-[10px] mt-1" style={{ color: 'var(--text-3)' }}>AI: {a.ai_summary}</p>}
                        </div>
                        <div className="shrink-0 text-right space-y-1">
                          <span className={sevClass(a.severity)}>{a.severity}</span>
                          <p className="text-[10px]" style={{ color: 'var(--text-3)' }}>{timeAgo(a.created_at)}</p>
                          <p className="text-[10px] capitalize" style={{ color: a.status === 'resolved' ? 'var(--green)' : a.status === 'acknowledged' ? 'var(--yellow)' : 'var(--text-3)' }}>
                            {a.status || 'open'}
                          </p>
                        </div>
                      </div>
                    ))}
              </div>
            )}

            {/* ── Timeline ────────────────────────────────────────── */}
            {activeTab === 'timeline' && !tabLoading && !issues[activeTab] && (
              <div className="space-y-3">
                <div className="flex items-center gap-2">
                  <Search className="h-3.5 w-3.5" style={{ color: 'var(--text-3)' }} />
                  <input value={tlFilter} onChange={e => setTlFilter(e.target.value)} placeholder="Filter events…"
                    className="g-input flex-1" style={{ height: 30, fontSize: 11 }} />
                </div>
                {timeline.length === 0 ? <EmptyState msg="No timeline events." /> : (
                  <div className="relative pl-5 space-y-3">
                    <div className="absolute left-2 top-0 bottom-0 w-px" style={{ background: 'var(--border)' }} />
                    {timeline
                      .filter(ev => !tlFilter || ev.message?.toLowerCase().includes(tlFilter.toLowerCase()) || ev.event_type?.toLowerCase().includes(tlFilter.toLowerCase()))
                      .map((ev, i) => {
                        const { icon: Icon, color } = TL_ICONS[ev.event_type] ?? TL_ICONS.default;
                        return (
                          <div key={i} className="relative flex items-start gap-2">
                            <div className="absolute -left-3 top-1 h-5 w-5 rounded-full flex items-center justify-center" style={{ background: 'var(--bg-0)', border: '1px solid var(--border)' }}>
                              <Icon className="h-3 w-3" style={{ color }} />
                            </div>
                            <div className="ml-1">
                              <p className="text-xs leading-relaxed" style={{ color: 'var(--text-1)' }}>{ev.message}</p>
                              <p className="text-[10px] mt-0.5" style={{ color: 'var(--text-3)' }}>{formatDate(ev.created_at)} · <span className="capitalize">{ev.event_type?.replace(/_/g, ' ')}</span></p>
                            </div>
                          </div>
                        );
                      })}
                  </div>
                )}
              </div>
            )}

            {/* ── Vulnerabilities ──────────────────────────────────── */}
            {activeTab === 'vulnerabilities' && !tabLoading && !issues[activeTab] && (
              <div className="space-y-3">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <div className="flex gap-3 text-xs">
                    <span style={{ color: 'var(--red)' }}>{critVulns} critical</span>
                    <span style={{ color: 'var(--orange)' }}>{vulns.filter(v => v.severity === 'high').length} high</span>
                    <span style={{ color: 'var(--text-3)' }}>{vulns.length} total</span>
                  </div>
                  {canManage && isLinux && <button onClick={async () => {
                    setAdvisoryRunning(true);
                    try {
                      const { data } = await agentsAPI.vulnerabilityScan(agentId);
                      showToast(packageAdvisoryStatus(data));
                      await loadTabData('vulnerabilities');
                      if (data.coverage === 'advisory') void load();
                    } catch (error) {
                      showToast(requestError(error, 'Unable to check package advisories.'));
                    } finally {
                      setAdvisoryRunning(false);
                    }
                  }} disabled={advisoryRunning} className="g-btn g-btn-primary text-xs">
                    <Play className="h-3 w-3" /> {advisoryRunning ? 'Checking…' : 'Check Package Advisories'}
                  </button>}
                </div>
                <div className="rounded-lg p-3 space-y-1 text-xs" style={{ border: '1px solid var(--border)', color: 'var(--text-2)' }} aria-live="polite">
                  {isMobile ? (
                    <p>Package advisory scanning is available for Linux/Debian endpoints. Use Mobile (MDM) to review Android app posture.</p>
                  ) : (
                    <>
                      <p>Checks stored dpkg inventory for Debian 11, 12, and 13 against OSV.</p>
                      {advisoryView?.last_attempt ? (
                        <p>Last check {formatDate(advisoryView.last_attempt.finished_at)} · {packageAdvisoryStatus(advisoryView.last_attempt)}</p>
                      ) : <p>Package advisory coverage has yet to be verified for this endpoint.</p>}
                      {advisoryView?.last_complete?.inventory_at && (
                        <p>Last completed check used dpkg inventory from {formatDate(advisoryView.last_complete.inventory_at)}.</p>
                      )}
                      {advisoryView?.inventory_changed && <p style={{ color: 'var(--orange)' }}>The dpkg inventory has changed, failed, or become overdue since the last completed check.</p>}
                    </>
                  )}
                </div>
                {vulns.length === 0 ? <EmptyState msg={
                  advisoryView?.last_attempt?.coverage === 'advisory' && !advisoryView.inventory_changed
                    ? 'OSV returned no matches for the checked Debian packages. No imported findings are stored.'
                    : 'No findings are stored. Current package advisory coverage is unconfirmed.'
                } /> :
                  vulns.map(v => (
                        <div key={v.id} className="rounded-lg p-3 space-y-1" style={{ background: 'var(--glass-bg-2)', border: '1px solid var(--border)' }}>
                          <div className="flex items-start gap-2">
                            <span className={sevClass(v.severity)}>{v.severity}</span>
                            <p className="text-xs font-medium flex-1" style={{ color: 'var(--text-1)' }}>{v.package_name || v.name} {v.package_version}</p>
                            {v.cve_id && <span className="mono text-[10px]" style={{ color: 'var(--accent)' }}>{v.cve_id}</span>}
                          </div>
                          <p className="text-[11px]" style={{ color: 'var(--text-2)' }}>{v.description}</p>
                          {v.remediation && <p className="text-[10px]" style={{ color: 'var(--green)' }}>Fix: {v.remediation}</p>}
                          <div className="flex gap-3 text-[10px]" style={{ color: 'var(--text-3)' }}>
                            {v.epss_score > 0 && <span>EPSS {(v.epss_score * 100).toFixed(2)}%</span>}
                            {v.is_kev && <span className="font-bold inline-flex items-center gap-0.5" style={{ color: 'var(--red)' }}><AlertCircle className="h-3 w-3" /> KEV</span>}
                            {v.cvss_score > 0 ? <span>CVSS {v.cvss_score}</span> : <span>CVSS unavailable</span>}
                            {v.source === 'osv-debian' && v.name && (
                              <a className="underline" href={`https://osv.dev/vulnerability/${encodeURIComponent(v.name)}`} target="_blank" rel="noreferrer">
                                OSV advisory {v.name}
                              </a>
                            )}
                            {v.source && v.source !== 'osv-debian' && <span>Source {v.source}</span>}
                          </div>
                        </div>
                  ))
                }
              </div>
            )}

            {/* ── File Monitoring ──────────────────────────────────── */}
            {activeTab === 'fim' && (
              <FileMonitoringPanel
                key={agentId}
                baseline={fimBaseline?.agentId === agentId ? fimBaseline.view : null}
                alerts={fimBaseline?.agentId === agentId ? fimBaseline.view.alerts : null}
                hashes={fileHashes?.agentId === agentId ? fileHashes.hashes : null}
                loading={tabLoading}
                reviewUnavailable={issues.fim?.includes('Scan receipt, baseline, and changes') ?? false}
                canCollect={canCollect && isLinux}
                scanSupported={isLinux}
                canReview={canReviewFIM}
                busy={taskBusy || fimReviewBusy}
                onScan={() => dispatch('fim_scan')}
                onCollect={() => dispatch('collect_file_hashes')}
                onAccept={acceptFIMBaseline}
              />
            )}

            {/* ── AI Analysis ──────────────────────────────────────── */}
            {activeTab === 'ai_analysis' && (
              <AnomalyAssessmentPanel
                view={anomalyView}
                loading={tabLoading}
                canRun={canRunAIAnalysis}
                running={runningAnomalyFor === agentId}
                onRun={async () => {
                  setRunningAnomalyFor(agentId);
                  try {
                    await aiAPI.runAnomaly(agentId);
                  } catch (error) {
                    showToast(requestError(error, 'Unable to complete the endpoint assessment.'));
                  } finally {
                    await loadTabData('ai_analysis');
                    setRunningAnomalyFor(current => current === agentId ? null : current);
                  }
                }}
              />
            )}

            {/* ── Processes ────────────────────────────────────────── */}
            {activeTab === 'processes' && (!processInventory.failed || processSnapshot) && (
              <div className="space-y-4">
                {processInventory.notice && <p role="status" className="text-xs">{processInventory.notice}</p>}
                {!processInventory.loading && processSnapshot?.received_at && (
                  <p className="text-xs" style={{ color: 'var(--text-2)' }}>
                    {processSnapshot.status === 'stale' || processInventory.failed ? 'Last available snapshot' : 'Snapshot received'}{' '}
                    <time dateTime={processSnapshot.received_at} title={processSnapshot.received_at}>
                      {formatDate(processSnapshot.received_at)}
                    </time>
                    {processSnapshot.status === 'stale' && ' · Stale'}
                  </p>
                )}
                <DataTable
                  data={processSnapshot?.rows ?? null} loading={processInventory.loading}
                  search={processInventory.search} setSearch={processInventory.updateSearch}
                  searchLabel={hasProcessPaging ? 'Search processes' : 'Filter displayed processes'} searchMaxLength={128}
                  emptyMessage={processSnapshot?.received_at ? 'No processes match this search.' : 'No process snapshot is available.'}
                  onCollect={canCollect ? () => dispatch('collect_processes') : undefined} dispatching={taskBusy}
                  collectLabel="Collect Processes"
                  searchKeys={hasProcessPaging ? undefined : ['pid', 'ppid', 'process_name', ...(showProcessDetails ? ['cmdline', 'username', 'exe_path'] : [])]}
                  footer={hasProcessPaging && processSnapshot ? (
                    <InventoryPagination snapshot={processSnapshot} displayed={processSnapshot.rows.length}
                      searching={Boolean(processInventory.search.trim())} disabled={processInventory.loading || processInventory.failed}
                      label="Process snapshot pages" noun="processes" navigate={processInventory.navigate} />
                  ) : undefined}
                  columns={[
                    { key: 'pid', label: 'PID', width: '55px', mono: true },
                    { key: 'ppid', label: 'PPID', width: '55px', mono: true },
                    { key: 'process_name', label: 'Name', mono: true },
                    { key: 'cpu_percent', label: 'CPU%', width: '55px', mono: true, fmt: value => <span>{processMetric(value)}</span> },
                    { key: 'mem_percent', label: 'MEM%', width: '58px', mono: true, fmt: value => <span>{processMetric(value)}</span> },
                    ...(showProcessDetails ? [
                      { key: 'username', label: 'User', width: '110px', fmt: (value: string) => value || '—' },
                      { key: 'cmdline', label: 'Process details', fmt: (value: string, row: AgentProcess) => value || row.exe_path ? (
                        <details className="text-xs">
                          <summary className="cursor-pointer">View details</summary>
                          {value && <p className="mono mt-1 break-all whitespace-pre-wrap">{value}</p>}
                          {row.exe_path && <p className="mono mt-1 break-all">Executable {row.exe_path}</p>}
                        </details>
                      ) : '—' },
                    ] : []),
                  ]}
                />
              </div>
            )}

            {/* ── Network ──────────────────────────────────────────── */}
            {activeTab === 'network' && (!network.failed || connectionSnapshot) && (
              <div className="space-y-4">
                {network.notice && <p role="status" className="text-xs">{network.notice}</p>}
                {!network.loading && connectionSnapshot?.received_at && (
                  <p className="text-xs" style={{ color: 'var(--text-2)' }}>
                    {connectionSnapshot.status === 'stale' || network.failed ? 'Last available snapshot' : 'Snapshot received'}{' '}
                    <time dateTime={connectionSnapshot.received_at} title={connectionSnapshot.received_at}>
                      {formatDate(connectionSnapshot.received_at)}
                    </time>
                    {connectionSnapshot.status === 'stale' && ' · Stale'}
                    {connectionSnapshot.total === 0 && ' · 0 sockets'}
                  </p>
                )}
                <DataTable
                  data={connectionSnapshot?.rows ?? null} loading={network.loading} search={network.search} setSearch={network.updateSearch}
                  emptyMessage={connectionSnapshot?.total === 0 && connectionSnapshot.received_at
                    ? 'No sockets were present in this snapshot.'
                    : connectionSnapshot?.received_at ? 'No sockets match this search.' : 'No connection snapshot has been received.'}
                  totalCount={connectionSnapshot?.total}
                  searchLabel={hasConnectionPaging ? 'Search sockets' : 'Filter displayed sockets'}
                  searchMaxLength={128}
                  onCollect={canCollect ? () => dispatch('collect_connections') : undefined} dispatching={taskBusy}
                  collectLabel="Collect Connections"
                  searchKeys={hasConnectionPaging ? undefined : ['local_address', 'remote_address', 'protocol', 'state', 'process_name', 'process_path', 'pid']}
                  footer={hasConnectionPaging && connectionSnapshot ? (
                    <InventoryPagination snapshot={connectionSnapshot} displayed={connectionSnapshot.rows.length}
                      searching={Boolean(network.search.trim())} disabled={network.loading || network.failed}
                      label="Socket snapshot pages" noun="sockets" navigate={network.navigate} />
                  ) : undefined}
                  columns={[
                    { key: 'protocol',       label: 'Proto',   width: '65px', mono: true, upper: true },
                    { key: 'state',          label: 'State',   width: '100px' },
                    { key: 'local_address',  label: 'Local',   mono: true },
                    { key: 'remote_address', label: 'Remote',  mono: true },
                    { key: 'pid',            label: 'PID',     width: '55px', mono: true },
                    { key: 'process_name',   label: 'Process', width: '140px', fmt: (v, row) => (
                      <span className="mono block truncate" title={row.process_path || v}>{v || '—'}</span>
                    ) },
                    { key: 'country',        label: 'Country', width: '80px', fmt: (v) => <span className="text-xs" style={{ color: 'var(--text-3)' }}>{v || '—'}</span> },
                  ]}
                />
                {isMobile && agent.vpn_active != null && (
                  <div className="g-card p-3">
                    <div className="flex items-center gap-2">
                      {agent.vpn_active ? <Wifi className="h-4 w-4" style={{ color: 'var(--green)' }} /> : <WifiOff className="h-4 w-4" style={{ color: 'var(--text-3)' }} />}
                      <span className="text-xs" style={{ color: 'var(--text-1)' }}>VPN: <strong style={{ color: agent.vpn_active ? 'var(--green)' : 'var(--text-3)' }}>{agent.vpn_active ? 'Active' : 'Inactive'}</strong></span>
                      <span className="text-xs ml-2" style={{ color: 'var(--text-3)' }}>Network: {agent.network_type || '—'}</span>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* ── User Activity ────────────────────────────────────── */}
            {activeTab === 'users' && (
              <div className="space-y-4">
                {canCollect && <div className="flex flex-wrap gap-2">
                  <button onClick={() => void dispatch('collect_users')} disabled={taskBusy} className="g-btn g-btn-ghost text-xs">Collect Users</button>
                  <button onClick={() => void dispatch('collect_auth_logs')} disabled={taskBusy} className="g-btn g-btn-ghost text-xs">Collect Auth Logs</button>
                </div>}
                {tabLoading ? <TabLoader /> : (
                  <>
                    {/* Logged-in users */}
                    {(users?.length || 0) > 0 && (
                      <div>
                        <p className="text-xs font-semibold mb-2" style={{ color: 'var(--text-2)' }}>System Users</p>
                        <div className="rounded-xl overflow-hidden" style={{ border: '1px solid var(--border)' }}>
                          <div className="g-thead grid gap-3 px-3" style={{ gridTemplateColumns: '120px 70px 1fr 70px' }}>
                            <span>Username</span><span>UID</span><span>Shell</span><span>Groups</span>
                          </div>
                          {users!.map((u: any, i: number) => (
                            <div key={i} className="g-tr grid gap-3 items-center px-3 py-2" style={{ gridTemplateColumns: '120px 70px 1fr 70px' }}>
                              <span className="text-xs mono font-medium" style={{ color: 'var(--text-1)' }}>{u.username}</span>
                              <span className="mono text-[10px]" style={{ color: 'var(--text-3)' }}>{u.uid >= 0 ? u.uid : '—'}</span>
                              <span className="mono text-[10px] truncate" style={{ color: 'var(--text-2)' }}>{u.shell}</span>
                              <span className="text-[10px]" style={{ color: 'var(--text-3)' }}>{u.groups?.length || '—'}</span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}

                    {loginHistory && loginHistory.length > 0 && (
                      <section aria-labelledby="login-history-heading">
                        <h2 id="login-history-heading" className="text-xs font-semibold mb-2" style={{ color: 'var(--text-2)' }}>Login History</h2>
                        <div className="rounded-lg overflow-x-auto" style={{ border: '1px solid var(--border)' }}>
                          <table aria-labelledby="login-history-heading" className="g-table w-full text-left text-xs">
                            <thead className="g-thead">
                              <tr>
                                {['User', 'TTY', 'Source IP', 'Method', 'Status', 'Event time (UTC)', 'Received (UTC)', ...(hasLoginMessages ? ['Event details'] : [])].map(label => (
                                  <th key={label} scope="col" className="px-3 py-2 whitespace-nowrap">{label}</th>
                                ))}
                              </tr>
                            </thead>
                            <tbody>
                              {loginHistory.map(log => {
                                const outcome = loginOutcome(log.status);
                                return (
                                  <tr key={log.id} className="g-tr align-top">
                                    <td className="mono px-3 py-2 font-medium">{log.username || '—'}</td>
                                    <td className="mono px-3 py-2">{log.tty || '—'}</td>
                                    <td className="mono px-3 py-2">{log.ip || '—'}</td>
                                    <td className="px-3 py-2 uppercase">{log.method || '—'}</td>
                                    <td className="px-3 py-2 font-semibold" style={{ color: outcome.color }}>{outcome.label}</td>
                                    <td className="px-3 py-2 whitespace-nowrap">{loginTime(log.event_at)}</td>
                                    <td className="px-3 py-2 whitespace-nowrap">{loginTime(log.timestamp)}</td>
                                    {hasLoginMessages && (
                                      <td className="px-3 py-2">
                                        {log.message && (
                                          <details>
                                            <summary className="cursor-pointer whitespace-nowrap">View message</summary>
                                            <div className="mono mt-2 min-w-48 max-w-xs whitespace-pre-wrap break-all">{log.message}</div>
                                          </details>
                                        )}
                                      </td>
                                    )}
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>
                      </section>
                    )}

                    {!issues.users && (users?.length || 0) === 0 && (loginHistory?.length || 0) === 0 && (
                      <EmptyState msg="No user activity data received." />
                    )}
                  </>
                )}
              </div>
            )}

            {activeTab === 'device_control' && !issues.device_control && (
              <div className="space-y-3">
                {tabLoading ? <TabLoader /> : <>
                  <p className="text-xs">USB storage attachment history</p>
                  {policies?.observation?.usb_scan_at
                    ? <p className="text-xs">Last successful scan {formatDate(policies.observation.usb_scan_at)}</p>
                    : <p className="text-xs">No USB storage snapshot received.</p>}
                  {usbHistory?.length ? (
                    <ul className="space-y-2">
                      {usbHistory.map(event => (
                        <li key={event.id} className="g-card p-3 flex items-center justify-between gap-3">
                          <span className="text-xs flex items-center gap-2">
                            <Usb className="h-4 w-4 shrink-0" /> {event.device_name}
                          </span>
                          <span className="text-xs" title={formatDate(event.observed_at)}>
                            {event.event === 'connected' ? 'Detected' : 'No longer detected'} · {timeAgo(event.observed_at)}
                          </span>
                        </li>
                      ))}
                    </ul>
                  ) : <EmptyState msg="No USB storage events recorded." />}
                </>}
              </div>
            )}

            {/* ── Performance ──────────────────────────────────────── */}
            {activeTab === 'performance' && (
              <div className="space-y-4">
                {(isLinux || isWindows) && (
                  <CollectorHealth health={agent.collector_health} lastSeen={agent.last_seen} unavailable={collectorReportError} />
                )}
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  {(isMobile ? [
                    { label: 'Battery',        val: agent.battery_level != null ? `${agent.battery_level}%${agent.battery_charging ? ' (Charging)' : ''}` : '—', icon: Zap, color: (agent.battery_level ?? 100) <= 15 ? 'var(--red)' : 'var(--green)' },
                    { label: 'Network Type',   val: agent.network_type || '—', icon: Wifi, color: 'var(--accent)' },
                    { label: 'VPN',            val: agent.vpn_active == null ? '—' : agent.vpn_active ? 'Active' : 'Inactive', icon: Shield, color: agent.vpn_active ? 'var(--green)' : 'var(--text-3)' },
                    { label: 'Last Check-in',  val: timeAgo(agent.last_seen), icon: Radio, color: heartbeat === 'current' ? 'var(--green)' : 'var(--text-3)' },
                  ] : [
                    { label: 'Load Avg (1m)',  val: agent.load_avg_1m != null ? agent.load_avg_1m.toFixed(2) : '—', icon: Gauge,    color: (agent.load_avg_1m ?? 0) > 2 ? 'var(--red)' : 'var(--green)' },
                    { label: 'Load Avg (5m)',  val: agent.load_avg_5m != null ? agent.load_avg_5m.toFixed(2) : '—', icon: TrendingUp, color: 'var(--text-2)' },
                    { label: 'Load Avg (15m)', val: agent.load_avg_15m != null ? agent.load_avg_15m.toFixed(2) : '—', icon: TrendingDown, color: 'var(--text-2)' },
                    { label: 'Agent Memory',   val: agent.mem_alloc_mb != null ? `${agent.mem_alloc_mb} MB` : '—', icon: MemoryStick, color: 'var(--accent)' },
                    { label: 'Open FDs',       val: agent.open_fds ?? '—', icon: FolderOpen, color: 'var(--text-2)' },
                    { label: 'Goroutines',     val: agent.goroutines ?? '—', icon: Layers,   color: 'var(--text-2)' },
                    { label: 'Uptime',         val: formatUptime(agent.uptime_seconds), icon: Clock, color: 'var(--green)' },
                    { label: 'Last Check-in',  val: timeAgo(agent.last_seen), icon: Radio,   color: heartbeat === 'current' ? 'var(--green)' : 'var(--text-3)' },
                  ]).map(({ label, val, icon: Icon, color }) => (
                    <div key={label} className="g-card p-3">
                      <div className="flex items-center gap-1.5 mb-1">
                        <Icon className="h-3.5 w-3.5" style={{ color }} />
                        <span className="text-[10px]" style={{ color: 'var(--text-3)' }}>{label}</span>
                      </div>
                      <p className="text-lg font-bold tabular-nums" style={{ color }}>{String(val)}</p>
                    </div>
                  ))}
                </div>
                {isMobile && (
                  <div className="g-card p-4">
                    <p className="text-xs font-semibold mb-3" style={{ color: 'var(--text-2)' }}>Mobile Storage</p>
                    {agent.storage_total_gb != null && agent.storage_total_gb > 0 && agent.storage_free_gb != null ? (
                      <>
                        <div className="flex items-center justify-between text-xs mb-1.5">
                          <span style={{ color: 'var(--text-3)' }}>Used {(agent.storage_total_gb - agent.storage_free_gb).toFixed(1)} GB / {agent.storage_total_gb.toFixed(1)} GB</span>
                          <span style={{ color: 'var(--text-2)' }}>{((1 - agent.storage_free_gb / agent.storage_total_gb) * 100).toFixed(0)}%</span>
                        </div>
                        <div className="h-2 rounded-full overflow-hidden" style={{ background: 'var(--bg-0)' }}>
                          <div className="h-full rounded-full transition-all" style={{ width: `${((1 - agent.storage_free_gb / agent.storage_total_gb) * 100).toFixed(0)}%`, background: 'var(--accent)' }} />
                        </div>
                      </>
                    ) : <p className="text-xs" style={{ color: 'var(--text-3)' }}>No storage data available.</p>}
                  </div>
                )}
                {!isMobile && (
                  <div className="g-card p-4 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <p className="text-xs font-semibold" style={{ color: 'var(--text-2)' }}>Disk Usage ({diskUsage?.length ?? 0} mounts)</p>
                      <button type="button" onClick={() => void loadTabData('performance')} className="g-btn g-btn-ghost text-[10px] py-0.5 px-2">
                        <RefreshCw className="h-3 w-3" /> Refresh
                      </button>
                    </div>
                    {diskUsage && diskUsage.length > 0 ? (
                      <div className="space-y-2">
                        {diskUsage.map((m, idx) => {
                          const pct = Math.max(0, Math.min(100, Number(m.used_pct) || 0));
                          const barColor = pct >= 90 ? 'var(--red)' : pct >= 75 ? 'var(--orange)' : 'var(--accent)';
                          return (
                            <div key={`${m.mount_point}-${idx}`} className="rounded-lg p-2.5 space-y-1.5" style={{ background: 'var(--bg-0)', border: '1px solid var(--border)' }}>
                              <div className="flex items-center justify-between gap-2 text-xs">
                                <span className="mono font-medium truncate" style={{ color: 'var(--text-1)' }}>{m.mount_point}</span>
                                <span className="text-[10px] mono shrink-0" style={{ color: 'var(--text-3)' }}>
                                  {m.device || '—'}{m.fs_type ? ` (${m.fs_type})` : ''}
                                </span>
                              </div>
                              <div className="h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--border)' }}>
                                <div className="h-full rounded-full transition-all" style={{ width: `${pct.toFixed(1)}%`, background: barColor }} />
                              </div>
                              <div className="flex items-center justify-between text-[10px] tabular-nums" style={{ color: 'var(--text-3)' }}>
                                <span>Used {m.used_gb.toFixed(1)} GB · Free {m.free_gb.toFixed(1)} GB · Total {m.total_gb.toFixed(1)} GB</span>
                                <span className="font-semibold" style={{ color: barColor }}>{pct.toFixed(1)}%</span>
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    ) : (
                      <p className="text-xs" style={{ color: 'var(--text-3)' }}>No disk usage telemetry reported yet.</p>
                    )}
                  </div>
                )}
                <p className="text-xs" style={{ color: 'var(--text-3)' }}>Values reflect the latest recorded agent metrics. Refresh to load a newer snapshot.</p>
              </div>
            )}

            {/* ── Software Inventory ───────────────────────────────── */}
            {activeTab === 'software' && (
              <div className="space-y-4">
                <section className="space-y-3" aria-label="Installed packages">
                  <h2 className="text-xs font-semibold" style={{ color: 'var(--text-2)' }}>
                    Installed Packages{packageSnapshot?.total != null ? ` (${packageSnapshot.total})` : ''}
                  </h2>
                  {packageInventory.failed && (
                    <div className="flex items-center gap-2 text-xs" role="alert">
                      <span>Could not refresh package inventory.</span>
                      <button className="g-btn g-btn-ghost text-xs" onClick={() => void refreshPackages()}>Retry packages</button>
                    </div>
                  )}
                  {packageInventory.notice && <p role="status" className="text-xs">{packageInventory.notice}</p>}
                  {!packageInventory.loading && packageSnapshot?.received_at && (
                    <p className="text-xs" style={{ color: 'var(--text-2)' }}>
                      {packageSnapshot.status === 'stale' || packageInventory.failed ? 'Last available snapshot' : 'Latest package receipt'}{' '}
                      <time dateTime={packageSnapshot.received_at} title={packageSnapshot.received_at}>{formatDate(packageSnapshot.received_at)}</time>
                      {packageSnapshot.status === 'stale' && ' · Stale'}
                    </p>
                  )}
                  {incompletePackageSources.length > 0 && (
                    <p className="text-xs" role="status">
                      Partial inventory · {incompletePackageSources.map(([source]) => source).join(', ')} could not be refreshed.
                    </p>
                  )}
                  {packageSnapshot?.sources && (
                    <details className="text-xs">
                      <summary className="cursor-pointer font-medium">Collection sources</summary>
                      <ul className="mt-2 space-y-1">
                        {Object.entries(packageSnapshot.sources).sort(([a], [b]) => a.localeCompare(b)).map(([source, report]) => (
                          <li key={source}>
                            <strong>{source}</strong>
                            {' · '}{report.state === 'collected' ? 'Collected' : report.state === 'failed' ? 'Read failed' : 'Unavailable'}
                            {' · Checked '}{formatDate(report.checked_at)}
                            {report.state !== 'collected' && report.last_success_at && (
                              <> · Last successful read <time dateTime={report.last_success_at}>{formatDate(report.last_success_at)}</time></>
                            )}
                          </li>
                        ))}
                      </ul>
                    </details>
                  )}
                  <DataTable
                    data={packageSnapshot?.rows ?? null} loading={packageInventory.loading}
                    search={packageInventory.search} setSearch={packageInventory.updateSearch}
                    searchLabel={hasPackagePaging ? 'Search packages' : 'Filter displayed packages'} searchMaxLength={128}
                    searchKeys={hasPackagePaging ? undefined : ['package_name', 'version', 'source', 'architecture']}
                    onCollect={canCollect ? () => dispatch('collect_packages') : undefined} dispatching={taskBusy}
                    collectLabel="Collect Packages"
                    emptyMessage={packageSnapshot?.total === 0 && packageSnapshot.received_at ? 'The package survey found no installed packages.'
                      : packageSnapshot?.received_at ? 'No packages match this search.' : 'No package snapshot is available.'}
                    footer={hasPackagePaging && packageSnapshot ? (
                      <InventoryPagination snapshot={packageSnapshot} displayed={packageSnapshot.rows.length}
                        searching={Boolean(packageInventory.search.trim())} disabled={packageInventory.loading || packageInventory.failed}
                        label="Package snapshot pages" noun="packages" navigate={packageInventory.navigate} />
                    ) : undefined}
                    columns={[
                      { key: 'package_name', label: 'Package', mono: true },
                      { key: 'version', label: 'Version', width: '140px', mono: true, fmt: value => value || '—' },
                      { key: 'source', label: 'Source', width: '88px', fmt: value => value || '—' },
                      { key: 'architecture', label: 'Architecture', width: '105px', mono: true, fmt: value => value || '—' },
                    ]}
                  />
                </section>
                {isLinux || isWindows ? (
                  <>
                    <SoftwareSection label="Services" noun="services" inventory={serviceInventory}
                      health={agent.collector_health?.services} busy={taskBusy}
                      scope={isWindows ? 'Services and start modes reported by Windows.' : 'Service state reported by the system systemd manager.'}
                      onCollect={canCollect ? () => dispatch('collect_services') : undefined}
                      columns={[
                        { key: 'service_name', label: 'Service', mono: true },
                        { key: 'display_name', label: 'Display name', fmt: value => value || '—' },
                        { key: 'service_state', label: 'State', width: '100px', fmt: value => value || '—' },
                        ...(isWindows ? [{ key: 'start_mode', label: 'Start mode', width: '100px' }] : []),
                      ]} />
                    <SoftwareSection label="Startup Programs" noun="startup programs" inventory={startupInventory}
                      health={agent.collector_health?.startup} busy={taskBusy}
                      scope={isWindows ? 'Logon startup programs visible to the agent through Windows CIM.' : 'Enabled systemd system units and machine-wide desktop autostart from /etc/xdg/autostart.'}
                      onCollect={canCollect ? () => dispatch('collect_startup') : undefined}
                      columns={[
                        { key: 'name', label: 'Name', mono: true },
                        { key: 'source', label: 'Source', fmt: value => softwareSourceLabels[value] ?? value },
                        { key: 'state', label: 'State', width: '130px' },
                        { key: 'location', label: 'Location', mono: true, fmt: value => value || '—' },
                      ]} />
                    <SoftwareSection label="Drivers" noun="drivers" inventory={driverInventory}
                      health={agent.collector_health?.drivers} busy={taskBusy}
                      scope={isWindows ? 'System drivers visible through Windows CIM.' : 'Currently loaded modules reported by /proc/modules.'}
                      onCollect={canCollect ? () => dispatch('collect_drivers') : undefined}
                      columns={[
                        { key: 'name', label: isWindows ? 'Driver' : 'Module', mono: true },
                        { key: 'state', label: 'State', width: '100px', fmt: value => value || '—' },
                        ...(isWindows ? [
                          { key: 'display_name', label: 'Display name' },
                          { key: 'start_mode', label: 'Start mode', width: '100px' },
                        ] : [
                          { key: 'size_bytes', label: 'Size (bytes)', width: '115px' },
                          { key: 'used_by', label: 'Dependent modules', mono: true },
                        ]),
                      ]} />
                    <SoftwareSection label="Endpoint Scheduled Tasks" noun="endpoint scheduled tasks" inventory={scheduledInventory}
                      health={agent.collector_health?.scheduled_tasks} busy={taskBusy}
                      scope={isWindows ? 'Tasks visible to the agent in Windows Task Scheduler. Trigger types summarize when tasks can run.' : 'Configured jobs from the Linux system crontab, cron directory, and readable user crontabs.'}
                      onCollect={canCollect ? () => dispatch('collect_scheduled_tasks') : undefined}
                      columns={[
                        { key: 'name', label: isWindows ? 'Task' : 'Cron file', mono: true },
                        { key: 'location', label: isWindows ? 'Task folder' : 'Location', mono: true, fmt: (value, row) => {
                          const location = row.line ? `${value}:${row.line}` : value;
                          return <span className="block truncate text-xs" title={location}>{location}</span>;
                        } },
                        ...(isWindows ? [{ key: 'state', label: 'State', width: '90px' }] : [{ key: 'owner', label: 'Account', width: '100px' }]),
                        { key: 'schedule', label: isWindows ? 'Trigger types' : 'Cron expression', fmt: value => value || '—' },
                      ]} />
                  </>
                ) : <EmptyState msg="Service, startup, driver, and endpoint scheduled-task inventory requires a Linux or Windows desktop agent." /> }
              </div>
            )}

            {activeTab === 'registry' && (!isWindows ? (
              <EmptyState msg="Registry monitoring is available on Windows endpoints." />
            ) : (
              <DataTable data={registry} loading={tabLoading} search={search} setSearch={setSearch}
                searchKeys={['hive', 'key_path', 'name', 'data', 'threat_tag']}
                columns={[
                  { key: 'hive', label: 'Hive', mono: true },
                  { key: 'key_path', label: 'Key', width: '2fr', mono: true },
                  { key: 'name', label: 'Value name' },
                  { key: 'data', label: 'Data' },
                  { key: 'threat_tag', label: 'Detection tag' },
                  { key: 'created_at', label: 'Received', fmt: value => value ? formatDate(value) : '—' },
                ]} />
            ))}

            {/* ── Security Status ──────────────────────────────────── */}
            {activeTab === 'security' && (
              <div className="space-y-4">
                <SecurityStatusPanel status={secStatus} loading={tabLoading} readFailed={Boolean(issues.security)} />
                {isLinux && (
                  <section className="g-card p-4 space-y-2.5" aria-label="SUID and SGID binaries">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <h3 className="text-xs font-semibold" style={{ color: 'var(--text-1)' }}>
                          Privileged SUID / SGID Binaries ({suidBinaries?.length ?? 0})
                        </h3>
                        <p className="text-[11px]" style={{ color: 'var(--text-3)' }}>
                          Binaries with setuid/setgid bits reported by the endpoint collector.
                        </p>
                      </div>
                    </div>
                    {suidBinaries && suidBinaries.length > 0 ? (
                      <div className="rounded-lg overflow-x-auto" style={{ border: '1px solid var(--border)' }}>
                        <table className="g-table w-full text-left text-xs">
                          <thead className="g-thead">
                            <tr>
                              <th className="px-3 py-2">Binary Path</th>
                              <th className="px-3 py-2">Mode</th>
                              <th className="px-3 py-2">UID</th>
                              <th className="px-3 py-2">GID</th>
                            </tr>
                          </thead>
                          <tbody>
                            {suidBinaries.slice(0, 100).map((b, idx) => (
                              <tr key={`${b.file_path}-${idx}`} className="g-tr">
                                <td className="px-3 py-1.5 mono text-[11px]" style={{ color: 'var(--text-1)' }}>{b.file_path}</td>
                                <td className="px-3 py-1.5 mono text-[11px]" style={{ color: 'var(--orange)' }}>{b.mode || '—'}</td>
                                <td className="px-3 py-1.5 mono text-[11px]" style={{ color: 'var(--text-2)' }}>{b.uid}</td>
                                <td className="px-3 py-1.5 mono text-[11px]" style={{ color: 'var(--text-2)' }}>{b.gid}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <p className="text-xs" style={{ color: 'var(--text-3)' }}>No SUID/SGID binaries reported yet.</p>
                    )}
                  </section>
                )}
              </div>
            )}

            {/* ── Compliance ───────────────────────────────────────── */}
            {activeTab === 'compliance' && (
              <ControlAssessmentPanel
                key={agentId}
                assessment={controlAssessment?.agent_id === agentId ? controlAssessment : null}
                loading={tabLoading}
                readFailed={Boolean(issues.compliance)}
                canRun={canManage && (isLinux || isWindows)}
                running={evaluatingControls}
                onRun={async () => {
                  setEvaluatingControls(true);
                  try {
                    await agentsAPI.triggerCISScan(agentId);
                    await loadTabData('compliance');
                  } catch (error) {
                    showToast(requestError(error, 'Unable to run the endpoint control assessment.'));
                  } finally {
                    setEvaluatingControls(false);
                  }
                }}
              />
            )}

            {activeTab === 'policies' && !issues.policies && (
              tabLoading ? <TabLoader /> : !isLinux && !isWindows ?
                <EmptyState msg="Desktop policy is available for Linux and Windows endpoints." /> :
                <div className="space-y-3">
                  <div className="g-card p-3 space-y-2">
                    <p className="text-sm font-semibold">Removable disk writes</p>
                    <p className="text-xs">Requested setting · {policies?.removable_disk_write === 'deny' ? 'Deny writes' : 'Monitor only'}</p>
                    {policies?.updated_at && (
                      <p className="text-xs">Revision {policies.revision} · {policies.updated_by} · {formatDate(policies.updated_at)}</p>
                    )}
                    <p className="text-xs" role="status">Endpoint report · {desktopPolicyStatus(policies)}</p>
                    {policies?.observation && <p className="text-xs">Last report {formatDate(policies.observation.reported_at)}</p>}
                  </div>
                  {canManage && isWindows && policies && (
                    <form className="flex flex-wrap items-end gap-2" onSubmit={async event => {
                      event.preventDefault();
                      if (policySaving || diskWrite === policies.removable_disk_write) return;
                      setPolicySaving(true);
                      try {
                        await agentsAPI.setDesktopPolicy(agentId, {
                          expected_revision: policies.revision, removable_disk_write: diskWrite,
                        });
                        showToast('Policy saved. Waiting for the endpoint report.');
                        void loadTabData('policies');
                      } catch (error) {
                        showToast(requestError(error, 'Unable to save desktop policy.'));
                      } finally {
                        setPolicySaving(false);
                      }
                    }}>
                      <label className="space-y-1 text-xs">
                        <span className="block">Requested policy</span>
                        <select className="g-input" value={diskWrite}
                          onChange={event => setDiskWrite(event.target.value === 'deny' ? 'deny' : 'monitor')}>
                          <option value="monitor">Monitor only</option>
                          <option value="deny">Deny removable disk writes</option>
                        </select>
                      </label>
                      <button className="g-btn g-btn-primary text-xs" type="submit"
                        disabled={policySaving || diskWrite === policies.removable_disk_write}>
                        {policySaving ? 'Saving…' : 'Save policy'}
                      </button>
                    </form>
                  )}
                  <p className="text-xs">{isWindows
                    ? 'Write protection requires local opt-in and a verified HTTPS connection. Existing Windows policy can take precedence.'
                    : 'This Linux endpoint reports USB storage attachments.'}</p>
                </div>
            )}

            {/* ── Live Response ─────────────────────────────────────── */}
            {activeTab === 'live_response' && isMobile && (
              <EmptyState msg="Live Response shell execution is available on Linux and Windows desktop endpoints. Use Mobile (MDM) for Android remote device actions." />
            )}
            {activeTab === 'live_response' && !isMobile && !canRequestLiveResponse && <EmptyState msg="Live Response requires agent management and script permissions." />}
            {activeTab === 'live_response' && !isMobile && canRequestLiveResponse && (
              <div className="space-y-3">
                <div className="flex items-center gap-2">
                  <Terminal className="h-4 w-4" style={{ color: 'var(--accent)' }} />
                  <p className="text-xs font-semibold" style={{ color: 'var(--text-1)' }}>Live Response Console</p>
                  <span className="text-[10px] px-2 py-0.5 rounded" style={{ background: 'var(--accent-glow)', color: 'var(--accent)', border: '1px solid var(--accent-border)' }}>
                    {heartbeat === 'current' ? 'Recent agent check-in' : 'Agent check-in unavailable'}
                  </span>
                </div>

                {/* Terminal output */}
                <div className="rounded-xl overflow-hidden" style={{ background: 'var(--code-bg)', border: '1px solid var(--border-md)' }}>
                  <div className="flex items-center gap-2 px-4 py-2 border-b" style={{ borderColor: '#30363d' }}>
                    <span className="h-3 w-3 rounded-full" style={{ background: '#f85149' }} />
                    <span className="h-3 w-3 rounded-full" style={{ background: '#fb923c' }} />
                    <span className="h-3 w-3 rounded-full" style={{ background: '#22c55e' }} />
                    <span className="mono text-[10px] ml-2" style={{ color: '#8b949e' }}>{agent.hostname} — live response</span>
                  </div>
                  <div className="p-3 min-h-[200px] max-h-[350px] overflow-y-auto mono text-[11px] space-y-2" style={{ color: '#e6edf3' }}>
                    {lrHistory.length === 0 && (
                      <p style={{ color: '#8b949e' }}>Submit a request for review. Task History shows its progress.</p>
                    )}
                    {lrHistory.map((entry, i) => (
                      <div key={i}>
                        <div className="flex items-center gap-2">
                          <span style={{ color: '#22c55e' }}>$</span>
                          <span style={{ color: '#58a6ff' }}>{entry.cmd}</span>
                          <span className="ml-auto text-[9px]" style={{ color: '#8b949e' }}>{entry.ts}</span>
                        </div>
                        <pre className="mt-1 text-[10px] whitespace-pre-wrap pl-3" style={{ color: '#e6edf3' }}>{entry.output}</pre>
                      </div>
                    ))}
                    {lrRunning && <p className="animate-pulse" style={{ color: '#8b949e' }}>Submitting…</p>}
                    <div ref={lrBottomRef} />
                  </div>
                  <div className="flex items-center gap-2 px-3 py-2 border-t" style={{ borderColor: '#30363d' }}>
                    <span className="mono text-[11px]" style={{ color: '#22c55e' }}>$</span>
                    <input
                      id="live-response-command" name="command"
                      value={lrInput} onChange={e => setLrInput(e.target.value)}
                      onKeyDown={e => e.key === 'Enter' && runLRCommand()}
                      disabled={lrRunning || heartbeat !== 'current'}
                      placeholder={heartbeat !== 'current' ? 'Agent offline' : 'Enter command…'}
                      className="flex-1 bg-transparent mono text-[11px] outline-none"
                      style={{ color: '#e6edf3' }}
                    />
                    <button onClick={runLRCommand} disabled={lrRunning || !lrInput.trim() || heartbeat !== 'current'}
                      className="g-btn g-btn-primary text-xs" style={{ padding: '4px 10px' }}>
                      {lrRunning ? '…' : '↵'}
                    </button>
                  </div>
                </div>
                <p className="text-[10px]" style={{ color: 'var(--text-3)' }}>
                  A second authorized operator must approve the request before it can reach the endpoint.
                </p>
              </div>
            )}

            {/* ── Remote Actions ───────────────────────────────────── */}
            {activeTab === 'remote_actions' && (
              canCollect ? <div className="space-y-3">
                <p className="text-xs" style={{ color: 'var(--text-3)' }}>Request fresh endpoint telemetry. Task History shows the agent’s result.</p>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                  {INVENTORY_ACTIONS.map(({ task, label, icon: Icon }) => (
                    <button key={task} onClick={() => void dispatch(task)} disabled={taskBusy}
                      className="g-btn g-btn-ghost text-xs justify-start">
                      <Icon className="h-4 w-4" /> {label}
                    </button>
                  ))}
                </div>
              </div> : <EmptyState msg={canManage ? 'Remote collection is available on Linux and Windows endpoints.' : 'Remote collection requires agent management permission.'} />
            )}

            {/* ── Task History ─────────────────────────────────────── */}
            {activeTab === 'tasks' && (
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <p className="text-xs" style={{ color: 'var(--text-3)' }}>{taskHistory?.length || 0} tasks dispatched</p>
                  <button onClick={() => { setTaskHistory(null); loadTabData('tasks'); }} className="g-btn g-btn-ghost text-xs">
                    <RefreshCw className="h-3 w-3" /> Refresh
                  </button>
                </div>
                {tabLoading ? <TabLoader /> : (taskHistory?.length || 0) === 0 ? (
                  <EmptyState msg="No tasks dispatched to this agent yet." />
                ) : (
                  <div className="rounded-xl overflow-hidden" style={{ border: '1px solid var(--border)' }}>
                    <div className="g-thead grid gap-3 px-3" style={{ gridTemplateColumns: '150px 80px 1fr 90px 60px' }}>
                      <span>Task Type</span><span>Status</span><span>Result</span><span>Completed</span><span>ID</span>
                    </div>
                    {taskHistory!.map((t: any) => {
                      const color = t.status === 'completed' ? 'var(--green)' : t.status === 'failed' ? 'var(--red)' : t.status === 'running' ? 'var(--accent)' : 'var(--text-3)';
                      return (
                        <div key={t.id} className="g-tr grid gap-3 items-start px-3 py-2.5" style={{ gridTemplateColumns: '150px 80px 1fr 90px 60px' }}>
                          <span className="mono text-[11px]" style={{ color: 'var(--accent)' }}>{t.task_type}</span>
                          <span className="text-[11px] font-medium capitalize" style={{ color }}>{t.status?.replaceAll('_', ' ')}</span>
                          <span className="text-[11px] truncate" style={{ color: 'var(--text-2)' }} title={t.result || '—'}>{t.result || '—'}</span>
                          <span className="text-[10px]" style={{ color: 'var(--text-3)' }}>{t.completed_at ? timeAgo(t.completed_at) : '—'}</span>
                          <span className="mono text-[10px]" style={{ color: 'var(--text-3)' }}>#{t.id}</span>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {/* ── Audit History ────────────────────────────────────── */}
            {activeTab === 'audit_history' && (
              <div className="space-y-3">
                <div className="flex items-center justify-between">
                  <p className="text-xs" style={{ color: 'var(--text-3)' }}>
                    Recorded task requests, credential changes, and endpoint registration.
                  </p>
                  <button onClick={() => { setAuditHistory(null); loadTabData('audit_history'); }} className="g-btn g-btn-ghost text-xs">
                    <RefreshCw className="h-3 w-3" /> Refresh
                  </button>
                </div>
                {tabLoading ? <TabLoader /> : (auditHistory?.length || 0) === 0 ? (
                  <EmptyState msg="No audit events recorded for this agent yet." />
                ) : (
                  <div className="relative pl-5 space-y-2">
                    <div className="absolute left-2 top-0 bottom-0 w-px" style={{ background: 'var(--border)' }} />
                    {auditHistory!.map((ev, i) => {
                      const isLcEvent = ev.action === 'agent_registered';
                      const statusColor = ev.status === 'completed' ? 'var(--green)' : ev.status === 'pending' ? 'var(--accent)' : ev.status === 'running' ? 'var(--yellow)' : 'var(--text-3)';
                      const actionLabel = ev.action.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase());
                      return (
                        <div key={i} className="relative flex items-start gap-3">
                          <div className="absolute -left-3 top-1 h-5 w-5 rounded-full flex items-center justify-center shrink-0"
                            style={{ background: isLcEvent ? 'var(--accent-glow)' : 'var(--bg-0)', border: `1px solid ${isLcEvent ? 'var(--accent-border)' : 'var(--border)'}` }}>
                            {isLcEvent
                              ? <Check className="h-3 w-3" style={{ color: 'var(--accent)' }} />
                              : <Zap className="h-3 w-3" style={{ color: statusColor }} />
                            }
                          </div>
                          <div className="flex-1 rounded-lg p-3 min-w-0" style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)' }}>
                            <div className="flex items-center gap-2 flex-wrap">
                              <p className="text-xs font-semibold" style={{ color: 'var(--text-1)' }}>{actionLabel}</p>
                              <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded capitalize" style={{ background: `${statusColor}18`, color: statusColor, border: `1px solid ${statusColor}35` }}>
                                {ev.status?.replaceAll('_', ' ')}
                              </span>
                              {ev.actor && (
                                <span className="text-[10px]" style={{ color: 'var(--text-3)' }}>by {ev.actor}</span>
                              )}
                            </div>
                            {ev.detail && ev.detail !== '' && ev.detail !== '[]' && (
                              <p className="mono text-[10px] mt-1 truncate" style={{ color: 'var(--text-3)' }} title={ev.detail}>{ev.detail}</p>
                            )}
                            <p className="text-[10px] mt-1" style={{ color: 'var(--text-3)' }}>
                              {formatDate(ev.timestamp)}
                              {ev.completed_at && ` → ${formatDate(ev.completed_at)}`}
                            </p>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

          </div>{/* end tab content */}
        </div>{/* end tab card */}
      </div>{/* end space-y-4 */}
    </RootLayout>
  );
}
