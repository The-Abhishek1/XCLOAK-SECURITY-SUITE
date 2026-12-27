'use client';

import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { isAxiosError } from 'axios';
import { RootLayout } from '@/components/layout/RootLayout';
import { rpeAPI, exportAPI, type ReportAnalytics, type ReportDashboard, type ReportAuditEvent, type ReportDeliveryAttempt, type ReportExecution, type ReportNotification } from '@/lib/api';
import { useUser } from '@/context/UserContext';
import { ReportBuilder, reportError, reportTags, type ReportTemplate, type SavedReport } from './ReportBuilder';
import { timeAgo } from '@/lib/utils';
import { safeHref } from '@/lib/safe-url';
import { reportDeliveryIssue, type ReportSMTPStatus } from '@/lib/reportDelivery';
import { MetricCard, DataTable, EmptyState, SectionCard, TabBar, ActionButton, Modal } from '@/components/design-system';
import {
  LayoutDashboard, Library, Wand2, CalendarClock, History, BarChart3, ScrollText, Bell,
  Sparkles, X, Plus, Play, Trash2, Save, Download, Pause,
  FileText, AlertTriangle, TrendingUp, CheckCircle2, Briefcase, ListChecks,
} from 'lucide-react';

type Tab = 'dashboard' | 'library' | 'builder' | 'scheduled' | 'history' | 'analytics' | 'audit' | 'notifications';
const TABS: { key: Tab; label: string; icon: any; count?: number }[] = [
  { key: 'dashboard',     label: 'Dashboard',       icon: LayoutDashboard },
  { key: 'library',       label: 'Report Library',  icon: Library },
  { key: 'builder',       label: 'Report Builder',  icon: Wand2 },
  { key: 'scheduled',     label: 'Scheduled',       icon: CalendarClock },
  { key: 'history',       label: 'History',         icon: History },
  { key: 'analytics',     label: 'Analytics',       icon: BarChart3 },
  { key: 'audit',         label: 'Audit Trail',     icon: ScrollText },
  { key: 'notifications', label: 'Notifications',   icon: Bell },
];

// ── constants ──────────────────────────────────────────────────────────────
const CATEGORIES: Record<string, { label: string; color: string }> = {
  security: { label: 'Security Reports', color: '#ef4444' },
  incident_response: { label: 'Incident Response', color: '#f97316' },
  detection: { label: 'Detection & Monitoring', color: '#eab308' },
  vulnerability: { label: 'Vulnerability Management', color: '#a855f7' },
  endpoint_network: { label: 'Endpoint & Network', color: '#3b82f6' },
  compliance: { label: 'Compliance', color: '#22c55e' },
  asset: { label: 'Asset Management', color: '#06b6d4' },
  executive: { label: 'Executive', color: '#8b5cf6' },
};
const FREQUENCIES = ['one_time','hourly','daily','weekly','monthly','quarterly','yearly','cron'];
const DELIVERY_METHODS = { email: 'Email', download_portal: 'Download portal' };
const DELIVERY_STATUS: Record<string, { label: string; color: string }> = {
  running: { label: 'Running', color: '#3b82f6' },
  available: { label: 'Available', color: '#22c55e' },
  smtp_accepted: { label: 'SMTP accepted', color: '#22c55e' },
  failed: { label: 'Failed', color: '#ef4444' },
  unconfirmed: { label: 'Unconfirmed', color: '#eab308' },
};
const EXPORT_FORMATS = ['pdf','csv','json','txt'];
const STATUS_COLOR: Record<string, string> = { active: '#22c55e', inactive: '#6b7280', completed: '#22c55e', failed: '#ef4444', running: '#3b82f6', scheduled: '#f97316', pending: '#eab308' };
const AUDIT_COLOR: Record<string, string> = { report_created: '#22c55e', report_modified: '#eab308', report_deleted: '#ef4444', report_generated: '#3b82f6', report_scheduled: '#f97316', report_exported: '#06b6d4', report_shared: '#a855f7', template_created: '#22c55e', schedule_modified: '#eab308', schedule_deleted: '#ef4444' };
const NOTIF_ICON: Record<string, string> = { report_generated: '✅', report_failed: '❌', report_unconfirmed: '⚠️', scheduled_completed: '⏰', report_shared: '🔗', export_completed: '⬇', report_scheduled: '📅' };

function pill(label: string, color: string) {
  return <span style={{ fontSize: 10, fontWeight: 600, padding: '2px 8px', borderRadius: 10, background: color + '22', color, border: `1px solid ${color}44`, textTransform: 'capitalize', whiteSpace: 'nowrap' }}>{label}</span>;
}
function scheduleDate(value: string) {
  return new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

function bytes(n: number) {
  if (n > 1e9) return `${(n / 1e9).toFixed(1)} GB`;
  if (n > 1e6) return `${(n / 1e6).toFixed(1)} MB`;
  if (n > 1e3) return `${(n / 1e3).toFixed(1)} KB`;
  return `${n} B`;
}

// ── Dashboard ──────────────────────────────────────────────────────────────
const QUICK_EXPORTS = [
  { kind: 'alerts', label: 'Open Alerts CSV', extension: 'csv', contentType: 'text/csv' },
  { kind: 'incidents', label: 'Incidents CSV', extension: 'csv', contentType: 'text/csv' },
  { kind: 'vulnerabilities', label: 'Vulnerabilities CSV', extension: 'csv', contentType: 'text/csv' },
  { kind: 'audit', label: 'Recent Audit Logs JSON', extension: 'json', contentType: 'application/json' },
] as const;

function DashboardTab({ dash, loadError, onRetry }: {
  dash?: ReportDashboard;
  loadError: string;
  onRetry: () => Promise<void>;
}) {
  const [downloading, setDownloading] = useState('');
  const [exportError, setExportError] = useState('');

  async function download(item: typeof QUICK_EXPORTS[number]) {
    setDownloading(item.kind);
    setExportError('');
    try {
      const { data, headers } = await exportAPI.download(item.kind);
      const filename = headers['content-disposition']?.match(/^attachment; filename="([a-z0-9.-]+)"$/i)?.[1];
      if (!filename?.endsWith(`.${item.extension}`) || data.type.split(';')[0] !== item.contentType) {
        throw new Error('Invalid export response');
      }
      const url = URL.createObjectURL(data);
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      const denied = isAxiosError(err) && err.response?.status === 403;
      setExportError(denied ? `Your role cannot download ${item.label}.` : `Could not download ${item.label}. Try again.`);
    } finally {
      setDownloading('');
    }
  }

  const warning = loadError && <div role="alert" className="g-card p-3 text-sm">
    {loadError} {dash && 'Showing the last successful response.'} <button className="g-btn g-btn-ghost" onClick={onRetry}>Retry</button>
  </div>;
  if (!dash) return warning || <p role="status">Loading the report dashboard…</p>;

  const maxCategoryCount = Math.max(1, ...dash.by_category.map(category => category.count));
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {warning}
      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
        <MetricCard label="Active Reports" value={dash.total_reports} color="var(--accent)" />
        <MetricCard label="Active Schedules" value={dash.scheduled_reports} color="#f97316" />
        <MetricCard label="Generated (24h)" value={dash.generated_today} color="#22c55e" />
        <MetricCard label="Failed (24h)" value={dash.failed_reports} color="#ef4444" />
        <MetricCard label="Templates" value={dash.report_templates} color="#3b82f6" />
        <MetricCard label="Active Shares" value={dash.shared_reports} color="#a855f7" />
        <MetricCard label="Retained Exports" value={dash.export_history} color="#06b6d4" />
        <MetricCard label="Export Storage" value={bytes(dash.storage_bytes)} color="#eab308" />
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 220px), 1fr))', gap: 16 }}>
        <SectionCard title="Reports by Category">
          {dash.by_category.length === 0 && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No data</div>}
          {dash.by_category.map(c => {
            const cat = CATEGORIES[c.category];
            const color = cat?.color || '#6b7280';
            return (
              <div key={c.category} style={{ marginBottom: 8 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 3 }}>
                  <span style={{ color: 'var(--text-2)' }}>{cat?.label || c.category}</span>
                  <span style={{ fontWeight: 700, color }}>{c.count}</span>
                </div>
                <div style={{ background: 'var(--border)', borderRadius: 3, height: 4 }}>
                  <div style={{ background: color, borderRadius: 3, height: 4, width: `${Math.min(100, (c.count / maxCategoryCount) * 100)}%` }} />
                </div>
              </div>
            );
          })}
        </SectionCard>

        <SectionCard title="Recent Executions">
          {dash.recent_executions.length === 0 && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No recent activity</div>}
          {dash.recent_executions.map(e => (
            <div key={e.execution_id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '6px 0', borderBottom: '1px solid var(--border)' }}>
              <div>
                <div style={{ fontSize: 12, fontWeight: 500, maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{e.report_name}</div>
                <div style={{ fontSize: 10, color: 'var(--text-3)' }}>{e.started_at ? timeAgo(e.started_at) : 'Start time unavailable'}</div>
              </div>
              {pill(e.status, STATUS_COLOR[e.status] || '#6b7280')}
            </div>
          ))}
        </SectionCard>

        <SectionCard title="Next Scheduled Runs">
          {dash.upcoming_schedules.length === 0 && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No upcoming schedules</div>}
          {dash.upcoming_schedules.map(s => (
            <div key={s.schedule_id} style={{ padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
              <div style={{ fontSize: 12, fontWeight: 500 }}>{s.report_name}</div>
              <div style={{ fontSize: 10, color: 'var(--text-3)', marginTop: 2 }}>
                <span style={{ color: '#f97316', marginRight: 6 }}>{s.frequency}</span>
                {scheduleDate(s.next_run_at)}
              </div>
            </div>
          ))}
        </SectionCard>
      </div>

      {/* Quick actions */}
      <SectionCard title="Quick Exports">
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
          {QUICK_EXPORTS.filter(item => item.kind !== 'audit' || dash.can_export_audit).map(item => (
            <button key={item.kind} type="button" onClick={() => void download(item)}
              disabled={!!downloading} className="g-btn g-btn-ghost" style={{ fontSize: 11 }}>
              <Download className="h-3.5 w-3.5" /> {downloading === item.kind ? 'Preparing download…' : item.label}
            </button>
          ))}
        </div>
        {exportError && <p role="alert" className="mt-2 text-sm">{exportError}</p>}
      </SectionCard>
    </div>
  );
}

// ── Report Library ─────────────────────────────────────────────────────────
function LibraryTab({ reports, canManage, loaded, loadError, onRefresh, onEdit }: {
  reports: SavedReport[];
  canManage: boolean;
  loaded: boolean;
  loadError: string;
  onRefresh: () => Promise<void>;
  onEdit: (report: SavedReport | null) => void;
}) {
  const [search, setSearch] = useState('');
  const [filterCat, setFilterCat] = useState('');
  const [filterStatus, setFilterStatus] = useState('');
  const [generating, setGenerating] = useState<string | null>(null);
  const [removing, setRemoving] = useState<SavedReport | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [artifact, setArtifact] = useState<{ name: string; url: string } | null>(null);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [format, setFormat] = useState('pdf');

  const filtered = useMemo(() => reports.filter(r => {
    if (filterCat && r.category !== filterCat) return false;
    if (filterStatus && r.status !== filterStatus) return false;
    if (search) {
      const q = search.toLowerCase();
      return r.name.toLowerCase().includes(q) || r.report_id.toLowerCase().includes(q) || (r.description || '').toLowerCase().includes(q) || (r.owner || '').toLowerCase().includes(q);
    }
    return true;
  }), [reports, filterCat, filterStatus, search]);

  const gen = async (reportId: string, name: string) => {
    setError('');
    setArtifact(null);
    setGenerating(reportId);
    try {
      const { data } = await rpeAPI.generate(reportId, { format });
      setArtifact({ name, url: data.download_url });
      await onRefresh();
    } catch (err) {
      setError(reportError(err, 'Generation failed.'));
    } finally {
      setGenerating(null);
    }
  };

  const del = async () => {
    if (!removing) return;
    setDeleting(true);
    setError('');
    try {
      await rpeAPI.deleteReport(removing.id);
      setMessage(`Deleted ${removing.name}.`);
      setRemoving(null);
      await onRefresh();
    } catch (err) {
      setError(reportError(err, 'Could not delete the report.'));
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      {loadError && <div role="alert" className="g-card p-3 text-sm">{loadError} {loaded && 'Showing the last successful response.'} <button className="g-btn g-btn-ghost" onClick={onRefresh}>Retry</button></div>}
      {error && !removing && <div role="alert" className="g-card p-3 text-sm">{error}</div>}
      {message && <div role="status" className="g-card p-3 text-sm">{message}</div>}
      {artifact && safeHref(artifact.url) && <div role="status" className="g-card p-3 text-sm"><a className="g-btn g-btn-ghost" href={safeHref(artifact.url)}>Download {artifact.name}</a></div>}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <input id="rpe-lib-search" name="rpe_lib_search" className="g-input" placeholder="Search reports…" value={search} onChange={e => setSearch(e.target.value)} style={{ fontSize: 12, width: 220 }} />
        <select id="rpe-lib-cat" name="rpe_lib_cat" className="g-select" value={filterCat} onChange={e => setFilterCat(e.target.value)} style={{ fontSize: 11 }}>
          <option value="">All Categories</option>
          {Object.entries(CATEGORIES).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
        </select>
        <select id="rpe-lib-status" name="rpe_lib_status" className="g-select" value={filterStatus} onChange={e => setFilterStatus(e.target.value)} style={{ fontSize: 11 }}>
          <option value="">All Status</option>
          {['active','inactive'].map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{loaded ? `${filtered.length} of ${reports.length}` : loadError ? 'Reports unavailable' : 'Loading reports…'}</span>
        {canManage && <div className="flex items-center gap-2 text-xs">
          <label htmlFor="report-run-format">Run format</label>
          <select id="report-run-format" className="g-select" value={format} onChange={event => setFormat(event.target.value)}>
            {EXPORT_FORMATS.map(value => <option key={value} value={value}>{value.toUpperCase()}</option>)}
          </select>
        </div>}
        {canManage && <ActionButton variant="primary" icon={Plus} onClick={() => onEdit(null)}>New Report</ActionButton>}
      </div>

      {loaded && <DataTable<SavedReport>
        rows={filtered}
        rowKey={(r: SavedReport) => r.id}
        emptyState={<EmptyState title="No reports" message="Create one to get started." />}
        columns={[
          { key: 'report_id', header: 'Report ID', render: (r: SavedReport) => <span style={{ fontSize: 10, fontFamily: 'monospace', color: 'var(--accent)' }}>{r.report_id}</span> },
          { key: 'name', header: 'Name', render: (r: SavedReport) => (
            <div style={{ maxWidth: 200 }}>
              <div style={{ fontWeight: 600, fontSize: 13 }}>{r.name}</div>
              {r.description && <div style={{ fontSize: 11, color: 'var(--text-3)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 180 }}>{r.description}</div>}
            </div>
          ) },
          { key: 'category', header: 'Category', render: (r: SavedReport) => { const cat = CATEGORIES[r.category]; return cat ? pill(cat.label, cat.color) : pill(r.category, '#6b7280'); } },
          { key: 'report_type', header: 'Type', render: (r: SavedReport) => <span style={{ fontSize: 11, color: 'var(--text-2)' }}>{r.report_type || '—'}</span> },
          { key: 'owner', header: 'Owner', render: (r: SavedReport) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{r.owner || '—'}</span> },
          { key: 'last_generated_at', header: 'Last Generated', render: (r: SavedReport) => <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{r.last_generated_at ? timeAgo(r.last_generated_at) : 'Never'}</span> },
          { key: 'generation_count', header: 'Generations', render: (r: SavedReport) => <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--accent)' }}>{r.generation_count}</span> },
          { key: 'status', header: 'Status', render: (r: SavedReport) => pill(r.status, STATUS_COLOR[r.status] || '#6b7280') },
          { key: 'tags', header: 'Tags', render: (r: SavedReport) => {
            const tags = reportTags(r.tags);
            return (
              <div style={{ display: 'flex', gap: 3, flexWrap: 'wrap' }}>
                {tags.slice(0, 2).map((t: string) => <span key={t} style={{ fontSize: 9, padding: '1px 5px', borderRadius: 3, background: 'var(--border)', color: 'var(--text-3)' }}>{t}</span>)}
              </div>
            );
          } },
          ...(canManage ? [{ key: 'actions', header: 'Actions', render: (r: SavedReport) => (
            <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
              <ActionButton variant="ghost" icon={Play} style={{ fontSize: 10 }} onClick={() => gen(r.report_id, r.name)} disabled={!!generating}>
                {generating === r.report_id ? '…' : 'Run'}
              </ActionButton>
              <ActionButton variant="ghost" onClick={() => onEdit(r)}>Edit</ActionButton>
              <ActionButton variant="danger" icon={Trash2} onClick={() => { setError(''); setRemoving(r); }}>Delete</ActionButton>
            </div>
          ) }] : []),
        ]}
      />}

      <Modal open={!!removing} onClose={() => { if (!deleting) setRemoving(null); }} title="Delete Report">
        {error && <p role="alert" className="mb-2 text-sm text-[var(--red)]">{error}</p>}
        <p className="text-sm">Delete {removing?.name}? Active schedules for this report will pause. Existing exports stay in History.</p>
        <div className="mt-3 flex justify-end gap-2">
          <ActionButton disabled={deleting} onClick={() => setRemoving(null)}>Cancel</ActionButton>
          <ActionButton variant="danger" disabled={deleting} onClick={del}>Delete Report</ActionButton>
        </div>
      </Modal>
    </div>
  );
}

// ── Scheduled ─────────────────────────────────────────────────────────────
type ReportSchedule = {
  id: number;
  report_id: string;
  report_name: string;
  frequency: string;
  cron_expr: string | null;
  delivery_method: string;
  recipients: string;
  export_format: string;
  status: string;
  next_run_at: string | null;
  last_run_at: string | null;
  last_delivery_status: string | null;
  last_delivery_error: string | null;
  last_execution_id: string | null;
  last_delivery_started_at?: string;
  last_delivery_finished_at?: string;
  last_smtp_message_id?: string;
  success_count: number;
  failure_count: number;
};

const EMPTY_SCHEDULE = {
  report_id: '', frequency: 'weekly', cron_expr: '', delivery_method: 'email',
  recipients: '', export_format: 'pdf', run_at: '',
};

function ScheduledTab({ schedules, reports, canManage, workerEnabled, smtpStatus, loaded, loadError, onRefresh }: {
  schedules: ReportSchedule[];
  reports: { report_id: string; name: string }[];
  canManage: boolean;
  workerEnabled: boolean | null;
  smtpStatus: ReportSMTPStatus | null;
  loaded: boolean;
  loadError: string;
  onRefresh: () => Promise<void>;
}) {
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<ReportSchedule | null>(null);
  const [removing, setRemoving] = useState<ReportSchedule | null>(null);
  const [skipping, setSkipping] = useState<ReportSchedule | null>(null);
  const [form, setForm] = useState(EMPTY_SCHEDULE);
  const [enableOverride, setEnableOverride] = useState<boolean | null>(null);
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const emailDelivery = form.delivery_method === 'email';
  const enableOnCreate = enableOverride ?? (workerEnabled === true && (!emailDelivery || smtpStatus === 'configured'));
  const deliveryIssue = reportDeliveryIssue(workerEnabled, smtpStatus, emailDelivery);
  const scheduleIssue = reportDeliveryIssue(workerEnabled, smtpStatus, true);

  const openForm = (schedule?: ReportSchedule) => {
    setEditing(schedule ?? null);
    setEnableOverride(null);
    let addresses = '';
    if (schedule) {
      try {
        const parsed = JSON.parse(schedule.recipients);
        if (Array.isArray(parsed)) addresses = parsed.filter(value => typeof value === 'string').join(', ');
      } catch {
        // A legacy recipient list can be fixed by entering the addresses again.
      }
    }
    setForm(schedule ? {
      report_id: schedule.report_id,
      frequency: schedule.frequency,
      cron_expr: schedule.cron_expr ?? '',
      delivery_method: schedule.delivery_method,
      recipients: addresses,
      export_format: schedule.export_format,
      run_at: '',
    } : EMPTY_SCHEDULE);
    setError('');
    setShowForm(true);
  };

  const runAction = async (action: () => Promise<unknown>, success: string, close?: () => void) => {
    setPending(true);
    setError('');
    setMessage('');
    try {
      await action();
      close?.();
      setMessage(success);
      await onRefresh();
    } catch (err) {
      setError(reportError(err, 'Could not save the schedule change.'));
      if (isAxiosError(err) && err.response?.status === 409) await onRefresh();
    } finally {
      setPending(false);
    }
  };

  const save = () => {
    const { run_at, ...settings } = form;
    const payload = {
      ...settings,
      recipients: JSON.stringify(settings.delivery_method === 'email' ? settings.recipients.split(',').map(value => value.trim()).filter(Boolean) : []),
      ...(form.frequency === 'one_time' && run_at ? { run_at: new Date(run_at).toISOString() } : {}),
    };
    if (editing) {
      const patch: Partial<typeof payload> = {};
      if (payload.frequency !== editing.frequency) patch.frequency = payload.frequency;
      if (payload.cron_expr !== (editing.cron_expr ?? '')) patch.cron_expr = payload.cron_expr;
      if (payload.run_at) patch.run_at = payload.run_at;
      patch.delivery_method = payload.delivery_method;
      patch.recipients = payload.recipients;
      patch.export_format = payload.export_format;
      return runAction(() => rpeAPI.updateSchedule(editing.id, patch), 'Schedule updated.', () => setShowForm(false));
    }
    return runAction(() => rpeAPI.createSchedule({ ...payload, status: enableOnCreate ? 'active' : 'paused' }),
      enableOnCreate ? 'Schedule created.' : 'Schedule created and paused.', () => setShowForm(false));
  };

  const toggle = (schedule: ReportSchedule) => {
    const active = schedule.status === 'active';
    return runAction(() => rpeAPI.updateSchedule(schedule.id, { status: active ? 'paused' : 'active' }),
      active ? 'Schedule paused.' : 'Schedule resumed.');
  };

  const skipOverdue = (schedule: ReportSchedule) => {
    if (!schedule.next_run_at || pending) return;
    setError('');
    setSkipping(schedule);
  };

  const deliveryLabel = (value: string) => DELIVERY_METHODS[value as keyof typeof DELIVERY_METHODS] ?? value.replace(/_/g, ' ');
  const valid = !!form.report_id && !!DELIVERY_METHODS[form.delivery_method as keyof typeof DELIVERY_METHODS] &&
    EXPORT_FORMATS.includes(form.export_format) && (form.frequency !== 'cron' || !!form.cron_expr.trim()) &&
    (form.frequency !== 'one_time' || !!form.run_at || (editing?.frequency === 'one_time' && !!editing.next_run_at)) &&
    (form.delivery_method !== 'email' || !!form.recipients.split(',').find(value => value.trim()));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      {loadError && <div role="alert" className="g-card p-3 text-sm">{loadError} {loaded && 'Showing the last successful response.'} <button className="g-btn g-btn-ghost" onClick={onRefresh}>Retry</button></div>}
      {error && !showForm && !removing && <div role="alert" className="g-card p-3 text-sm">{error}</div>}
      {message && <div role="status" className="g-card p-3 text-sm">{message}</div>}
      {scheduleIssue && <div role="status" className="g-card p-3 text-sm">{scheduleIssue}</div>}
      <div className="flex items-center justify-between gap-3">
        <div className="text-sm text-[var(--text-3)]">{loaded ? `${schedules.length} scheduled reports` : loadError ? 'Schedules unavailable' : 'Loading schedules…'}</div>
        {canManage && <ActionButton variant="primary" icon={Plus} onClick={() => openForm()}>New Schedule</ActionButton>}
      </div>
      {loaded && <DataTable<ReportSchedule>
        rows={schedules}
        rowKey={schedule => schedule.id}
        emptyState={<EmptyState title="No schedules configured" />}
        columns={[
          { key: 'report_name', header: 'Report', render: s => <span className="text-xs font-semibold">{s.report_name}</span> },
          { key: 'frequency', header: 'Frequency', render: s => s.frequency.replace(/_/g, ' ') },
          { key: 'delivery_method', header: 'Delivery', render: s => deliveryLabel(s.delivery_method) },
          { key: 'export_format', header: 'Format', render: s => s.export_format.toUpperCase() },
          { key: 'next_run_at', header: workerEnabled === false ? 'Scheduled Time' : 'Next Run', render: s => s.status === 'active' && s.next_run_at ? (
            <div>
              <time dateTime={s.next_run_at}>{scheduleDate(s.next_run_at)}</time>
              {Date.parse(s.next_run_at) <= Date.now() && <small className="block">Overdue</small>}
            </div>
          ) : '—' },
          { key: 'last_run_at', header: 'Latest Run', render: s => {
            const state = s.last_delivery_status ? DELIVERY_STATUS[s.last_delivery_status] : undefined;
            return <div className="flex flex-col items-start gap-1">
              {state ? pill(state.label, state.color) : s.last_run_at ? 'Legacy run' : '—'}
              {s.last_delivery_finished_at ? (
                <small>Finished <time dateTime={s.last_delivery_finished_at}>{scheduleDate(s.last_delivery_finished_at)}</time></small>
              ) : s.last_delivery_started_at ? (
                <small>Started <time dateTime={s.last_delivery_started_at}>{scheduleDate(s.last_delivery_started_at)}</time></small>
              ) : s.last_run_at && <time dateTime={s.last_run_at}>{scheduleDate(s.last_run_at)}</time>}
              {s.last_delivery_error && <span>{s.last_delivery_error}</span>}
              {s.last_smtp_message_id && <small className="break-all">Message ID <code>{s.last_smtp_message_id}</code></small>}
              {s.last_execution_id && <a className="g-btn g-btn-ghost" href={`/api/rpe/download/${encodeURIComponent(s.last_execution_id)}`}>Download</a>}
            </div>;
          } },
          { key: 'runs', header: 'Run Results', render: s => `${s.success_count} successful, ${s.failure_count} unsuccessful` },
          { key: 'status', header: 'Status', render: s => pill(s.status, STATUS_COLOR[s.status] || '#6b7280') },
          ...(canManage ? [{ key: 'actions', header: 'Actions', render: (s: ReportSchedule) => (
            <div className="flex flex-wrap gap-1">
              {s.status !== 'completed' && s.status !== 'skipped' && <>
                <ActionButton variant="ghost" disabled={pending} onClick={() => openForm(s)}>Edit</ActionButton>
                <ActionButton variant="ghost" icon={s.status === 'active' ? Pause : Play} disabled={pending} onClick={() => toggle(s)}>
                  {s.status === 'active' ? 'Pause' : 'Resume'}
                </ActionButton>
              </>}
              {s.status === 'active' && s.next_run_at && Date.parse(s.next_run_at) <= Date.now() &&
                <ActionButton variant="ghost" disabled={pending} onClick={() => skipOverdue(s)}>Skip overdue run</ActionButton>}
              <ActionButton variant="danger" icon={Trash2} disabled={pending} onClick={() => { setError(''); setRemoving(s); }}>Delete</ActionButton>
            </div>
          ) }] : []),
        ]}
      />}

      <Modal open={showForm} onClose={() => { if (!pending) setShowForm(false); }} title={editing ? 'Edit Schedule' : 'New Schedule'} maxWidth={520}>
        <div className="flex flex-col gap-3">
          {error && <p role="alert" className="text-sm text-[var(--red)]">{error}</p>}
          {deliveryIssue && <p className="text-sm">{deliveryIssue}</p>}
          {editing ? <p className="text-sm">{editing.report_name}</p> :
            <label className="flex flex-col gap-1 text-xs">Report
              <select id="rpe-sched-report" name="rpe_sched_report" className="g-select" value={form.report_id} onChange={e => setForm(f => ({ ...f, report_id: e.target.value }))}>
                <option value="">Select report…</option>
                {reports.map(report => <option key={report.report_id} value={report.report_id}>{report.name}</option>)}
              </select>
            </label>}
          <div className="grid grid-cols-2 gap-3">
            <label className="flex flex-col gap-1 text-xs">Frequency
              <select id="rpe-sched-freq" name="rpe_sched_freq" className="g-select" value={form.frequency} onChange={e => setForm(f => ({ ...f, frequency: e.target.value }))}>
                {!FREQUENCIES.includes(form.frequency) && <option value={form.frequency} disabled>{form.frequency} (unsupported)</option>}
                {FREQUENCIES.map(value => <option key={value} value={value}>{value.replace(/_/g, ' ')}</option>)}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs">Export Format
              <select id="rpe-sched-format" name="rpe_sched_format" className="g-select" value={form.export_format} onChange={e => setForm(f => ({ ...f, export_format: e.target.value }))}>
                {!EXPORT_FORMATS.includes(form.export_format) && <option value={form.export_format} disabled>{form.export_format} (unsupported)</option>}
                {EXPORT_FORMATS.map(value => <option key={value} value={value}>{value.toUpperCase()}</option>)}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs">Delivery Method
              <select id="rpe-sched-delivery" name="rpe_sched_delivery" className="g-select" value={form.delivery_method} onChange={e => setForm(f => ({ ...f, delivery_method: e.target.value }))}>
                {!DELIVERY_METHODS[form.delivery_method as keyof typeof DELIVERY_METHODS] && <option value={form.delivery_method} disabled>{deliveryLabel(form.delivery_method)} (unsupported)</option>}
                {Object.entries(DELIVERY_METHODS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
              </select>
            </label>
            {form.frequency === 'cron' && <label className="flex flex-col gap-1 text-xs">Cron Expression (UTC)
              <input id="rpe-sched-cron" name="rpe_sched_cron" className="g-input" value={form.cron_expr} onChange={e => setForm(f => ({ ...f, cron_expr: e.target.value }))} placeholder="0 8 * * 1" />
            </label>}
            {form.frequency === 'one_time' && <label className="flex flex-col gap-1 text-xs">Run At (local time)
              <input id="rpe-sched-runat" name="rpe_sched_runat" className="g-input" type="datetime-local" value={form.run_at} onChange={e => setForm(f => ({ ...f, run_at: e.target.value }))} />
              {editing?.next_run_at && editing.frequency === 'one_time' && <small>Currently {scheduleDate(editing.next_run_at)}</small>}
            </label>}
          </div>
          {form.delivery_method === 'email' && <label className="flex flex-col gap-1 text-xs">Recipients (comma-separated)
            <input id="rpe-sched-recipients" name="rpe_sched_recipients" className="g-input" value={form.recipients} onChange={e => setForm(f => ({ ...f, recipients: e.target.value }))} placeholder="team@example.com" />
          </label>}
          {!editing && <label className="flex items-center gap-2 text-sm">
            <input id="rpe-sched-enabled" name="rpe_sched_enabled" type="checkbox" checked={enableOnCreate} onChange={e => setEnableOverride(e.target.checked)} /> Enabled
          </label>}
        </div>
        <div className="mt-4 flex justify-end gap-2">
          <ActionButton variant="ghost" icon={X} disabled={pending} onClick={() => setShowForm(false)}>Cancel</ActionButton>
          <ActionButton variant="primary" icon={Save} onClick={save} disabled={pending || !valid}>{editing ? 'Save Changes' : 'Create Schedule'}</ActionButton>
        </div>
      </Modal>

      <Modal open={!!removing} onClose={() => { if (!pending) setRemoving(null); }} title="Delete Schedule" maxWidth={420}>
        {error && <p role="alert" className="mb-2 text-sm text-[var(--red)]">{error}</p>}
        <p className="text-sm">Stop future runs of {removing?.report_name}? Existing exports remain in History.</p>
        <div className="mt-4 flex justify-end gap-2">
          <ActionButton variant="ghost" disabled={pending} onClick={() => setRemoving(null)}>Cancel</ActionButton>
          <ActionButton variant="danger" disabled={pending} onClick={() => removing && runAction(
            () => rpeAPI.deleteSchedule(removing.id), 'Schedule deleted.', () => setRemoving(null),
          )}>Delete Schedule</ActionButton>
        </div>
      </Modal>

      <Modal open={!!skipping} onClose={() => { if (!pending) setSkipping(null); }} title="Skip Overdue Run" maxWidth={440}>
        {error && <p role="alert" className="mb-2 text-sm text-[var(--red)]">{error}</p>}
        {skipping && (
          <p className="text-sm">
            Skip <strong>{skipping.report_name}</strong> scheduled for {skipping.next_run_at ? scheduleDate(skipping.next_run_at) : '—'}?{' '}
            {skipping.frequency === 'one_time'
              ? 'This one-time schedule will close as skipped.'
              : 'The schedule will advance to its next future occurrence.'}
          </p>
        )}
        <div className="mt-4 flex justify-end gap-2">
          <ActionButton variant="ghost" disabled={pending} onClick={() => setSkipping(null)}>Cancel</ActionButton>
          <ActionButton variant="primary" disabled={pending} onClick={() => skipping?.next_run_at && runAction(
            () => rpeAPI.skipOverdueSchedule(skipping.id, skipping.next_run_at!), 'Overdue run skipped.', () => setSkipping(null),
          )}>Skip Overdue Run</ActionButton>
        </div>
      </Modal>
    </div>
  );
}

// ── History ────────────────────────────────────────────────────────────────
function DeliveryHistory({ refresh, attemptId }: { refresh: number; attemptId?: string }) {
  const [cursors, setCursors] = useState(['']);
  const [revision, setRevision] = useState(0);
  const [page, setPage] = useState<{ attempts: ReportDeliveryAttempt[]; next_before_id: string }>();
  const [error, setError] = useState('');
  const cursor = cursors[cursors.length - 1];

  useEffect(() => {
    let current = true;
    setPage(undefined);
    setError('');
    rpeAPI.getDeliveryHistory(cursor, attemptId).then(({ data }) => {
      if (current) setPage(data);
    }).catch(err => {
      if (current) setError(reportError(err, 'Could not load report delivery history.'));
    });
    return () => { current = false; };
  }, [cursor, attemptId, refresh, revision]);

  return <div className="space-y-3">
    {error ? (
      <div role="alert" className="flex flex-wrap items-center gap-2">
        {error} <ActionButton onClick={() => setRevision(value => value + 1)}>Retry</ActionButton>
      </div>
    ) : (
      <DataTable<ReportDeliveryAttempt> rows={page?.attempts ?? []} rowKey={row => row.id} loading={!page}
        emptyState={<EmptyState title="No delivery attempts on this page" />}
        columns={[
          { key: 'report', header: 'Report', render: row => <div>{row.report_name}<small className="block">{row.schedule_id}</small></div> },
          { key: 'due', header: 'Scheduled', render: row => <time dateTime={row.due_at}>{scheduleDate(row.due_at)}</time> },
          { key: 'delivery', header: 'Delivery', render: row => {
            const state = DELIVERY_STATUS[row.status];
            return <div className="space-y-1">
              {pill(state?.label ?? row.status, state?.color ?? '#6b7280')}
              {row.delivery_method && <small className="block">{DELIVERY_METHODS[row.delivery_method as keyof typeof DELIVERY_METHODS] ?? row.delivery_method}</small>}
              {row.error_message && <small className="block">{row.error_message}</small>}
            </div>;
          } },
          { key: 'time', header: 'Attempt Time', render: row => row.finished_at
            ? <time dateTime={row.finished_at}>Finished {scheduleDate(row.finished_at)}</time>
            : <time dateTime={row.started_at}>Started {scheduleDate(row.started_at)}</time> },
          { key: 'message_id', header: 'Message ID', render: row => row.smtp_message_id ? <code className="break-all">{row.smtp_message_id}</code> : '—' },
          { key: 'export', header: 'Export', render: row => row.export_execution_id
            ? <a className="g-btn g-btn-ghost" href={`/api/rpe/download/${encodeURIComponent(row.export_execution_id)}`}>Download</a>
            : '—' },
        ]} />
    )}
    {!attemptId && (cursors.length > 1 || page?.next_before_id) && (
      <div className="flex flex-wrap gap-2">
        <ActionButton disabled={cursors.length === 1} onClick={() => setCursors(previous => previous.slice(0, -1))}>Previous</ActionButton>
        <ActionButton disabled={!page?.next_before_id} onClick={() => {
          if (page?.next_before_id) setCursors(previous => [...previous, page.next_before_id]);
        }}>Next</ActionButton>
      </div>
    )}
  </div>;
}

function ExportHistory({ refresh }: { refresh: number }) {
  const [executions, setExecutions] = useState<ReportExecution[]>();
  const [revision, setRevision] = useState(0);
  const [error, setError] = useState('');

  useEffect(() => {
    let current = true;
    setError('');
    rpeAPI.getExecutions().then(({ data }) => {
      if (current) setExecutions(data);
    }).catch(err => {
      if (current) setError(reportError(err, 'Could not load report exports.'));
    });
    return () => { current = false; };
  }, [refresh, revision]);

  return <div className="space-y-3">
    {error && (
      <div role="alert" className="flex flex-wrap items-center gap-2">
        {error} {executions?.length ? 'Showing the last loaded exports.' : ''}
        <ActionButton onClick={() => setRevision(value => value + 1)}>Retry</ActionButton>
      </div>
    )}
    {(!error || !!executions?.length) && (
      <DataTable<ReportExecution>
        rows={executions ?? []}
        rowKey={row => row.id}
        loading={!executions}
        emptyState={<EmptyState title="No execution history" />}
        columns={[
          { key: 'execution_id', header: 'Execution ID', render: row => <code>{row.execution_id}</code> },
          { key: 'report_name', header: 'Report', render: row => row.report_name },
          { key: 'status', header: 'Status', render: row => (
            <div className="space-y-1">
              {pill(row.status, STATUS_COLOR[row.status] || '#6b7280')}
              {row.error_message && <small className="block">{row.error_message}</small>}
            </div>
          ) },
          { key: 'export_format', header: 'Format', render: row => row.export_format.toUpperCase() || '—' },
          { key: 'triggered_by', header: 'Triggered By', render: row => row.triggered_by || '—' },
          { key: 'executed_by', header: 'Executed By', render: row => row.executed_by || '—' },
          { key: 'duration_ms', header: 'Duration', render: row => row.duration_ms === null ? '—' : `${(row.duration_ms / 1000).toFixed(1)}s` },
          { key: 'file_size_bytes', header: 'Size', render: row => row.file_size_bytes > 0 ? bytes(row.file_size_bytes) : '—' },
          { key: 'started_at', header: 'Started', render: row => row.started_at
            ? <time dateTime={row.started_at} title={scheduleDate(row.started_at)}>{timeAgo(row.started_at)}</time>
            : '—' },
          { key: 'download_url', header: 'Export', render: row => {
            const href = safeHref(row.download_url);
            return href
              ? <a href={href} className="g-btn g-btn-ghost"><Download className="h-3 w-3" /> Download</a>
              : '—';
          } },
        ]}
      />
    )}
  </div>;
}

function HistoryTab({ refresh, attemptId, onClearAttempt }: {
  refresh: number;
  attemptId?: string;
  onClearAttempt: () => void;
}) {
  const [selectedView, setView] = useState('exports');
  const view = attemptId ? 'deliveries' : selectedView;
  return (
    <div className="space-y-3">
      <TabBar tabs={[{ key: 'exports', label: 'Exports' }, { key: 'deliveries', label: 'Delivery attempts' }]}
        active={view} onChange={key => {
          setView(key);
          if (key !== 'deliveries' && attemptId) onClearAttempt();
        }} />
      {attemptId && <ActionButton onClick={() => { setView('deliveries'); onClearAttempt(); }}>Back to all delivery attempts</ActionButton>}
      {view === 'deliveries' ? <DeliveryHistory key={attemptId ?? 'all'} refresh={refresh} attemptId={attemptId} /> : <ExportHistory refresh={refresh} />}
    </div>
  );
}

// ── Analytics ──────────────────────────────────────────────────────────────
function AnalyticsTab({ refresh }: { refresh: number }) {
  const [data, setData] = useState<ReportAnalytics>();
  const [revision, setRevision] = useState(0);
  const [error, setError] = useState('');

  useEffect(() => {
    let current = true;
    setError('');
    rpeAPI.getAnalytics().then(({ data: result }) => {
      if (current) setData(result);
    }).catch(err => {
      if (current) setError(reportError(err, 'Could not load report analytics.'));
    });
    return () => { current = false; };
  }, [refresh, revision]);

  const loadError = error && (
    <div role="alert">
      {error} {data && 'Showing the last loaded analytics.'} <ActionButton onClick={() => setRevision(value => value + 1)}>Retry</ActionButton>
    </div>
  );
  if (!data) return loadError || <p role="status">Loading report analytics…</p>;
  const FORMAT_COLOR: Record<string, string> = { pdf: '#ef4444', csv: '#22c55e', xlsx: '#3b82f6', json: '#eab308', html: '#f97316', docx: '#a855f7' };
  const successRate = data.success_rate == null ? null : Number(data.success_rate);
  const maxReportCount = Math.max(...data.most_generated.map(report => report.count), 1);
  const maxFormatCount = Math.max(...data.by_export_format.map(format => format.count), 1);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {loadError}
      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
        <MetricCard label="Report Runs" value={data.total_executions} color="var(--accent)" />
        <MetricCard label="Completed" value={data.success_executions} color="#22c55e" />
        <MetricCard label="Failed" value={data.failed_executions} color="#ef4444" />
        {data.other_executions > 0 && <MetricCard label="Other Runs" value={data.other_executions} />}
        <MetricCard label="Generation Success Rate" value={successRate === null ? '—' : `${data.success_rate}%`}
          color={successRate === null ? 'var(--text-3)' : successRate >= 90 ? '#22c55e' : successRate >= 70 ? '#eab308' : '#ef4444'} />
        <MetricCard label="Average Completed Run" value={data.avg_duration_ms == null ? '—' : `${(data.avg_duration_ms / 1000).toFixed(1)}s`} color="#3b82f6" />
        <MetricCard label="Retained Exports" value={data.retained_exports} color="#a855f7" />
        <MetricCard label="Export Payload Size" value={bytes(data.storage_bytes)} color="#a855f7" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <SectionCard title="Most Generated Reports">
          {data.most_generated.length === 0 && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No completed report runs</div>}
          {data.most_generated.map(r => (
            <div key={r.report_id} style={{ marginBottom: 8 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 3 }}>
                <span style={{ color: 'var(--text-2)', maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                  {r.report_name} <small className="text-[var(--text-3)]">{r.report_id}</small>
                </span>
                <span style={{ fontWeight: 700, color: 'var(--accent)' }}>{r.count}</span>
              </div>
              <div style={{ background: 'var(--border)', borderRadius: 3, height: 4 }}>
                <div style={{ background: 'var(--accent)', borderRadius: 3, height: 4, width: `${r.count / maxReportCount * 100}%` }} />
              </div>
            </div>
          ))}
        </SectionCard>

        <SectionCard title="Retained Exports by Format">
          {data.by_export_format.length === 0 && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No retained exports</div>}
          {data.by_export_format.map(f => {
            const color = FORMAT_COLOR[f.format] || '#6b7280';
            return (
              <div key={f.format} style={{ marginBottom: 8 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 3 }}>
                  <span style={{ fontWeight: 600, textTransform: 'uppercase', color }}>{f.format}</span>
                  <span style={{ fontWeight: 700, color }}>{f.count}</span>
                </div>
                <div style={{ background: 'var(--border)', borderRadius: 3, height: 4 }}>
                  <div style={{ background: color, borderRadius: 3, height: 4, width: `${(f.count / maxFormatCount) * 100}%` }} />
                </div>
              </div>
            );
          })}
        </SectionCard>
      </div>
    </div>
  );
}

// ── Audit Trail ────────────────────────────────────────────────────────────
function AuditTab({ refresh }: { refresh: number }) {
  const [search, setSearch] = useState('');
  const [query, setQuery] = useState('');
  const [cursors, setCursors] = useState(['']);
  const [revision, setRevision] = useState(0);
  const [result, setResult] = useState<{ items: ReportAuditEvent[]; next: string }>();
  const [error, setError] = useState('');
  const cursor = cursors[cursors.length - 1];

  useEffect(() => {
    let current = true;
    setResult(undefined);
    setError('');
    rpeAPI.getAudit(query, cursor).then(({ data, headers }) => {
      if (current) setResult({ items: data, next: String(headers['x-next-audit-id'] ?? '') });
    }).catch(err => {
      if (current) setError(reportError(err, 'Could not load the report audit trail.'));
    });
    return () => { current = false; };
  }, [query, cursor, refresh, revision]);

  return (
    <div className="space-y-3">
      <form className="flex flex-wrap items-end gap-2" onSubmit={event => {
        event.preventDefault();
        setQuery(search.trim());
        setCursors(['']);
        setRevision(value => value + 1);
      }}>
        <label className="flex flex-col gap-1 text-xs">
          Search audit events
          <input id="rpe-audit-search" name="rpe_audit_search" className="g-input" value={search} maxLength={200} onChange={event => setSearch(event.target.value)}
            placeholder="Action, report, schedule ID, or actor" />
        </label>
        <ActionButton type="submit">Search</ActionButton>
        {query && <ActionButton type="button" onClick={() => { setSearch(''); setQuery(''); setCursors(['']); }}>Clear search</ActionButton>}
      </form>
      {error ? (
        <div role="alert" className="flex flex-wrap items-center gap-2">
          {error} <ActionButton onClick={() => setRevision(value => value + 1)}>Retry</ActionButton>
        </div>
      ) : <DataTable<ReportAuditEvent>
        rows={result?.items ?? []}
        rowKey={row => row.id}
        loading={!result}
        emptyState={<EmptyState title={query ? 'No matching audit events' : 'No audit events'} />}
        columns={[
          { key: 'created_at', header: 'Time', render: row => row.created_at
            ? <time dateTime={row.created_at} className="whitespace-nowrap">{new Date(row.created_at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'long' })}</time>
            : '—' },
          { key: 'action', header: 'Action', render: row => pill(row.action.replace(/_/g, ' '), AUDIT_COLOR[row.action] || '#6b7280') },
          { key: 'object_type', header: 'Object Type', render: row => row.object_type.replace(/_/g, ' ') },
          { key: 'object_name', header: 'Object', render: row => (
            <div>{row.object_name || row.object_id || '—'}
              {row.object_name && row.object_id && <small className="block break-all">{row.object_id}</small>}
            </div>
          ) },
          { key: 'actor', header: 'Actor', render: row => row.actor },
          { key: 'details', header: 'Details', render: row => <div className="min-w-48 whitespace-pre-wrap break-words">{row.details || '—'}</div> },
        ]}
      />}
      {(cursors.length > 1 || result?.next) && (
        <div className="flex flex-wrap gap-2">
          <ActionButton disabled={cursors.length === 1} onClick={() => setCursors(previous => previous.slice(0, -1))}>Previous</ActionButton>
          <ActionButton disabled={!result?.next} onClick={() => {
            if (result?.next) setCursors(previous => [...previous, result.next]);
          }}>Next</ActionButton>
        </div>
      )}
    </div>
  );
}

// ── Notifications ──────────────────────────────────────────────────────────
function NotificationsTab({ items, loadError, markError, marking, onMarkRead, onRetry }: {
  items?: ReportNotification[];
  loadError: string;
  markError: string;
  marking: boolean;
  onMarkRead: () => void;
  onRetry: () => void;
}) {
  const SEVERITY_COLOR: Record<string, string> = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#22c55e', info: '#3b82f6' };
  const unread = items?.filter(n => !n.read).length ?? 0;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div style={{ fontWeight: 600 }}>Notifications {unread > 0 && <span style={{ fontSize: 11, background: '#3b82f622', color: '#3b82f6', borderRadius: 10, padding: '1px 8px', marginLeft: 6 }}>{unread} unread</span>}</div>
        {unread > 0 && <ActionButton variant="ghost" style={{ fontSize: 11 }} loading={marking} onClick={onMarkRead}>Mark shown as read</ActionButton>}
      </div>
      {loadError && <div role="alert">{loadError} <ActionButton onClick={onRetry}>Retry</ActionButton></div>}
      {markError && <p role="alert">{markError}</p>}
      {!items && !loadError && <p role="status">Loading report notifications…</p>}
      {items?.length === 0 && !loadError && <EmptyState title="No notifications" />}
      {items?.map(n => (
        <div key={n.id} className="g-card" style={{ padding: '12px 16px', display: 'flex', gap: 12, alignItems: 'flex-start', opacity: n.read ? 0.65 : 1, borderLeft: `3px solid ${SEVERITY_COLOR[n.severity] || '#6b7280'}` }}>
          <div style={{ fontSize: 20, width: 28, textAlign: 'center', flexShrink: 0 }}>{NOTIF_ICON[n.event_type] || '📋'}</div>
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 13, fontWeight: n.read ? 400 : 600 }}>{n.title}</div>
            <div style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 2 }}>{n.message}</div>
            {n.report_name && <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 2 }}>Report: {n.report_name}</div>}
            <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 3 }}>{timeAgo(n.created_at)}</div>
            {n.delivery_attempt_id && (
              <a className="g-btn g-btn-ghost mt-2" href={`/compliance?delivery_attempt_id=${encodeURIComponent(n.delivery_attempt_id)}`}>
                View delivery attempt
              </a>
            )}
          </div>
          {pill(n.severity, SEVERITY_COLOR[n.severity] || '#6b7280')}
        </div>
      ))}
    </div>
  );
}

// ── AI Panel ───────────────────────────────────────────────────────────────
function AIPanel({ onClose }: { onClose: () => void }) {
  const [input, setInput] = useState('');
  const [response, setResponse] = useState('');
  const [loading, setLoading] = useState(false);
  const actions = [
    { id: 'generate_report',      label: 'Generate Report',          icon: FileText },
    { id: 'summarize_findings',   label: 'Summarize Findings',       icon: ListChecks },
    { id: 'highlight_risks',      label: 'Highlight Critical Risks', icon: AlertTriangle },
    { id: 'explain_trends',       label: 'Explain Security Trends',  icon: TrendingUp },
    { id: 'recommend_actions',    label: 'Recommend Actions',        icon: CheckCircle2 },
    { id: 'executive_summary',    label: 'Executive Summary',        icon: Briefcase },
  ];
  const ask = async (action: string) => {
    setLoading(true);
    try { const r = await rpeAPI.ai({ action, context: input }); setResponse((r.data as any)?.response || ''); }
    catch { setResponse('AI unavailable.'); } finally { setLoading(false); }
  };
  return (
    <>
      <div onClick={onClose} style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.35)', zIndex: 99 }} />
      <div style={{ position: 'fixed', top: 0, right: 0, bottom: 0, width: 'min(460px, 100vw)', background: 'var(--glass-bg)', borderLeft: '1px solid var(--border)', zIndex: 100, display: 'flex', flexDirection: 'column', boxShadow: '-4px 0 24px rgba(0,0,0,0.3)' }}>
        <div style={{ padding: '16px 20px', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span className="flex items-center gap-2" style={{ fontWeight: 700, fontSize: 14 }}>
            <Sparkles className="h-4 w-4" style={{ color: 'var(--accent)' }} /> Reports AI Assistant
          </span>
          <ActionButton variant="ghost" icon={X} onClick={onClose} />
        </div>
        <div style={{ padding: 16, flex: 1, display: 'flex', flexDirection: 'column', gap: 12, overflow: 'auto' }}>
          <textarea id="rpe-ai-input" name="rpe_ai_input" className="g-input" placeholder="Describe what you want to report on, paste alert data, or specify the audience…" value={input} onChange={e => setInput(e.target.value)} style={{ fontSize: 12, minHeight: 80, resize: 'vertical' }} />
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {actions.map(a => (
              <ActionButton key={a.id} variant="ghost" icon={a.icon} style={{ fontSize: 11, justifyContent: 'flex-start' }} onClick={() => ask(a.id)} disabled={loading}>{a.label}</ActionButton>
            ))}
          </div>
          {loading && <div style={{ fontSize: 12, color: 'var(--text-3)', textAlign: 'center', padding: 12 }}>Analyzing…</div>}
          {response && <div className="g-card" style={{ padding: 14, fontSize: 13, color: 'var(--text-1)', lineHeight: 1.7, whiteSpace: 'pre-wrap' }}>{response}</div>}
        </div>
      </div>
    </>
  );
}

// ── Page ───────────────────────────────────────────────────────────────────
export default function CompliancePage() {
  const { profile } = useUser();
  const canWrite = profile?.role !== 'viewer';
  const [tab, setTab] = useState<Tab>('dashboard');
  const [deliveryAttemptId, setDeliveryAttemptId] = useState<string>();
  const [dash, setDash] = useState<ReportDashboard>();
  const [dashboardError, setDashboardError] = useState('');
  const [reports, setReports] = useState<SavedReport[]>([]);
  const [reportsLoaded, setReportsLoaded] = useState(false);
  const [reportsError, setReportsError] = useState('');
  const [templatesLoaded, setTemplatesLoaded] = useState(false);
  const [builderError, setBuilderError] = useState('');
  const [canManageReports, setCanManageReports] = useState(false);
  const [editingReport, setEditingReport] = useState<SavedReport | null>(null);
  const [templates, setTemplates] = useState<ReportTemplate[]>([]);
  const [schedules, setSchedules] = useState<ReportSchedule[]>([]);
  const [schedulesLoaded, setSchedulesLoaded] = useState(false);
  const [schedulesError, setSchedulesError] = useState('');
  const [canManageSchedule, setCanManageSchedule] = useState(false);
  const [reportWorkerEnabled, setReportWorkerEnabled] = useState<boolean | null>(null);
  const [reportSMTPStatus, setReportSMTPStatus] = useState<ReportSMTPStatus | null>(null);
  const [historyRefresh, setHistoryRefresh] = useState(0);
  const [notifications, setNotifications] = useState<ReportNotification[]>();
  const [notificationLoadError, setNotificationLoadError] = useState('');
  const [notificationMarkError, setNotificationMarkError] = useState('');
  const [notificationRevision, setNotificationRevision] = useState(0);
  const [markingNotifications, setMarkingNotifications] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [showAI, setShowAI] = useState(false);

  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get('delivery_attempt_id');
    if (id && /^[1-9]\d{0,18}$/.test(id)) {
      setDeliveryAttemptId(id);
      setTab('history');
    }
  }, []);

  function clearDeliveryAttempt() {
    if (!deliveryAttemptId) return;
    const location = new URL(window.location.href);
    location.searchParams.delete('delivery_attempt_id');
    window.history.replaceState(window.history.state, '', location);
    setDeliveryAttemptId(undefined);
  }

  const loadSchedules = useCallback(async () => {
    const [list, options] = await Promise.allSettled([rpeAPI.getSchedules(), rpeAPI.getScheduleOptions()]);
    if (list.status === 'fulfilled') {
      setSchedules(list.value.data);
      setSchedulesLoaded(true);
      setSchedulesError(options.status === 'rejected' ? 'Could not load schedule permissions or worker status.' : '');
    } else {
      setSchedulesError(reportError(list.reason, 'Could not load report schedules.'));
    }
    setCanManageSchedule(options.status === 'fulfilled' && options.value.data.can_manage === true);
    setReportWorkerEnabled(options.status === 'fulfilled' ? options.value.data.worker_enabled ?? null : null);
    setReportSMTPStatus(options.status === 'fulfilled' ? options.value.data.smtp_status ?? 'unavailable' : null);
  }, []);

  const loadBuilder = useCallback(async () => {
    const [reports, templates, options] = await Promise.allSettled([
      rpeAPI.getReports(), rpeAPI.getTemplates(), rpeAPI.getBuilderOptions(),
    ]);
    if (reports.status === 'fulfilled') {
      setReports(reports.value.data);
      setReportsLoaded(true);
    }
    if (templates.status === 'fulfilled') {
      setTemplates(templates.value.data);
      setTemplatesLoaded(true);
    }
    const permissionError = options.status === 'rejected' ? 'Could not load report permissions.' : '';
    setReportsError(reports.status === 'rejected' ? 'Could not load saved reports.' : permissionError);
    setBuilderError(templates.status === 'rejected' ? 'Could not load report templates.' : permissionError);
    setCanManageReports(options.status === 'fulfilled' && options.value.data.can_manage === true);
  }, []);

  const loadDashboard = useCallback(async () => {
    try {
      const { data } = await rpeAPI.getDashboard();
      setDash(data);
      setDashboardError('');
    } catch (err) {
      setDashboardError(reportError(err, 'Could not load the report dashboard.'));
    }
  }, []);

  const loadAll = useCallback(async (spin = false) => {
    if (spin) {
      setRefreshing(true);
      setHistoryRefresh(value => value + 1);
    }
    try {
      await Promise.all([loadDashboard(), loadSchedules(), loadBuilder()]);
    } finally { setRefreshing(false); }
  }, [loadDashboard, loadSchedules, loadBuilder]);

  useEffect(() => { loadAll(); }, [loadAll]);

  useEffect(() => {
    let current = true;
    setNotificationLoadError('');
    rpeAPI.getNotifications().then(({ data }) => {
      if (current) setNotifications(data);
    }).catch(err => {
      if (current) setNotificationLoadError(reportError(err, 'Could not load report notifications.'));
    });
    return () => { current = false; };
  }, [historyRefresh, notificationRevision]);

  const markRead = async () => {
    const ids = notifications?.filter(item => !item.read).map(item => item.id) ?? [];
    if (markingNotifications || ids.length === 0) return;
    setMarkingNotifications(true);
    setNotificationMarkError('');
    try {
      await rpeAPI.markNotificationsRead(ids);
      setNotifications(prev => prev?.map(item => ids.includes(item.id) ? { ...item, read: true } : item));
      setNotificationRevision(value => value + 1);
    } catch (err) {
      setNotificationMarkError(reportError(err, 'Could not mark report notifications read.'));
    } finally {
      setMarkingNotifications(false);
    }
  };

  const unreadCount = notifications?.filter(n => !n.read).length ?? 0;
  const tabsWithCount = TABS.map(t => t.key === 'notifications' ? { ...t, count: unreadCount || undefined } : t);

  return (
    <RootLayout
      title="Compliance & Reports"
      subtitle="Enterprise reporting platform — schedule, build, share and analyze security reports"
      onRefresh={() => loadAll(true)}
      refreshing={refreshing}
      actions={
        canWrite ? <ActionButton variant="ghost" icon={Sparkles} style={{ fontSize: 11 }} onClick={() => setShowAI(v => !v)}>AI Assistant</ActionButton> : undefined
      }
    >
      {/* Tab bar */}
      <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: 2, marginBottom: 20, overflowX: 'auto' }}>
        <TabBar tabs={tabsWithCount} active={tab} onChange={k => {
          if (k === 'builder') setEditingReport(null);
          if (k !== 'history') clearDeliveryAttempt();
          setTab(k as Tab);
        }} />
      </div>

      {tab === 'dashboard'     && <DashboardTab dash={dash} loadError={dashboardError} onRetry={loadDashboard} />}
      {tab === 'library'       && <LibraryTab reports={reports} canManage={canManageReports} loaded={reportsLoaded} loadError={reportsError}
        onRefresh={() => loadAll()} onEdit={report => { setEditingReport(report); setTab('builder'); }} />}
      {tab === 'builder'       && <ReportBuilder key={editingReport?.id ?? 'new'} report={editingReport} templates={templates} categories={CATEGORIES}
        canManage={canManageReports} loading={!templatesLoaded && !builderError} loadError={builderError} onRetry={loadBuilder}
        onSaved={() => { setEditingReport(null); setTab('library'); void loadAll(); }} />}
      {tab === 'scheduled'     && <ScheduledTab schedules={schedules} reports={reports} canManage={canManageSchedule} workerEnabled={reportWorkerEnabled} smtpStatus={reportSMTPStatus} loaded={schedulesLoaded} loadError={schedulesError} onRefresh={loadSchedules} />}
      {tab === 'history'       && <HistoryTab refresh={historyRefresh} attemptId={deliveryAttemptId} onClearAttempt={clearDeliveryAttempt} />}
      {tab === 'analytics'     && <AnalyticsTab refresh={historyRefresh} />}
      {tab === 'audit'         && <AuditTab refresh={historyRefresh} />}
      {tab === 'notifications' && <NotificationsTab items={notifications} loadError={notificationLoadError}
        markError={notificationMarkError} marking={markingNotifications} onMarkRead={markRead}
        onRetry={() => setNotificationRevision(value => value + 1)} />}

      {showAI && <AIPanel onClose={() => setShowAI(false)} />}
    </RootLayout>
  );
}
