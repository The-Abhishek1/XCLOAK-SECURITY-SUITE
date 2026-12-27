'use client';

import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { agentsAPI, steAPI } from '@/lib/api';
import { useUser } from '@/context/UserContext';
import { timeAgo } from '@/lib/utils';
import { SchedulerReports } from './SchedulerReports';
import type { Agent } from '@/types';
import { MetricCard, DataTable, EmptyState, SectionCard, TabBar, ActionButton, Modal } from '@/components/design-system';
import {
  LayoutDashboard, ListTodo, CalendarClock, History, ClipboardCheck, Bell, BarChart3,
  ScrollText, FileBarChart2, Sparkles, X, Plus, Trash2, RefreshCw, Play, Check,
  AlertTriangle, Clock,
} from 'lucide-react';

type Tab = 'dashboard' | 'tasks' | 'upcoming' | 'history' | 'approvals' | 'notifications' | 'analytics' | 'audit' | 'reports';
const TABS: { key: Tab; label: string; icon: any; count?: number }[] = [
  { key: 'dashboard',     label: 'Dashboard',     icon: LayoutDashboard },
  { key: 'tasks',         label: 'Task Library',  icon: ListTodo },
  { key: 'upcoming',      label: 'Upcoming',      icon: CalendarClock },
  { key: 'history',       label: 'Exec History',  icon: History },
  { key: 'approvals',     label: 'Approvals',     icon: ClipboardCheck },
  { key: 'notifications', label: 'Notifications', icon: Bell },
  { key: 'analytics',     label: 'Analytics',     icon: BarChart3 },
  { key: 'audit',         label: 'Audit Trail',   icon: ScrollText },
  { key: 'reports',       label: 'Reports',       icon: FileBarChart2 },
];

const STATUS_COLOR: Record<string, string> = {
  active: '#22c55e', paused: '#6b7280', disabled: '#6b7280', deprecated: '#6b7280',
  running: '#3b82f6', completed: '#22c55e', failed: '#ef4444',
  pending: '#f97316', approved: '#22c55e', rejected: '#ef4444',
  scheduled: '#a855f7',
};
const PRIORITY_COLOR: Record<string, string> = {
  critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#22c55e',
};
const ACTION_COLOR: Record<string, string> = {
  created: '#3b82f6', modified: '#eab308', deleted: '#ef4444',
  executed: '#22c55e', enabled: '#22c55e', disabled: '#6b7280',
  approved: '#22c55e', rejected: '#ef4444', report_generated: '#06b6d4',
  approval_requested: '#f97316',
};
const SEVERITY_COLOR: Record<string, string> = {
  info: '#3b82f6', warning: '#f97316', critical: '#ef4444', success: '#22c55e',
};
function taskTypeLabel(type: string) {
  if (type === 'vulnerability_scan') return 'collect packages';
  if (type === 'collect_cron_jobs') return 'collect scheduled tasks';
  if (type === 'collect_kernel_modules') return 'collect drivers';
  return type.replace(/_/g, ' ');
}
function formatScheduledTime(value?: string) {
  if (!value) return '—';
  const due = new Date(value);
  return Number.isNaN(due.getTime()) ? '—' : due.toLocaleString();
}

const SCHEDULE_TYPES = ['one_time', 'hourly', 'daily', 'weekly', 'monthly', 'yearly', 'cron'];
const CATEGORIES = ['security_operations', 'incident_response', 'system_maintenance', 'reporting', 'compliance', 'custom'];

function schedulerError(error: unknown, fallback: string) {
  const body = (error as { response?: { data?: { error?: string } } })?.response?.data;
  return typeof body?.error === 'string' ? body.error : fallback;
}

const CRON_PRESETS = [
  { label: 'Every hour',   value: '0 * * * *' },
  { label: 'Every 6h',    value: '0 */6 * * *' },
  { label: 'Daily 2AM',   value: '0 2 * * *' },
  { label: 'Weekly Sun',  value: '0 3 * * 0' },
  { label: 'Monthly 1st', value: '0 0 1 * *' },
];

function pill(label: string, color: string) {
  return (
    <span style={{ fontSize: 10, fontWeight: 600, padding: '2px 8px', borderRadius: 10, background: color + '22', color, border: `1px solid ${color}44`, textTransform: 'capitalize', whiteSpace: 'nowrap' }}>
      {label}
    </span>
  );
}

// ─── Dashboard ─────────────────────────────────────────────────────────────
function DashboardTab({ dash, onTabChange }: { dash: any; onTabChange: (t: Tab) => void }) {
  if (!dash) return <div style={{ padding: 40, textAlign: 'center', color: 'var(--text-3)' }}>Loading…</div>;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
        <MetricCard label="Total Tasks"      value={dash.total_tasks}           color="var(--accent)" />
        <MetricCard label="Active"           value={dash.active_tasks}          color="#22c55e" />
        <MetricCard label="Paused"           value={dash.paused_tasks}          color="#6b7280" />
        <MetricCard label="Running Now"      value={dash.running_tasks}         color="#3b82f6" sub="currently executing" />
        <MetricCard label="Completed"        value={dash.completed_executions}  color="#22c55e" sub="total" />
        <MetricCard label="Failed"           value={dash.failed_executions}     color="#ef4444" sub="total" />
        <MetricCard label="Avg Duration"     value={`${((dash.avg_execution_time||0)/1000).toFixed(1)}s`} color="#f97316" />
        <MetricCard label="Total Executions" value={dash.total_executions}      color="#a855f7" />
      </div>

      {dash.pending_approvals > 0 && (
        <div className="g-card flex items-center gap-2" style={{ padding: 12, borderLeft: '3px solid #f97316', background: '#f9731608', cursor: 'pointer' }} onClick={() => onTabChange('approvals')}>
          <AlertTriangle className="h-4 w-4" style={{ color: '#f97316' }} />
          <span style={{ fontWeight: 700, color: '#f97316' }}>{dash.pending_approvals} task{dash.pending_approvals !== 1 ? 's' : ''} pending approval.</span>
          <span style={{ fontSize: 13, color: 'var(--text-2)', marginLeft: 8 }}>Click to review in Approvals tab.</span>
        </div>
      )}
      {dash.unread_notifications > 0 && (
        <div className="g-card flex items-center gap-2" style={{ padding: 12, borderLeft: '3px solid #3b82f6', background: '#3b82f608' }}>
          <Bell className="h-4 w-4" style={{ color: '#3b82f6' }} />
          <span style={{ fontWeight: 700, color: '#3b82f6' }}>{dash.unread_notifications} unread notification{dash.unread_notifications !== 1 ? 's' : ''}.</span>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 300px), 1fr))', gap: 16 }}>
        <SectionCard title="Upcoming Executions">
          {(!dash.upcoming_executions || dash.upcoming_executions.length === 0) && (
            <div style={{ fontSize: 13, color: 'var(--text-3)' }}>No upcoming executions scheduled</div>
          )}
          {(dash.upcoming_executions || []).map((u: any, i: number) => (
            <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
              <span style={{ fontSize: 12, fontWeight: 500 }}>{u.name}</span>
              <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{formatScheduledTime(u.next_run_at)}</span>
            </div>
          ))}
        </SectionCard>
        <SectionCard title="Recent Failures">
          {(!dash.recent_failures || dash.recent_failures.length === 0) && (
            <div style={{ fontSize: 13, color: 'var(--text-3)' }}>No recent failures</div>
          )}
          {(dash.recent_failures || []).map((f: any, i: number) => (
            <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
              <span style={{ fontSize: 12, fontWeight: 500 }}>{f.task_name}</span>
              <span style={{ fontSize: 10, color: '#ef4444', background: '#ef444422', padding: '2px 7px', borderRadius: 8 }}>failed</span>
            </div>
          ))}
        </SectionCard>
      </div>

      <SectionCard title="Task Coverage">
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 200px), 1fr))', gap: 10 }}>
          {[
            ['Active Tasks', dash.active_tasks, dash.total_tasks, '#22c55e'],
            ['Completed Runs', dash.completed_executions, Math.max(dash.total_executions, 1), '#3b82f6'],
            ['Success Rate', Math.round((dash.completed_executions + dash.failed_executions) > 0 ? (dash.completed_executions / (dash.completed_executions + dash.failed_executions)) * 100 : 0), 100, '#a855f7'],
          ].map(([label, val, max, color]: any) => (
            <div key={label}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 4 }}>
                <span style={{ color: 'var(--text-2)' }}>{label}</span>
                <span style={{ fontWeight: 700, color }}>{val}{label.includes('Rate') ? '%' : ''}</span>
              </div>
              <div style={{ background: 'var(--border)', borderRadius: 3, height: 5 }}>
                <div style={{ background: color, borderRadius: 3, height: 5, width: `${Math.min(100, Math.round((val / Math.max(max, 1)) * 100))}%` }} />
              </div>
            </div>
          ))}
        </div>
      </SectionCard>
    </div>
  );
}

// ─── Task Library ───────────────────────────────────────────────────────────
function TasksTab({ tasks, canManage, collectors, onRefresh, onNew }: { tasks: any[]; canManage: boolean; collectors: string[]; onRefresh: () => void; onNew: () => void }) {
  const [search, setSearch] = useState('');
  const [filterCat, setFilterCat] = useState('');
  const [filterStatus, setFilterStatus] = useState('');
  const [filterSched, setFilterSched] = useState('');
  const [running, setRunning] = useState<number | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<any>(null);
  const [deleting, setDeleting] = useState<number | null>(null);
  const [toast, setToast] = useState('');
  const notify = (m: string) => { setToast(m); setTimeout(() => setToast(''), 3000); };

  const filtered = useMemo(() => tasks.filter(t => {
    if (filterCat && t.category !== filterCat) return false;
    if (filterStatus && (t.enabled ? 'enabled' : 'disabled') !== filterStatus) return false;
    if (filterSched && t.schedule_type !== filterSched) return false;
    if (search) {
      const q = search.toLowerCase();
      return t.name.toLowerCase().includes(q) || t.task_id.toLowerCase().includes(q) || (t.owner || '').toLowerCase().includes(q) || (t.description || '').toLowerCase().includes(q);
    }
    return true;
  }), [tasks, filterCat, filterStatus, filterSched, search]);

  const supported = (kind: string) => collectors.includes(kind) ||
    ['vulnerability_scan', 'collect_cron_jobs', 'collect_kernel_modules'].includes(kind);

  const toggle = async (t: any) => {
    try {
      await steAPI.updateTask(t.id, { enabled: !t.enabled });
      onRefresh();
    } catch (error) { notify(schedulerError(error, 'Failed to update task')); }
  };
  const runNow = async (t: any) => {
    setRunning(t.id);
    try {
      const { data } = await steAPI.runTask(t.id);
      if (data?.status === 'pending_approval') notify('Run is awaiting approval.');
      else if (data?.status === 'failed') notify(data.reason || 'Run failed to dispatch.');
      else notify(`Execution ${data.execution_id} queued.`);
      onRefresh();
    } catch (error) { notify(schedulerError(error, 'Failed to run task')); }
    finally { setRunning(null); }
  };
  const del = async (t: any) => {
    setDeleting(t.id);
    try {
      await steAPI.deleteTask(t.id);
      setConfirmDelete(null);
      onRefresh();
    } catch { notify('Failed to delete task'); }
    finally { setDeleting(null); }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      {toast && <div className="g-card" style={{ padding: '8px 14px', borderLeft: '3px solid var(--accent)', fontSize: 13 }}>{toast}</div>}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <input id="ste-tasks-search" name="ste_tasks_search" className="g-input" placeholder="Search tasks…" value={search} onChange={e => setSearch(e.target.value)} style={{ fontSize: 12, width: 220 }} />
        <select id="ste-tasks-cat" name="ste_tasks_cat" className="g-select" value={filterCat} onChange={e => setFilterCat(e.target.value)} style={{ fontSize: 11 }}>
          <option value="">All Categories</option>
          {CATEGORIES.map(c => <option key={c} value={c}>{c.replace(/_/g, ' ')}</option>)}
        </select>
        <select id="ste-tasks-status" name="ste_tasks_status" className="g-select" value={filterStatus} onChange={e => setFilterStatus(e.target.value)} style={{ fontSize: 11 }}>
          <option value="">All Status</option>
          {['enabled','disabled'].map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <select id="ste-tasks-sched" name="ste_tasks_sched" className="g-select" value={filterSched} onChange={e => setFilterSched(e.target.value)} style={{ fontSize: 11 }}>
          <option value="">All Schedules</option>
          {SCHEDULE_TYPES.map(s => <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>)}
        </select>
        <ActionButton variant="ghost" icon={RefreshCw} onClick={onRefresh} />
        {canManage && <ActionButton variant="primary" icon={Plus} style={{ marginLeft: 'auto' }} onClick={onNew}>New Task</ActionButton>}
      </div>
      <div style={{ fontSize: 11, color: 'var(--text-3)' }}>{filtered.length} of {tasks.length} tasks</div>
      <SectionCard padded={false} className="overflow-x-auto">
        <DataTable<any>
          rows={filtered}
          rowKey={(t: any) => t.id}
          rowStyle={(t: any) => !t.enabled ? { opacity: 0.6 } : undefined}
          emptyState={<EmptyState title="No tasks found" />}
          columns={[
            { key: 'task_id', header: 'Task ID', render: (t: any) => <span style={{ fontSize: 10, fontFamily: 'monospace', color: 'var(--accent)' }}>{t.task_id}</span> },
            { key: 'name', header: 'Name', render: (t: any) => {
              let tags: string[] = [];
              try { tags = JSON.parse(t.tags || '[]'); } catch { tags = []; }
              return (
                <div style={{ maxWidth: 220 }}>
                  <div style={{ fontWeight: 600, fontSize: 13 }}>{t.name}</div>
                  {t.description && <div style={{ fontSize: 11, color: 'var(--text-3)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: 200 }}>{t.description}</div>}
                  {tags.length > 0 && <div style={{ display: 'flex', gap: 3, marginTop: 3, flexWrap: 'wrap' }}>
                    {tags.slice(0, 3).map(tg => <span key={tg} style={{ fontSize: 9, padding: '1px 5px', borderRadius: 3, background: 'var(--border)', color: 'var(--text-3)' }}>{tg}</span>)}
                  </div>}
                </div>
              );
            } },
            { key: 'category', header: 'Category', render: (t: any) => <span style={{ fontSize: 11, color: 'var(--text-2)', textTransform: 'capitalize' }}>{(t.category||'').replace(/_/g,' ')}</span> },
            { key: 'task_type', header: 'Type', render: (t: any) => <span style={{ fontSize: 11, color: 'var(--text-2)', textTransform: 'capitalize' }}>{taskTypeLabel(t.task_type || '')}</span> },
            { key: 'schedule_type', header: 'Schedule', render: (t: any) => (
              <div>
                <div style={{ fontSize: 11, color: 'var(--text-2)', textTransform: 'capitalize' }}>{(t.schedule_type||'').replace(/_/g,' ')}</div>
                {t.cron_expr && <div style={{ fontSize: 10, fontFamily: 'monospace', color: 'var(--text-3)' }}>{t.cron_expr}</div>}
              </div>
            ) },
            { key: 'owner', header: 'Owner', render: (t: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{t.owner || '—'}</span> },
            { key: 'priority', header: 'Priority', render: (t: any) => pill(t.priority || 'medium', PRIORITY_COLOR[t.priority] || '#6b7280') },
            { key: 'enabled', header: 'Status', render: (t: any) => pill(t.enabled ? 'enabled' : 'disabled', t.enabled ? '#22c55e' : '#6b7280') },
            { key: 'last_run_at', header: 'Last Run', render: (t: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{t.last_run_at ? timeAgo(t.last_run_at) : '—'}</span> },
            { key: 'next_run_at', header: 'Next Run', render: (t: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{formatScheduledTime(t.enabled ? t.next_run_at : undefined)}</span> },
            { key: 'runs', header: 'Runs', render: (t: any) => (
              <span style={{ fontSize: 12, color: 'var(--text-2)' }}>
                <span style={{ color: '#22c55e' }}>{t.success_count}</span>
                <span style={{ color: 'var(--text-3)' }}>/</span>
                <span style={{ color: '#ef4444' }}>{t.failure_count}</span>
              </span>
            ) },
            { key: 'actions', header: '', render: (t: any) => canManage && (
              <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                <ActionButton variant="ghost" style={{ fontSize: 10 }} disabled={!t.enabled && !supported(t.task_type)} onClick={() => toggle(t)}>{t.enabled ? 'Pause' : 'Enable'}</ActionButton>
                <ActionButton variant="primary" icon={Play} style={{ fontSize: 10 }} onClick={() => runNow(t)} disabled={running === t.id || !supported(t.task_type)}>
                  {running === t.id ? '…' : 'Run'}
                </ActionButton>
                <ActionButton variant="danger" icon={Trash2} disabled={deleting === t.id} onClick={() => setConfirmDelete(t)} />
              </div>
            ) },
          ]}
        />
      </SectionCard>
      <Modal open={!!confirmDelete} onClose={() => setConfirmDelete(null)} title="Delete Scheduled Task" maxWidth={420}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div style={{ fontSize: 13, color: 'var(--text-2)', lineHeight: 1.5 }}>
            Delete scheduled task <strong>{confirmDelete?.name}</strong>? This action cannot be undone.
          </div>
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <ActionButton variant="ghost" onClick={() => setConfirmDelete(null)} style={{ fontSize: 12 }}>Cancel</ActionButton>
            <ActionButton variant="danger" onClick={() => confirmDelete && del(confirmDelete)} disabled={deleting === confirmDelete?.id} style={{ fontSize: 12 }}>
              {deleting === confirmDelete?.id ? 'Deleting…' : 'Delete Task'}
            </ActionButton>
          </div>
        </div>
      </Modal>
    </div>
  );
}

// ─── Upcoming ──────────────────────────────────────────────────────────────
function UpcomingTab({ items }: { items: any[] }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 4 }}>Upcoming Scheduled Executions</div>
      {items.length === 0 && <EmptyState title="No upcoming executions" />}
      {items.map((u, i) => (
        <div key={i} className="g-card" style={{ padding: '14px 18px', display: 'flex', alignItems: 'center', gap: 16 }}>
          <Clock className="h-5 w-5 shrink-0" style={{ color: 'var(--accent)' }} />
          <div style={{ flex: 1 }}>
            <div style={{ fontWeight: 600, fontSize: 13 }}>{u.name}</div>
            <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 2 }}>
              <span style={{ marginRight: 12 }}>Category: {(u.category||'').replace(/_/g,' ')}</span>
              <span style={{ marginRight: 12 }}>Type: {taskTypeLabel(u.task_type || '')}</span>
              {u.owner && <span>Owner: {u.owner}</span>}
            </div>
            {u.cron_expr && <div style={{ fontSize: 10, fontFamily: 'monospace', color: 'var(--text-3)', marginTop: 3 }}>{u.cron_expr}</div>}
          </div>
          <div style={{ textAlign: 'right' }}>
            <div style={{ fontSize: 14, fontWeight: 700, color: 'var(--accent)' }}>{formatScheduledTime(u.next_run_at)}</div>
            {Date.parse(u.next_run_at) <= Date.now() && <div className="text-xs" style={{ color: 'var(--text-3)' }}>Overdue</div>}
          </div>
          {pill(u.priority || 'medium', PRIORITY_COLOR[u.priority] || '#6b7280')}
        </div>
      ))}
    </div>
  );
}

// ─── Execution History ─────────────────────────────────────────────────────
function HistoryTab({ execs }: { execs: any[] }) {
  const [filterStatus, setFilterStatus] = useState('');
  const [filterTrigger, setFilterTrigger] = useState('');
  const [search, setSearch] = useState('');

  const filtered = useMemo(() => execs.filter(e => {
    if (filterStatus && e.status !== filterStatus) return false;
    if (filterTrigger && e.trigger !== filterTrigger) return false;
    if (search) {
      const q = search.toLowerCase();
      return e.task_name.toLowerCase().includes(q) || e.execution_id.toLowerCase().includes(q) || (e.executed_by||'').toLowerCase().includes(q);
    }
    return true;
  }), [execs, filterStatus, filterTrigger, search]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <input id="ste-history-search" name="ste_history_search" className="g-input" placeholder="Search executions…" value={search} onChange={e => setSearch(e.target.value)} style={{ fontSize: 12, width: 220 }} />
        <select id="ste-history-status" name="ste_history_status" className="g-select" value={filterStatus} onChange={e => setFilterStatus(e.target.value)} style={{ fontSize: 11 }}>
          <option value="">All Status</option>
          {['running','completed','failed','cancelled'].map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <select id="ste-history-trigger" name="ste_history_trigger" className="g-select" value={filterTrigger} onChange={e => setFilterTrigger(e.target.value)} style={{ fontSize: 11 }}>
          <option value="">All Triggers</option>
          {['scheduled','manual','alert','incident','playbook'].map(t => <option key={t} value={t}>{t}</option>)}
        </select>
        <span style={{ fontSize: 11, color: 'var(--text-3)', marginLeft: 'auto' }}>{filtered.length} results</span>
      </div>
      <SectionCard padded={false}>
        <DataTable<any>
          rows={filtered}
          rowKey={(e: any) => e.id}
          emptyState={<EmptyState title="No executions found" />}
          columns={[
            { key: 'execution_id', header: 'Execution ID', render: (e: any) => <span style={{ fontSize: 10, fontFamily: 'monospace', color: 'var(--accent)' }}>{e.execution_id}</span> },
            { key: 'task_name', header: 'Task Name', render: (e: any) => <span style={{ fontSize: 13, fontWeight: 500 }}>{e.task_name}</span> },
            { key: 'start_time', header: 'Start Time', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{timeAgo(e.start_time)}</span> },
            { key: 'end_time', header: 'End Time', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{e.end_time ? timeAgo(e.end_time) : '—'}</span> },
            { key: 'duration', header: 'Duration', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-2)' }}>{e.duration ? `${(e.duration/1000).toFixed(1)}s` : '—'}</span> },
            { key: 'status', header: 'Status', render: (e: any) => pill(e.status, STATUS_COLOR[e.status] || '#6b7280') },
            { key: 'trigger', header: 'Trigger', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-2)', textTransform: 'capitalize' }}>{e.trigger}</span> },
            { key: 'executed_by', header: 'Executed By', render: (e: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{e.executed_by}</span> },
            { key: 'targets', header: 'Targets', render: (e: any) => (
              <span style={{ fontSize: 11 }}>
                <span style={{ color: '#22c55e' }}>{e.success_count || 0}✓</span>
                {' '}
                <span style={{ color: '#ef4444' }}>{e.failure_count || 0}✗</span>
              </span>
            ) },
            { key: 'exit_code', header: '', render: (e: any) => (
              e.exit_code !== undefined && e.exit_code !== null ? (
                <span style={{ fontFamily: 'monospace', fontSize: 10, color: e.exit_code === 0 ? '#22c55e' : '#ef4444' }}>exit:{e.exit_code}</span>
              ) : null
            ) },
          ]}
        />
      </SectionCard>
    </div>
  );
}

// ─── Approvals ─────────────────────────────────────────────────────────────
function ApprovalsTab({ approvals, canManage, onRefresh }: { approvals: any[]; canManage: boolean; onRefresh: () => void }) {
  const [deciding, setDeciding] = useState<number | null>(null);
  const [notes, setNotes] = useState<Record<number, string>>({});
  const [toast, setToast] = useState('');
  const notify = (m: string) => { setToast(m); setTimeout(() => setToast(''), 3000); };

  const decide = async (id: number, decision: string) => {
    setDeciding(id);
    try {
      const { data } = await steAPI.decideApproval(id, { decision, note: notes[id] ?? '' });
      notify(data?.status === 'failed' ? data.reason || 'Approved run failed to dispatch.' : `Task ${decision}`);
      onRefresh();
    } catch (error) { notify(schedulerError(error, 'Decision failed')); }
    finally { setDeciding(null); }
  };

  const pending = approvals.filter(a => a.status === 'pending');
  const past = approvals.filter(a => a.status !== 'pending');

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {toast && <div className="g-card" style={{ padding: '8px 14px', borderLeft: '3px solid var(--accent)', fontSize: 13 }}>{toast}</div>}
      <div>
        <div style={{ fontWeight: 600, marginBottom: 12 }}>Pending Approval ({pending.length})</div>
        {pending.length === 0 && <EmptyState title="No pending approvals" />}
        {pending.map(a => (
          <div key={a.id} className="g-card" style={{ padding: 16, marginBottom: 10, borderLeft: '3px solid #f97316' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8 }}>
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>{a.task_name}</div>
                <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 2 }}>
                  Requested by <strong>{a.requester}</strong> · {timeAgo(a.created_at)}
                  {a.policy && <span> · Policy: {a.policy.replace(/_/g,' ')}</span>}
                </div>
              </div>
              {pill('pending', '#f97316')}
            </div>
            {a.reason && <div style={{ fontSize: 12, color: 'var(--text-2)', marginBottom: 10, fontStyle: 'italic' }}>&quot;{a.reason}&quot;</div>}
            {canManage && <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
              <input id={`ste-approval-note-${a.id}`} name={`ste_approval_note_${a.id}`} className="g-input" placeholder="Decision note (optional)…" value={notes[a.id] ?? ''} onChange={e => setNotes({ ...notes, [a.id]: e.target.value })} style={{ fontSize: 11, flex: 1 }} />
              <ActionButton variant="primary" icon={Check} style={{ fontSize: 11 }} onClick={() => decide(a.id, 'approved')} disabled={deciding === a.id}>Approve</ActionButton>
              <ActionButton variant="danger" icon={X} style={{ fontSize: 11 }} onClick={() => decide(a.id, 'rejected')} disabled={deciding === a.id}>Reject</ActionButton>
            </div>}
          </div>
        ))}
      </div>
      {past.length > 0 && (
        <SectionCard title="Past Decisions" padded={false}>
          <DataTable<any>
            rows={past}
            rowKey={(a: any) => a.id}
            columns={[
              { key: 'task_name', header: 'Task', render: (a: any) => <span style={{ fontSize: 13, fontWeight: 500 }}>{a.task_name}</span> },
              { key: 'requester', header: 'Requester', render: (a: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{a.requester}</span> },
              { key: 'approver', header: 'Approver', render: (a: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{a.approver || '—'}</span> },
              { key: 'status', header: 'Decision', render: (a: any) => pill(a.status, STATUS_COLOR[a.status] || '#6b7280') },
              { key: 'decision_note', header: 'Note', render: (a: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', fontStyle: 'italic' }}>{a.decision_note || '—'}</span> },
              { key: 'decided_at', header: 'Date', render: (a: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{a.decided_at ? timeAgo(a.decided_at) : '—'}</span> },
            ]}
          />
        </SectionCard>
      )}
    </div>
  );
}

// ─── Notifications ─────────────────────────────────────────────────────────
function NotificationsTab({ notifications, onMarkRead, markingRead }: { notifications: any[]; onMarkRead?: () => void; markingRead: boolean }) {
  const unread = notifications.filter(n => !n.read).length;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div style={{ fontWeight: 600 }}>Notifications {unread > 0 && <span style={{ fontSize: 11, background: '#3b82f622', color: '#3b82f6', borderRadius: 10, padding: '1px 8px', marginLeft: 6 }}>{unread} unread</span>}</div>
        {unread > 0 && onMarkRead && <ActionButton variant="ghost" style={{ fontSize: 11 }} onClick={onMarkRead} disabled={markingRead}>Mark all read</ActionButton>}
      </div>
      {notifications.length === 0 && <EmptyState title="No notifications" />}
      {notifications.map(n => (
        <div key={n.id} className="g-card" style={{ padding: '12px 16px', display: 'flex', gap: 12, alignItems: 'flex-start', opacity: n.read ? 0.6 : 1, borderLeft: `3px solid ${SEVERITY_COLOR[n.severity] || '#6b7280'}` }}>
          <Bell className="h-4 w-4 shrink-0" style={{ color: SEVERITY_COLOR[n.severity] || '#6b7280', marginTop: 2 }} />
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 13, fontWeight: n.read ? 400 : 600 }}>{n.message}</div>
            <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 3 }}>
              {n.task_name && <span>{n.task_name} · </span>}
              <span style={{ textTransform: 'capitalize' }}>{n.event_type?.replace(/_/g,' ')}</span>
              {' · '}{timeAgo(n.created_at)}
            </div>
          </div>
          {pill(n.severity, SEVERITY_COLOR[n.severity] || '#6b7280')}
        </div>
      ))}
    </div>
  );
}

// ─── Analytics ─────────────────────────────────────────────────────────────
function AnalyticsTab({ data }: { data: any }) {
  if (!data) return <div style={{ padding: 40, textAlign: 'center', color: 'var(--text-3)' }}>Loading analytics…</div>;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
        <MetricCard label="Completed Executions" value={data.total_completed}                         color="#22c55e" />
        <MetricCard label="Failed Executions"     value={data.total_failed}                           color="#ef4444" />
        <MetricCard label="Success Rate"          value={`${(data.success_rate||0).toFixed(1)}%`}     color="#a855f7" />
        <MetricCard label="Avg Duration"          value={`${((data.avg_duration_ms||0)/1000).toFixed(1)}s`} color="#f97316" />
        <MetricCard label="Completed Run Time" value={`${(data.completed_runtime_hours ?? data.automation_hours ?? 0).toFixed(1)}h`} color="#06b6d4" />
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 300px), 1fr))', gap: 16 }}>
        <SectionCard title="Executions by Category">
          {(!data.by_category || data.by_category.length === 0) && <div style={{ fontSize: 13, color: 'var(--text-3)' }}>No execution data yet</div>}
          {(data.by_category || []).map((c: any) => (
            <div key={c.category} style={{ marginBottom: 10 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 3 }}>
                <span style={{ color: 'var(--text-2)', textTransform: 'capitalize' }}>{(c.category||'').replace(/_/g,' ')}</span>
                <div style={{ display: 'flex', gap: 10 }}>
                  <span style={{ fontWeight: 700, color: '#3b82f6' }}>{c.total} runs</span>
                  <span style={{ color: '#22c55e' }}>{(c.success_rate||0).toFixed(0)}% success</span>
                </div>
              </div>
              <div style={{ background: 'var(--border)', borderRadius: 3, height: 5 }}>
                <div style={{ background: c.success_rate > 80 ? '#22c55e' : c.success_rate > 50 ? '#f97316' : '#ef4444', borderRadius: 3, height: 5, width: `${c.success_rate||0}%` }} />
              </div>
            </div>
          ))}
        </SectionCard>
        <SectionCard title="Most Executed Task Types">
          {(!data.by_task_type || data.by_task_type.length === 0) && <div style={{ fontSize: 13, color: 'var(--text-3)' }}>No execution data yet</div>}
          {(data.by_task_type || []).map((t: any, i: number) => (
            <div key={t.task_type} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 0', borderBottom: '1px solid var(--border)' }}>
              <span style={{ fontSize: 12, color: 'var(--text-2)', textTransform: 'capitalize' }}>
                <span style={{ fontFamily: 'monospace', fontSize: 10, color: 'var(--text-3)', marginRight: 6 }}>#{i+1}</span>
                {taskTypeLabel(t.task_type || '')}
              </span>
              <span style={{ fontWeight: 700, color: 'var(--accent)' }}>{t.executions}</span>
            </div>
          ))}
        </SectionCard>
      </div>
    </div>
  );
}

// ─── Audit Trail ───────────────────────────────────────────────────────────
function AuditTab({ items }: { items: any[] }) {
  return (
    <SectionCard padded={false}>
      <DataTable<any>
        rows={items}
        rowKey={(a: any) => a.id}
        emptyState={<EmptyState title="No audit events" />}
        columns={[
          { key: 'created_at', header: 'Time', render: (a: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{timeAgo(a.created_at)}</span> },
          { key: 'task_name', header: 'Task', render: (a: any) => <span style={{ fontSize: 12, fontWeight: 500 }}>{a.task_name || a.task_id || '—'}</span> },
          { key: 'action', header: 'Action', render: (a: any) => pill(a.action, ACTION_COLOR[a.action] || '#6b7280') },
          { key: 'actor', header: 'Actor', render: (a: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{a.actor}</span> },
          { key: 'details', header: 'Details', render: (a: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', fontStyle: 'italic' }}>{a.details || '—'}</span> },
        ]}
      />
    </SectionCard>
  );
}

// ─── AI Assistant ──────────────────────────────────────────────────────────
function AIPanel({ onClose }: { onClose: () => void }) {
  const [input, setInput] = useState('');
  const [response, setResponse] = useState('');
  const [loading, setLoading] = useState(false);
  const actions = [
    { id: 'generate_schedule', label: 'Generate Schedule' },
    { id: 'optimize_schedule', label: 'Optimize Schedule' },
    { id: 'detect_conflicts', label: 'Detect Conflicts' },
    { id: 'recommend_windows', label: 'Recommend Windows' },
    { id: 'explain_purpose', label: 'Explain Task Purpose' },
  ];
  const ask = async (action: string) => {
    setLoading(true);
    try {
      const r = await steAPI.ai({ action, context: input });
      setResponse((r.data as any)?.response || '');
    } catch { setResponse('AI assistant unavailable.'); }
    finally { setLoading(false); }
  };
  return (
    <>
      <div onClick={onClose} style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.35)', zIndex: 99 }} />
      <div style={{ position: 'fixed', top: 0, right: 0, bottom: 0, width: 'min(420px, 100vw)', background: 'var(--glass-bg)', borderLeft: '1px solid var(--border)', zIndex: 100, display: 'flex', flexDirection: 'column', boxShadow: '-4px 0 24px rgba(0,0,0,0.3)' }}>
        <div style={{ padding: '16px 20px', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span className="flex items-center gap-2" style={{ fontWeight: 700, fontSize: 14 }}>
            <Sparkles className="h-4 w-4" style={{ color: 'var(--accent)' }} /> AI Schedule Assistant
          </span>
          <ActionButton variant="ghost" icon={X} onClick={onClose} />
        </div>
        <div style={{ padding: 16, flex: 1, display: 'flex', flexDirection: 'column', gap: 12, overflow: 'auto' }}>
          <textarea id="ste-ai-input" name="ste_ai_input" className="g-input" placeholder="Describe your task, environment, or paste a config…" value={input} onChange={e => setInput(e.target.value)} style={{ fontSize: 12, minHeight: 80, resize: 'vertical' }} />
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {actions.map(a => (
              <ActionButton key={a.id} variant="ghost" style={{ fontSize: 11, justifyContent: 'flex-start' }} onClick={() => ask(a.id)} disabled={loading}>
                {a.label}
              </ActionButton>
            ))}
          </div>
          {loading && <div style={{ fontSize: 12, color: 'var(--text-3)', textAlign: 'center', padding: 12 }}>Analyzing…</div>}
          {response && (
            <div className="g-card" style={{ padding: 14, fontSize: 13, color: 'var(--text-1)', lineHeight: 1.7, whiteSpace: 'pre-wrap' }}>
              {response}
            </div>
          )}
        </div>
      </div>
    </>
  );
}

// ─── New Task Modal ─────────────────────────────────────────────────────────
function NewTaskModal({ collectors, onClose, onCreated }: { collectors: string[]; onClose: () => void; onCreated: () => void }) {
  const [form, setForm] = useState({
    name: '', description: '', task_type: collectors[0] ?? '', schedule_type: 'cron',
    cron_expr: '0 2 * * *', run_at: '', target_type: 'all', requires_approval: false,
  });
  const [agents, setAgents] = useState<Pick<Agent, 'id' | 'hostname' | 'platform_category'>[]>([]);
  const [targets, setTargets] = useState<number[]>([]);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [targetError, setTargetError] = useState(false);
  const set = <K extends keyof typeof form>(key: K, value: typeof form[K]) => setForm(previous => ({ ...previous, [key]: value }));
  const requiresTargets = form.target_type !== 'all';
  useEffect(() => {
    if (!requiresTargets) return;
    let active = true;
    setTargetError(false);
    agentsAPI.getEnrolled().then(({ data }) => {
      if (!active) return;
      setAgents(data.filter(agent => ['linux', 'windows'].includes(agent.platform_category ?? '')));
    }).catch(() => { if (active) setTargetError(true); });
    return () => { active = false; };
  }, [requiresTargets]);

  async function save(event: React.FormEvent) {
    event.preventDefault();
    setSaving(true);
    setError('');
    try {
      await steAPI.createTask({
        ...form,
        run_at: form.schedule_type === 'one_time' ? new Date(form.run_at).toISOString() : undefined,
        target_ids: JSON.stringify(requiresTargets ? targets : []),
      });
      onCreated();
      onClose();
    } catch (error) {
      setError(schedulerError(error, 'Unable to create schedule.'));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal open onClose={onClose} title="New Scheduled Task" maxWidth={560}>
      <form className="space-y-4" onSubmit={save}>
        <label className="block text-xs">Name
          <input id="ste-new-name" name="ste_new_name" className="g-input w-full mt-1" value={form.name} onChange={e => set('name', e.target.value)} required maxLength={255} />
        </label>
        <label className="block text-xs">Description
          <textarea id="ste-new-desc" name="ste_new_desc" className="g-input w-full mt-1" value={form.description} onChange={e => set('description', e.target.value)} />
        </label>
        <label className="block text-xs">Inventory collector
          <select id="ste-new-type" name="ste_new_type" className="g-select w-full mt-1" value={form.task_type} onChange={e => set('task_type', e.target.value)} required>
            {collectors.map(kind => <option key={kind} value={kind}>{taskTypeLabel(kind)}</option>)}
          </select>
        </label>
        <label className="block text-xs">Schedule
          <select id="ste-new-sched" name="ste_new_sched" className="g-select w-full mt-1" value={form.schedule_type} onChange={e => set('schedule_type', e.target.value)}>
            {SCHEDULE_TYPES.map(kind => <option key={kind} value={kind}>{kind.replace(/_/g, ' ')}</option>)}
          </select>
        </label>
        {form.schedule_type === 'cron' && <div>
          <label className="block text-xs">Cron expression (UTC)
            <input id="ste-new-cron" name="ste_new_cron" className="g-input w-full mt-1 mono" value={form.cron_expr} onChange={e => set('cron_expr', e.target.value)} required />
          </label>
          <div className="flex flex-wrap gap-2 mt-1">
            {CRON_PRESETS.map(preset => <button type="button" key={preset.value} className="g-btn g-btn-ghost text-xs" onClick={() => set('cron_expr', preset.value)}>{preset.label}</button>)}
          </div>
        </div>}
        {form.schedule_type === 'one_time' && <label className="block text-xs">Run at (local time)
          <input id="ste-new-runat" name="ste_new_runat" type="datetime-local" className="g-input w-full mt-1" value={form.run_at} onChange={e => set('run_at', e.target.value)} required />
        </label>}
        <label className="block text-xs">Target
          <select id="ste-new-target-type" name="ste_new_target_type" className="g-select w-full mt-1" aria-label="Target" value={form.target_type} onChange={e => { set('target_type', e.target.value); setTargets([]); }}>
            <option value="all">All enrolled desktop endpoints</option>
            <option value="single_endpoint">One endpoint</option>
            <option value="multiple_endpoints">Selected endpoints</option>
          </select>
        </label>
        {requiresTargets && <label className="block text-xs">Endpoints
          <select id="ste-new-endpoints" name="ste_new_endpoints" className="g-select w-full mt-1" aria-label="Endpoints" value={form.target_type === 'multiple_endpoints' ? targets.map(String) : String(targets[0] ?? '')}
            onChange={e => setTargets(Array.from(e.target.selectedOptions, option => Number(option.value)).filter(id => id > 0))}
            multiple={form.target_type === 'multiple_endpoints'} required>
            {form.target_type === 'single_endpoint' && <option value="">Select an endpoint</option>}
            {agents.map(agent => <option key={agent.id} value={agent.id}>{agent.hostname} ({agent.platform_category}, #{agent.id})</option>)}
          </select>
        </label>}
        {targetError && requiresTargets && <p className="text-xs" role="alert">Could not load eligible endpoints.</p>}
        <label className="flex gap-2 text-xs"><input id="ste-new-approval" name="ste_new_approval" type="checkbox" checked={form.requires_approval}
          onChange={e => set('requires_approval', e.target.checked)} /> Require approval before each run</label>
        {error && <p className="text-xs" role="alert">{error}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" className="g-btn g-btn-ghost" onClick={onClose}>Cancel</button>
          <button type="submit" className="g-btn g-btn-primary" disabled={saving || !form.task_type || (requiresTargets && targets.length === 0)}>
            {saving ? 'Creating…' : 'Create Task'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

const schedulerReads = {
  dashboard: steAPI.getDashboard,
  tasks: steAPI.getTasks,
  upcoming: steAPI.getUpcoming,
  history: steAPI.getExecutions,
  approvals: steAPI.getApprovals,
  notifications: steAPI.getNotifications,
  analytics: steAPI.getAnalytics,
  audit: steAPI.getAudit,
  options: steAPI.getOptions,
};
type SchedulerRead = keyof typeof schedulerReads;
type SchedulerRecord = Record<string, unknown>;
type SchedulerSnapshot = { data?: SchedulerRecord | SchedulerRecord[]; loading: boolean; failed: boolean };

function isSchedulerRecord(value: unknown): value is SchedulerRecord {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function schedulerData(key: SchedulerRead, value: unknown) {
  if (key === 'options') {
    if (isSchedulerRecord(value) && typeof value.can_manage === 'boolean' && Array.isArray(value.collectors) &&
      value.collectors.every(collector => typeof collector === 'string')) return value;
  } else if (key === 'dashboard' || key === 'analytics') {
    if (isSchedulerRecord(value) && typeof value[key === 'dashboard' ? 'total_tasks' : 'total_completed'] === 'number') return value;
  } else if (Array.isArray(value) && value.every(isSchedulerRecord)) {
    return value;
  }
  throw new Error('Invalid scheduler response');
}

export default function ScheduledTasksPage() {
  const { profile } = useUser();
  const canWrite = profile?.role !== 'viewer';
  const [tab, setTab] = useState<Tab>('dashboard');
  const [snapshots, setSnapshots] = useState<Partial<Record<SchedulerRead, SchedulerSnapshot>>>({});
  const pending = useRef(new Map<SchedulerRead, AbortController>());
  const [showNew, setShowNew] = useState(false);
  const [showAI, setShowAI] = useState(false);
  const [toast, setToast] = useState('');
  const [markingRead, setMarkingRead] = useState(false);
  const notify = (message: string) => setToast(message);

  const load = useCallback(async (key: SchedulerRead, replace = false) => {
    const requests = pending.current;
    if (requests.has(key) && !replace) return;
    requests.get(key)?.abort();
    const controller = new AbortController();
    requests.set(key, controller);
    setSnapshots(previous => ({ ...previous, [key]: { data: previous[key]?.data, loading: true, failed: false } }));
    try {
      const { data } = await schedulerReads[key](controller.signal);
      if (controller.signal.aborted) return;
      const value = schedulerData(key, data);
      setSnapshots(previous => ({ ...previous, [key]: { data: value, loading: false, failed: false } }));
    } catch {
      if (controller.signal.aborted) return;
      setSnapshots(previous => ({
        ...previous, [key]: { data: key === 'options' ? undefined : previous[key]?.data, loading: false, failed: true },
      }));
    } finally {
      if (requests.get(key) === controller) requests.delete(key);
    }
  }, []);

  useEffect(() => {
    const requests = pending.current;
    void load('options');
    return () => {
      for (const request of requests.values()) request.abort();
      requests.clear();
    };
  }, [load]);

  useEffect(() => {
    if (tab !== 'reports') void load(tab);
  }, [tab, load]);

  const rows = (key: SchedulerRead) => {
    const data = snapshots[key]?.data;
    return Array.isArray(data) ? data : [];
  };
  const dashboard = snapshots.dashboard?.data;
  const historyRunning = rows('history').some(run => run.status === 'running');
  useEffect(() => {
    if (tab !== 'history' || !historyRunning) return;
    const interval = window.setInterval(() => {
      if (document.visibilityState === 'visible') void load('history');
    }, 15000);
    return () => window.clearInterval(interval);
  }, [tab, historyRunning, load]);

  const capabilities = snapshots.options?.data;
  const canManage = isSchedulerRecord(capabilities) && capabilities.can_manage === true;
  const collectors: string[] = isSchedulerRecord(capabilities) && Array.isArray(capabilities.collectors) ? capabilities.collectors : [];
  const section = tab === 'reports' ? undefined : snapshots[tab];
  const sectionLabel = TABS.find(item => item.key === tab)?.label.toLowerCase();
  const refreshActive = () => {
    void load('options', true);
    if (tab !== 'reports') void load(tab, true);
  };
  const markRead = async () => {
    setMarkingRead(true);
    try {
      await steAPI.markNotificationsRead();
      void load('notifications', true);
      void load('dashboard', true);
    } catch (error) {
      notify(schedulerError(error, 'Could not mark scheduler notifications as read.'));
    } finally {
      setMarkingRead(false);
    }
  };
  const tabsWithCount = TABS.map(item => {
    if (item.key !== 'approvals' && item.key !== 'notifications') return item;
    const snapshot = snapshots[item.key];
    const latest =
      item.key === 'approvals' ? rows('approvals').filter(a => a.status === 'pending').length
        : rows('notifications').filter(n => n.read === false).length;
    const field = item.key === 'approvals' ? 'pending_approvals' : 'unread_notifications';
    const summary = isSchedulerRecord(dashboard) ? dashboard[field] : undefined;
    const count = snapshot?.failed ? undefined :
      (snapshot?.data ? latest : !snapshots.dashboard?.failed && typeof summary === 'number' ? summary : undefined);
    return { ...item, count: count || undefined };
  });

  return (
    <RootLayout
      title="Scheduled Tasks"
      subtitle="Manage automation schedules configured in Xcloak"
      onRefresh={refreshActive}
      refreshing={!!section?.loading}
      actions={
        <div style={{ display: 'flex', gap: 8 }}>
          {canWrite && <ActionButton variant="ghost" icon={Sparkles} style={{ fontSize: 11 }} onClick={() => setShowAI(v => !v)}>AI Assistant</ActionButton>}
          {canManage && <ActionButton variant="primary" icon={Plus} style={{ fontSize: 11 }} onClick={() => setShowNew(true)}>New Task</ActionButton>}
        </div>
      }
    >
      {snapshots.options?.failed && <div className="mb-3 flex items-center gap-2 text-xs" role="alert">
        <span>Could not load scheduler permissions.</span>
        <ActionButton onClick={() => void load('options', true)}>Retry permissions</ActionButton>
      </div>}
      {toast && <div className="fixed bottom-5 right-5 z-50 g-panel px-4 py-3 text-sm flex items-center gap-2" role="status">
        {toast}<button className="g-btn g-btn-ghost" aria-label="Dismiss message" onClick={() => setToast('')}><X className="h-4 w-4" /></button>
      </div>}

      <div className="mb-5 border-b pb-2" style={{ borderColor: 'var(--border)' }}>
        <TabBar tabs={tabsWithCount} active={tab} onChange={key => setTab(key as Tab)} />
      </div>

      {tab !== 'reports' && section?.failed && <div className="mb-3 flex items-center gap-2 text-xs" role="alert">
        <span>Could not load {sectionLabel}.{section.data && ' Showing the last successful response.'}</span>
        <ActionButton onClick={() => void load(tab, true)}>Retry {sectionLabel}</ActionButton>
      </div>}
      {tab !== 'reports' && !section?.data && !section?.failed && <p className="text-xs" role="status">Loading {sectionLabel}…</p>}
      {section?.data && <>
        {tab === 'dashboard' && <DashboardTab dash={section.data} onTabChange={setTab} />}
        {tab === 'tasks' && <TasksTab tasks={rows('tasks')} collectors={collectors} canManage={canManage && !section.failed} onRefresh={() => {
          void load('tasks', true);
          void load('dashboard', true);
        }} onNew={() => setShowNew(true)} />}
        {tab === 'upcoming' && <UpcomingTab items={rows('upcoming')} />}
        {tab === 'history' && <HistoryTab execs={rows('history')} />}
        {tab === 'approvals' && <ApprovalsTab approvals={rows('approvals')} canManage={canManage && !section.failed} onRefresh={() => {
          void load('approvals', true);
          void load('dashboard', true);
        }} />}
        {tab === 'notifications' && <NotificationsTab notifications={rows('notifications')} onMarkRead={canManage && !section.failed ? markRead : undefined} markingRead={markingRead} />}
        {tab === 'analytics' && <AnalyticsTab data={section.data} />}
        {tab === 'audit' && <AuditTab items={rows('audit')} />}
      </>}
      {tab === 'reports' && (
        isSchedulerRecord(capabilities) && capabilities.can_generate_reports === false
          ? <EmptyState title="Scheduler reports require a connected tenant" />
          : <SchedulerReports canExportAudit={isSchedulerRecord(capabilities) && capabilities.can_export_audit === true} />
      )}

      {showNew && canManage && <NewTaskModal collectors={collectors} onClose={() => setShowNew(false)} onCreated={() => {
        void load('tasks', true);
        void load('dashboard', true);
        notify('Task created');
      }} />}
      {showAI && <AIPanel onClose={() => setShowAI(false)} />}
    </RootLayout>
  );
}
