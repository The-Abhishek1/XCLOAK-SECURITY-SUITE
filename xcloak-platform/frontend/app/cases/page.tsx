'use client';
import { showToast } from '@/lib/toast';
import { useState, useEffect, useRef, useCallback } from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { Pagination } from '@/components/ui/Pagination';
import { LinkedAlerts } from '@/components/cases/LinkedAlerts';
import { casesAPI, authAPI } from '@/lib/api';
import { timeAgo } from '@/lib/utils';
import { MetricCard, DataTable, SectionCard, TabBar, ActionButton } from '@/components/design-system';
import {
  LayoutDashboard, Briefcase, CheckSquare, Fingerprint, StickyNote, History, BarChart3, Sparkles,
  HardDrive, ScrollText, Network, FileText, KeyRound, Image as ImageIcon, Calendar, FolderOpen,
  Check, AlertTriangle, Zap, Hourglass, Square, X,
} from 'lucide-react';

type Tab = 'overview' | 'cases' | 'tasks' | 'evidence' | 'notebook' | 'timeline' | 'analytics' | 'response';

const TAB_LABELS: Record<Tab, string> = {
  overview:  'Dashboard',
  cases:     'Cases',
  tasks:     'Tasks',
  evidence:  'Evidence',
  notebook:  'Notebook',
  timeline:  'Timeline',
  analytics: 'Analytics',
  response:  'Response & AI',
};
const TAB_ICONS: Record<Tab, any> = {
  overview: LayoutDashboard, cases: Briefcase, tasks: CheckSquare, evidence: Fingerprint,
  notebook: StickyNote, timeline: History, analytics: BarChart3, response: Sparkles,
};

const SEV_COLOR: Record<string, string> = {
  critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#22c55e',
};
const STATUS_COLOR: Record<string, string> = {
  open: '#3b82f6', investigating: '#3b82f6', in_progress: '#f97316', waiting_approval: '#a855f7',
  escalated: '#ef4444', resolved: '#22c55e', closed: '#22c55e',
};
const STATUS_LABEL: Record<string, string> = {
  open: 'Open', investigating: 'Investigating', in_progress: 'In Progress', waiting_approval: 'Awaiting Approval',
  escalated: 'Escalated', resolved: 'Resolved', closed: 'Closed',
};
const TASK_STATUS_COLOR: Record<string, string> = {
  pending: '#6b7280', in_progress: '#f97316', done: '#22c55e', blocked: '#ef4444',
};
const EV_TYPE_ICON: Record<string, any> = {
  memory_dump: HardDrive, log: ScrollText, pcap: Network, file: FileText,
  registry: KeyRound, screenshot: ImageIcon, timeline: Calendar,
};
const TL_TYPE_COLOR: Record<string, string> = {
  case_created: '#3b82f6', assigned: '#6366f1', evidence_added: '#22c55e',
  ioc_found: '#ef4444', response_action: '#f97316', escalated: '#ef4444',
  approval_requested: '#a855f7', comment: '#6b7280', task_completed: '#22c55e',
};

function EvidenceIcon({ type, size = 14 }: { type: string; size?: number }) {
  const Icon = EV_TYPE_ICON[type] || FolderOpen;
  return <Icon style={{ width: size, height: size }} />;
}

// ── Overview ──────────────────────────────────────────────────────────────────
function OverviewTab({ dash }: { dash: any }) {
  if (!dash) return <div style={{ color: 'var(--text-3)', padding: '2rem' }}>Loading…</div>;
  const cards = [
    { label: 'Open',              value: dash.open,             color: '#3b82f6' },
    { label: 'In Progress',       value: dash.in_progress,      color: '#f97316' },
    { label: 'Awaiting Approval', value: dash.waiting_approval, color: '#a855f7' },
    { label: 'Escalated',         value: dash.escalated,        color: '#ef4444' },
    { label: 'Closed',            value: dash.closed,           color: '#22c55e' },
    { label: 'SLA Breach',        value: dash.sla_breach,       color: '#ef4444' },
    { label: 'SLA Warning',       value: dash.sla_warning,      color: '#eab308' },
    { label: 'Avg Resolution',    value: dash.resolution_samples > 0 ? `${dash.avg_resolution_h}h` : '—', color: '#6366f1' },
  ];
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap' }}>
        {cards.map(c => <MetricCard key={c.label} label={c.label} value={c.value} color={c.color} />)}
      </div>
      <SectionCard title="Analyst Workload">
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
          {(dash.analyst_workload || []).map((a: any) => (
            <div key={a.analyst} style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
              <span style={{ minWidth: '90px', fontSize: '0.85rem', fontFamily: 'monospace' }}>{a.analyst}</span>
              <div style={{ display: 'flex', gap: '4px', flex: 1 }}>
                {a.open > 0 && <div style={{ width: `${a.open * 24}px`, height: '20px', background: '#3b82f6', borderRadius: '3px', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '0.7rem', color: '#fff', fontWeight: 600 }}>{a.open}</div>}
                {a.in_progress > 0 && <div style={{ width: `${a.in_progress * 24}px`, height: '20px', background: '#f97316', borderRadius: '3px', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '0.7rem', color: '#fff', fontWeight: 600 }}>{a.in_progress}</div>}
                {a.closed > 0 && <div style={{ width: `${Math.min(a.closed * 12, 120)}px`, height: '20px', background: 'rgba(34,197,94,0.3)', borderRadius: '3px', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '0.7rem', color: '#22c55e', fontWeight: 600 }}>{a.closed}</div>}
              </div>
              <div style={{ display: 'flex', gap: '0.5rem', fontSize: '0.72rem', color: 'var(--text-3)' }}>
                <span style={{ color: '#3b82f6' }}>{a.open} open</span>
                <span style={{ color: '#f97316' }}>{a.in_progress} active</span>
                <span style={{ color: '#22c55e' }}>{a.closed} closed</span>
              </div>
            </div>
          ))}
        </div>
        <div style={{ display: 'flex', gap: '1rem', marginTop: '0.75rem', fontSize: '0.72rem', color: 'var(--text-3)' }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: '4px' }}><span style={{ width: '10px', height: '10px', background: '#3b82f6', borderRadius: '2px', display: 'inline-block' }} /> Open</span>
          <span style={{ display: 'flex', alignItems: 'center', gap: '4px' }}><span style={{ width: '10px', height: '10px', background: '#f97316', borderRadius: '2px', display: 'inline-block' }} /> In Progress</span>
          <span style={{ display: 'flex', alignItems: 'center', gap: '4px' }}><span style={{ width: '10px', height: '10px', background: '#22c55e', borderRadius: '2px', display: 'inline-block' }} /> Closed</span>
        </div>
      </SectionCard>
    </div>
  );
}

// ── Cases List ─────────────────────────────────────────────────────────────────
function CasesTab({ selectedCase, onSelect, onUpdated, onRefresh, canWrite, refreshKey }: {
  selectedCase: any; onSelect: (c: any) => void; onUpdated: (c: any) => void; onRefresh: () => void; canWrite: boolean; refreshKey: number;
}) {
  const selectedId = selectedCase?.id ?? null;
  const [cases, setCases] = useState<any[]>([]);
  const [loadError, setLoadError] = useState(false);
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState(1);
  const [pagination, setPagination] = useState({ page: 1, per_page: 25, total: 0, pages: 0 });
  const [search, setSearch] = useState('');
  const [query, setQuery] = useState('');
  const [savingStatus, setSavingStatus] = useState(false);
  const [statusMessage, setStatusMessage] = useState('');
  const [statusError, setStatusError] = useState('');
  const request = useRef(0);
  const [templates, setTemplates] = useState<any[]>([]);
  const [filter, setFilter] = useState('');
  const [sevFilter, setSevFilter] = useState('');
  const [showCreate, setShowCreate] = useState(false);
  const [showTemplates, setShowTemplates] = useState(false);
  const [form, setForm] = useState({ title: '', description: '', severity: 'high', owner: '', tags: '', template: '' });
  const [creating, setCreating] = useState(false);

  const load = useCallback(async () => {
    const version = ++request.current;
    setLoading(true);
    setLoadError(false);
    try {
      const { data } = await casesAPI.getPage({ page, limit: 25, status: filter, severity: sevFilter, q: query });
      if (version === request.current) {
        setCases(data.data);
        setPagination(data);
      }
    } catch {
      if (version === request.current) {
        setCases([]);
        setLoadError(true);
      }
    } finally {
      if (version === request.current) setLoading(false);
    }
  }, [filter, sevFilter, page, query]);

  useEffect(() => { void load(); }, [load, refreshKey]);
  useEffect(() => { casesAPI.getTemplates().then(r => setTemplates(r.data || [])).catch(() => setTemplates([])); }, []);
  useEffect(() => {
    const timer = window.setTimeout(() => { setQuery(search.trim()); setPage(1); }, 250);
    return () => window.clearTimeout(timer);
  }, [search]);
  useEffect(() => { setStatusMessage(''); setStatusError(''); }, [selectedId]);

  const updateStatus = async (status: string) => {
    if (!selectedCase || !canWrite || savingStatus) return;
    setSavingStatus(true);
    setStatusMessage('');
    setStatusError('');
    try {
      await casesAPI.updateCase(selectedId, { status });
      onUpdated({ ...selectedCase, status });
      setStatusMessage(`Case moved to ${STATUS_LABEL[status]}.`);
      onRefresh();
    } catch {
      setStatusError('The case status could not be saved.');
    } finally {
      setSavingStatus(false);
    }
  };

  const create = async () => {
    if (!canWrite || !form.title.trim()) return;
    setCreating(true);
    try {
      const r = await casesAPI.createCase(form);
      if (r.data?.ok) { setShowCreate(false); setForm({ title: '', description: '', severity: 'high', owner: '', tags: '', template: '' }); onRefresh(); }
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to create case', 'error');
    }
    setCreating(false);
  };

  const applyTemplate = (t: any) => {
    setForm(f => ({ ...f, title: t.name, description: t.description, template: t.id }));
    setShowTemplates(false);
    setShowCreate(true);
  };

  const STATUSES = ['', 'open', 'investigating', 'in_progress', 'waiting_approval', 'escalated', 'resolved', 'closed'];
  const SEVS = ['', 'critical', 'high', 'medium', 'low'];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexWrap: 'wrap' }}>
        <input id="cases-search" name="q" className="g-input text-xs" aria-label="Search cases" placeholder="Title, description or owner" maxLength={160}
          value={search} onChange={e => setSearch(e.target.value)} />
        <select id="cases-filter-status" name="status" aria-label="Filter case status" className="g-select" value={filter} onChange={e => { setFilter(e.target.value); setPage(1); }} style={{ fontSize: '0.82rem', width: 170 }}>
          {STATUSES.map(s => <option key={s} value={s}>{s ? STATUS_LABEL[s] : 'All Statuses'}</option>)}
        </select>
        <select id="cases-filter-severity" name="severity" aria-label="Filter case severity" className="g-select" value={sevFilter} onChange={e => { setSevFilter(e.target.value); setPage(1); }} style={{ fontSize: '0.82rem', width: 150 }}>
          {SEVS.map(s => <option key={s} value={s}>{s ? s.charAt(0).toUpperCase() + s.slice(1) : 'All Severities'}</option>)}
        </select>
        {canWrite && <div style={{ marginLeft: 'auto', display: 'flex', gap: '0.5rem' }}>
          <ActionButton variant="ghost" onClick={() => setShowTemplates(!showTemplates)}>Templates</ActionButton>
          <ActionButton variant="primary" onClick={() => setShowCreate(!showCreate)}>+ New Case</ActionButton>
        </div>}
      </div>

      {showTemplates && (
        <SectionCard title="Case Templates">
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill,minmax(220px,1fr))', gap: '0.75rem' }}>
            {templates.map((t: any) => (
              <div key={t.id} className="g-card" style={{ padding: '0.85rem', cursor: 'pointer', border: '1px solid var(--border)' }} onClick={() => applyTemplate(t)}>
                <div style={{ fontSize: '1.2rem', marginBottom: '0.25rem' }}>{t.icon} <span style={{ fontWeight: 600, fontSize: '0.85rem' }}>{t.name}</span></div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-3)', marginBottom: '0.5rem' }}>{t.description}</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.25rem' }}>
                  {t.tasks?.slice(0, 3).map((task: string) => (
                    <span key={task} style={{ display: 'inline-flex', alignItems: 'center', gap: 3, fontSize: '0.68rem', color: 'var(--text-3)', background: 'var(--bg-3)', padding: '1px 5px', borderRadius: '3px' }}>
                      <Check style={{ width: 9, height: 9 }} /> {task}
                    </span>
                  ))}
                  {t.tasks?.length > 3 && <span style={{ fontSize: '0.68rem', color: 'var(--text-3)' }}>+{t.tasks.length - 3} more</span>}
                </div>
              </div>
            ))}
          </div>
        </SectionCard>
      )}

      {showCreate && (
        <div className="g-card" style={{ padding: '1.25rem', border: '1px solid rgba(99,102,241,0.3)' }}>
          <div style={{ fontWeight: 600, marginBottom: '1rem', color: 'var(--accent)' }}>New Case</div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 300px), 1fr))', gap: '0.75rem', marginBottom: '0.75rem' }}>
            <div style={{ gridColumn: '1/-1' }}>
              <input id="case-create-title" name="title" className="g-input" style={{ width: '100%' }} placeholder="Case title *" value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))} />
            </div>
            <div style={{ gridColumn: '1/-1' }}>
              <textarea id="case-create-desc" name="description" className="g-input" style={{ width: '100%', height: '60px', resize: 'vertical' }} placeholder="Description" value={form.description} onChange={e => setForm(f => ({ ...f, description: e.target.value }))} />
            </div>
            <select id="case-create-severity" name="severity" className="g-select" value={form.severity} onChange={e => setForm(f => ({ ...f, severity: e.target.value }))}>
              {['critical','high','medium','low'].map(s => <option key={s} value={s}>{s.charAt(0).toUpperCase()+s.slice(1)}</option>)}
            </select>
            <input id="case-create-owner" name="owner" className="g-input" placeholder="Owner" value={form.owner} onChange={e => setForm(f => ({ ...f, owner: e.target.value }))} />
            <div style={{ gridColumn: '1/-1' }}>
              <input id="case-create-tags" name="tags" className="g-input" style={{ width: '100%' }} placeholder="Tags (comma-separated)" value={form.tags} onChange={e => setForm(f => ({ ...f, tags: e.target.value }))} />
            </div>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <ActionButton variant="primary" onClick={create} disabled={creating || !form.title}>{creating ? 'Creating…' : 'Create Case'}</ActionButton>
            <ActionButton variant="ghost" onClick={() => setShowCreate(false)}>Cancel</ActionButton>
          </div>
        </div>
      )}

      {loadError && <p role="alert" className="text-xs">Cases could not be loaded.</p>}
      {selectedId && (
        <section className="space-y-3" aria-label="Selected case">
          <div className="g-card flex flex-wrap items-center gap-3 p-3">
            <h2 className="text-sm font-semibold">{selectedCase.title}</h2>
            <span className="text-xs">{selectedCase.case_id}</span>
            {canWrite ? (
              <select id="case-selected-status" name="selected_status" className="g-select" aria-label="Selected case status" value={selectedCase.status}
                disabled={savingStatus} onChange={e => void updateStatus(e.target.value)}>
                {STATUSES.filter(Boolean).map(status => <option key={status} value={status}>{STATUS_LABEL[status]}</option>)}
              </select>
            ) : <span className="text-xs">{STATUS_LABEL[selectedCase.status] ?? selectedCase.status}</span>}
            {statusMessage && <p role="status" className="text-xs">{statusMessage}</p>}
            {statusError && <p role="alert" className="text-xs">{statusError}</p>}
          </div>
          <LinkedAlerts key={selectedId} caseId={selectedId} canWrite={canWrite} />
        </section>
      )}
      {(loading || search.trim() !== query) ? <p role="status" className="text-xs">Loading cases…</p> : !loadError && <>

      <DataTable<any>
        onRowClick={c => onSelect(c)}
        rowStyle={c => selectedId === c.id ? { background: 'rgba(99,102,241,0.1)' } : undefined}
        rowKey={(c: any) => c.id}
        rows={cases}
        columns={[
          { key: 'case_id', header: 'Case ID', render: (c: any) => <code style={{ fontSize: '0.78rem', color: 'var(--accent)' }}>{c.case_id}</code> },
          { key: 'title', header: 'Title', render: (c: any) => (
            <div style={{ maxWidth: '280px' }}>
              <div style={{ fontWeight: 600, fontSize: '0.85rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{c.title}</div>
              {c.tags && <div style={{ display: 'flex', gap: '0.25rem', marginTop: '2px', flexWrap: 'wrap' }}>
                {c.tags.split(',').slice(0, 3).map((t: string) => (
                  <span key={t} style={{ fontSize: '0.65rem', background: 'rgba(99,102,241,0.1)', color: '#818cf8', padding: '1px 4px', borderRadius: '2px' }}>{t.trim()}</span>
                ))}
              </div>}
            </div>
          ) },
          { key: 'severity', header: 'Severity', render: (c: any) => (
            <span style={{ background: `${SEV_COLOR[c.severity]}18`, color: SEV_COLOR[c.severity], padding: '2px 7px', borderRadius: '3px', fontSize: '0.75rem', fontWeight: 600 }}>{c.severity.toUpperCase()}</span>
          ) },
          { key: 'status', header: 'Status', render: (c: any) => (
            <span style={{ background: `${STATUS_COLOR[c.status]}18`, color: STATUS_COLOR[c.status], padding: '2px 7px', borderRadius: '3px', fontSize: '0.75rem' }}>{STATUS_LABEL[c.status] || c.status}</span>
          ) },
          { key: 'owner', header: 'Owner', render: (c: any) => <span style={{ fontSize: '0.82rem', fontFamily: 'monospace' }}>{c.owner}</span> },
          { key: 'sla', header: 'SLA', render: (c: any) => (
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontSize: '0.75rem', fontWeight: 600, color: c.sla_status === 'breach' ? '#ef4444' : c.sla_status === 'warning' ? '#eab308' : '#22c55e' }}>
              {c.sla_status === 'unset' || c.sla_status === 'ended' ? '—' : c.sla_status === 'breach' ? <><AlertTriangle style={{ width: 11, height: 11 }} /> BREACH</> : c.sla_status === 'warning' ? <><Zap style={{ width: 11, height: 11 }} /> Warning</> : <><Check style={{ width: 11, height: 11 }} /> OK</>}
            </span>
          ) },
          { key: 'due', header: 'Due', render: (c: any) => (
            <span style={{ fontSize: '0.78rem', color: c.due_date && new Date(c.due_date) < new Date() ? '#ef4444' : 'var(--text-3)', whiteSpace: 'nowrap' }}>
              {c.due_date ? timeAgo(c.due_date) : '—'}
            </span>
          ) },
          { key: 'updated', header: 'Updated', render: (c: any) => <span style={{ fontSize: '0.78rem', color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{timeAgo(c.updated_at)}</span> },
        ]}
      />
      <Pagination page={pagination.page} total={pagination.total} perPage={pagination.per_page}
        totalPages={pagination.pages} onPage={setPage} />
      </>}
    </div>
  );
}

// ── Tasks ─────────────────────────────────────────────────────────────────────
function TasksTab({ caseId, caseTitle, canWrite }: { caseId: number | null; caseTitle: string; canWrite: boolean }) {
  const [tasks, setTasks] = useState<any[]>([]);
  const [showAdd, setShowAdd] = useState(false);
  const [adding, setAdding] = useState(false);
  const [newTask, setNewTask] = useState({ title: '', priority: 'medium', assignee: '' });

  const load = useCallback(() => {
    if (!caseId) return;
    casesAPI.getTasks(caseId).then(r => setTasks(r.data || [])).catch(() => setTasks([]));
  }, [caseId]);

  useEffect(() => { load(); }, [load]);

  const addTask = async () => {
    if (!canWrite || !caseId || !newTask.title.trim() || adding) return;
    setAdding(true);
    try {
      await casesAPI.createTask(caseId, newTask);
      setNewTask({ title: '', priority: 'medium', assignee: '' });
      setShowAdd(false);
      load();
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to add task', 'error');
    } finally {
      setAdding(false);
    }
  };

  const toggleStatus = async (task: any) => {
    if (!caseId) return;
    const next = task.status === 'done' ? 'pending' : task.status === 'pending' ? 'in_progress' : 'done';
    try {
      await casesAPI.updateTask(caseId, task.id, { status: next });
    } catch { /* keep prior state on failure */ }
    load();
  };

  const checklist = (raw: string) => {
    try { return JSON.parse(raw) as string[]; } catch { return []; }
  };

  if (!caseId) return (
    <div style={{ color: 'var(--text-3)', padding: '2rem', textAlign: 'center' }}>
      Select a case from the <strong>Cases</strong> tab to view tasks.
    </div>
  );

  const done = tasks.filter(t => t.status === 'done').length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <div>
          <div style={{ fontWeight: 600 }}>{caseTitle}</div>
          <div style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>{done}/{tasks.length} tasks completed</div>
        </div>
        {canWrite && <ActionButton variant="primary" onClick={() => setShowAdd(!showAdd)}>+ Add Task</ActionButton>}
      </div>

      {tasks.length > 0 && (
        <div style={{ height: '6px', borderRadius: '3px', background: 'var(--bg-3)' }}>
          <div style={{ width: `${(done / tasks.length) * 100}%`, height: '100%', borderRadius: '3px', background: '#22c55e', transition: 'width 0.3s' }} />
        </div>
      )}

      {showAdd && (
        <div className="g-card" style={{ padding: '1rem', border: '1px solid rgba(99,102,241,0.3)' }}>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <input id="case-task-title" name="task_title" className="g-input" style={{ flex: 2, minWidth: '180px' }} placeholder="Task title *" value={newTask.title} onChange={e => setNewTask(f => ({ ...f, title: e.target.value }))} onKeyDown={e => e.key === 'Enter' && addTask()} />
            <select id="case-task-priority" name="task_priority" className="g-select" value={newTask.priority} onChange={e => setNewTask(f => ({ ...f, priority: e.target.value }))} style={{ flex: 1, minWidth: 0 }}>
              {['critical','high','medium','low'].map(p => <option key={p} value={p}>{p}</option>)}
            </select>
            <input id="case-task-assignee" name="task_assignee" className="g-input" placeholder="Assignee" value={newTask.assignee} onChange={e => setNewTask(f => ({ ...f, assignee: e.target.value }))} />
            <ActionButton variant="primary" onClick={addTask} disabled={adding || !newTask.title.trim()}>{adding ? 'Adding…' : 'Add'}</ActionButton>
            <ActionButton variant="ghost" onClick={() => setShowAdd(false)}>Cancel</ActionButton>
          </div>
        </div>
      )}

      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
        {tasks.map((t: any) => {
          const checks = checklist(t.checklist);
          return (
            <div key={t.id} className="g-card" style={{ padding: '1rem', borderLeft: `3px solid ${TASK_STATUS_COLOR[t.status] || '#666'}`, opacity: t.status === 'done' ? 0.7 : 1 }}>
              <div style={{ display: 'flex', alignItems: 'flex-start', gap: '0.75rem' }}>
                <button
                  aria-label={`Change status of ${t.title}`} disabled={!canWrite} onClick={() => toggleStatus(t)}
                  style={{
                    width: '20px', height: '20px', borderRadius: '50%', flexShrink: 0, marginTop: '2px',
                    background: t.status === 'done' ? '#22c55e' : 'transparent',
                    border: `2px solid ${TASK_STATUS_COLOR[t.status] || '#666'}`,
                    cursor: 'pointer', display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#fff', fontSize: '0.7rem',
                  }}
                >
                  {t.status === 'done' && <Check style={{ width: 12, height: 12 }} />}
                </button>
                <div style={{ flex: 1 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '0.5rem' }}>
                    <span style={{ fontWeight: 600, fontSize: '0.88rem', textDecoration: t.status === 'done' ? 'line-through' : 'none' }}>{t.title}</span>
                    <div style={{ display: 'flex', gap: '0.4rem', fontSize: '0.72rem', flexShrink: 0 }}>
                      <span style={{ background: `${SEV_COLOR[t.priority] || '#666'}18`, color: SEV_COLOR[t.priority] || '#666', padding: '1px 5px', borderRadius: '3px' }}>{t.priority}</span>
                      <span style={{ background: `${TASK_STATUS_COLOR[t.status]}18`, color: TASK_STATUS_COLOR[t.status], padding: '1px 5px', borderRadius: '3px' }}>{t.status}</span>
                      {t.assignee && <span style={{ color: 'var(--text-3)' }}>{t.assignee}</span>}
                    </div>
                  </div>
                  {checks.length > 0 && (
                    <div style={{ marginTop: '0.5rem', display: 'flex', flexDirection: 'column', gap: '0.2rem' }}>
                      {checks.map((item, i) => (
                        <div key={i} style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.78rem', color: 'var(--text-3)' }}>
                          {t.status === 'done' ? <CheckSquare style={{ width: 11, height: 11, color: '#22c55e' }} /> : <Square style={{ width: 11, height: 11 }} />}
                          {item}
                        </div>
                      ))}
                    </div>
                  )}
                  {t.notes && (
                    <div style={{ display: 'flex', alignItems: 'center', gap: 4, marginTop: '0.4rem', fontSize: '0.78rem', color: '#22c55e', fontStyle: 'italic' }}>
                      <Check style={{ width: 11, height: 11, flexShrink: 0 }} /> {t.notes}
                    </div>
                  )}
                  {t.due_date && <div style={{ marginTop: '0.25rem', fontSize: '0.72rem', color: 'var(--text-3)' }}>Due: {timeAgo(t.due_date)}</div>}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

// ── Evidence ──────────────────────────────────────────────────────────────────
function EvidenceTab({ caseId, caseTitle, canWrite }: { caseId: number | null; caseTitle: string; canWrite: boolean }) {
  const [items, setItems] = useState<any[]>([]);
  const [showAdd, setShowAdd] = useState(false);
  const [adding, setAdding] = useState(false);
  const [form, setForm] = useState({ title: '', evidence_type: 'log', file_hash: '', collector: '', notes: '' });
  const [selected, setSelected] = useState<any>(null);

  const load = useCallback(() => {
    if (!caseId) return;
    casesAPI.getEvidence(caseId).then(r => setItems(r.data || [])).catch(() => setItems([]));
  }, [caseId]);

  useEffect(() => { load(); }, [load]);

  const add = async () => {
    if (!canWrite || !caseId || !form.title.trim() || adding) return;
    setAdding(true);
    try {
      await casesAPI.addEvidence(caseId, form);
      setShowAdd(false);
      setForm({ title: '', evidence_type: 'log', file_hash: '', collector: '', notes: '' });
      load();
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to add evidence', 'error');
    } finally {
      setAdding(false);
    }
  };

  const EV_TYPES = ['log', 'memory_dump', 'pcap', 'file', 'registry', 'screenshot', 'timeline'];

  if (!caseId) return (
    <div style={{ color: 'var(--text-3)', padding: '2rem', textAlign: 'center' }}>
      Select a case from the <strong>Cases</strong> tab to view evidence.
    </div>
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <div style={{ fontWeight: 600 }}>{caseTitle}</div>
          <div style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>{items.length} evidence items · Chain of Custody Tracking</div>
        </div>
        {canWrite && <ActionButton variant="primary" onClick={() => setShowAdd(!showAdd)}>+ Add Evidence</ActionButton>}
      </div>

      {showAdd && (
        <div className="g-card" style={{ padding: '1rem', border: '1px solid rgba(99,102,241,0.3)' }}>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 300px), 1fr))', gap: '0.5rem' }}>
            <div style={{ gridColumn: '1/-1' }}>
              <input id="case-evidence-title" name="evidence_title" className="g-input" style={{ width: '100%' }} placeholder="Title *" value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))} />
            </div>
            <select id="case-evidence-type" name="evidence_type" className="g-select" value={form.evidence_type} onChange={e => setForm(f => ({ ...f, evidence_type: e.target.value }))}>
              {EV_TYPES.map(t => <option key={t} value={t}>{t}</option>)}
            </select>
            <input id="case-evidence-collector" name="evidence_collector" className="g-input" placeholder="Collector" value={form.collector} onChange={e => setForm(f => ({ ...f, collector: e.target.value }))} />
            <div style={{ gridColumn: '1/-1' }}>
              <input id="case-evidence-hash" name="evidence_hash" className="g-input" style={{ width: '100%' }} placeholder="File hash (sha256:...)" value={form.file_hash} onChange={e => setForm(f => ({ ...f, file_hash: e.target.value }))} />
            </div>
            <div style={{ gridColumn: '1/-1' }}>
              <textarea id="case-evidence-notes" name="evidence_notes" className="g-input" style={{ width: '100%', height: '50px', resize: 'none' }} placeholder="Notes" value={form.notes} onChange={e => setForm(f => ({ ...f, notes: e.target.value }))} />
            </div>
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.5rem' }}>
            <ActionButton variant="primary" onClick={add} disabled={adding || !form.title.trim()}>{adding ? 'Adding…' : 'Add Evidence'}</ActionButton>
            <ActionButton variant="ghost" onClick={() => setShowAdd(false)}>Cancel</ActionButton>
          </div>
        </div>
      )}

      <div style={{ display: 'flex', gap: '1rem' }}>
        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          {items.map((e: any) => (
            <div key={e.id} className="g-card" style={{ padding: '1rem', cursor: 'pointer', border: `1px solid ${selected?.id === e.id ? 'var(--accent)' : 'transparent'}` }} onClick={() => setSelected(selected?.id === e.id ? null : e)}>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.35rem' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <EvidenceIcon type={e.evidence_type} size={16} />
                  <span style={{ fontWeight: 600, fontSize: '0.88rem' }}>{e.title}</span>
                </div>
                <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', fontSize: '0.75rem' }}>
                  <code style={{ color: '#818cf8' }}>{e.evidence_id}</code>
                  {e.verified
                    ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#22c55e', fontWeight: 600 }}><Check style={{ width: 11, height: 11 }} /> Verified</span>
                    : <span style={{ color: '#eab308' }}>Pending</span>}
                </div>
              </div>
              <div style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>
                <span>Collector: {e.collector}</span>
                <span style={{ margin: '0 0.5rem' }}>·</span>
                <span>Owner: {e.current_owner}</span>
                <span style={{ margin: '0 0.5rem' }}>·</span>
                <span>{timeAgo(e.created_at)}</span>
              </div>
              {e.notes && <div style={{ marginTop: '0.25rem', fontSize: '0.78rem', color: 'var(--text-2)' }}>{e.notes}</div>}
              {e.file_hash && <code style={{ display: 'block', marginTop: '0.35rem', fontSize: '0.68rem', color: 'var(--text-3)' }}>{e.file_hash}</code>}
            </div>
          ))}
        </div>

        {selected && (
          <div className="g-card" style={{ width: '300px', padding: '1rem', flexShrink: 0, fontSize: '0.82rem' }}>
            <div style={{ fontWeight: 600, color: 'var(--accent)', marginBottom: '0.75rem' }}>Chain of Custody</div>
            <div style={{ marginBottom: '0.5rem' }}>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-3)', marginBottom: '0.25rem' }}>Evidence ID</div>
              <code style={{ color: '#818cf8' }}>{selected.evidence_id}</code>
            </div>
            <div style={{ marginBottom: '0.5rem' }}>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-3)', marginBottom: '0.25rem' }}>Hash</div>
              <code style={{ fontSize: '0.7rem', wordBreak: 'break-all', color: 'var(--text-2)' }}>{selected.file_hash || '—'}</code>
            </div>
            <div style={{ marginBottom: '0.75rem' }}>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-3)', marginBottom: '0.25rem' }}>Verification</div>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, color: selected.verified ? '#22c55e' : '#eab308', fontWeight: 600 }}>
                {selected.verified ? <><Check style={{ width: 12, height: 12 }} /> Hash Verified</> : <><Hourglass style={{ width: 12, height: 12 }} /> Pending Verification</>}
              </span>
            </div>
            <div>
              <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-3)', marginBottom: '0.5rem' }}>Custody Log</div>
              {(() => {
                try {
                  const chain = JSON.parse(selected.custody_chain || '[]');
                  return chain.map((e: any, i: number) => (
                    <div key={i} style={{ padding: '0.4rem 0.5rem', background: 'var(--bg-3)', borderRadius: '4px', marginBottom: '0.35rem', fontSize: '0.75rem' }}>
                      <div style={{ fontWeight: 600 }}>{e.action}</div>
                      <div style={{ color: 'var(--text-3)' }}>{e.from} → {e.to}</div>
                      <div style={{ color: 'var(--text-3)' }}>{timeAgo(e.timestamp)}</div>
                    </div>
                  ));
                } catch { return <div style={{ color: 'var(--text-3)' }}>No custody log</div>; }
              })()}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ── Notebook ──────────────────────────────────────────────────────────────────
function NotebookTab({ caseId, caseTitle, canWrite }: { caseId: number | null; caseTitle: string; canWrite: boolean }) {
  const [notes, setNotes] = useState<any[]>([]);
  const [draft, setDraft] = useState('');
  const [saving, setSaving] = useState(false);

  const load = useCallback(() => {
    if (!caseId) return;
    casesAPI.getNotes(caseId).then(r => setNotes(r.data || [])).catch(() => setNotes([]));
  }, [caseId]);

  useEffect(() => { load(); }, [load]);

  const save = async () => {
    if (!canWrite || !caseId || !draft.trim()) return;
    setSaving(true);
    try {
      await casesAPI.addNote(caseId, { content: draft, note_type: 'markdown' });
      setDraft('');
      load();
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to save note', 'error');
    }
    setSaving(false);
  };

  if (!caseId) return (
    <div style={{ color: 'var(--text-3)', padding: '2rem', textAlign: 'center' }}>
      Select a case from the <strong>Cases</strong> tab to view the notebook.
    </div>
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ fontWeight: 600 }}>{caseTitle} — Investigation Notebook</div>

      {canWrite && <div className="g-card" style={{ padding: '1rem' }}>
        <div style={{ fontSize: '0.78rem', color: 'var(--text-3)', marginBottom: '0.5rem' }}>New Note</div>
        <textarea id="case-note-draft" name="note" aria-label="Case note"
          className="g-input"
          style={{ width: '100%', height: '160px', resize: 'vertical', fontFamily: 'monospace', fontSize: '0.82rem' }}
          placeholder={`## Finding\n\nDescribe what you found…\n\n### IOCs\n- IP: \n- Hash: \n\n### Next Steps\n1. `}
          value={draft}
          onChange={e => setDraft(e.target.value)}
        />
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '0.5rem' }}>
          <div style={{ display: 'flex', gap: '0.35rem' }}>
            {['## ', '**', '_', '`', '```\n\n```', '- [ ] ', '> '].map(s => (
              <button key={s} className="g-btn g-btn-ghost"
                style={{ fontSize: '0.7rem', padding: '2px 6px' }}
                onClick={() => setDraft(d => d + s)}>
                {s.trim() || '&nbsp;'}
              </button>
            ))}
          </div>
          <ActionButton variant="primary" onClick={save} disabled={saving || !draft.trim()}>
            {saving ? 'Saving…' : 'Save Note'}
          </ActionButton>
        </div>
      </div>}

      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
        {notes.map((n: any) => (
          <div key={n.id} className="g-card" style={{ padding: '1.25rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.75rem' }}>
              <span style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}><strong>{n.author}</strong> · {timeAgo(n.created_at)}</span>
              <code style={{ fontSize: '0.7rem', color: 'var(--text-3)' }}>{n.note_type}</code>
            </div>
            <div style={{
              fontFamily: 'monospace', fontSize: '0.82rem', lineHeight: 1.7,
              whiteSpace: 'pre-wrap', wordBreak: 'break-word',
            }}>
              {n.content.split('\n').map((line: string, i: number) => {
                if (line.startsWith('## ')) return <div key={i} style={{ fontWeight: 700, fontSize: '1rem', margin: '0.5rem 0 0.25rem', color: 'var(--accent)' }}>{line.slice(3)}</div>;
                if (line.startsWith('### ')) return <div key={i} style={{ fontWeight: 600, margin: '0.4rem 0 0.15rem', color: 'var(--text-2)' }}>{line.slice(4)}</div>;
                if (line.startsWith('```')) return <div key={i} style={{ background: 'rgba(0,0,0,0.3)', padding: '0.1rem 0.5rem', borderRadius: '3px', marginTop: '2px' }}>{line}</div>;
                if (line.startsWith('- ') || line.startsWith('• ')) return <div key={i} style={{ color: 'var(--text-2)', paddingLeft: '0.75rem' }}>• {line.slice(2)}</div>;
                if (/^\d+\. /.test(line)) return <div key={i} style={{ color: 'var(--text-2)', paddingLeft: '0.75rem' }}>{line}</div>;
                if (line.startsWith('**') && line.endsWith('**')) return <div key={i} style={{ fontWeight: 700 }}>{line.slice(2, -2)}</div>;
                if (line.trim() === '') return <div key={i} style={{ height: '0.4rem' }} />;
                return <div key={i} style={{ color: 'var(--text-2)' }}>{line}</div>;
              })}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Timeline ──────────────────────────────────────────────────────────────────
function TimelineTab({ caseId, caseTitle }: { caseId: number | null; caseTitle: string }) {
  const [events, setEvents] = useState<any[]>([]);

  useEffect(() => {
    if (!caseId) return;
    casesAPI.getTimeline(caseId).then(r => setEvents(r.data || [])).catch(() => setEvents([]));
  }, [caseId]);

  if (!caseId) return (
    <div style={{ color: 'var(--text-3)', padding: '2rem', textAlign: 'center' }}>
      Select a case from the <strong>Cases</strong> tab to view the timeline.
    </div>
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ fontWeight: 600 }}>{caseTitle} — Case Timeline</div>
      <div className="g-card" style={{ padding: '1.5rem' }}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 0 }}>
          {events.map((e: any, i: number) => (
            <div key={e.id} style={{ display: 'flex', gap: '1rem', alignItems: 'flex-start' }}>
              <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', flexShrink: 0, width: '24px' }}>
                <div style={{ width: '14px', height: '14px', borderRadius: '50%', background: TL_TYPE_COLOR[e.event_type] || '#666', marginTop: '4px', flexShrink: 0, boxShadow: `0 0 0 3px ${TL_TYPE_COLOR[e.event_type] || '#666'}22` }} />
                {i < events.length - 1 && <div style={{ width: '2px', flex: 1, minHeight: '36px', background: 'var(--border)' }} />}
              </div>
              <div style={{ paddingBottom: '1.25rem', flex: 1, minWidth: 0 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.5rem', marginBottom: '0.2rem' }}>
                  <span style={{ fontWeight: 600, fontSize: '0.88rem' }}>{e.event}</span>
                  <span style={{ fontSize: '0.72rem', color: 'var(--text-3)', whiteSpace: 'nowrap', flexShrink: 0 }}>{timeAgo(e.created_at)}</span>
                </div>
                <div style={{ display: 'flex', gap: '0.5rem', fontSize: '0.75rem', color: 'var(--text-3)' }}>
                  <span>{e.actor}</span>
                  <span style={{ background: `${TL_TYPE_COLOR[e.event_type] || '#666'}18`, color: TL_TYPE_COLOR[e.event_type] || '#666', padding: '1px 6px', borderRadius: '3px' }}>
                    {e.event_type?.replace(/_/g, ' ')}
                  </span>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ── Analytics ─────────────────────────────────────────────────────────────────
function AnalyticsTab() {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => { casesAPI.getAnalytics().then(r => setData(r.data)).catch(() => setData(null)).finally(() => setLoading(false)); }, []);
  if (!data) return <p role={loading ? 'status' : 'alert'}>{loading ? 'Loading case analytics…' : 'Case analytics could not be loaded.'}</p>;

  const maxTrend = Math.max(...(data.case_trend?.map((p: any) => p.count) || [1]), 1);
  const maxSev = Math.max(...(data.by_severity?.map((s: any) => s.count) || [1]), 1);
  const maxAnalyst = Math.max(...(data.by_analyst?.map((a: any) => a.count) || [1]), 1);
  const maxResHours = Math.max(...(data.avg_resolution_hours?.map((r: any) => r.hours) || [1]), 1);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <SectionCard title="Cumulative Cases (14 days)">
        <div style={{ display: 'flex', alignItems: 'flex-end', gap: '4px', height: '100px' }}>
          {data.case_trend?.map((p: any, i: number) => (
            <div key={i} style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '4px' }}>
              <div style={{ width: '100%', background: p.count > 3 ? '#ef4444' : p.count > 1 ? '#f97316' : '#3b82f6', height: `${Math.max((p.count / maxTrend) * 80, p.count > 0 ? 6 : 2)}px`, borderRadius: '3px 3px 0 0' }} title={`${p.date}: ${p.count}`} />
              <div style={{ fontSize: '0.6rem', color: 'var(--text-3)', transform: 'rotate(-25deg)', whiteSpace: 'nowrap' }}>{p.date.slice(5)}</div>
            </div>
          ))}
        </div>
      </SectionCard>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 300px), 1fr))', gap: '1rem' }}>
        <SectionCard title="Cases by Severity">
          {data.by_severity?.map((s: any) => (
            <div key={s.severity} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.6rem' }}>
              <span style={{ minWidth: '70px', fontSize: '0.82rem', color: SEV_COLOR[s.severity] }}>{s.severity}</span>
              <div style={{ flex: 1, height: '8px', borderRadius: '4px', background: 'var(--bg-3)' }}>
                <div style={{ width: `${Math.min(100, (s.count / maxSev) * 100)}%`, height: '100%', borderRadius: '4px', background: SEV_COLOR[s.severity] }} />
              </div>
              <span style={{ fontSize: '0.8rem', minWidth: '20px', textAlign: 'right' }}>{s.count}</span>
            </div>
          ))}
        </SectionCard>
        <SectionCard title="Cases by Analyst">
          {data.by_analyst?.map((a: any) => (
            <div key={a.analyst} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.6rem' }}>
              <span style={{ minWidth: '80px', fontSize: '0.82rem', fontFamily: 'monospace' }}>{a.analyst}</span>
              <div style={{ flex: 1, height: '8px', borderRadius: '4px', background: 'var(--bg-3)' }}>
                <div style={{ width: `${Math.min(100, (a.count / maxAnalyst) * 100)}%`, height: '100%', borderRadius: '4px', background: '#6366f1' }} />
              </div>
              <span style={{ fontSize: '0.8rem', minWidth: '20px', textAlign: 'right' }}>{a.count}</span>
            </div>
          ))}
        </SectionCard>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 300px), 1fr))', gap: '1rem' }}>
        <SectionCard title="Avg Resolution by Severity">
          {data.avg_resolution_hours?.map((r: any) => (
            <div key={r.severity} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.6rem' }}>
              <span style={{ minWidth: '70px', fontSize: '0.82rem', color: SEV_COLOR[r.severity] }}>{r.severity}</span>
              <div style={{ flex: 1, height: '8px', borderRadius: '4px', background: 'var(--bg-3)' }}>
                <div style={{ width: `${Math.min(100, (r.hours / maxResHours) * 100)}%`, height: '100%', borderRadius: '4px', background: SEV_COLOR[r.severity] }} />
              </div>
              <span style={{ fontSize: '0.8rem', minWidth: '30px', textAlign: 'right', color: 'var(--text-3)' }}>{r.hours}h</span>
            </div>
          ))}
        </SectionCard>
        <SectionCard title="SLA Compliance">
          <div style={{ textAlign: 'center', padding: '1rem 0' }}>
            <div style={{ fontSize: '3rem', fontWeight: 700, color: data.sla_compliance >= 80 ? '#22c55e' : data.sla_compliance >= 60 ? '#eab308' : '#ef4444' }}>
              {data.sla_compliance}%
            </div>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-3)', marginTop: '0.25rem' }}>Overall SLA compliance rate</div>
            <div style={{ marginTop: '0.75rem', height: '8px', borderRadius: '4px', background: 'var(--bg-3)' }}>
              <div style={{ width: `${data.sla_compliance}%`, height: '100%', borderRadius: '4px', background: data.sla_compliance >= 80 ? '#22c55e' : '#eab308' }} />
            </div>
          </div>
        </SectionCard>
      </div>
    </div>
  );
}

// ── Response & AI ─────────────────────────────────────────────────────────────
function ResponseTab({ selectedCase, canWrite }: { selectedCase: any; canWrite: boolean }) {
  const [comments, setComments] = useState<any[]>([]);
  const [comment, setComment] = useState('');
  const [posting, setPosting] = useState(false);
  const [aiMode, setAiMode] = useState<'summarize' | 'next_steps' | 'root_cause' | 'ask'>('summarize');
  const [aiResult, setAiResult] = useState<any>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [askQuery, setAskQuery] = useState('');
  const [reportType, setReportType] = useState('executive');
  const [report, setReport] = useState<any>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [aiError, setAiError] = useState('');
  const [reportError, setReportError] = useState('');

  const caseId = selectedCase?.id;

  useEffect(() => {
    if (!caseId) return;
    casesAPI.getComments(caseId).then(r => setComments(r.data || [])).catch(() => setComments([]));
  }, [caseId]);

  const addComment = async () => {
    if (!canWrite || !caseId || !comment.trim() || posting) return;
    setPosting(true);
    try {
      await casesAPI.addComment(caseId, { content: comment });
      setComment('');
      casesAPI.getComments(caseId).then(r => setComments(r.data || [])).catch(() => setComments([]));
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to add comment', 'error');
    } finally {
      setPosting(false);
    }
  };

  const runAI = async () => {
    if (!canWrite || !caseId || aiLoading) return;
    setAiLoading(true);
    setAiError('');
    setAiResult(null);
    const payload: any = {
      mode: aiMode,
      case_id: selectedCase?.case_id || '',
      context: selectedCase ? `Case: ${selectedCase.title}\nSeverity: ${selectedCase.severity}\nStatus: ${selectedCase.status}\nTags: ${selectedCase.tags}` : '',
    };
    if (aiMode === 'ask') payload.content = askQuery;
    try {
      const r = await casesAPI.analyzeAI(payload);
      setAiResult(r.data);
      if (!r.data) setAiError('AI analysis could not be loaded.');
    } catch (err: any) {
      setAiError(err?.response?.data?.error || 'AI analysis could not be loaded.');
    } finally {
      setAiLoading(false);
    }
  };

  const genReport = async () => {
    if (!canWrite || !caseId || reportLoading) return;
    setReportLoading(true);
    setReportError('');
    setReport(null);
    try {
      const r = await casesAPI.generateReport({
        report_type: reportType,
        case_id: selectedCase?.case_id || '',
        context: selectedCase ? `${selectedCase.title}\nSeverity: ${selectedCase.severity}\nTags: ${selectedCase.tags}` : '',
      });
      setReport(r.data);
      if (!r.data) setReportError('The report could not be generated.');
    } catch (err: any) {
      setReportError(err?.response?.data?.error || 'The report could not be generated.');
    } finally {
      setReportLoading(false);
    }
  };

  const AI_MODES = [
    { id: 'summarize' as const,  label: 'Summarize' },
    { id: 'next_steps' as const, label: 'Next Steps' },
    { id: 'root_cause' as const, label: 'Root Cause' },
    { id: 'ask' as const,        label: 'Ask' },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      {/* AI Investigation Assistant */}
      <SectionCard title="AI Investigation Assistant">
        {aiError && <p role="alert" className="text-xs mb-2">{aiError}</p>}
        {!selectedCase && <div style={{ fontSize: '0.82rem', color: 'var(--text-3)', marginBottom: '0.75rem' }}>Select a case from the <strong>Cases</strong> tab for case-specific analysis.</div>}
        <div style={{ display: 'flex', gap: '0.4rem', marginBottom: '0.75rem' }}>
          {AI_MODES.map(m => (
            <ActionButton key={m.id} variant={aiMode === m.id ? 'primary' : 'ghost'} onClick={() => setAiMode(m.id)} style={{ fontSize: '0.8rem' }}>{m.label}</ActionButton>
          ))}
        </div>
        {aiMode === 'ask' && (
          <input id="case-ai-question" name="ai_question" className="g-input" style={{ width: '100%', marginBottom: '0.5rem' }}
            placeholder="Ask anything about this case…"
            value={askQuery} onChange={e => setAskQuery(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter') runAI(); }} />
        )}
        <ActionButton variant="primary" icon={Sparkles} onClick={runAI} disabled={!canWrite || !caseId || aiLoading || (aiMode === 'ask' && !askQuery.trim())}>
          {aiLoading ? 'Analyzing…' : 'Analyze'}
        </ActionButton>

        {aiResult && (
          <div style={{ marginTop: '1rem', background: 'rgba(99,102,241,0.07)', padding: '1rem', borderRadius: '6px', border: '1px solid rgba(99,102,241,0.2)' }}>
            {aiResult.summary && (
              <>
                <div style={{ fontWeight: 600, marginBottom: '0.4rem', color: 'var(--accent)' }}>Summary</div>
                <div style={{ fontSize: '0.85rem', color: 'var(--text-2)', marginBottom: '0.75rem', lineHeight: 1.6 }}>{aiResult.summary}</div>
              </>
            )}
            {aiResult.answer && <div style={{ fontSize: '0.85rem', color: 'var(--text-2)', marginBottom: '0.75rem' }}>{aiResult.answer}</div>}
            {aiResult.key_findings && (
              <div style={{ marginBottom: '0.75rem' }}>
                <div style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-3)', marginBottom: '0.35rem' }}>Key Findings</div>
                {aiResult.key_findings.map((f: string, i: number) => (
                  <div key={i} style={{ fontSize: '0.8rem', color: '#ef4444', paddingLeft: '0.5rem', borderLeft: '2px solid #ef4444', marginBottom: '0.2rem' }}>• {f}</div>
                ))}
              </div>
            )}
            {aiResult.next_steps && (
              <div style={{ marginBottom: '0.75rem' }}>
                <div style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-3)', marginBottom: '0.35rem' }}>Next Steps</div>
                {aiResult.next_steps.map((s: string, i: number) => (
                  <div key={i} style={{ fontSize: '0.8rem', color: '#22c55e', paddingLeft: '0.5rem', borderLeft: '2px solid #22c55e', marginBottom: '0.2rem' }}>→ {s}</div>
                ))}
              </div>
            )}
            {aiResult.missing_evidence && (
              <div style={{ marginBottom: '0.75rem' }}>
                <div style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-3)', marginBottom: '0.35rem' }}>Missing Evidence</div>
                {aiResult.missing_evidence.map((e: string, i: number) => (
                  <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 5, fontSize: '0.8rem', color: '#eab308', paddingLeft: '0.5rem', borderLeft: '2px solid #eab308', marginBottom: '0.2rem' }}>
                    <AlertTriangle style={{ width: 11, height: 11, flexShrink: 0 }} /> {e}
                  </div>
                ))}
              </div>
            )}
            {aiResult.root_cause && (
              <div style={{ marginBottom: '0.75rem' }}>
                <div style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-3)', marginBottom: '0.35rem' }}>Root Cause Analysis</div>
                {[['Initial Access', aiResult.initial_access], ['Persistence', aiResult.persistence], ['Lateral Movement', aiResult.lateral_movement], ['Impact', aiResult.impact], ['Root Cause', aiResult.root_cause]].filter(([, v]) => v).map(([k, v]) => (
                  <div key={k as string} style={{ marginBottom: '0.4rem' }}>
                    <span style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-3)' }}>{k}: </span>
                    <span style={{ fontSize: '0.8rem', color: 'var(--text-2)' }}>{v}</span>
                  </div>
                ))}
                {aiResult.lessons_learned && (
                  <div style={{ marginTop: '0.5rem' }}>
                    <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-3)', marginBottom: '0.25rem' }}>Lessons Learned</div>
                    {aiResult.lessons_learned.map((l: string, i: number) => (
                      <div key={i} style={{ fontSize: '0.8rem', color: '#a855f7', paddingLeft: '0.5rem', borderLeft: '2px solid #a855f7', marginBottom: '0.2rem' }}>• {l}</div>
                    ))}
                  </div>
                )}
              </div>
            )}
            {aiResult.current_status && (
              <div style={{ marginTop: '0.5rem', fontSize: '0.78rem', color: 'var(--text-3)', borderTop: '1px solid var(--border)', paddingTop: '0.5rem' }}>
                Status: <span style={{ color: 'var(--text-2)' }}>{aiResult.current_status}</span>
              </div>
            )}
          </div>
        )}
      </SectionCard>

      {/* Report Generator */}
      <SectionCard
        title="Report Generator"
        actions={
          <div style={{ display: 'flex', gap: '0.5rem' }}>
            <select id="case-report-type" name="report_type" className="g-select" value={reportType} onChange={e => setReportType(e.target.value)} style={{ fontSize: '0.82rem', width: 200 }}>
              {['executive', 'technical', 'incident', 'dfir', 'compliance', 'lessons_learned'].map(t => (
                <option key={t} value={t}>{t.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase())}</option>
              ))}
            </select>
            <ActionButton variant="primary" onClick={genReport} disabled={!canWrite || reportLoading || !caseId}>
              {reportLoading ? 'Generating…' : 'Generate'}
            </ActionButton>
          </div>
        }
      >
        {reportError && <p role="alert" className="text-xs mb-2">{reportError}</p>}
        {report && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
              <div style={{ fontWeight: 600, fontSize: '1rem' }}>{report.title}</div>
              <span style={{ fontSize: '0.72rem', background: 'rgba(239,68,68,0.1)', color: '#ef4444', padding: '2px 8px', borderRadius: '3px', flexShrink: 0, marginLeft: '0.5rem' }}>{report.classification}</span>
            </div>
            <div style={{ fontSize: '0.85rem', color: 'var(--text-2)', lineHeight: 1.6 }}>{report.executive_summary}</div>
            {report.timeline && (
              <div>
                <div style={{ fontWeight: 600, fontSize: '0.85rem', marginBottom: '0.35rem' }}>Timeline</div>
                {report.timeline.map((e: string, i: number) => (
                  <div key={i} style={{ fontSize: '0.8rem', color: 'var(--text-3)', paddingLeft: '0.5rem', borderLeft: '2px solid var(--border)', marginBottom: '0.2rem' }}>{e}</div>
                ))}
              </div>
            )}
            {report.technical_findings && (
              <div>
                <div style={{ fontWeight: 600, fontSize: '0.85rem', marginBottom: '0.35rem' }}>Technical Findings</div>
                {report.technical_findings.map((f: string, i: number) => (
                  <div key={i} style={{ fontSize: '0.82rem', color: '#ef4444', paddingLeft: '0.5rem', borderLeft: '2px solid #ef4444', marginBottom: '0.25rem' }}>• {f}</div>
                ))}
              </div>
            )}
            {report.iocs && (
              <div>
                <div style={{ fontWeight: 600, fontSize: '0.85rem', marginBottom: '0.35rem' }}>IOCs</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
                  {report.iocs.map((ioc: string, i: number) => (
                    <code key={i} style={{ background: 'rgba(239,68,68,0.1)', color: '#ef4444', padding: '2px 6px', borderRadius: '3px', fontSize: '0.72rem' }}>{ioc}</code>
                  ))}
                </div>
              </div>
            )}
            {report.recommendations && (
              <div>
                <div style={{ fontWeight: 600, fontSize: '0.85rem', marginBottom: '0.35rem' }}>Recommendations</div>
                {report.recommendations.map((r: string, i: number) => (
                  <div key={i} style={{ fontSize: '0.82rem', color: '#22c55e', paddingLeft: '0.5rem', borderLeft: '2px solid #22c55e', marginBottom: '0.25rem' }}>→ {r}</div>
                ))}
              </div>
            )}
          </div>
        )}
      </SectionCard>

      {/* Collaboration / Comments */}
      <SectionCard title={`Collaboration${selectedCase ? ` — ${selectedCase.case_id}` : ''}`}>
        {!selectedCase
          ? <div style={{ fontSize: '0.82rem', color: 'var(--text-3)' }}>Select a case to view and add comments.</div>
          : (
            <>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginBottom: '0.75rem', maxHeight: '300px', overflowY: 'auto' }}>
                {comments.map((cm: any) => (
                  <div key={cm.id} style={{ padding: '0.75rem', background: 'var(--bg-3)', borderRadius: '6px', borderLeft: '3px solid rgba(99,102,241,0.4)' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.25rem', fontSize: '0.78rem' }}>
                      <span style={{ fontWeight: 600, color: 'var(--accent)' }}>{cm.author}</span>
                      <span style={{ color: 'var(--text-3)' }}>{timeAgo(cm.created_at)}</span>
                    </div>
                    <div style={{ fontSize: '0.83rem', color: 'var(--text-2)', lineHeight: 1.5 }}>{cm.content}</div>
                  </div>
                ))}
              </div>
              <div style={{ display: 'flex', gap: '0.5rem' }}>
                <textarea id="case-comment" name="comment" className="g-input" style={{ flex: 1, height: '60px', resize: 'none' }}
                  aria-label="Case comment" disabled={!canWrite} placeholder="Add an internal comment…"
                  value={comment} onChange={e => setComment(e.target.value)} />
                <ActionButton variant="primary" onClick={addComment} disabled={!canWrite || posting || !comment.trim()} style={{ alignSelf: 'flex-end' }}>{posting ? 'Posting…' : 'Post'}</ActionButton>
              </div>
            </>
          )}
      </SectionCard>
    </div>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────────
export default function CasesPage() {
  const [tab, setTab] = useState<Tab>('overview');
  const [dash, setDash] = useState<any>(null);
  const [selectedCase, setSelectedCase] = useState<any>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [canWrite, setCanWrite] = useState(false);
  const [loadingDash, setLoadingDash] = useState(true);
  const loaded = useRef<Record<string, boolean>>({});

  useEffect(() => {
    setLoadingDash(true);
    casesAPI.getDashboard().then(r => setDash(r.data)).catch(() => setDash(null)).finally(() => setLoadingDash(false));
  }, [refreshKey]);
  useEffect(() => {
    authAPI.getProfile().then(({ data }) => setCanWrite(typeof data.role === 'string' && data.role !== 'viewer')).catch(() => {});
  }, []);

  if (!loaded.current[tab]) loaded.current[tab] = true;

  const handleSelectCase = (c: any) => {
    setSelectedCase(c);
  };

  const tabs = Object.keys(TAB_LABELS) as Tab[];

  return (
    <RootLayout title="Case Management" onRefresh={() => setRefreshKey(n => n + 1)} refreshing={loadingDash}
      subtitle="Incident investigation, evidence tracking, chain of custody, and DFIR reporting"
      actions={selectedCase ? (
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', background: 'rgba(99,102,241,0.1)', border: '1px solid rgba(99,102,241,0.3)', padding: '0.5rem 1rem', borderRadius: '6px' }}>
          <div>
            <div style={{ fontSize: '0.7rem', color: 'var(--text-3)' }}>Active Case</div>
            <div style={{ fontWeight: 600, fontSize: '0.85rem', color: 'var(--accent)' }}>{selectedCase.case_id}</div>
          </div>
          <span style={{ background: `${SEV_COLOR[selectedCase.severity]}18`, color: SEV_COLOR[selectedCase.severity], padding: '2px 7px', borderRadius: '3px', fontSize: '0.75rem', fontWeight: 600 }}>{selectedCase.severity.toUpperCase()}</span>
          <ActionButton aria-label="Clear selected case" variant="ghost" icon={X} onClick={() => setSelectedCase(null)} style={{ padding: '3px 6px' }} />
        </div>
      ) : undefined}>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
        <div role="group" aria-label="Case views" style={{ marginBottom: '1.5rem', borderBottom: '1px solid var(--border)', paddingBottom: '0.75rem' }}>
          <TabBar
            tabs={tabs.map(t => ({ key: t, label: TAB_LABELS[t], icon: TAB_ICONS[t] }))}
            active={tab}
            onChange={t => setTab(t as Tab)}
          />
        </div>

        <div style={{ display: loaded.current['overview'] && tab === 'overview' ? 'block' : 'none' }}>
          {loaded.current['overview'] && (loadingDash ? <p role="status">Loading case metrics…</p> : dash ? <OverviewTab dash={dash} /> : <p role="alert">Case metrics could not be loaded.</p>)}
        </div>
        <div style={{ display: loaded.current['cases'] && tab === 'cases' ? 'block' : 'none' }}>
          {loaded.current['cases'] && <CasesTab selectedCase={selectedCase} onSelect={handleSelectCase} canWrite={canWrite} refreshKey={refreshKey}
            onUpdated={saved => setSelectedCase((current: any) => current?.id === saved.id ? saved : current)}
            onRefresh={() => setRefreshKey(k => k + 1)} />}
        </div>
        <div style={{ display: loaded.current['tasks'] && tab === 'tasks' ? 'block' : 'none' }}>
          {loaded.current['tasks'] && <TasksTab key={selectedCase?.id ?? 'none'} canWrite={canWrite} caseId={selectedCase?.id ?? null} caseTitle={selectedCase?.title || ''} />}
        </div>
        <div style={{ display: loaded.current['evidence'] && tab === 'evidence' ? 'block' : 'none' }}>
          {loaded.current['evidence'] && <EvidenceTab key={selectedCase?.id ?? 'none'} canWrite={canWrite} caseId={selectedCase?.id ?? null} caseTitle={selectedCase?.title || ''} />}
        </div>
        <div style={{ display: loaded.current['notebook'] && tab === 'notebook' ? 'block' : 'none' }}>
          {loaded.current['notebook'] && <NotebookTab key={selectedCase?.id ?? 'none'} canWrite={canWrite} caseId={selectedCase?.id ?? null} caseTitle={selectedCase?.title || ''} />}
        </div>
        <div style={{ display: loaded.current['timeline'] && tab === 'timeline' ? 'block' : 'none' }}>
          {loaded.current['timeline'] && <TimelineTab key={selectedCase?.id ?? 'none'} caseId={selectedCase?.id ?? null} caseTitle={selectedCase?.title || ''} />}
        </div>
        <div style={{ display: loaded.current['analytics'] && tab === 'analytics' ? 'block' : 'none' }}>
          {loaded.current['analytics'] && <AnalyticsTab />}
        </div>
        <div style={{ display: loaded.current['response'] && tab === 'response' ? 'block' : 'none' }}>
          {loaded.current['response'] && <ResponseTab key={selectedCase?.id ?? 'none'} canWrite={canWrite} selectedCase={selectedCase} />}
        </div>
      </div>
    </RootLayout>
  );
}
