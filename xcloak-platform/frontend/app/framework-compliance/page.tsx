'use client';
import { showToast } from '@/lib/toast';

import React, { useState, useEffect, useCallback, useRef } from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { fceAPI, type FrameworkControl, type FrameworkEvidence, type FrameworkEvidenceInput, type FrameworkNotification, type FrameworkRemediation, type FrameworkRemediationDetails, type FrameworkRemediationStatus } from '@/lib/api';
import { isAxiosError } from 'axios';
import { MetricCard, DataTable, EmptyState, SectionCard, TabBar, ActionButton, Modal } from '@/components/design-system';
import {
  LayoutDashboard, Layers, SlidersHorizontal, FileCheck2, SearchX, Wrench,
  BarChart3, ClipboardCheck, ScrollText, Bell, Sparkles, X, Plus, Save, Trash2, Power, Check, Download,
} from 'lucide-react';

// ── types ─────────────────────────────────────────────────────────────────────

type Tab = 'dashboard' | 'frameworks' | 'controls' | 'evidence' | 'gaps' | 'remediation' | 'analytics' | 'assessments' | 'audit' | 'notif';

const FRAMEWORK_CATEGORIES = ['security', 'cloud', 'privacy', 'financial', 'healthcare', 'custom'];
const EVIDENCE_TYPES = ['document', 'screenshot', 'log', 'report', 'certificate', 'config', 'test_result', 'attestation'];
const REMEDIATION_STATUSES = ['open', 'in_progress', 'in_review', 'verified', 'closed', 'cancelled'];

// ── colour helpers ────────────────────────────────────────────────────────────

const STATUS_CLR: Record<string, string> = {
  compliant:           '#22c55e',
  non_compliant:       '#ef4444',
  partially_compliant: '#eab308',
  not_assessed:        '#6b7280',
  in_progress:         '#3b82f6',
};
const RISK_CLR: Record<string, string> = {
  critical: '#ef4444',
  high:     '#f97316',
  medium:   '#eab308',
  low:      '#22c55e',
};
const REMED_CLR: Record<string, string> = {
  open:        '#ef4444',
  in_progress: '#3b82f6',
  in_review:   '#eab308',
  verified:    '#22c55e',
  closed:      '#6b7280',
  cancelled:   '#6b7280',
};
const AUDIT_CLR: Record<string, string> = {
  framework_added:      '#22c55e',
  control_added:        '#22c55e',
  framework_modified:   '#eab308',
  framework_deleted:    '#ef4444',
  control_modified:     '#eab308',
  evidence_uploaded:    '#22c55e',
  evidence_reference_added: '#22c55e',
  evidence_verified: '#22c55e',
  evidence_verification_cleared: '#eab308',
  evidence_deleted:     '#ef4444',
  assessment_completed: '#a855f7',
  remediation_created:  '#3b82f6',
  remediation_updated:  '#eab308',
};
const NOTIF_CLR: Record<string, string> = {
  critical: '#ef4444',
  high:     '#f97316',
  medium:   '#eab308',
  info:     '#3b82f6',
};

function pill(label: string, color: string) {
  return (
    <span style={{ fontSize: 10, fontWeight: 600, padding: '2px 8px', borderRadius: 10, background: color + '22', color, border: `1px solid ${color}44`, textTransform: 'capitalize', whiteSpace: 'nowrap' }}>
      {label}
    </span>
  );
}

function requestError(error: unknown, fallback: string) {
  const message = isAxiosError(error) ? error.response?.data?.error : undefined;
  return typeof message === 'string' && message ? message : fallback;
}

function fmt(d?: string | null) {
  if (!d) return '—';
  return new Date(d).toLocaleDateString();
}

function ScoreRing({ score, size = 72 }: { score: number; size?: number }) {
  const r = (size - 8) / 2;
  const circ = 2 * Math.PI * r;
  const offset = circ * (1 - score / 100);
  const color = score >= 80 ? '#22c55e' : score >= 60 ? '#eab308' : '#ef4444';
  return (
    <svg width={size} height={size} style={{ flexShrink: 0 }}>
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--border)" strokeWidth={8} />
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={8}
        strokeDasharray={circ} strokeDashoffset={offset} strokeLinecap="round"
        style={{ transformOrigin: `${size / 2}px ${size / 2}px`, transform: 'rotate(-90deg)' }} />
      <text x="50%" y="50%" dominantBaseline="middle" textAnchor="middle"
        fill={color} fontSize={size / 5} fontWeight="bold">{score}%</text>
    </svg>
  );
}

// ── AI panel ──────────────────────────────────────────────────────────────────

const AI_ACTIONS = [
  { id: 'compliance_summary',      label: 'Compliance Summary'       },
  { id: 'explain_failures',        label: 'Explain Failures'         },
  { id: 'recommend_remediation',   label: 'Recommend Remediation'    },
  { id: 'suggest_evidence',        label: 'Suggest Evidence'         },
  { id: 'executive_summary',       label: 'Executive Summary'        },
];

function AIPanel({ onClose }: { onClose: () => void }) {
  const [action, setAction] = useState('compliance_summary');
  const [resp, setResp] = useState('');
  const [loading, setLoading] = useState(false);

  async function run() {
    setLoading(true); setResp('');
    const r = await fceAPI.ai({ action }).catch(() => null);
    setResp(r?.data?.response || 'No response.');
    setLoading(false);
  }

  return (
    <>
      <div onClick={onClose} style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.35)', zIndex: 49 }} />
      <div style={{ position: 'fixed', inset: '0 0 0 auto', width: 'min(420px, 100vw)', background: 'var(--bg-1)', borderLeft: '1px solid var(--border)', zIndex: 50, display: 'flex', flexDirection: 'column', boxShadow: '-4px 0 20px #0006' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '14px 18px', borderBottom: '1px solid var(--border)' }}>
          <span className="flex items-center gap-2" style={{ fontWeight: 700, fontSize: 13 }}>
            <Sparkles className="h-4 w-4" style={{ color: 'var(--accent)' }} /> AI Compliance Assistant
          </span>
          <ActionButton variant="ghost" icon={X} onClick={onClose} style={{ padding: '2px 8px' }} />
        </div>
        <div style={{ padding: 16, display: 'flex', flexDirection: 'column', gap: 12, flex: 1, overflowY: 'auto' }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 6 }}>
            {AI_ACTIONS.map(a => (
              <ActionButton key={a.id} variant={action === a.id ? 'primary' : 'ghost'} onClick={() => setAction(a.id)}
                style={{ fontSize: 11, textAlign: 'left' }}>
                {a.label}
              </ActionButton>
            ))}
          </div>
          <ActionButton variant="primary" onClick={run} disabled={loading} style={{ fontSize: 12 }}>
            {loading ? 'Analyzing…' : 'Run Analysis'}
          </ActionButton>
          {resp && (
            <div className="g-card" style={{ padding: 14, fontSize: 12, whiteSpace: 'pre-wrap', lineHeight: 1.6, color: 'var(--text-1)' }}>
              {resp}
            </div>
          )}
        </div>
      </div>
    </>
  );
}

// ── Dashboard tab ─────────────────────────────────────────────────────────────

function DashboardTab({ dash, error, onRetry }: { dash: any; error: string; onRetry: () => void }) {
  if (error) return <div role="alert">{error} <button className="g-btn g-btn-ghost" onClick={onRetry}>Retry</button></div>;
  if (!dash) return <div style={{ padding: 40, textAlign: 'center', color: 'var(--text-3)' }}>Loading…</div>;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      {/* Score hero */}
      <SectionCard>
        <div style={{ display: 'flex', alignItems: 'center', gap: 28 }}>
          {dash.assessed_frameworks > 0 && <ScoreRing score={dash.overall_score} size={96} />}
          <div>
            <div style={{ fontSize: 11, color: 'var(--text-3)', marginBottom: 4 }}>Average of latest framework scores</div>
            <div style={{ fontSize: 36, fontWeight: 700, color: 'var(--text-1)', lineHeight: 1 }}>{dash.assessed_frameworks > 0 ? `${dash.overall_score}%` : 'No assessments recorded'}</div>
            <div style={{ display: 'flex', gap: 8, marginTop: 8, flexWrap: 'wrap' }}>
              <span style={{ fontSize: 10, background: 'var(--bg-2)', borderRadius: 6, padding: '3px 8px', color: 'var(--text-2)' }}>
                Assessed Frameworks: <strong>{dash.assessed_frameworks}</strong>
              </span>
              <span style={{ fontSize: 10, background: 'var(--bg-2)', borderRadius: 6, padding: '3px 8px', color: 'var(--text-2)' }}>
                Active Frameworks: <strong>{dash.active_frameworks}</strong>
              </span>
            </div>
          </div>
          <div style={{ marginLeft: 'auto', display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            {[
              { label: 'Passed',   value: dash.passed_controls,  color: '#22c55e' },
              { label: 'Failed',   value: dash.failed_controls,  color: '#ef4444' },
              { label: 'Unassessed', value: dash.not_assessed,   color: '#eab308' },
              { label: 'Critical', value: dash.critical_findings, color: '#ef4444' },
            ].map(s => (
              <div key={s.label} style={{ textAlign: 'center', background: s.color + '18', borderRadius: 10, padding: '10px 14px' }}>
                <div style={{ fontSize: 22, fontWeight: 700, color: s.color }}>{s.value}</div>
                <div style={{ fontSize: 10, color: 'var(--text-3)' }}>{s.label}</div>
              </div>
            ))}
          </div>
        </div>
      </SectionCard>

      {/* Stat row */}
      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
        <MetricCard label="Total Frameworks"  value={dash.total_frameworks}   color="var(--accent)" />
        <MetricCard label="Open Remediations" value={dash.open_remediations}  color="#eab308" />
        <MetricCard label="Overdue Tasks"     value={dash.overdue_count}      color="#ef4444" />
        <MetricCard label="Critical Findings" value={dash.critical_findings}  color="#ef4444" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Status breakdown */}
        <SectionCard title="Compliance Status Breakdown">
          {(!dash.status_breakdown?.length) && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No framework data yet.</div>}
          {(dash.status_breakdown || []).map((s: any) => (
            <div key={s.status} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
              {pill(s.status.replace(/_/g, ' '), STATUS_CLR[s.status] || '#6b7280')}
              <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-1)' }}>{s.count}</span>
            </div>
          ))}
        </SectionCard>

        {/* Weakest frameworks */}
        <SectionCard title="Frameworks Needing Attention">
          {(!dash.bottom_frameworks?.length) && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No data.</div>}
          {(dash.bottom_frameworks || []).map((f: any) => (
            <div key={f.framework_id} style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}>
              <div style={{ flex: 1 }}>
                <div style={{ fontSize: 12, color: 'var(--text-1)' }}>{f.name}</div>
                <div style={{ fontSize: 10, color: 'var(--text-3)' }}>{f.failed_controls} failing controls</div>
              </div>
              <div style={{ width: 80, background: 'var(--bg-2)', borderRadius: 4, height: 4 }}>
                <div style={{ width: `${f.overall_score}%`, height: 4, borderRadius: 4, background: '#ef4444' }} />
              </div>
              <span style={{ fontSize: 11, fontWeight: 700, color: '#ef4444', width: 32, textAlign: 'right' }}>{f.overall_score}%</span>
            </div>
          ))}
        </SectionCard>
      </div>
    </div>
  );
}

// ── Frameworks tab ────────────────────────────────────────────────────────────

function FrameworksTab({ frameworks, canManage, onRefresh }: { frameworks: any[]; canManage: boolean; onRefresh: () => void }) {
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState('');
  const [showAdd, setShowAdd] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<any>(null);
  const [deleting, setDeleting] = useState<number | null>(null);
  const [form, setForm] = useState({ name: '', version: '1.0', category: 'security', description: '', owner: '' });

  const filtered = frameworks.filter(f => {
    if (category && f.category !== category) return false;
    if (search && !f.name.toLowerCase().includes(search.toLowerCase()) && !f.framework_id.toLowerCase().includes(search.toLowerCase())) return false;
    return true;
  });

  async function add() {
    if (!form.name) return;
    try {
      await fceAPI.createFramework(form);
      setShowAdd(false);
      setForm({ name: '', version: '1.0', category: 'security', description: '', owner: '' });
      onRefresh();
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to create framework', 'error');
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        <input id="fce-fw-search" name="fce_fw_search" value={search} onChange={e => setSearch(e.target.value)} placeholder="Search frameworks…"
          className="g-input" style={{ width: 220, fontSize: 12 }} />
        <select id="fce-fw-cat" name="fce_fw_cat" value={category} onChange={e => setCategory(e.target.value)} className="g-input" style={{ fontSize: 12 }}>
          <option value="">All Categories</option>
          {FRAMEWORK_CATEGORIES.map(c => <option key={c} value={c}>{c}</option>)}
        </select>
        <span style={{ fontSize: 11, color: 'var(--text-3)', marginLeft: 'auto' }}>{filtered.length} frameworks</span>
        <ActionButton disabled={!canManage} variant="primary" icon={Plus} style={{ fontSize: 12 }} onClick={() => setShowAdd(v => !v)}>Add Framework</ActionButton>
      </div>

      {showAdd && (
        <SectionCard title="Add Custom Framework">
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
            <input id="fce-fw-name" name="fce_fw_name" placeholder="Name *" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} className="g-input" style={{ fontSize: 12 }} />
            <input id="fce-fw-version" name="fce_fw_version" placeholder="Version" value={form.version} onChange={e => setForm({ ...form, version: e.target.value })} className="g-input" style={{ fontSize: 12 }} />
            <select id="fce-fw-form-cat" name="fce_fw_form_cat" value={form.category} onChange={e => setForm({ ...form, category: e.target.value })} className="g-input" style={{ fontSize: 12 }}>
              {FRAMEWORK_CATEGORIES.map(c => <option key={c} value={c}>{c}</option>)}
            </select>
            <input id="fce-fw-owner" name="fce_fw_owner" placeholder="Owner" value={form.owner} onChange={e => setForm({ ...form, owner: e.target.value })} className="g-input" style={{ fontSize: 12 }} />
            <input id="fce-fw-desc" name="fce_fw_desc" placeholder="Description" value={form.description} onChange={e => setForm({ ...form, description: e.target.value })} className="g-input" style={{ fontSize: 12, gridColumn: '1 / -1' }} />
          </div>
          <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
            <ActionButton variant="primary" icon={Check} style={{ fontSize: 12 }} onClick={add}>Add</ActionButton>
            <ActionButton variant="ghost" icon={X} style={{ fontSize: 12 }} onClick={() => setShowAdd(false)}>Cancel</ActionButton>
          </div>
        </SectionCard>
      )}

      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {filtered.map(fw => (
          <div key={fw.id} className="g-card" style={{ padding: 16, display: 'flex', alignItems: 'flex-start', gap: 16 }}>
            {fw.last_assessment_at && <ScoreRing score={fw.overall_score} size={64} />}
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', marginBottom: 4 }}>
                <span style={{ fontWeight: 600, fontSize: 13, color: 'var(--text-1)' }}>{fw.name}</span>
                <span style={{ fontSize: 10, color: 'var(--text-3)' }}>v{fw.version}</span>
                {pill(fw.category, '#3b82f6')}
                {pill(fw.compliance_status.replace(/_/g, ' '), STATUS_CLR[fw.compliance_status] || '#6b7280')}
                {!fw.is_active && pill('inactive', '#6b7280')}
                {fw.is_builtin && pill('built-in', '#8b5cf6')}
              </div>
              {fw.description && <div style={{ fontSize: 11, color: 'var(--text-3)', marginBottom: 6 }}>{fw.description}</div>}
              <div style={{ display: 'flex', gap: 16, fontSize: 11, color: 'var(--text-3)', flexWrap: 'wrap' }}>
                {fw.last_assessment_at ? <>
                  <span>Controls in last assessment: <strong>{fw.total_controls}</strong></span>
                  <span>Passed: <strong style={{ color: '#22c55e' }}>{fw.passed_controls}</strong></span>
                  <span>Failed: <strong style={{ color: '#ef4444' }}>{fw.failed_controls}</strong></span>
                  <span>N/A: <strong>{fw.not_applicable}</strong></span>
                </> : <span>No assessment recorded</span>}
                {fw.owner && <span>Owner: <strong style={{ color: 'var(--text-2)' }}>{fw.owner}</strong></span>}
                {fw.last_assessment_at && <span>Last assessed: <strong style={{ color: 'var(--text-2)' }}>{fmt(fw.last_assessment_at)}</strong></span>}
              </div>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <ActionButton disabled={!canManage} variant="ghost" icon={Power} style={{ fontSize: 11 }}
                onClick={async () => {
                  try { await fceAPI.updateFramework(fw.id, { is_active: !fw.is_active }); onRefresh(); }
                  catch (err: any) { showToast(err?.response?.data?.error || 'Failed to update framework', 'error'); }
                }}>
                {fw.is_active ? 'Deactivate' : 'Activate'}
              </ActionButton>
              {canManage && !fw.is_builtin && (
                <ActionButton variant="danger" icon={Trash2} disabled={deleting === fw.id} style={{ fontSize: 11 }}
                  onClick={() => setConfirmDelete(fw)}>
                  Delete
                </ActionButton>
              )}
            </div>
          </div>
        ))}
        {!filtered.length && <EmptyState title="No frameworks found" />}
      </div>

      <Modal open={!!confirmDelete} onClose={() => { if (!deleting) setConfirmDelete(null); }} title="Delete Framework" maxWidth={420}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div style={{ fontSize: 13, color: 'var(--text-2)', lineHeight: 1.5 }}>
            Delete custom framework <strong>{confirmDelete?.name}</strong>? This action cannot be undone.
          </div>
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <ActionButton variant="ghost" disabled={!!deleting} onClick={() => setConfirmDelete(null)} style={{ fontSize: 12 }}>Cancel</ActionButton>
            <ActionButton variant="danger" disabled={deleting === confirmDelete?.id} style={{ fontSize: 12 }}
              onClick={async () => {
                if (!confirmDelete) return;
                setDeleting(confirmDelete.id);
                try { await fceAPI.deleteFramework(confirmDelete.id); setConfirmDelete(null); onRefresh(); }
                catch (err: any) { showToast(err?.response?.data?.error || 'Failed to delete framework', 'error'); }
                finally { setDeleting(null); }
              }}>
              {deleting === confirmDelete?.id ? 'Deleting…' : 'Delete Framework'}
            </ActionButton>
          </div>
        </div>
      </Modal>
    </div>
  );
}

// ── Controls tab ──────────────────────────────────────────────────────────────

function ControlsTab({ frameworks, canManage, revision, onRefresh }: {
  frameworks: { framework_id: string; name: string; is_active: boolean }[];
  canManage: boolean;
  revision: number;
  onRefresh: () => Promise<void>;
}) {
  const [filters, setFilters] = useState({ framework_id: '', status: '', risk_level: '', search: '' });
  const [pages, setPages] = useState<string[]>([]);
  const [items, setItems] = useState<FrameworkControl[]>([]);
  const [next, setNext] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [saving, setSaving] = useState(false);
  const [editError, setEditError] = useState('');
  const [noteTarget, setNoteTarget] = useState<FrameworkControl>();
  const [noteVal, setNoteVal] = useState('');
  const controlsRequest = useRef<AbortController>();
  const afterId = pages.at(-1);

  const [controlDraft, setControlDraft] = useState({ framework_id: '', control_id: '', name: '', requirement: '', risk_level: 'medium' });
  const [showCreate, setShowCreate] = useState(false);
  const [creating, setCreating] = useState(false);
  const [controlError, setControlError] = useState('');
  const activeFrameworks = frameworks.filter(f => f.is_active);
  const byFramework = new Map(frameworks.map(f => [f.framework_id, f.name]));

  const load = useCallback(async () => {
    controlsRequest.current?.abort();
    const controller = new AbortController();
    controlsRequest.current = controller;
    setLoading(true);
    setLoadError('');
    try {
      const { data, headers } = await fceAPI.getControls({ ...filters, after_id: afterId, limit: 50 }, controller.signal);
      if (controller.signal.aborted) return;
      if (!Array.isArray(data)) throw new Error('Invalid controls response');
      setItems(data);
      const cursor = headers['x-next-control-id'];
      setNext(typeof cursor === 'string' && /^[1-9]\d*$/.test(cursor) ? cursor : undefined);
    } catch (error) {
      if (!controller.signal.aborted) setLoadError(requestError(error, 'Could not load framework controls.'));
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [filters, afterId]);

  useEffect(() => {
    const timer = window.setTimeout(() => void load(), 180);
    return () => {
      window.clearTimeout(timer);
      controlsRequest.current?.abort();
    };
  }, [load, revision]);

  function clearPage() {
    controlsRequest.current?.abort();
    setItems([]);
    setNext(undefined);
    setLoadError('');
    setLoading(true);
  }

  function changeFilters(values: Partial<typeof filters>) {
    clearPage();
    setPages([]);
    setFilters(previous => ({ ...previous, ...values }));
  }

  async function createControl() {
    setCreating(true);
    setControlError('');
    try {
      const response = await fceAPI.createControl(controlDraft);
      if (response.status !== 201) throw new Error('Control creation failed');
      changeFilters({ framework_id: controlDraft.framework_id, search: controlDraft.control_id.trim(), status: '', risk_level: '' });
      setControlDraft(prev => ({ ...prev, control_id: '', name: '', requirement: '' }));
      setShowCreate(false);
      await onRefresh();
    } catch (error) {
      setControlError(requestError(error, 'Could not add the control.'));
    } finally {
      setCreating(false);
    }
  }

  const grouped = new Map<string, FrameworkControl[]>();
  for (const control of items) {
    const group = grouped.get(control.framework_id);
    if (group) group.push(control);
    else grouped.set(control.framework_id, [control]);
  }

  async function saveControl(id: number, update: { notes: string } | { assessment_status: string }, onSuccess?: () => void) {
    setSaving(true);
    setEditError('');
    try {
      const response = await fceAPI.updateControl(id, update);
      if (response.status !== 200 || response.data?.ok !== true) throw new Error('Control update failed');
      onSuccess?.();
      await onRefresh();
    } catch (error) {
      setEditError(requestError(error, 'Could not update the control.'));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {loadError && <div role="alert">{loadError} {items.length > 0 && 'Showing the last loaded page.'}{' '}<button className="g-btn g-btn-ghost" onClick={() => void load()}>Retry</button></div>}
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <input aria-label="Search controls" value={filters.search} maxLength={240} onChange={e => changeFilters({ search: e.target.value })} placeholder="Search controls…" className="g-input" style={{ width: 200, fontSize: 12 }} />
        <select aria-label="Filter controls by framework" value={filters.framework_id} onChange={e => changeFilters({ framework_id: e.target.value })} className="g-input" style={{ fontSize: 12 }}>
          <option value="">All Frameworks</option>
          {frameworks.map(f => <option key={f.framework_id} value={f.framework_id}>{f.name}</option>)}
        </select>
        <select aria-label="Filter controls by status" value={filters.status} onChange={e => changeFilters({ status: e.target.value })} className="g-input" style={{ fontSize: 12 }}>
          <option value="">All Statuses</option>
          {['passed', 'failed', 'not_assessed', 'not_applicable'].map(s => <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>)}
        </select>
        <select aria-label="Filter controls by risk" value={filters.risk_level} onChange={e => changeFilters({ risk_level: e.target.value })} className="g-input" style={{ fontSize: 12 }}>
          <option value="">All Risk Levels</option>
          {['critical', 'high', 'medium', 'low'].map(r => <option key={r} value={r}>{r}</option>)}
        </select>
        <span style={{ fontSize: 11, color: 'var(--text-3)', marginLeft: 'auto' }}>{items.length} controls on this page</span>
      </div>

      {canManage && <div className="flex items-center gap-2">
        <ActionButton icon={Plus} onClick={() => setShowCreate(value => !value)} disabled={!activeFrameworks.length || creating}>Add Control</ActionButton>
        {!activeFrameworks.length && <span className="text-sm">Create or activate a framework first.</span>}
      </div>}
      {showCreate && canManage && (
        <SectionCard title="Add a framework control">
          <form className="grid gap-3" onSubmit={e => { e.preventDefault(); void createControl(); }}>
            <label className="grid gap-1">Framework
              <select required aria-label="Framework" className="g-input" value={controlDraft.framework_id} onChange={e => setControlDraft({ ...controlDraft, framework_id: e.target.value })}>
                <option value="">Select an active framework</option>
                {activeFrameworks.map(f => <option key={f.framework_id} value={f.framework_id}>{f.name}</option>)}
              </select>
            </label>
            <label className="grid gap-1">Control ID
              <input required maxLength={120} className="g-input" value={controlDraft.control_id} onChange={e => setControlDraft({ ...controlDraft, control_id: e.target.value })} />
            </label>
            <label className="grid gap-1">Control name
              <input required maxLength={240} className="g-input" value={controlDraft.name} onChange={e => setControlDraft({ ...controlDraft, name: e.target.value })} />
            </label>
            <label className="grid gap-1">Requirement
              <textarea maxLength={4000} className="g-input" value={controlDraft.requirement} onChange={e => setControlDraft({ ...controlDraft, requirement: e.target.value })} />
            </label>
            <label className="grid gap-1">Risk level
              <select className="g-input" value={controlDraft.risk_level} onChange={e => setControlDraft({ ...controlDraft, risk_level: e.target.value })}>
                {Object.keys(RISK_CLR).map(r => <option key={r} value={r}>{r}</option>)}
              </select>
            </label>
            {controlError && <p role="alert">{controlError}</p>}
            <button type="submit" className="g-btn" disabled={creating}>{creating ? 'Adding…' : 'Save control'}</button>
          </form>
        </SectionCard>
      )}
      {loading && <p role="status">Loading controls…</p>}
      {editError && <p role="alert">{editError}</p>}
      {!loading && !loadError && !items.length && <EmptyState title="No controls match the current filters" />}

      {canManage && noteTarget && (
        <SectionCard title={`${noteTarget.control_id} — ${noteTarget.name}`}>
          <textarea aria-label="Control notes" disabled={saving} value={noteVal} onChange={e => setNoteVal(e.target.value)} rows={3} placeholder="Add notes…"
            className="g-input" style={{ width: '100%', fontSize: 12, resize: 'vertical' }} />
          <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
            <ActionButton variant="primary" icon={Save} style={{ fontSize: 12 }} disabled={saving} onClick={() => void saveControl(noteTarget.id, { notes: noteVal }, () => setNoteTarget(undefined))}>Save</ActionButton>
            <ActionButton variant="ghost" icon={X} style={{ fontSize: 12 }} disabled={saving} onClick={() => { setNoteTarget(undefined); setEditError(''); }}>Cancel</ActionButton>
          </div>
        </SectionCard>
      )}

      {[...grouped].map(([fwId, ctrls]) => (
        <SectionCard key={fwId}
          title={<span style={{ color: 'var(--accent)' }}>{byFramework.get(fwId) ?? fwId}</span>}
          subtitle={`${ctrls.length} controls`}
          padded={false}>
          <DataTable<FrameworkControl>
            rows={ctrls}
            rowKey={(c) => c.id}
            columns={[
              { key: 'control', header: 'Control', render: (c) => (
                <div>
                  <div style={{ fontFamily: 'monospace', fontSize: 10, color: 'var(--accent)' }}>{c.control_id}</div>
                  <div style={{ fontSize: 11, color: 'var(--text-1)' }}>{c.name}</div>
                  {c.requirement && <details className="mt-1 text-xs">
                    <summary>Requirement</summary>
                    <p className="whitespace-pre-wrap break-words">{c.requirement}</p>
                  </details>}
                </div>
              ) },
              { key: 'category', header: 'Category', render: (c) => <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{c.category}</span> },
              { key: 'risk_level', header: 'Risk', render: (c) => pill(c.risk_level, RISK_CLR[c.risk_level] || '#6b7280') },
              { key: 'priority', header: 'Priority', render: (c) => <span style={{ fontSize: 11, fontWeight: 600, color: RISK_CLR[c.priority] || 'var(--text-2)' }}>{c.priority}</span> },
              { key: 'assessment_status', header: 'Status', render: (c) => (
                <div className="grid gap-1">
                  <select value={c.assessment_status} disabled={!canManage || loading || saving} aria-label={`Status for ${c.control_id}`}
                    onChange={e => void saveControl(c.id, { assessment_status: e.target.value })}
                    className="g-input" style={{ fontSize: 11, padding: '2px 6px' }}>
                    {['passed', 'failed', 'not_assessed', 'not_applicable'].map(s => (
                      <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>
                    ))}
                  </select>
                  {c.last_reviewed_at && <div className="text-xs">
                    <time dateTime={c.last_reviewed_at}>{new Date(c.last_reviewed_at).toLocaleString()}</time>
                    {c.reviewed_by && <div>{c.reviewed_by}</div>}
                  </div>}
                </div>
              ) },
              { key: 'evidence_count', header: 'Evidence', render: (c) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{c.evidence_count}</span> },
              { key: 'owner', header: 'Owner', render: (c) => <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{c.owner || '—'}</span> },
              { key: 'actions', header: '', render: (c) => canManage ? (
                <ActionButton variant="ghost" style={{ fontSize: 10 }} disabled={loading || saving}
                  onClick={() => { setEditError(''); setNoteTarget(c); setNoteVal(c.notes || ''); }}>
                  Notes
                </ActionButton>
              ) : (c.notes || '—') },
            ]}
          />
        </SectionCard>
      ))}
      {(pages.length > 0 || next) && <div className="flex gap-2">
        {pages.length > 0 && <ActionButton disabled={loading || saving} onClick={() => {
          clearPage();
          setPages(previous => previous.slice(0, -1));
        }}>Previous controls</ActionButton>}
        {next && <ActionButton disabled={loading || saving || !!loadError} onClick={() => {
          clearPage();
          setPages(previous => [...previous, next]);
        }}>Next controls</ActionButton>}
      </div>}
    </div>
  );
}

// ── Evidence tab ──────────────────────────────────────────────────────────────

const emptyEvidence: FrameworkEvidenceInput = {
  framework_id: '', control_id: '', name: '', description: '', evidence_type: 'document', source: '',
};
const maxEvidenceBytes = 8 * 1024 * 1024;

function EvidenceTab({ frameworks, canManage, revision, onRefresh }: {
  frameworks: { framework_id: string; name: string; is_active: boolean }[];
  canManage: boolean;
  revision: number;
  onRefresh: () => Promise<void>;
}) {
  const [fwFilter, setFwFilter] = useState('');
  const [showAdd, setShowAdd] = useState(false);
  const [draft, setDraft] = useState(emptyEvidence);
  const [file, setFile] = useState<File>();
  const [items, setItems] = useState<FrameworkEvidence[]>([]);
  const [next, setNext] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [remove, setRemove] = useState<FrameworkEvidence>();
  const [controlSuggestions, setControlSuggestions] = useState<FrameworkControl[]>([]);
  const evidenceFramework = draft.framework_id;
  const controlSearch = draft.control_id;

  useEffect(() => {
    setControlSuggestions([]);
    if (!canManage || !showAdd || !evidenceFramework) return;
    const controller = new AbortController();
    const timer = window.setTimeout(async () => {
      try {
        const { data } = await fceAPI.getControls({ framework_id: evidenceFramework, search: controlSearch, limit: 20 }, controller.signal);
        if (!controller.signal.aborted && Array.isArray(data)) setControlSuggestions(data);
      } catch {
        // The operator can enter the exact ID. The server validates it when saving.
      }
    }, 180);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [canManage, showAdd, evidenceFramework, controlSearch, revision]);

  const request = useRef<AbortController>();

  const load = useCallback(async (beforeId?: string) => {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setLoading(true);
    setLoadError('');
    try {
      const { data, headers } = await fceAPI.getEvidence(
        { framework_id: fwFilter || undefined, before_id: beforeId }, controller.signal,
      );
      if (controller.signal.aborted) return;
      if (!Array.isArray(data)) throw new Error('Invalid evidence response');
      setItems(previous => beforeId ? [...previous, ...data] : data);
      const cursor = headers['x-next-evidence-id'];
      setNext(typeof cursor === 'string' && cursor.length ? cursor : undefined);
    } catch (err) {
      if (!controller.signal.aborted) setLoadError(requestError(err, 'Could not load evidence.'));
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [fwFilter]);

  useEffect(() => {
    void load();
    return () => request.current?.abort();
  }, [load, revision]);

  async function mutate(action: () => Promise<{ status: number }>, fallback: string, onSuccess?: () => void) {
    setError('');
    setBusy(true);
    try {
      const response = await action();
      if (response.status < 200 || response.status >= 300) throw new Error('Evidence update failed');
      onSuccess?.();
      await onRefresh();
    } catch (err) {
      setError(requestError(err, fallback));
    } finally {
      setBusy(false);
    }
  }

  async function save() {
    if (file && (file.size === 0 || file.size > maxEvidenceBytes)) {
      setError('Select a nonempty file up to 8 MiB.');
      return;
    }
    await mutate(() => fceAPI.addEvidence(draft, file), 'Could not save the evidence.', () => {
      if (fwFilter && fwFilter !== draft.framework_id) {
        setItems([]);
        setNext(undefined);
        setFwFilter(draft.framework_id);
      }
      setDraft(emptyEvidence);
      setFile(undefined);
      setShowAdd(false);
    });
  }

  async function download(item: FrameworkEvidence) {
    setError('');
    setBusy(true);
    try {
      const { data, headers } = await fceAPI.downloadEvidence(item.id);
      if (!(data instanceof Blob) || data.type !== 'application/octet-stream' ||
          !String(headers['content-disposition'] ?? '').startsWith('attachment') || data.size !== item.file_size_bytes) {
        throw new Error('Invalid evidence download');
      }
      const url = URL.createObjectURL(data);
      const link = document.createElement('a');
      link.href = url;
      link.download = item.file_name ?? 'evidence';
      link.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch {
      setError('Could not download the stored file. Refresh the list and retry.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <select aria-label="Filter evidence by framework" className="g-input" value={fwFilter} onChange={e => {
          setItems([]);
          setNext(undefined);
          setFwFilter(e.target.value);
        }}>
          <option value="">All frameworks</option>
          {frameworks.map(f => <option key={f.framework_id} value={f.framework_id}>{f.name}</option>)}
        </select>
        <ActionButton disabled={!canManage || busy || !frameworks.some(f => f.is_active)} variant="primary" icon={Plus}
          onClick={() => { setError(''); setShowAdd(v => !v); }}>Add Evidence</ActionButton>
      </div>

      {loadError && <div role="alert" className="g-card p-3">
        {loadError} <button className="g-btn g-btn-ghost" onClick={() => void load()}>Retry</button>
      </div>}
      {error && !remove && <div role="alert" className="g-card p-3">{error}</div>}

      {showAdd && canManage && (
        <SectionCard title="Add Evidence">
          <form className="grid gap-3" onSubmit={e => { e.preventDefault(); void save(); }}>
            <label className="grid gap-1">Framework
              <select required aria-label="Evidence framework" className="g-input" value={draft.framework_id}
                onChange={e => setDraft({ ...draft, framework_id: e.target.value, control_id: '' })}>
                <option value="">Select an active framework</option>
                {frameworks.filter(f => f.is_active).map(f => <option key={f.framework_id} value={f.framework_id}>{f.name}</option>)}
              </select>
            </label>
            <label className="grid gap-1">Control ID (optional)
              <input list="evidence-control-ids" maxLength={120} className="g-input" value={draft.control_id}
                onChange={e => setDraft({ ...draft, control_id: e.target.value })} />
              <datalist id="evidence-control-ids">
                {controlSuggestions.map(c => <option key={c.id} value={c.control_id} label={c.name} />)}
              </datalist>
            </label>
            <label className="grid gap-1">Evidence name
              <input required maxLength={240} className="g-input" value={draft.name}
                onChange={e => setDraft({ ...draft, name: e.target.value })} />
            </label>
            <label className="grid gap-1">Evidence type
              <select aria-label="Evidence type" className="g-input" value={draft.evidence_type}
                onChange={e => setDraft({ ...draft, evidence_type: e.target.value })}>
                {EVIDENCE_TYPES.map(t => <option key={t} value={t}>{t.replace(/_/g, ' ')}</option>)}
              </select>
            </label>
            <label className="grid gap-1">Evidence file (up to 8 MiB)
              <input type="file" className="g-input" onChange={e => setFile(e.target.files?.[0])} />
            </label>
            <label className="grid gap-1">Source system or reference
              <input required={!file} maxLength={2000} className="g-input" value={draft.source}
                onChange={e => setDraft({ ...draft, source: e.target.value })} />
            </label>
            <label className="grid gap-1">Description
              <textarea maxLength={4000} className="g-input" value={draft.description}
                onChange={e => setDraft({ ...draft, description: e.target.value })} />
            </label>
            <div className="flex gap-2">
              <button type="submit" className="g-btn" disabled={busy}>{busy ? 'Saving…' : file ? 'Upload file' : 'Save reference'}</button>
              <ActionButton type="button" variant="ghost" disabled={busy} onClick={() => { setShowAdd(false); setFile(undefined); }}>Cancel</ActionButton>
            </div>
          </form>
        </SectionCard>
      )}

      {loading && <p role="status">Loading evidence…</p>}
      <DataTable<FrameworkEvidence>
        rows={items}
        rowKey={e => e.id}
        emptyState={!loading && !loadError ? <EmptyState title="No evidence records" /> : undefined}
        columns={[
          { key: 'name', header: 'Evidence', render: e => (
            <div className="grid gap-1">
              <strong>{e.name}</strong>
              {e.file_name && <span>{e.file_name}</span>}
              <span>{e.has_file ? `Stored file · ${e.file_size_bytes.toLocaleString()} bytes` : 'Reference'}</span>
              {(e.source || e.description || e.file_hash) && <details>
                <summary>Details</summary>
                {e.source && <div className="break-all">Source: {e.source}</div>}
                {e.description && <div className="whitespace-pre-wrap break-words">{e.description}</div>}
                {e.file_hash && <div className="break-all">SHA-256: {e.file_hash}</div>}
              </details>}
            </div>
          ) },
          { key: 'framework_id', header: 'Framework', render: e => frameworks.find(f => f.framework_id === e.framework_id)?.name || e.framework_id },
          { key: 'control_id', header: 'Control', render: e => e.control_id || '—' },
          { key: 'evidence_type', header: 'Type', render: e => pill(e.evidence_type.replace(/_/g, ' '), '#6b7280') },
          { key: 'verified', header: 'Review', render: e => e.verified ? `Verified${e.verified_by ? ` by ${e.verified_by}` : ''}` : 'Unverified' },
          { key: 'uploaded_by', header: 'Recorded by', render: e => e.uploaded_by },
          { key: 'expires_at', header: 'Expires', render: e => fmt(e.expires_at) },
          { key: 'actions', header: '', render: e => (
            <div className="flex flex-wrap gap-2">
              {e.has_file && <ActionButton icon={Download} disabled={busy} variant="ghost" onClick={() => void download(e)}>Download</ActionButton>}
              {canManage && (e.verified || e.has_file || Boolean(e.source?.trim())) && <ActionButton
                variant="ghost" disabled={busy} onClick={() => void mutate(() => fceAPI.verifyEvidence(e.id, !e.verified), 'Could not update the review.')}>
                {e.verified ? 'Clear verification' : 'Mark verified'}
              </ActionButton>}
              {canManage && <ActionButton disabled={busy} variant="danger" icon={Trash2} onClick={() => { setError(''); setRemove(e); }}>Delete</ActionButton>}
            </div>
          ) },
        ]}
      />
      {next && <ActionButton variant="ghost" disabled={loading} onClick={() => void load(next)}>Load older evidence</ActionButton>}

      <Modal open={!!remove} onClose={() => { if (!busy) setRemove(undefined); }} title="Delete evidence" maxWidth={460}>
        {remove && <div className="grid gap-3">
          <p>Delete <strong>{remove.name}</strong>{remove.has_file && ' and its stored file'}?</p>
          {error && <p role="alert">{error}</p>}
          <div className="flex gap-2">
            <ActionButton variant="danger" disabled={busy} onClick={() => void mutate(() => fceAPI.deleteEvidence(remove.id), 'Could not delete the evidence.', () => setRemove(undefined))}>Delete evidence</ActionButton>
            <ActionButton variant="ghost" disabled={busy} onClick={() => setRemove(undefined)}>Cancel</ActionButton>
          </div>
        </div>}
      </Modal>
    </div>
  );
}

// ── Gap Analysis tab ──────────────────────────────────────────────────────────

function GapsTab({ gaps, loadError, frameworks, canManage, onRefresh, onViewTasks }: {
  gaps: any; loadError: string; frameworks: any[]; canManage: boolean; onRefresh: () => Promise<void>; onViewTasks: () => void;
}) {
  const [fwFilter, setFwFilter] = useState('');
  const [modal, setModal] = useState<any>(null);
  const [form, setForm] = useState({ title: '', description: '', priority: 'high', assigned_to: '', assigned_team: '', due_date: '', notes: '' });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [created, setCreated] = useState(false);

  const gapList = gaps?.gaps || [];
  const filtered = fwFilter ? gapList.filter((g: any) => g.framework_id === fwFilter) : gapList;

  async function createRemediation() {
    if (!modal || !form.title.trim() || !canManage || saving) return;
    setSaving(true);
    setError('');
    try {
      const response = await fceAPI.createRemediation({ framework_id: modal.framework_id, control_id: modal.control_id, ...form });
      if (!response.data?.id) throw new Error('Missing task receipt');
      setModal(null);
      setForm({ title: '', description: '', priority: 'high', assigned_to: '', assigned_team: '', due_date: '', notes: '' });
      setCreated(true);
      await onRefresh();
    } catch (err) {
      setError(requestError(err, 'Could not create the remediation task.'));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <Modal open={!!modal && canManage} onClose={() => { if (!saving) setModal(null); }} title="Create Remediation Task" maxWidth={460}>
        {modal && (
          <>
            <div style={{ fontSize: 11, color: 'var(--text-3)', background: 'var(--bg-2)', borderRadius: 6, padding: '6px 10px', marginBottom: 12 }}>
              Control: {modal.control_id} — {modal.name}
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <input id="fce-gap-title" name="fce_gap_title" aria-label="Task title" placeholder="Task title *" maxLength={240} value={form.title} onChange={e => setForm({ ...form, title: e.target.value })} className="g-input" style={{ fontSize: 12 }} />
              <textarea id="fce-gap-desc" name="fce_gap_desc" placeholder="Description" value={form.description} onChange={e => setForm({ ...form, description: e.target.value })}
                rows={3} className="g-input" style={{ fontSize: 12, resize: 'vertical', width: '100%' }} />
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
                <select id="fce-gap-priority" name="fce_gap_priority" aria-label="Task priority" value={form.priority} onChange={e => setForm({ ...form, priority: e.target.value })} className="g-input" style={{ fontSize: 12 }}>
                  {['critical', 'high', 'medium', 'low'].map(p => <option key={p} value={p}>{p}</option>)}
                </select>
                <input id="fce-gap-due" name="fce_gap_due" type="date" aria-label="Task due date" value={form.due_date} onChange={e => setForm({ ...form, due_date: e.target.value })} className="g-input" style={{ fontSize: 12 }} />
                <input id="fce-gap-assignee" name="fce_gap_assignee" aria-label="Assign to" placeholder="Assign to" maxLength={240} value={form.assigned_to} onChange={e => setForm({ ...form, assigned_to: e.target.value })} className="g-input" style={{ fontSize: 12, gridColumn: '1 / -1' }} />
              </div>
            </div>
            {error && <p role="alert">{error}</p>}
            <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
              <ActionButton variant="primary" icon={Check} style={{ fontSize: 12 }} loading={saving} disabled={!form.title.trim()} onClick={createRemediation}>Create task</ActionButton>
              <ActionButton variant="ghost" icon={X} style={{ fontSize: 12 }} disabled={saving} onClick={() => setModal(null)}>Cancel</ActionButton>
            </div>
          </>
        )}
      </Modal>
      {loadError && <div role="alert" className="g-card p-3">{loadError} <button className="g-btn g-btn-ghost" onClick={onRefresh}>Retry</button></div>}
      {created && <div role="status" className="g-card p-3">Remediation task created. <button className="g-btn g-btn-ghost" onClick={onViewTasks}>View tasks</button></div>}

      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
        <select id="fce-gap-fw" name="fce_gap_fw" value={fwFilter} onChange={e => setFwFilter(e.target.value)} className="g-input" style={{ fontSize: 12 }}>
          <option value="">All Frameworks</option>
          {frameworks.map(f => <option key={f.framework_id} value={f.framework_id}>{f.name}</option>)}
        </select>
      </div>

      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
        <MetricCard label="Total Gaps"       value={loadError ? '—' : filtered.length}       color="#eab308" />
        <MetricCard label="Critical Gaps"    value={loadError ? '—' : filtered.filter((g: any) => g.risk_level === 'critical').length}   color="#ef4444" />
        <MetricCard label="High Gaps"        value={loadError ? '—' : filtered.filter((g: any) => g.risk_level === 'high').length}       color="#f97316" />
        <MetricCard label="Missing Evidence" value={loadError ? '—' : filtered.filter((g: any) => g.evidence_count === 0).length} color="#a855f7" />
      </div>

      <DataTable<any>
        rows={filtered}
        rowKey={(g: any) => g.id}
        emptyState={<EmptyState title={loadError ? "Gap data unavailable" : "No matching control gaps"} />}
        columns={[
          { key: 'framework_id', header: 'Framework', render: (g: any) => <span style={{ fontSize: 10, fontFamily: 'monospace', color: 'var(--accent)' }}>{g.framework_id}</span> },
          { key: 'control', header: 'Control', render: (g: any) => (
            <div>
              <div style={{ fontSize: 10, fontFamily: 'monospace', color: 'var(--text-2)' }}>{g.control_id}</div>
              <div style={{ fontSize: 11, color: 'var(--text-1)' }}>{g.name}</div>
            </div>
          ) },
          { key: 'category', header: 'Category', render: (g: any) => <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{g.category}</span> },
          { key: 'risk_level', header: 'Risk', render: (g: any) => pill(g.risk_level, RISK_CLR[g.risk_level] || '#6b7280') },
          { key: 'status', header: 'Status', render: (g: any) => pill(g.status.replace(/_/g, ' '), STATUS_CLR[g.status] || '#6b7280') },
          { key: 'score', header: 'Score', render: (g: any) => <span style={{ fontSize: 11, color: 'var(--text-2)' }}>{g.score}%</span> },
          { key: 'evidence_count', header: 'Evidence', render: (g: any) => (
            <span style={{ fontSize: 11 }}>
              {g.evidence_count === 0
                ? <span style={{ color: '#ef4444' }}>None</span>
                : <span style={{ color: 'var(--text-2)' }}>{g.evidence_count}</span>}
            </span>
          ) },
          { key: 'actions', header: '', render: (g: any) => (
            <ActionButton disabled={!canManage} variant="ghost" style={{ fontSize: 11 }} onClick={() => { setCreated(false); setError(''); setModal(g); }}>Remediate</ActionButton>
          ) },
        ]}
      />
    </div>
  );
}

// ── Remediation tab ───────────────────────────────────────────────────────────

const STATUS_ACTIONS: Record<FrameworkRemediationStatus, string> = {
  open: 'Return to open',
  in_progress: 'Move to in progress',
  in_review: 'Submit for review',
  verified: 'Record verification',
  closed: 'Close task',
  cancelled: 'Cancel task',
};

type RemediationEditor =
  | { kind: 'status'; task: FrameworkRemediation; target: FrameworkRemediationStatus | '' }
  | { kind: 'details'; task: FrameworkRemediation; fields: FrameworkRemediationDetails };

function RemediationTab({ frameworks, canManage, refreshVersion, onRefresh }: {
  frameworks: { framework_id: string; name: string }[];
  canManage: boolean;
  refreshVersion: number;
  onRefresh: () => Promise<void>;
}) {
  const [statusFilter, setStatusFilter] = useState('');
  const [fwFilter, setFwFilter] = useState('');
  const [tasks, setTasks] = useState<FrameworkRemediation[]>([]);
  const [next, setNext] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [error, setError] = useState('');
  const [editor, setEditor] = useState<RemediationEditor>();
  const [saving, setSaving] = useState(false);
  const request = useRef<AbortController>();
  const names = new Map(frameworks.map(f => [f.framework_id, f.name]));

  const load = useCallback(async (beforeId?: string) => {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    setLoading(true);
    setLoadError('');
    try {
      const { data, headers } = await fceAPI.getRemediations({
        framework_id: fwFilter || undefined, status: statusFilter || undefined, before_id: beforeId,
      }, controller.signal);
      if (controller.signal.aborted) return;
      if (!Array.isArray(data)) throw new Error('Invalid remediation response');
      setTasks(previous => {
        if (!beforeId) return data;
        const seen = new Set(previous.map(task => task.id));
        return [...previous, ...data.filter(task => !seen.has(task.id))];
      });
      const cursor = headers['x-next-remediation-id'];
      setNext(typeof cursor === 'string' && cursor.length ? cursor : undefined);
    } catch (err) {
      if (!controller.signal.aborted) setLoadError(requestError(err, 'Could not load remediation tasks.'));
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [fwFilter, statusFilter]);

  useEffect(() => {
    void load();
    return () => request.current?.abort();
  }, [load, refreshVersion]);

  function editDetails(task: FrameworkRemediation) {
    setError('');
    setEditor({
      kind: 'details', task, fields: {
        priority: task.priority, assigned_to: task.assigned_to ?? '', assigned_team: task.assigned_team ?? '',
        due_date: task.due_date ?? '', notes: task.notes ?? '',
      },
    });
  }

  async function save() {
    if (!editor || saving || !canManage) return;
    const fields = editor.kind === 'details' ? editor.fields : editor.target ? { status: editor.target } : null;
    if (!fields) return;
    setSaving(true);
    setError('');
    try {
      const response = await fceAPI.updateRemediation(editor.task.id, { ...fields, expected_revision: editor.task.revision });
      if (response.status !== 200) throw new Error('Remediation update rejected');
      setEditor(undefined);
      await onRefresh();
    } catch (err) {
      setError(requestError(err, 'Could not save the remediation task.'));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap gap-2">
        <select className="g-input" aria-label="Filter remediation by status" value={statusFilter} onChange={e => {
          setTasks([]); setNext(undefined); setStatusFilter(e.target.value);
        }}>
          <option value="">All statuses</option>
          {REMEDIATION_STATUSES.map(s => <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>)}
        </select>
        <select className="g-input" aria-label="Filter remediation by framework" value={fwFilter} onChange={e => {
          setTasks([]); setNext(undefined); setFwFilter(e.target.value);
        }}>
          <option value="">All frameworks</option>
          {frameworks.map(f => <option key={f.framework_id} value={f.framework_id}>{f.name}</option>)}
        </select>
      </div>
      {loadError && <div role="alert" className="g-card p-3">
        {loadError} <button type="button" className="g-btn g-btn-ghost" onClick={() => void load()}>Retry</button>
      </div>}
      {loading && <p role="status">Loading remediation tasks…</p>}
      {!loading && !loadError && !tasks.length && <EmptyState title="No matching remediation tasks" message="Create tasks from Gap Analysis." />}

      {tasks.map(task => (
        <article key={task.id} className="g-card flex flex-wrap justify-between gap-4 p-4">
          <div className="grid min-w-0 gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <strong>{task.title}</strong>
              {pill(task.priority, RISK_CLR[task.priority] || '#6b7280')}
              {pill(task.status.replace(/_/g, ' '), REMED_CLR[task.status] || '#6b7280')}
            </div>
            {task.description && <p className="whitespace-pre-wrap break-words text-sm">{task.description}</p>}
            <div className="flex flex-wrap gap-3 text-sm">
              <span>{names.get(task.framework_id) ?? task.framework_id}</span>
              {task.control_id && <span>{task.control_id} · {task.control_name}</span>}
              {task.assigned_to && <span>Assigned to {task.assigned_to}</span>}
              {task.assigned_team && <span>Team {task.assigned_team}</span>}
              {task.due_date && <span style={{ color: task.overdue ? '#ef4444' : undefined }}>Due {task.due_date}{task.overdue ? ' · Overdue' : ''}</span>}
            </div>
            {(task.verified_by || task.closed_at || task.status === 'verified' || task.status === 'closed') && <div className="flex flex-wrap gap-3 text-sm">
              {task.verified_by ? <span>Verified by {task.verified_by} · {fmt(task.verified_at)}</span> : <span>No verification record</span>}
              {task.closed_at && <span>Closed {fmt(task.closed_at)}</span>}
            </div>}
            {task.notes && <p className="whitespace-pre-wrap break-words text-sm">{task.notes}</p>}
          </div>
          {canManage && <div className="flex items-start gap-2">
            <ActionButton variant="ghost" onClick={() => editDetails(task)}>Edit task</ActionButton>
            {task.allowed_statuses.length > 0 && <ActionButton variant="primary" onClick={() => {
              setError('');
              setEditor({ kind: 'status', task, target: '' });
            }}>Change status</ActionButton>}
          </div>}
        </article>
      ))}
      {next && <ActionButton variant="ghost" disabled={loading} onClick={() => void load(next)}>Load older tasks</ActionButton>}

      <Modal open={!!editor && canManage} title={editor?.kind === 'status' ? 'Change remediation status' : 'Edit remediation task'}
        onClose={() => { if (!saving) setEditor(undefined); }} maxWidth={490}>
        {editor && <form className="grid gap-3" onSubmit={e => { e.preventDefault(); void save(); }}>
          <strong>{editor.task.title}</strong>
          {editor.kind === 'status' ? (
            <label className="grid gap-1">Next status
              <select className="g-input" aria-label="Next remediation status" required value={editor.target} onChange={e =>
                setEditor({ ...editor, target: e.target.value as FrameworkRemediationStatus | '' })}>
                <option value="">Select a status</option>
                {editor.task.allowed_statuses.map(status => <option key={status} value={status}>{STATUS_ACTIONS[status]}</option>)}
              </select>
            </label>
          ) : <>
            <label className="grid gap-1">Priority
              <select aria-label="Remediation priority" className="g-input" value={editor.fields.priority}
                onChange={e => setEditor({ ...editor, fields: { ...editor.fields, priority: e.target.value } })}>
                {Object.keys(RISK_CLR).map(p => <option key={p} value={p}>{p}</option>)}
              </select>
            </label>
            <label className="grid gap-1">Assigned to
              <input className="g-input" maxLength={240} value={editor.fields.assigned_to}
                onChange={e => setEditor({ ...editor, fields: { ...editor.fields, assigned_to: e.target.value } })} />
            </label>
            <label className="grid gap-1">Assigned team
              <input className="g-input" maxLength={240} value={editor.fields.assigned_team}
                onChange={e => setEditor({ ...editor, fields: { ...editor.fields, assigned_team: e.target.value } })} />
            </label>
            <label className="grid gap-1">Due date
              <input className="g-input" type="date" value={editor.fields.due_date}
                onChange={e => setEditor({ ...editor, fields: { ...editor.fields, due_date: e.target.value } })} />
            </label>
            <label className="grid gap-1">Task notes
              <textarea className="g-input" maxLength={4000} value={editor.fields.notes}
                onChange={e => setEditor({ ...editor, fields: { ...editor.fields, notes: e.target.value } })} />
            </label>
          </>}
          {error && <div role="alert">
            {error} <button type="button" className="g-btn g-btn-ghost" onClick={() => { setEditor(undefined); void load(); }}>Reload tasks</button>
          </div>}
          <div className="flex gap-2">
            <ActionButton type="submit" variant="primary" loading={saving} disabled={editor.kind === 'status' && !editor.target}>Save changes</ActionButton>
            <ActionButton type="button" variant="ghost" disabled={saving} onClick={() => setEditor(undefined)}>Cancel</ActionButton>
          </div>
        </form>}
      </Modal>
    </div>
  );
}

// ── Analytics tab ─────────────────────────────────────────────────────────────

function AnalyticsTab({ data, error, onRetry }: { data: any; error: string; onRetry: () => void }) {
  if (error) return <div role="alert">{error} <button className="g-btn g-btn-ghost" onClick={onRetry}>Retry</button></div>;
  if (!data) return <div style={{ padding: 40, textAlign: 'center', color: 'var(--text-3)' }}>Loading…</div>;

  const remPct = data.remediation_progress ?? 0;
  const evPct = data.total_evidence > 0 ? Math.round((data.verified_evidence / data.total_evidence) * 100) : 0;
  const maxFwScore = Math.max(...(data.by_framework || []).map((f: any) => f.score), 1);
  const maxCat = Math.max(...(data.failed_by_category || []).map((c: any) => c.count), 1);
  const maxRisk = Math.max(...(data.risk_distribution || []).map((r: any) => r.count), 1);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
        <MetricCard label="Total Remediations"  value={data.total_remediations ?? 0} />
        <MetricCard label="Closed"              value={data.closed_remediations ?? 0}  color="#22c55e" />
        <MetricCard label="Cancelled"           value={data.cancelled_remediations ?? 0} />
        <MetricCard label="Overdue"             value={data.overdue_remediations ?? 0} color="#ef4444" />
        <MetricCard label="Total Evidence"      value={data.total_evidence ?? 0}       color="#3b82f6" />
        <MetricCard label="Evidence Verified"   value={data.verified_evidence ?? 0}    color="#22c55e" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <SectionCard title="Compliance Scores by Framework">
          {(data.by_framework || []).map((f: any) => (
            <div key={f.name} style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
              <div style={{ fontSize: 11, color: 'var(--text-2)', width: 140, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{f.name}</div>
              <div style={{ flex: 1, background: 'var(--bg-2)', borderRadius: 4, height: 6 }}>
                <div style={{ width: `${(f.score / maxFwScore) * 100}%`, height: 6, borderRadius: 4, background: f.score >= 80 ? '#22c55e' : f.score >= 60 ? '#eab308' : '#ef4444' }} />
              </div>
              <span style={{ fontSize: 11, fontWeight: 700, width: 36, textAlign: 'right', color: f.score >= 80 ? '#22c55e' : f.score >= 60 ? '#eab308' : '#ef4444' }}>{f.score}%</span>
            </div>
          ))}
          {!data.by_framework?.length && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No framework data.</div>}
        </SectionCard>

        <SectionCard title="Failed Controls by Category">
          {(data.failed_by_category || []).map((c: any, i: number) => (
            <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
              <div style={{ fontSize: 11, color: 'var(--text-2)', width: 120, textTransform: 'capitalize', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{c.category}</div>
              <div style={{ flex: 1, background: 'var(--bg-2)', borderRadius: 4, height: 6 }}>
                <div style={{ width: `${(c.count / maxCat) * 100}%`, height: 6, borderRadius: 4, background: '#ef4444' }} />
              </div>
              <span style={{ fontSize: 11, fontWeight: 700, color: '#ef4444', width: 24, textAlign: 'right' }}>{c.count}</span>
            </div>
          ))}
          {!data.failed_by_category?.length && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No failures.</div>}
        </SectionCard>

        <SectionCard title="Risk Distribution (Failed Controls)">
          {(data.risk_distribution || []).map((r: any) => (
            <div key={r.risk_level} style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 10 }}>
              {pill(r.risk_level, RISK_CLR[r.risk_level] || '#6b7280')}
              <div style={{ flex: 1, background: 'var(--bg-2)', borderRadius: 4, height: 6 }}>
                <div style={{ width: `${(r.count / maxRisk) * 100}%`, height: 6, borderRadius: 4, background: RISK_CLR[r.risk_level] || '#6b7280' }} />
              </div>
              <span style={{ fontSize: 11, fontWeight: 700, color: 'var(--text-2)', width: 24, textAlign: 'right' }}>{r.count}</span>
            </div>
          ))}
          {!data.risk_distribution?.length && <div style={{ fontSize: 12, color: 'var(--text-3)' }}>No risk data.</div>}
        </SectionCard>

        <SectionCard title="Progress Indicators">
          {[
            { label: 'Remediation Progress', pct: remPct, color: '#3b82f6' },
            { label: `Evidence Verified (${data.verified_evidence}/${data.total_evidence})`, pct: evPct, color: '#22c55e' },
          ].map(b => (
            <div key={b.label} style={{ marginBottom: 16 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, color: 'var(--text-3)', marginBottom: 4 }}>
                <span>{b.label}</span><span style={{ fontWeight: 700, color: 'var(--text-2)' }}>{b.pct}%</span>
              </div>
              <div style={{ background: 'var(--bg-2)', borderRadius: 4, height: 10 }}>
                <div style={{ width: `${b.pct}%`, height: 10, borderRadius: 4, background: b.color, transition: 'width 0.4s' }} />
              </div>
            </div>
          ))}
        </SectionCard>
      </div>
    </div>
  );
}

// ── Assessments tab ───────────────────────────────────────────────────────────

function AssessmentsTab({ assessments, frameworks, canManage, loadError, onRefresh }: { assessments: any[]; frameworks: any[]; canManage: boolean; loadError: string; onRefresh: () => Promise<void> }) {
  const [showRun, setShowRun] = useState(false);
  const [form, setForm] = useState({ framework_id: '', notes: '' });
  const [running, setRunning] = useState(false);

  const [error, setError] = useState('');
  const activeFrameworks = frameworks.filter(f => f.is_active);
  async function run() {
    if (!form.framework_id || running) return;
    setRunning(true);
    setError('');
    try {
      await fceAPI.runAssessment(form);
      setShowRun(false);
      setForm({ framework_id: '', notes: '' });
      await onRefresh();
    } catch (err) {
      setError(requestError(err, 'Could not record the assessment.'));
    } finally {
      setRunning(false);
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {loadError && <div role="alert">{loadError} <button className="g-btn g-btn-ghost" onClick={onRefresh}>Retry</button></div>}
      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
        <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{assessments.length} assessments run</span>
        {canManage && <ActionButton disabled={!activeFrameworks.length} variant="primary" icon={ClipboardCheck} style={{ fontSize: 12, marginLeft: 'auto' }} onClick={() => setShowRun(v => !v)}>Record Assessment</ActionButton>}
      </div>

      {showRun && (
        <SectionCard title="Record Framework Assessment" subtitle="Save a snapshot of the control statuses recorded by your team.">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            <select id="fce-assess-fw" name="fce_assess_fw" aria-label="Framework to assess" value={form.framework_id} onChange={e => setForm({ ...form, framework_id: e.target.value })} className="g-input" style={{ fontSize: 12 }}>
              <option value="">Select Framework *</option>
              {activeFrameworks.map(f => <option key={f.framework_id} value={f.framework_id}>{f.name}</option>)}
            </select>
            <textarea id="fce-assess-notes" name="fce_assess_notes" placeholder="Notes (optional)" value={form.notes} onChange={e => setForm({ ...form, notes: e.target.value })}
              rows={2} maxLength={4000} className="g-input" style={{ fontSize: 12, resize: 'vertical', width: '100%' }} />
          </div>
          {error && <p role="alert">{error}</p>}
          <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
            <ActionButton variant="primary" icon={Check} style={{ fontSize: 12 }} onClick={run} disabled={running || !form.framework_id}>{running ? 'Saving…' : 'Save assessment'}</ActionButton>
            <ActionButton variant="ghost" icon={X} style={{ fontSize: 12 }} onClick={() => setShowRun(false)}>Cancel</ActionButton>
          </div>
        </SectionCard>
      )}

      <DataTable<any>
        rows={assessments}
        rowKey={(a: any) => a.id}
        emptyState={<EmptyState title={loadError ? "Assessment history unavailable" : "No assessments recorded"} />}
        columns={[
          { key: 'framework_name', header: 'Framework', render: (a: any) => <span style={{ fontSize: 12, color: 'var(--text-1)', fontWeight: 500 }}>{a.framework_name}</span> },
          { key: 'assessment_type', header: 'Type', render: (a: any) => pill(a.assessment_type, '#6b7280') },
          { key: 'score', header: 'Score', render: (a: any) => <span style={{ fontSize: 13, fontWeight: 700, color: a.score >= 80 ? '#22c55e' : a.score >= 60 ? '#eab308' : '#ef4444' }}>{a.score}%</span> },
          { key: 'passed', header: 'Passed', render: (a: any) => <span style={{ fontSize: 12, color: '#22c55e' }}>{a.passed}</span> },
          { key: 'failed', header: 'Failed', render: (a: any) => <span style={{ fontSize: 12, color: '#ef4444' }}>{a.failed}</span> },
          { key: 'not_assessed', header: 'Unreviewed', render: (a: any) => a.not_assessed },
          { key: 'not_applicable', header: 'N/A', render: (a: any) => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{a.not_applicable}</span> },
          { key: 'started_by', header: 'Started By', render: (a: any) => <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{a.started_by}</span> },
          { key: 'started_at', header: 'Date', render: (a: any) => <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{fmt(a.started_at)}</span> },
        ]}
      />
    </div>
  );
}

// ── Audit tab ─────────────────────────────────────────────────────────────────

function AuditTab({ items }: { items: any[] }) {
  return (
    <SectionCard padded={false}>
      <DataTable<any>
        rows={items}
        rowKey={(e: any) => e.id}
        emptyState={<EmptyState title="No audit entries" />}
        columns={[
          { key: 'action', header: 'Action', render: (e: any) => pill(e.action.replace(/_/g, ' '), AUDIT_CLR[e.action] || '#6b7280') },
          { key: 'object_type', header: 'Object', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', textTransform: 'capitalize' }}>{e.object_type}</span> },
          { key: 'object_name', header: 'Name', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-2)' }}>{e.object_name || e.object_id || '—'}</span> },
          { key: 'actor', header: 'Actor', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{e.actor}</span> },
          { key: 'details', header: 'Details', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', maxWidth: 240, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'block' }}>{e.details || '—'}</span> },
          { key: 'created_at', header: 'Time', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{fmt(e.created_at)}</span> },
        ]}
      />
    </SectionCard>
  );
}

// ── Notifications tab ─────────────────────────────────────────────────────────

function NotificationsTab({ items, unreadTotal, canMark, loading, marking, loadError, markError, onMarkRead, onRetry, onOlder, onNewer }: {
  items: FrameworkNotification[];
  unreadTotal: number | null;
  canMark: boolean;
  loading: boolean;
  marking: boolean;
  loadError: string;
  markError: string;
  onMarkRead: (ids: number[]) => Promise<void>;
  onRetry: () => void;
  onOlder?: () => void;
  onNewer?: () => void;
}) {
  const pageUnread = items.filter(n => !n.read).map(n => n.id);
  const busy = loading || marking;
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-3">
        {unreadTotal !== null && <span aria-live="polite">{unreadTotal} unread across the inbox</span>}
        {canMark && pageUnread.length > 0 && (
          <ActionButton disabled={busy} onClick={() => void onMarkRead(pageUnread)}>Mark page read</ActionButton>
        )}
      </div>
      {loading && <p role="status">Loading notifications…</p>}
      {marking && <p role="status">Saving read status…</p>}
      {loadError && <div role="alert" className="g-card p-3">
        {loadError} {items.length > 0 && 'Showing the last loaded page.'}{' '}
        <button type="button" className="g-btn g-btn-ghost" onClick={onRetry}>Retry</button>
      </div>}
      {markError && <div role="alert" className="g-card p-3">{markError}</div>}
      {!loading && !loadError && !items.length && <EmptyState title="No notifications on this page" />}
      {items.map(n => (
        <article key={n.id} className="g-card grid gap-1 p-4"
          style={{ borderLeft: `3px solid ${n.read ? 'var(--border)' : NOTIF_CLR[n.severity] || '#6b7280'}` }}>
          <div className="flex flex-wrap items-center gap-2">
            <strong>{n.title}</strong>
            {pill(n.severity, NOTIF_CLR[n.severity] || '#6b7280')}
            {!n.read && <span className="text-xs">Unread</span>}
          </div>
          <div className="whitespace-pre-wrap break-words text-sm">{n.message}</div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            {n.framework_id && <span>{n.framework_id}{n.control_id ? ` · ${n.control_id}` : ''}</span>}
            {n.created_at && <time dateTime={n.created_at}>{new Date(n.created_at).toLocaleString()}</time>}
          </div>
          {canMark && !n.read && <div>
            <ActionButton aria-label={`Mark ${n.title} read`} disabled={busy} onClick={() => void onMarkRead([n.id])}>
              Mark read
            </ActionButton>
          </div>}
        </article>
      ))}
      {(onNewer || onOlder) && <div className="flex gap-2">
        {onNewer && <ActionButton disabled={busy} onClick={onNewer}>Newer notifications</ActionButton>}
        {onOlder && <ActionButton disabled={busy} onClick={onOlder}>Older notifications</ActionButton>}
      </div>}
    </div>
  );
}

// ── page ──────────────────────────────────────────────────────────────────────

export default function FrameworkCompliancePage() {
  const [tab, setTab] = useState<Tab>('dashboard');
  const [showAI, setShowAI] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const [dash, setDash] = useState<any>(null);
  const [dashboardError, setDashboardError] = useState('');
  const [assessmentError, setAssessmentError] = useState('');
  const canManage = !dashboardError && dash?.can_manage === true;
  const [frameworks, setFrameworks] = useState<any[]>([]);
  const [refreshVersion, setRefreshVersion] = useState(0);
  const [gaps, setGaps] = useState<any>(null);
  const [gapError, setGapError] = useState('');
  const [analyticsError, setAnalyticsError] = useState('');
  const [analytics, setAnalytics] = useState<any>(null);
  const [assessments, setAssessments] = useState<any[]>([]);
  const [audit, setAudit] = useState<any[]>([]);
  const [inbox, setInbox] = useState<{ items: FrameworkNotification[]; unread: number | null; canMark: boolean; next?: string }>();
  const [notificationPages, setNotificationPages] = useState<string[]>([]);
  const [notificationLoading, setNotificationLoading] = useState(true);
  const [notificationLoadError, setNotificationLoadError] = useState('');
  const [notificationMarkError, setNotificationMarkError] = useState('');
  const [markingNotifications, setMarkingNotifications] = useState(false);
  const inboxRequest = useRef<AbortController>();
  const beforeNotification = notificationPages.at(-1);
  const olderNotificationCursor = inbox?.next;

  const loadAll = useCallback(async (spin = false) => {
    if (spin) setRefreshing(true);
    setRefreshVersion(value => value + 1);
    try {
      const [d, fw, gp, an, as_, au] = await Promise.all([
        fceAPI.getDashboard().then(response => {
          setDashboardError('');
          return response;
        }).catch(error => {
          setDashboardError(requestError(error, 'Could not load the framework dashboard.'));
          return { data: null };
        }),
        fceAPI.getFrameworks(),
        fceAPI.getGaps().then(response => {
          setGapError('');
          return response;
        }).catch(error => {
          setGapError(requestError(error, 'Could not load control gaps.'));
          return null;
        }),
        fceAPI.getAnalytics().then(response => {
          setAnalyticsError('');
          return response;
        }).catch(error => {
          setAnalyticsError(requestError(error, 'Could not load framework analytics.'));
          return null;
        }),
        fceAPI.getAssessments().then(response => {
          setAssessmentError('');
          return response;
        }).catch(error => {
          setAssessmentError(requestError(error, 'Could not load assessment history.'));
          return null;
        }),
        fceAPI.getAudit(),
      ]);
      setDash(d.data);
      setFrameworks((fw.data as any) || []);
      setGaps(gp?.data ?? null);
      setAnalytics(an?.data ?? null);
      if (as_) setAssessments(as_.data);
      setAudit((au.data as any) || []);
    } finally { setRefreshing(false); }
  }, []);

  useEffect(() => { loadAll(); }, [loadAll]);

  const loadNotifications = useCallback(async () => {
    inboxRequest.current?.abort();
    const controller = new AbortController();
    inboxRequest.current = controller;
    setNotificationLoading(true);
    setNotificationLoadError('');
    try {
      const { data, headers } = await fceAPI.getNotifications(beforeNotification, controller.signal);
      if (controller.signal.aborted) return;
      const count = headers['x-unread-notification-count'];
      const next = headers['x-next-notification-id'];
      if (!Array.isArray(data)) throw new Error('Invalid framework notifications response');
      setInbox({
        items: data,
        unread: typeof count === 'string' && /^\d+$/.test(count) ? Number(count) : null,
        canMark: headers['x-can-mark-notifications'] === 'true',
        next: typeof next === 'string' && /^[1-9]\d*$/.test(next) ? next : undefined,
      });
    } catch (err) {
      if (!controller.signal.aborted) setNotificationLoadError(requestError(err, 'Could not load framework notifications.'));
    } finally {
      if (!controller.signal.aborted) setNotificationLoading(false);
    }
  }, [beforeNotification]);

  useEffect(() => {
    if (!refreshVersion) return;
    void loadNotifications();
    return () => inboxRequest.current?.abort();
  }, [loadNotifications, refreshVersion]);

  const markRead = async (ids: number[]) => {
    if (!ids.length || !inbox?.canMark || markingNotifications) return;
    setMarkingNotifications(true);
    setNotificationMarkError('');
    try {
      const { data } = await fceAPI.markNotificationsRead(ids);
      if (!data?.ok) throw new Error('Notification acknowledgement was rejected');
      await loadNotifications();
    } catch (err) {
      setNotificationMarkError(requestError(err, 'Could not mark framework notifications read.'));
    } finally {
      setMarkingNotifications(false);
    }
  };

  const TABS: { key: Tab; label: string; icon: any; count?: number }[] = [
    { key: 'dashboard',   label: 'Dashboard',     icon: LayoutDashboard },
    { key: 'frameworks',  label: 'Frameworks',    icon: Layers },
    { key: 'controls',    label: 'Controls',      icon: SlidersHorizontal },
    { key: 'evidence',    label: 'Evidence',      icon: FileCheck2 },
    { key: 'gaps',        label: 'Gap Analysis',  icon: SearchX },
    { key: 'remediation', label: 'Remediation',   icon: Wrench },
    { key: 'analytics',   label: 'Analytics',     icon: BarChart3 },
    { key: 'assessments', label: 'Assessments',   icon: ClipboardCheck },
    { key: 'audit',       label: 'Audit Trail',   icon: ScrollText },
    { key: 'notif',       label: 'Notifications', icon: Bell, count: inbox?.unread || undefined },
  ];

  return (
    <RootLayout
      title="Framework & Compliance"
      subtitle="Track framework controls, recorded assessments, and remediation tasks"
      onRefresh={() => loadAll(true)}
      refreshing={refreshing}
      actions={
        <ActionButton disabled={!canManage} variant="ghost" icon={Sparkles} style={{ fontSize: 11 }} onClick={() => setShowAI(v => !v)}>AI Assistant</ActionButton>
      }
    >
      {/* Tab bar */}
      <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: 2, marginBottom: 20, overflowX: 'auto' }}>
        <TabBar tabs={TABS} active={tab} onChange={k => setTab(k as Tab)} />
      </div>

      {tab === 'dashboard'   && <DashboardTab dash={dash} error={dashboardError} onRetry={() => void loadAll(true)} />}
      {tab === 'frameworks'  && <FrameworksTab canManage={canManage} frameworks={frameworks} onRefresh={() => loadAll()} />}
      {tab === 'controls'    && <ControlsTab canManage={canManage} revision={refreshVersion} frameworks={frameworks} onRefresh={() => loadAll()} />}
      {tab === 'evidence'    && <EvidenceTab canManage={canManage} revision={refreshVersion} frameworks={frameworks} onRefresh={() => loadAll()} />}
      {tab === 'gaps'        && <GapsTab canManage={canManage} gaps={gaps} loadError={gapError} frameworks={frameworks} onRefresh={() => loadAll()} onViewTasks={() => setTab('remediation')} />}
      {tab === 'remediation' && <RemediationTab canManage={canManage} refreshVersion={refreshVersion} frameworks={frameworks} onRefresh={() => loadAll()} />}
      {tab === 'analytics'   && <AnalyticsTab data={analytics} error={analyticsError} onRetry={() => void loadAll(true)} />}
      {tab === 'assessments' && <AssessmentsTab canManage={canManage} loadError={assessmentError} assessments={assessments} frameworks={frameworks} onRefresh={() => loadAll()} />}
      {tab === 'audit'       && <AuditTab items={audit} />}
      {tab === 'notif' && <NotificationsTab items={inbox?.items ?? []} unreadTotal={inbox?.unread ?? null}
        canMark={inbox?.canMark === true} loading={notificationLoading} marking={markingNotifications}
        loadError={notificationLoadError} markError={notificationMarkError} onMarkRead={markRead}
        onRetry={() => void loadNotifications()}
        onOlder={olderNotificationCursor ? () => {
          setNotificationMarkError('');
          setInbox(previous => previous && { ...previous, items: [], next: undefined });
          setNotificationPages(pages => [...pages, olderNotificationCursor]);
        } : undefined}
        onNewer={notificationPages.length ? () => {
          setNotificationMarkError('');
          setInbox(previous => previous && { ...previous, items: [], next: undefined });
          setNotificationPages(pages => pages.slice(0, -1));
        } : undefined} />}

      {showAI && <AIPanel onClose={() => setShowAI(false)} />}
    </RootLayout>
  );
}
