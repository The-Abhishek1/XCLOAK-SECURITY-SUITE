'use client';
import { useState, useEffect, useRef, useCallback } from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { defenseEvasionAPI, agentsAPI } from '@/lib/api';
import { timeAgo } from '@/lib/utils';
import { MetricCard, DataTable, SectionCard, TabBar, ActionButton, Modal } from '@/components/design-system';
import { useUser } from '@/context/UserContext';
import {
  LayoutDashboard, ShieldCheck, ShieldAlert, Ghost, Activity, Target, Radar, BarChart3, Siren,
  Shield, Search, Flame, ScrollText, Lock, AlertTriangle, ChevronUp, ChevronDown, Cog,
  RefreshCw, Plus, Copy, KeyRound, Trash2, Check,
} from 'lucide-react';

type Tab = 'overview' | 'controls' | 'tamper' | 'evasion' | 'behavioral' | 'mitre' | 'intelligence' | 'analytics' | 'response';

const TAB_LABELS: Record<Tab, string> = {
  overview:     'Dashboard',
  controls:     'Security Controls',
  tamper:       'Tamper & Logs',
  evasion:      'Evasion Events',
  behavioral:   'Behavioral',
  mitre:        'MITRE Coverage',
  intelligence: 'Threat Intel',
  analytics:    'Analytics',
  response:     'Response',
};
const TAB_ICONS: Record<Tab, any> = {
  overview: LayoutDashboard, controls: ShieldCheck, tamper: ShieldAlert, evasion: Ghost,
  behavioral: Activity, mitre: Target, intelligence: Radar, analytics: BarChart3, response: Siren,
};

const SEV_COLOR: Record<string, string> = {
  critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#22c55e', info: '#3b82f6',
};
const STATUS_COLOR: Record<string, string> = {
  active: '#22c55e', degraded: '#eab308', disabled: '#ef4444', tampered: '#ef4444',
  open: '#ef4444', investigating: '#eab308', contained: '#3b82f6', resolved: '#22c55e', false_positive: '#64748b',
  connected: '#22c55e', pending_ingest: '#eab308',
};

const TRIAGE_STATUSES = ['all', 'open', 'investigating', 'contained', 'resolved', 'false_positive'] as const;

function StatusBadge({ status }: { status?: string }) {
  const s = (status || 'open').toLowerCase();
  const col = STATUS_COLOR[s] || '#64748b';
  return (
    <span style={{
      background: `${col}18`, color: col, padding: '2px 7px', borderRadius: '3px',
      fontSize: '0.72rem', fontWeight: 600, whiteSpace: 'nowrap', textTransform: 'uppercase',
    }}>
      {s.replace(/_/g, ' ')}
    </span>
  );
}

// ── Connect Collector Modal ───────────────────────────────────────────────────
function ConnectDECollectorModal({
  open, onClose, onCreated,
}: { open: boolean; onClose: () => void; onCreated: () => void }) {
  const [name, setName] = useState('');
  const [ctype, setCtype] = useState('sysmon_wef');
  const [hostname, setHostname] = useState('');
  const [osPlat, setOsPlat] = useState('windows');
  const [submitting, setSubmitting] = useState(false);
  const [err, setErr] = useState('');
  const [createdToken, setCreatedToken] = useState<{ token: string; name: string } | null>(null);
  const [copied, setCopied] = useState(false);

  const reset = () => {
    setName(''); setCtype('sysmon_wef'); setHostname(''); setOsPlat('windows');
    setErr(''); setCreatedToken(null); setCopied(false);
  };

  const handleClose = () => { reset(); onClose(); };

  const submit = async () => {
    if (!name.trim()) { setErr('Collector name is required.'); return; }
    setSubmitting(true); setErr('');
    try {
      const r = await defenseEvasionAPI.createCollector({
        name: name.trim(), collector_type: ctype, hostname: hostname.trim(), os_platform: osPlat,
      });
      setCreatedToken({ token: r.data.ingest_token, name: r.data.name });
      onCreated();
    } catch (e: any) {
      setErr(e?.response?.data?.error || 'Failed to create collector.');
    } finally {
      setSubmitting(false);
    }
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://your-xcloak-host';
  const curlCmd = createdToken
    ? `curl -X POST "${origin}/api/de/ingest/push" \\\n  -H "Content-Type: application/json" \\\n  -H "X-DE-Token: ${createdToken.token}" \\\n  -d '{"events":[{"hostname":"${hostname || 'WIN-DC-01'}","category":"log_evasion","technique":"Event Log Cleared","mitre_id":"T1070.001","severity":"critical","process_name":"wevtutil.exe","cmdline":"wevtutil cl Security"}],"controls":[{"hostname":"${hostname || 'WIN-DC-01'}","control_name":"Windows Defender Antivirus","control_type":"antivirus","status":"disabled","tampered":true}],"tamper":[{"hostname":"${hostname || 'WIN-DC-01'}","target":"WinDefend","action":"Set-MpPreference -DisableRealtimeMonitoring $true","actor_pid":4112,"actor_name":"powershell.exe","severity":"critical","mitre_id":"T1562.001"}]}'`
    : '';

  const copyText = (val: string) => {
    navigator.clipboard?.writeText(val);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <Modal
      open={open}
      onClose={handleClose}
      title={createdToken ? 'Collector Created — Save Token' : 'Connect Defense Evasion Collector'}
      subtitle={createdToken ? createdToken.name : 'Generate a scoped X-DE-Token for Sysmon/WEF, auditd, or EDR tamper forwarders'}
      footer={
        createdToken ? (
          <ActionButton variant="primary" onClick={handleClose}>Done</ActionButton>
        ) : (
          <>
            <ActionButton variant="ghost" onClick={handleClose}>Cancel</ActionButton>
            <ActionButton variant="primary" loading={submitting} onClick={submit}>Create Collector</ActionButton>
          </>
        )
      }
    >
      {!createdToken ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
          {err && <div style={{ padding: '0.6rem 0.75rem', borderRadius: 6, background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)', color: '#f87171', fontSize: '0.8rem' }}>{err}</div>}
          <div>
            <label style={{ fontSize: '0.75rem', color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Collector Name *</label>
            <input className="g-input" style={{ width: '100%' }} placeholder="e.g. Prod-Sysmon-WEF-01" value={name} onChange={e => setName(e.target.value)} />
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.75rem' }}>
            <div>
              <label style={{ fontSize: '0.75rem', color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Collector Type</label>
              <select className="g-input" style={{ width: '100%' }} value={ctype} onChange={e => setCtype(e.target.value)}>
                <option value="sysmon_wef">Sysmon / Windows Event Forwarder</option>
                <option value="auditd">Linux auditd Forwarder</option>
                <option value="edr_tamper">EDR / Defender Tamper Webhook</option>
                <option value="powershell_scriptblock">PowerShell ScriptBlock (4104)</option>
              </select>
            </div>
            <div>
              <label style={{ fontSize: '0.75rem', color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Platform</label>
              <select className="g-input" style={{ width: '100%' }} value={osPlat} onChange={e => setOsPlat(e.target.value)}>
                <option value="windows">Windows</option>
                <option value="linux">Linux</option>
                <option value="macos">macOS</option>
              </select>
            </div>
          </div>
          <div>
            <label style={{ fontSize: '0.75rem', color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Default Hostname (optional)</label>
            <input className="g-input" style={{ width: '100%' }} placeholder="e.g. WIN-DC-01" value={hostname} onChange={e => setHostname(e.target.value)} />
          </div>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem' }}>
          <div style={{ padding: '0.65rem 0.75rem', borderRadius: 6, background: 'rgba(234,179,8,0.1)', border: '1px solid rgba(234,179,8,0.3)', color: '#fbbf24', fontSize: '0.78rem' }}>
            Copy this token now — it will only be shown once. Rotate it anytime from the Overview tab.
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
            <code style={{ flex: 1, padding: '0.5rem 0.7rem', background: 'rgba(0,0,0,0.35)', borderRadius: 5, fontSize: '0.76rem', wordBreak: 'break-all' }}>
              {createdToken.token}
            </code>
            <ActionButton variant="ghost" onClick={() => copyText(createdToken.token)}>
              {copied ? <Check style={{ width: 13, height: 13 }} /> : <Copy style={{ width: 13, height: 13 }} />}
            </ActionButton>
          </div>
          <div>
            <div style={{ fontSize: '0.74rem', color: 'var(--text-3)', marginBottom: 4 }}>Test push command</div>
            <pre style={{ margin: 0, padding: '0.65rem', background: 'rgba(0,0,0,0.35)', borderRadius: 6, fontSize: '0.7rem', overflowX: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
              {curlCmd}
            </pre>
          </div>
        </div>
      )}
    </Modal>
  );
}

// ── Overview ──────────────────────────────────────────────────────────────────
function OverviewTab({
  dash, collectors, canManage, onOpenConnect, onSyncAgents, syncing, onReloadCollectors,
}: {
  dash: any; collectors: any[]; canManage: boolean;
  onOpenConnect: () => void; onSyncAgents: () => void; syncing: boolean; onReloadCollectors: () => void;
}) {
  const [rotatedToken, setRotatedToken] = useState<{ name: string; token: string } | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<any>(null);
  const [actionErr, setActionErr] = useState('');

  if (!dash) return <div style={{ color: 'var(--text-3)', padding: '2rem' }}>Loading…</div>;
  const cards = [
    { label: 'Open Evasion Alerts',    value: dash.defense_evasion_alerts,     color: '#ef4444' },
    { label: 'Active Attempts (24h)',  value: dash.active_evasion_attempts,    color: '#f97316' },
    { label: 'Degraded/Disabled Ctrl', value: dash.disabled_security_controls, color: '#ef4444' },
    { label: 'Open Tamper Events',     value: dash.tamper_events,              color: '#eab308' },
    { label: 'AMSI Bypass Attempts',   value: dash.amsi_bypass_attempts,       color: '#f97316' },
    { label: 'High-Risk Hosts',        value: dash.high_risk_hosts,            color: '#ef4444' },
    { label: 'MITRE TA0005 Coverage',  value: `${dash.mitre_coverage}% (${dash.mitre_observed ?? 0}/${dash.mitre_total ?? 11})`, color: '#3b82f6' },
    { label: 'Enrolled Agents',        value: dash.enrolled_agents ?? 0,       color: '#22c55e' },
    { label: 'Connected Collectors',   value: `${dash.connected_collectors ?? 0}/${dash.collectors ?? 0}`, color: '#818cf8' },
  ];

  const handleRotate = async (col: any) => {
    setActionErr('');
    try {
      const r = await defenseEvasionAPI.rotateCollectorToken(col.id);
      setRotatedToken({ name: col.name, token: r.data.ingest_token });
      onReloadCollectors();
    } catch (e: any) {
      setActionErr(e?.response?.data?.error || 'Failed to rotate collector token.');
    }
  };

  const handleDelete = async (col: any) => {
    setActionErr('');
    try {
      await defenseEvasionAPI.deleteCollector(col.id);
      setConfirmDelete(null);
      onReloadCollectors();
    } catch (e: any) {
      setActionErr(e?.response?.data?.error || 'Failed to delete collector.');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
      <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap' }}>
        {cards.map(c => <MetricCard key={c.label} label={c.label} value={c.value} color={c.color} />)}
      </div>

      {!dash.has_data && (
        <div className="g-card" style={{ padding: '1.25rem', borderLeft: '4px solid #3b82f6' }}>
          <div style={{ fontWeight: 600, fontSize: '0.95rem', marginBottom: '0.35rem' }}>No defense-evasion telemetry yet</div>
          <div style={{ fontSize: '0.82rem', color: 'var(--text-3)', marginBottom: '0.85rem', lineHeight: 1.55 }}>
            Connect telemetry in either mode: sync real Windows/Linux/macOS desktop agent security posture (Defender, Firewall, Disk Encryption, Secure Boot/SIP, UAC/Gatekeeper) and endpoint logs, or generate a scoped <code>X-DE-Token</code> to push Sysmon/WEF, auditd, or EDR tamper logs.
          </div>
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            <ActionButton variant="primary" loading={syncing} onClick={onSyncAgents}>
              <RefreshCw style={{ width: 13, height: 13 }} /> Sync Enrolled Agents
            </ActionButton>
            {canManage && (
              <ActionButton variant="ghost" onClick={onOpenConnect}>
                <Plus style={{ width: 13, height: 13 }} /> Connect Collector
              </ActionButton>
            )}
          </div>
        </div>
      )}

      <SectionCard title="Detected Evasion Categories">
        {(dash.top_categories || []).length === 0 ? (
          <div style={{ fontSize: '0.82rem', color: 'var(--text-3)' }}>No evasion categories detected yet.</div>
        ) : (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
            {(dash.top_categories || []).map((t: string) => (
              <span key={t} style={{
                background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)',
                color: '#ef4444', borderRadius: '4px', padding: '0.25rem 0.6rem', fontSize: '0.75rem',
                textTransform: 'capitalize',
              }}>{t.replace(/_/g, ' ')}</span>
            ))}
          </div>
        )}
      </SectionCard>

      <SectionCard
        title="Connected Telemetry Collectors (X-DE-Token)"
        actions={canManage ? (
          <ActionButton variant="ghost" onClick={onOpenConnect}>
            <Plus style={{ width: 13, height: 13 }} /> Add Collector
          </ActionButton>
        ) : undefined}
      >
        {actionErr && (
          <div style={{ marginBottom: '0.75rem', padding: '0.6rem 0.75rem', borderRadius: 6, background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)', color: '#f87171', fontSize: '0.8rem' }}>
            {actionErr}
          </div>
        )}
        {rotatedToken && (
          <div style={{ marginBottom: '0.75rem', padding: '0.65rem 0.75rem', borderRadius: 6, background: 'rgba(234,179,8,0.1)', border: '1px solid rgba(234,179,8,0.3)', fontSize: '0.78rem' }}>
            <div style={{ fontWeight: 600, color: '#fbbf24', marginBottom: 4 }}>New token for {rotatedToken.name} (shown once):</div>
            <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
              <code style={{ flex: 1, wordBreak: 'break-all' }}>{rotatedToken.token}</code>
              <ActionButton variant="ghost" onClick={() => navigator.clipboard?.writeText(rotatedToken.token)}>
                <Copy style={{ width: 12, height: 12 }} />
              </ActionButton>
              <ActionButton variant="ghost" onClick={() => setRotatedToken(null)}>Dismiss</ActionButton>
            </div>
          </div>
        )}
        {collectors.length === 0 ? (
          <div style={{ fontSize: '0.82rem', color: 'var(--text-3)' }}>
            No external push collectors configured. Click &ldquo;Connect Collector&rdquo; to ingest Sysmon/WEF, auditd, or EDR tamper logs via <code>POST /api/de/ingest/push</code>.
          </div>
        ) : (
          <DataTable<any>
            rows={collectors}
            rowKey={(c: any) => c.id}
            columns={[
              { key: 'name', header: 'Name', render: (c: any) => <span style={{ fontWeight: 600 }}>{c.name}</span> },
              { key: 'collector_type', header: 'Type', render: (c: any) => <span style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>{c.collector_type}</span> },
              { key: 'os_platform', header: 'OS', render: (c: any) => <span style={{ fontSize: '0.78rem', textTransform: 'uppercase' }}>{c.os_platform}</span> },
              { key: 'hostname', header: 'Default Host', render: (c: any) => <span style={{ fontFamily: 'monospace', fontSize: '0.78rem' }}>{c.hostname || '—'}</span> },
              { key: 'token', header: 'Token Prefix', render: (c: any) => <code style={{ fontSize: '0.74rem', color: '#818cf8' }}>{c.ingest_token_prefix}…</code> },
              { key: 'status', header: 'Status', render: (c: any) => <StatusBadge status={c.status} /> },
              { key: 'events_ingested', header: 'Events', render: (c: any) => <span>{c.events_ingested}</span> },
              { key: 'last_sync', header: 'Last Push', render: (c: any) => <span style={{ fontSize: '0.75rem', color: 'var(--text-3)' }}>{c.last_sync ? timeAgo(c.last_sync) : 'Never'}</span> },
              ...(canManage ? [{
                key: 'actions', header: 'Actions', render: (c: any) => (
                  <div style={{ display: 'flex', gap: '0.35rem' }}>
                    <ActionButton variant="ghost" onClick={() => handleRotate(c)} title="Rotate X-DE-Token" style={{ padding: '0.2rem 0.45rem' }}>
                      <KeyRound style={{ width: 12, height: 12 }} />
                    </ActionButton>
                    <ActionButton variant="ghost" onClick={() => setConfirmDelete(c)} title="Delete Collector" style={{ padding: '0.2rem 0.45rem', color: '#f87171' }}>
                      <Trash2 style={{ width: 12, height: 12 }} />
                    </ActionButton>
                  </div>
                ),
              }] : []),
            ]}
          />
        )}
      </SectionCard>

      <Modal
        open={Boolean(confirmDelete)}
        onClose={() => setConfirmDelete(null)}
        title="Delete Collector"
        subtitle={confirmDelete?.name}
        footer={
          <>
            <ActionButton variant="ghost" onClick={() => setConfirmDelete(null)}>Cancel</ActionButton>
            <ActionButton variant="danger" onClick={() => handleDelete(confirmDelete)}>Delete</ActionButton>
          </>
        }
      >
        <p style={{ fontSize: '0.82rem', color: 'var(--text-2)' }}>
          Revoke token <code>{confirmDelete?.ingest_token_prefix}…</code> and delete collector <strong>{confirmDelete?.name}</strong>? Future push requests using this token will receive HTTP 401.
        </p>
      </Modal>
    </div>
  );
}

// ── Security Controls ─────────────────────────────────────────────────────────
const CONTROL_ICONS: Record<string, any> = {
  antivirus: Shield, edr: Search, firewall: Flame, audit_logging: ScrollText, mac: Lock, encryption: Lock,
};

function ControlsTab({ refreshKey }: { refreshKey: number }) {
  const [data, setData] = useState<any>(null);
  const [filterHost, setFilterHost] = useState('');
  useEffect(() => { defenseEvasionAPI.getControls().then(r => setData(r.data)); }, [refreshKey]);
  const allControls = data?.controls || [];
  const controls = filterHost.trim()
    ? allControls.filter((c: any) =>
        `${c.hostname} ${c.control_name} ${c.control_type} ${c.status}`.toLowerCase().includes(filterHost.trim().toLowerCase()))
    : allControls;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between' }}>
        {data && (
          <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
            <MetricCard label="Active" value={data.active} color="#22c55e" />
            <MetricCard label="Degraded" value={data.degraded} color="#eab308" />
            <MetricCard label="Disabled" value={data.disabled} color="#ef4444" />
          </div>
        )}
        <input className="g-input" style={{ minWidth: 240 }} placeholder="Filter by host, control, status…" value={filterHost} onChange={e => setFilterHost(e.target.value)} />
      </div>
      {controls.length === 0 ? (
        <div className="g-card" style={{ padding: '1.5rem', fontSize: '0.84rem', color: 'var(--text-3)' }}>
          No security controls recorded yet. Click &ldquo;Sync Enrolled Agents&rdquo; to import real Windows/Linux/macOS agent posture, or push control status via <code>X-DE-Token</code>.
        </div>
      ) : (
        <DataTable<any>
          rows={controls}
          rowKey={(c: any) => c.id}
          rowStyle={(c: any) => c.tampered ? { background: 'rgba(239,68,68,0.04)' } : undefined}
          columns={[
            { key: 'control_name', header: 'Control', render: (c: any) => {
              const Icon = CONTROL_ICONS[c.control_type] || Cog;
              return (
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontWeight: 600 }}>
                  <Icon style={{ width: 13, height: 13, flexShrink: 0 }} />{c.control_name}
                </span>
              );
            } },
            { key: 'control_type', header: 'Type', render: (c: any) => <span style={{ fontSize: '0.8rem', color: 'var(--text-3)' }}>{c.control_type}</span> },
            { key: 'hostname', header: 'Host', render: (c: any) => <span style={{ fontFamily: 'monospace', fontSize: '0.82rem' }}>{c.hostname}</span> },
            { key: 'status', header: 'Status', render: (c: any) => <StatusBadge status={c.status} /> },
            { key: 'version', header: 'Version', render: (c: any) => <span style={{ fontSize: '0.8rem', color: 'var(--text-3)' }}>{c.version || '—'}</span> },
            { key: 'last_check', header: 'Last Check', render: (c: any) => <span style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>{timeAgo(c.last_check)}</span> },
            { key: 'tampered', header: 'Tampered', render: (c: any) => c.tampered
              ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4, color: '#ef4444', fontWeight: 600 }}><AlertTriangle style={{ width: 12, height: 12 }} /> YES</span>
              : <span style={{ color: '#22c55e' }}>OK</span> },
          ]}
        />
      )}
    </div>
  );
}

// ── Tamper & Log Evasion ──────────────────────────────────────────────────────
function TamperTab({ refreshKey, onMutate }: { refreshKey: number; onMutate: () => void }) {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const [tamper, setTamper] = useState<any>(null);
  const [logEvasion, setLogEvasion] = useState<any[]>([]);
  const [view, setView] = useState<'tamper' | 'log'>('tamper');
  const [statusFilter, setStatusFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [triageErr, setTriageErr] = useState('');

  const load = useCallback(() => {
    const params: any = {};
    if (statusFilter !== 'all') params.status = statusFilter;
    if (search.trim()) params.search = search.trim();
    defenseEvasionAPI.getTamper(params).then(r => setTamper(r.data));
    defenseEvasionAPI.getLogEvasion(params).then(r => setLogEvasion(r.data || []));
  }, [statusFilter, search]);

  useEffect(() => { load(); }, [load, refreshKey]);

  const triageTamper = async (id: number, status: string) => {
    setTriageErr('');
    try {
      await defenseEvasionAPI.updateTamper(id, { status });
      load(); onMutate();
    } catch (e: any) { setTriageErr(e?.response?.data?.error || 'Failed to update tamper event status'); }
  };

  const triageEvent = async (id: number, status: string) => {
    setTriageErr('');
    try {
      await defenseEvasionAPI.updateEvent(id, { status });
      load(); onMutate();
    } catch (e: any) { setTriageErr(e?.response?.data?.error || 'Failed to update log evasion event status'); }
  };

  const events = tamper?.events || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between' }}>
        <div style={{ display: 'flex', gap: '0.5rem' }}>
          {(['tamper', 'log'] as const).map(v => (
            <ActionButton key={v} variant={view === v ? 'primary' : 'ghost'} onClick={() => setView(v)}>
              {v === 'tamper' ? `Tamper Events${tamper ? ` (${tamper.total})` : ''}` : `Log Evasion (${logEvasion.length})`}
            </ActionButton>
          ))}
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          <input className="g-input" style={{ minWidth: 200 }} placeholder="Search host, target, actor…" value={search} onChange={e => setSearch(e.target.value)} />
          <select className="g-input" value={statusFilter} onChange={e => setStatusFilter(e.target.value)}>
            {TRIAGE_STATUSES.map(s => <option key={s} value={s}>{s === 'all' ? 'All statuses' : s.replace(/_/g, ' ')}</option>)}
          </select>
        </div>
      </div>
      {triageErr && <div style={{ padding: '0.6rem 0.75rem', borderRadius: 6, background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)', color: '#f87171', fontSize: '0.8rem' }}>{triageErr}</div>}

      {view === 'tamper' ? (
        events.length === 0 ? (
          <div className="g-card" style={{ padding: '1.5rem', fontSize: '0.84rem', color: 'var(--text-3)' }}>No tamper events match the current filter.</div>
        ) : (
          <DataTable<any>
            rows={events}
            rowKey={(e: any) => e.id}
            rowStyle={(e: any) => e.status === 'open' ? { background: 'rgba(239,68,68,0.04)' } : undefined}
            columns={[
              { key: 'created_at', header: 'Time', render: (e: any) => <span style={{ fontSize: '0.78rem', color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{timeAgo(e.created_at)}</span> },
              { key: 'hostname', header: 'Host', render: (e: any) => <span style={{ fontFamily: 'monospace', fontSize: '0.82rem' }}>{e.hostname}</span> },
              { key: 'target', header: 'Target', render: (e: any) => <span style={{ fontWeight: 600, fontSize: '0.85rem', maxWidth: '180px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'block' }}>{e.target}</span> },
              { key: 'action', header: 'Action', render: (e: any) => <span style={{ fontFamily: 'monospace', fontSize: '0.72rem', maxWidth: '240px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'var(--text-3)', display: 'block' }}>{e.action}</span> },
              { key: 'actor', header: 'Actor', render: (e: any) => <span>{e.actor_name || '—'} {e.actor_pid > 0 && <span style={{ color: 'var(--text-3)', fontSize: '0.72rem' }}>({e.actor_pid})</span>}</span> },
              { key: 'mitre_id', header: 'MITRE', render: (e: any) => <code style={{ color: '#818cf8', fontSize: '0.78rem' }}>{e.mitre_id}</code> },
              { key: 'severity', header: 'Severity', render: (e: any) => (
                <span style={{ background: `${SEV_COLOR[e.severity] || '#666'}18`, color: SEV_COLOR[e.severity] || '#666', padding: '2px 6px', borderRadius: '3px', fontSize: '0.75rem', fontWeight: 600 }}>
                  {e.severity?.toUpperCase()}
                </span>
              ) },
              { key: 'status', header: 'Status', render: (e: any) => <StatusBadge status={e.status} /> },
              ...(canWrite ? [{
                key: 'triage', header: 'Triage', render: (e: any) => (
                  <div style={{ display: 'flex', gap: '0.25rem' }}>
                    {e.status !== 'resolved' ? (
                      <ActionButton variant="ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => triageTamper(e.id, 'resolved')}>Resolve</ActionButton>
                    ) : (
                      <ActionButton variant="ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => triageTamper(e.id, 'open')}>Reopen</ActionButton>
                    )}
                  </div>
                ),
              }] : []),
            ]}
          />
        )
      ) : (
        logEvasion.length === 0 ? (
          <div className="g-card" style={{ padding: '1.5rem', fontSize: '0.84rem', color: 'var(--text-3)' }}>No log-evasion events match the current filter.</div>
        ) : (
          <div className="g-card" style={{ padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            {logEvasion.map((e: any) => (
              <div key={e.id} className="g-card" style={{ padding: '1rem', borderLeft: `3px solid ${SEV_COLOR[e.severity] || '#666'}` }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.4rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                  <span style={{ fontWeight: 600 }}>{e.technique}</span>
                  <div style={{ display: 'flex', gap: '0.5rem', fontSize: '0.78rem', alignItems: 'center' }}>
                    <StatusBadge status={e.status} />
                    <span style={{ background: `${SEV_COLOR[e.severity] || '#666'}18`, color: SEV_COLOR[e.severity] || '#666', padding: '2px 6px', borderRadius: '3px' }}>{e.severity?.toUpperCase()}</span>
                    <code style={{ background: 'rgba(99,102,241,0.1)', color: '#818cf8', padding: '2px 6px', borderRadius: '3px' }}>{e.mitre_id}</code>
                  </div>
                </div>
                <div style={{ fontSize: '0.82rem', color: 'var(--text-2)', marginBottom: '0.35rem' }}>{e.description}</div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '0.5rem' }}>
                  <div style={{ display: 'flex', gap: '1rem', fontSize: '0.78rem', color: 'var(--text-3)' }}>
                    <span>{e.hostname}</span><span>{e.user_name || '—'}</span><span>{timeAgo(e.created_at)}</span>
                  </div>
                  {canWrite && (
                    <div style={{ display: 'flex', gap: '0.35rem' }}>
                      {e.status !== 'investigating' && <ActionButton variant="ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => triageEvent(e.id, 'investigating')}>Investigate</ActionButton>}
                      {e.status !== 'resolved' ? (
                        <ActionButton variant="ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => triageEvent(e.id, 'resolved')}>Resolve</ActionButton>
                      ) : (
                        <ActionButton variant="ghost" style={{ padding: '0.2rem 0.5rem', fontSize: '0.72rem' }} onClick={() => triageEvent(e.id, 'open')}>Reopen</ActionButton>
                      )}
                    </div>
                  )}
                </div>
                {e.cmdline && <code style={{ display: 'block', marginTop: '0.4rem', background: 'rgba(0,0,0,0.3)', padding: '0.35rem 0.6rem', borderRadius: '4px', fontSize: '0.72rem', wordBreak: 'break-all' }}>{e.cmdline}</code>}
              </div>
            ))}
          </div>
        )
      )}
    </div>
  );
}

// ── Evasion Events ────────────────────────────────────────────────────────────
const EVASION_CATEGORIES = [
  { key: '',                    label: 'All' },
  { key: 'control_tampering',   label: 'Control Tampering' },
  { key: 'log_evasion',         label: 'Log Evasion' },
  { key: 'process_evasion',     label: 'Process' },
  { key: 'script_evasion',      label: 'Script' },
  { key: 'credential_bypass',   label: 'Credential' },
  { key: 'persistence_evasion', label: 'Persistence' },
  { key: 'file_evasion',        label: 'File & Binary' },
  { key: 'network_evasion',     label: 'Network' },
  { key: 'container_evasion',   label: 'Container/Cloud' },
];

function EvasionTab({ refreshKey, onMutate }: { refreshKey: number; onMutate: () => void }) {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const [events, setEvents] = useState<any[]>([]);
  const [cat, setCat] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<any>(null);
  const [triageErr, setTriageErr] = useState('');

  const load = useCallback(() => {
    const params: any = {};
    if (cat) params.category = cat;
    if (statusFilter !== 'all') params.status = statusFilter;
    if (search.trim()) params.search = search.trim();
    defenseEvasionAPI.getEvasionEvents(params).then(r => {
      const list = r.data || [];
      setEvents(list);
      setSelected((prev: any) => prev ? list.find((item: any) => item.id === prev.id) || null : null);
    });
  }, [cat, statusFilter, search]);

  useEffect(() => { load(); }, [load, refreshKey]);

  const triage = async (id: number, status: string) => {
    setTriageErr('');
    try {
      await defenseEvasionAPI.updateEvent(id, { status });
      load(); onMutate();
    } catch (e: any) {
      setTriageErr(e?.response?.data?.error || 'Failed to update event status');
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between' }}>
        <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
          {EVASION_CATEGORIES.map(c => (
            <ActionButton key={c.key} variant={cat === c.key ? 'primary' : 'ghost'} onClick={() => setCat(c.key)} style={{ fontSize: '0.8rem', padding: '0.35rem 0.75rem' }}>
              {c.label}
            </ActionButton>
          ))}
        </div>
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          <input className="g-input" style={{ minWidth: 220 }} placeholder="Search technique, host, cmdline…" value={search} onChange={e => setSearch(e.target.value)} />
          <select className="g-input" value={statusFilter} onChange={e => setStatusFilter(e.target.value)}>
            {TRIAGE_STATUSES.map(s => <option key={s} value={s}>{s === 'all' ? 'All statuses' : s.replace(/_/g, ' ')}</option>)}
          </select>
        </div>
      </div>
      {triageErr && <div style={{ padding: '0.6rem 0.75rem', borderRadius: 6, background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)', color: '#f87171', fontSize: '0.8rem' }}>{triageErr}</div>}

      <div style={{ display: 'flex', gap: '1rem' }}>
        <div style={{ flex: 1 }}>
          {events.length === 0 ? (
            <div className="g-card" style={{ padding: '1.5rem', fontSize: '0.84rem', color: 'var(--text-3)' }}>No evasion events match the current filter.</div>
          ) : (
            <DataTable<any>
              rows={events}
              rowKey={(e: any) => e.id}
              onRowClick={e => setSelected(e)}
              rowStyle={(e: any) => selected?.id === e.id ? { background: 'rgba(99,102,241,0.08)' } : undefined}
              columns={[
                { key: 'created_at', header: 'Time', render: (e: any) => <span style={{ fontSize: '0.78rem', color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{timeAgo(e.created_at)}</span> },
                { key: 'hostname', header: 'Host', render: (e: any) => <span style={{ fontFamily: 'monospace', fontSize: '0.82rem' }}>{e.hostname}</span> },
                { key: 'technique', header: 'Technique', render: (e: any) => <span style={{ fontWeight: 600 }}>{e.technique}</span> },
                { key: 'category', header: 'Category', render: (e: any) => (
                  <span style={{ background: 'rgba(99,102,241,0.1)', color: '#818cf8', padding: '1px 6px', borderRadius: '3px', fontSize: '0.78rem' }}>
                    {e.category?.replace(/_/g, ' ')}
                  </span>
                ) },
                { key: 'mitre_id', header: 'MITRE', render: (e: any) => <code style={{ color: '#818cf8', fontSize: '0.78rem' }}>{e.mitre_id}</code> },
                { key: 'severity', header: 'Severity', render: (e: any) => (
                  <span style={{ background: `${SEV_COLOR[e.severity] || '#666'}18`, color: SEV_COLOR[e.severity] || '#666', padding: '2px 6px', borderRadius: '3px', fontSize: '0.75rem', fontWeight: 600 }}>
                    {e.severity?.toUpperCase()}
                  </span>
                ) },
                { key: 'status', header: 'Status', render: (e: any) => <StatusBadge status={e.status} /> },
                { key: 'process_name', header: 'Process', render: (e: any) => <span style={{ fontFamily: 'monospace', fontSize: '0.78rem', color: 'var(--text-3)' }}>{e.process_name || '—'}</span> },
              ]}
            />
          )}
        </div>

        {selected && (
          <div className="g-card" style={{ width: '320px', padding: '1rem', flexShrink: 0, fontSize: '0.82rem' }}>
            <div style={{ fontWeight: 600, color: '#ef4444', marginBottom: '0.75rem' }}>{selected.technique}</div>
            {([
              ['Host', selected.hostname], ['Category', selected.category?.replace(/_/g, ' ')],
              ['MITRE', selected.mitre_id], ['Severity', selected.severity],
              ['Status', selected.status], ['User', selected.user_name || '—'],
              ['Process', selected.process_name || '—'], ['Time', timeAgo(selected.created_at)],
            ] as [string, any][]).map(([k, v]) => (
              <div key={k} style={{ display: 'flex', gap: '0.5rem', marginBottom: '0.35rem', borderBottom: '1px solid var(--border)', paddingBottom: '0.35rem' }}>
                <span style={{ color: 'var(--text-3)', minWidth: '75px' }}>{k}</span>
                <span style={{ wordBreak: 'break-all', color: k === 'Severity' ? SEV_COLOR[v] : k === 'Status' ? STATUS_COLOR[v] : undefined, fontWeight: k === 'Severity' || k === 'Status' ? 600 : undefined }}>{String(v).replace(/_/g, ' ')}</span>
              </div>
            ))}
            <div style={{ marginTop: '0.4rem', fontSize: '0.8rem', color: 'var(--text-2)' }}>{selected.description}</div>
            {selected.cmdline && (
              <code style={{ display: 'block', marginTop: '0.5rem', background: 'rgba(0,0,0,0.3)', padding: '0.4rem', borderRadius: '4px', fontSize: '0.7rem', wordBreak: 'break-all' }}>{selected.cmdline}</code>
            )}
            {canWrite && (
              <div style={{ display: 'flex', gap: '0.35rem', flexWrap: 'wrap', marginTop: '0.85rem' }}>
                {(['investigating', 'contained', 'resolved', 'false_positive', 'open'] as const)
                  .filter(s => s !== selected.status)
                  .map(s => (
                    <ActionButton key={s} variant={s === 'resolved' ? 'primary' : 'ghost'} style={{ padding: '0.25rem 0.55rem', fontSize: '0.72rem' }} onClick={() => triage(selected.id, s)}>
                      {s.replace(/_/g, ' ')}
                    </ActionButton>
                  ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

// ── Behavioral Analysis ───────────────────────────────────────────────────────
function BehavioralTab({ refreshKey }: { refreshKey: number }) {
  const [behavioral, setBehavioral] = useState<any>(null);
  const [correlation, setCorrelation] = useState<any[]>([]);

  useEffect(() => {
    defenseEvasionAPI.getBehavioral().then(r => setBehavioral(r.data));
    defenseEvasionAPI.getCorrelation().then(r => setCorrelation(r.data || []));
  }, [refreshKey]);

  const detections = behavioral?.detections || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <SectionCard title="Behavioral Detections">
        {detections.length === 0 ? (
          <div style={{ fontSize: '0.82rem', color: 'var(--text-3)' }}>No behavioral detections observed yet.</div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            {detections.map((d: any) => (
              <div key={d.id} style={{ padding: '1rem', background: 'var(--bg-3)', borderRadius: '6px', borderLeft: `3px solid ${SEV_COLOR[d.severity] || '#666'}` }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.4rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                  <span style={{ fontWeight: 600 }}>{d.rule}</span>
                  <div style={{ display: 'flex', gap: '0.5rem', fontSize: '0.78rem', alignItems: 'center' }}>
                    <StatusBadge status={d.status} />
                    <span style={{ background: `${SEV_COLOR[d.severity] || '#666'}18`, color: SEV_COLOR[d.severity] || '#666', padding: '2px 6px', borderRadius: '3px' }}>{d.severity?.toUpperCase()}</span>
                    <code style={{ background: 'rgba(99,102,241,0.1)', color: '#818cf8', padding: '2px 6px', borderRadius: '3px' }}>{d.mitre}</code>
                    <span style={{ color: 'var(--text-3)' }}>{d.hostname}</span>
                  </div>
                </div>
                <div style={{ fontSize: '0.82rem', color: 'var(--text-2)', marginBottom: '0.4rem' }}>{d.description}</div>
                {d.cmdline && <code style={{ display: 'block', background: 'rgba(0,0,0,0.3)', padding: '0.35rem 0.6rem', borderRadius: '4px', fontSize: '0.72rem', wordBreak: 'break-all' }}>{d.cmdline}</code>}
              </div>
            ))}
          </div>
        )}
      </SectionCard>

      <SectionCard title="Correlated Multi-Stage Host Incidents">
        {correlation.length === 0 ? (
          <div style={{ fontSize: '0.82rem', color: 'var(--text-3)' }}>
            No multi-stage correlations yet. Correlations are automatically generated whenever a single host triggers 2 or more distinct defense-evasion techniques.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            {correlation.map((inc: any) => (
              <div key={inc.id} style={{ padding: '1rem', background: 'rgba(239,68,68,0.05)', borderRadius: '6px', border: '1px solid rgba(239,68,68,0.2)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.4rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                  <div>
                    <code style={{ fontSize: '0.75rem', color: 'var(--text-3)', marginRight: '0.5rem' }}>{inc.incident_id}</code>
                    <span style={{ fontWeight: 600 }}>{inc.title}</span>
                  </div>
                  <div style={{ display: 'flex', gap: '0.5rem', fontSize: '0.78rem', alignItems: 'center' }}>
                    <StatusBadge status={inc.status} />
                    <span style={{ background: `${SEV_COLOR[inc.severity] || '#666'}18`, color: SEV_COLOR[inc.severity] || '#666', padding: '2px 6px', borderRadius: '3px' }}>{inc.severity?.toUpperCase()}</span>
                    <span style={{ color: 'var(--text-3)' }}>{inc.hostname}</span>
                  </div>
                </div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem', marginTop: '0.35rem' }}>
                  {(inc.techniques || '').split(', ').filter(Boolean).map((t: string) => (
                    <span key={t} style={{ background: 'rgba(239,68,68,0.1)', color: '#ef4444', padding: '1px 7px', borderRadius: '3px', fontSize: '0.72rem' }}>{t}</span>
                  ))}
                </div>
                <div style={{ marginTop: '0.35rem', fontSize: '0.75rem', color: 'var(--text-3)' }}>Detected {timeAgo(inc.created_at)}</div>
              </div>
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  );
}

// ── MITRE Coverage ────────────────────────────────────────────────────────────
function MITRETab({ refreshKey }: { refreshKey: number }) {
  const [mitre, setMitre] = useState<any>(null);
  const [expanded, setExpanded] = useState<string | null>(null);

  useEffect(() => { defenseEvasionAPI.getMITRE().then(r => setMitre(r.data)); }, [refreshKey]);
  if (!mitre) return <div style={{ color: 'var(--text-3)', padding: '2rem' }}>Loading…</div>;

  const detected = mitre.techniques?.filter((t: any) => t.detected).length || 0;
  const total = mitre.techniques?.length || 1;
  const pct = Math.floor((detected * 100) / total);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div className="g-card" style={{ padding: '1.25rem', borderLeft: '4px solid var(--accent)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>MITRE ATT&CK Tactic</div>
            <div style={{ fontWeight: 700, fontSize: '1.1rem', marginTop: '0.2rem' }}>
              {mitre.tactic?.id} — {mitre.tactic?.name}
            </div>
          </div>
          <div style={{ textAlign: 'right' }}>
            <div style={{ fontSize: '2rem', fontWeight: 700, color: '#3b82f6' }}>{pct}%</div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-3)' }}>{detected}/{total} techniques detected</div>
          </div>
        </div>
        <div style={{ marginTop: '0.75rem', height: '8px', borderRadius: '4px', background: 'var(--bg-3)' }}>
          <div style={{ width: `${pct}%`, height: '100%', borderRadius: '4px', background: '#3b82f6' }} />
        </div>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
        {mitre.techniques?.map((t: any) => (
          <div key={t.id} className="g-card" style={{ padding: 0, overflow: 'hidden', opacity: t.detected ? 1 : 0.55 }}>
            <div
              style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', padding: '0.85rem 1rem', cursor: t.sub_techniques?.length ? 'pointer' : 'default', borderLeft: `4px solid ${t.detected ? SEV_COLOR[t.severity] || '#666' : 'var(--border)'}` }}
              onClick={() => t.sub_techniques?.length && setExpanded(expanded === t.id ? null : t.id)}
            >
              <code style={{ fontSize: '0.8rem', color: t.detected ? '#ef4444' : 'var(--text-3)', minWidth: '60px' }}>{t.id}</code>
              <span style={{ fontWeight: 600, flex: 1 }}>{t.name}</span>
              {t.detected && (
                <span style={{ background: `${SEV_COLOR[t.severity]}18`, color: SEV_COLOR[t.severity], padding: '2px 8px', borderRadius: '3px', fontSize: '0.75rem' }}>
                  ×{t.count} {t.severity}
                </span>
              )}
              {t.sub_techniques?.length > 0 && (
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: 'var(--text-3)', fontSize: '0.8rem' }}>
                  {expanded === t.id ? <ChevronUp style={{ width: 12, height: 12 }} /> : <ChevronDown style={{ width: 12, height: 12 }} />} {t.sub_techniques.length}
                </span>
              )}
            </div>
            {expanded === t.id && t.sub_techniques?.length > 0 && (
              <div style={{ borderTop: '1px solid var(--border)', background: 'rgba(0,0,0,0.15)' }}>
                {t.sub_techniques.map((st: any) => (
                  <div key={st.id} style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', padding: '0.6rem 1rem 0.6rem 2rem', borderBottom: '1px solid var(--border)', opacity: st.detected ? 1 : 0.5 }}>
                    <code style={{ fontSize: '0.75rem', color: st.detected ? '#ef4444' : 'var(--text-3)', minWidth: '80px' }}>{st.id}</code>
                    <span style={{ fontSize: '0.82rem', flex: 1 }}>{st.name}</span>
                    {st.detected
                      ? <span style={{ background: 'rgba(239,68,68,0.15)', color: '#ef4444', padding: '1px 6px', borderRadius: '3px', fontSize: '0.7rem' }}>DETECTED ×{st.count}</span>
                      : <span style={{ color: 'var(--text-3)', fontSize: '0.72rem' }}>Not detected</span>
                    }
                  </div>
                ))}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

// ── Threat Intelligence ───────────────────────────────────────────────────────
function IntelligenceTab({ refreshKey }: { refreshKey: number }) {
  const [intel, setIntel] = useState<any>(null);
  useEffect(() => { defenseEvasionAPI.getThreatIntel().then(r => setIntel(r.data)); }, [refreshKey]);
  if (!intel) return <div style={{ color: 'var(--text-3)', padding: '2rem' }}>Loading…</div>;
  const rows = intel.observed_techniques ?? [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <SectionCard title="Observed Evasion Techniques">
        <div style={{ fontSize: '0.75rem', color: 'var(--text-3)', marginBottom: '0.75rem' }}>
          Real technique frequency computed from this tenant&apos;s observed defense-evasion events (no fabricated threat-actor or malware-family attribution).
        </div>
        {rows.length === 0 ? (
          <div style={{ fontSize: '0.85rem', color: 'var(--text-3)' }}>No evasion events observed yet.</div>
        ) : (
          <DataTable<any>
            rows={rows}
            rowKey={(t: any) => `${t.technique}-${t.mitre_id}`}
            columns={[
              { key: 'technique', header: 'Technique', render: (t: any) => <span style={{ fontWeight: 600 }}>{t.technique}</span> },
              { key: 'mitre_id', header: 'MITRE ID', render: (t: any) => <code style={{ color: '#818cf8', fontSize: '0.78rem' }}>{t.mitre_id || '—'}</code> },
              { key: 'severity', header: 'Severity', render: (t: any) => (
                <span style={{ fontSize: '0.72rem', background: `${SEV_COLOR[t.severity] || '#666'}18`, color: SEV_COLOR[t.severity] || '#666', padding: '1px 6px', borderRadius: '3px', fontWeight: 600 }}>{t.severity?.toUpperCase()}</span>
              ) },
              { key: 'host_count', header: 'Affected Hosts', render: (t: any) => <span>{t.host_count ?? 0}</span> },
              { key: 'count', header: 'Events', render: (t: any) => <span style={{ fontWeight: 600 }}>{t.count}</span> },
              { key: 'last_seen', header: 'Last Seen', render: (t: any) => <span style={{ fontSize: '0.76rem', color: 'var(--text-3)' }}>{t.last_seen ? timeAgo(t.last_seen) : '—'}</span> },
            ]}
          />
        )}
      </SectionCard>
    </div>
  );
}

// ── Analytics ─────────────────────────────────────────────────────────────────
function AnalyticsTab({ refreshKey }: { refreshKey: number }) {
  const [analytics, setAnalytics] = useState<any>(null);

  useEffect(() => {
    defenseEvasionAPI.getAnalytics().then(r => setAnalytics(r.data));
  }, [refreshKey]);

  if (!analytics) return <div style={{ color: 'var(--text-3)', padding: '2rem' }}>Loading…</div>;

  const trend = analytics.evasion_trend || [];
  const topTech = analytics.top_techniques || [];
  const endpoints = analytics.most_targeted_endpoints || [];
  const ctrlStatus = analytics.control_status || [];
  const maxTrend = Math.max(...trend.map((p: any) => p.count), 1);
  const maxTech = Math.max(...topTech.map((t: any) => t.count), 1);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <SectionCard title="Evasion Trend (14d)" actions={<span style={{ fontSize: '0.78rem', color: '#3b82f6', fontWeight: 600 }}>MITRE Coverage: {analytics.mitre_coverage ?? 0}%</span>}>
        <div style={{ display: 'flex', alignItems: 'flex-end', gap: '4px', height: '100px' }}>
          {trend.map((p: any, i: number) => (
            <div key={i} style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '4px' }}>
              <div style={{
                width: '100%', background: p.count > 5 ? '#ef4444' : p.count > 2 ? '#f97316' : '#3b82f6',
                height: `${Math.max((p.count / maxTrend) * 80, p.count > 0 ? 6 : 2)}px`,
                borderRadius: '3px 3px 0 0',
              }} title={`${p.date}: ${p.count}`} />
              <div style={{ fontSize: '0.6rem', color: 'var(--text-3)', transform: 'rotate(-25deg)', whiteSpace: 'nowrap' }}>{p.date.slice(5)}</div>
            </div>
          ))}
        </div>
      </SectionCard>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
        <SectionCard title="Top Evasion Techniques">
          {topTech.length === 0 ? (
            <div style={{ fontSize: '0.82rem', color: 'var(--text-3)' }}>No technique data yet.</div>
          ) : topTech.map((t: any) => (
            <div key={t.technique} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.6rem' }}>
              <span style={{ minWidth: '160px', fontSize: '0.82rem' }}>{t.technique}</span>
              <div style={{ flex: 1, height: '8px', borderRadius: '4px', background: 'var(--bg-3)' }}>
                <div style={{ width: `${(t.count / maxTech) * 100}%`, height: '100%', borderRadius: '4px', background: SEV_COLOR[t.severity] || '#666' }} />
              </div>
              <span style={{ fontSize: '0.8rem', minWidth: '20px', textAlign: 'right' }}>{t.count}</span>
            </div>
          ))}
        </SectionCard>
        <SectionCard title="Most Targeted Endpoints">
          {endpoints.length === 0 ? (
            <div style={{ fontSize: '0.82rem', color: 'var(--text-3)' }}>No endpoint data yet.</div>
          ) : endpoints.map((e: any) => (
            <div key={e.hostname} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.6rem' }}>
              <span style={{ minWidth: '130px', fontSize: '0.82rem', fontFamily: 'monospace' }}>{e.hostname}</span>
              <div style={{ flex: 1, height: '8px', borderRadius: '4px', background: 'var(--bg-3)' }}>
                <div style={{ width: `${e.risk}%`, height: '100%', borderRadius: '4px', background: e.risk >= 90 ? '#ef4444' : e.risk >= 70 ? '#f97316' : '#eab308' }} />
              </div>
              <span style={{ fontSize: '0.8rem', color: e.risk >= 90 ? '#ef4444' : 'var(--text-2)', minWidth: '35px', textAlign: 'right' }}>{e.risk}%</span>
            </div>
          ))}
        </SectionCard>
      </div>

      <SectionCard title="Security Control Coverage">
        {ctrlStatus.length === 0 ? (
          <div style={{ fontSize: '0.82rem', color: 'var(--text-3)' }}>No security controls reported yet.</div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem' }}>
            {ctrlStatus.map((c: any) => (
              <div key={c.control} style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                <span style={{ minWidth: '180px', fontSize: '0.82rem' }}>{c.control}</span>
                <span style={{ width: '80px', fontSize: '0.75rem', background: `${STATUS_COLOR[c.status] || '#666'}18`, color: STATUS_COLOR[c.status] || '#666', padding: '1px 6px', borderRadius: '3px', textAlign: 'center' }}>{c.status}</span>
                <div style={{ flex: 1, height: '8px', borderRadius: '4px', background: 'var(--bg-3)' }}>
                  <div style={{ width: `${c.coverage}%`, height: '100%', borderRadius: '4px', background: c.coverage >= 80 ? '#22c55e' : c.coverage >= 50 ? '#eab308' : '#ef4444' }} />
                </div>
                <span style={{ fontSize: '0.8rem', minWidth: '35px', textAlign: 'right' }}>{c.coverage}%</span>
              </div>
            ))}
          </div>
        )}
      </SectionCard>
    </div>
  );
}

// ── Response ──────────────────────────────────────────────────────────────────
function ResponseTab({ refreshKey, onMutate }: { refreshKey: number; onMutate: () => void }) {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const canManageAgents = Boolean(profile && (profile.can_manage_agents || profile.role === 'admin'));
  const [timeline, setTimeline] = useState<any[]>([]);
  const [agents, setAgents] = useState<any[]>([]);
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState<Record<string, boolean>>({});
  const [confirmAction, setConfirmAction] = useState<{ id: string; label: string } | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportType, setReportType] = useState<'executive' | 'technical' | 'compliance'>('executive');
  const [report, setReport] = useState<any>(null);
  const [aiQuery, setAiQuery] = useState('');
  const [aiResult, setAiResult] = useState<any>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [hostname, setHostname] = useState('');
  const [target, setTarget] = useState('');

  const loadTimeline = useCallback(() => {
    defenseEvasionAPI.getTimeline().then(r => setTimeline(r.data || []));
  }, []);

  useEffect(() => {
    loadTimeline();
    agentsAPI.getAll().then(r => setAgents(Array.isArray(r.data) ? r.data : [])).catch(() => setAgents([]));
  }, [loadTimeline, refreshKey]);

  const triageTimeline = async (id: number, status: string) => {
    try {
      await defenseEvasionAPI.updateEvent(id, { status });
      loadTimeline(); onMutate();
    } catch (e: any) {
      setResult({ action: 'triage', error: e?.response?.data?.error || 'Failed to update event status' });
    }
  };

  const respond = async (action: string) => {
    if (action === 'kill_process') {
      const pidNum = Number(target.trim());
      if (!Number.isInteger(pidNum) || pidNum <= 0) {
        setResult({ action, error: 'Target must be a positive numeric PID (> 0) for Kill Process.' });
        return;
      }
    }
    if (action === 'create_incident' && !hostname.trim() && !target.trim()) {
      setResult({ action, error: 'Provide a hostname or target before creating an incident.' });
      return;
    }
    setLoading(l => ({ ...l, [action]: true }));
    try {
      const r = await defenseEvasionAPI.respond({ action, hostname: hostname.trim(), target: target.trim(), reason: 'Manual response' });
      setResult(r.data);
    } catch (err: any) {
      setResult({ action, error: err?.response?.data?.error || 'Action failed' });
    } finally {
      setLoading(l => ({ ...l, [action]: false }));
    }
  };

  const generateReport = async () => {
    setReportLoading(true);
    try {
      const r = await defenseEvasionAPI.generateReport({ report_type: reportType });
      setReport(r.data);
    } catch (err: any) {
      setReport({ error: err?.response?.data?.error || 'Report generation failed' });
    } finally {
      setReportLoading(false);
    }
  };

  const runAI = async () => {
    if (!aiQuery.trim()) return;
    setAiLoading(true);
    try {
      const r = await defenseEvasionAPI.analyzeAI({ content: aiQuery });
      setAiResult(r.data);
    } catch (err: any) {
      setAiResult({ error: err?.response?.data?.error || 'Analysis failed' });
    } finally { setAiLoading(false); }
  };

  const ACTIONS = [
    { id: 'isolate_endpoint', label: 'Isolate Endpoint', desc: 'Queue isolate_host approval task via EDR agent', color: '#a855f7', destructive: true },
    { id: 'kill_process',     label: 'Kill Process',     desc: 'Queue kill_process approval task by PID (> 0)',  color: '#ef4444', destructive: true },
    { id: 'create_incident',  label: 'Create Incident',  desc: 'Escalate to SOC incident queue',                 color: '#eab308', destructive: false },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      {result && (
        <div style={{ background: result.error ? 'rgba(239,68,68,0.1)' : 'rgba(34,197,94,0.1)', border: `1px solid ${result.error ? 'rgba(239,68,68,0.3)' : 'rgba(34,197,94,0.3)'}`, borderRadius: '8px', padding: '1rem' }}>
          <div style={{ fontWeight: 600, color: result.error ? '#ef4444' : '#22c55e', marginBottom: '0.25rem' }}>
            {result.error ? `Action Failed: ${result.action}` : `Action Executed: ${result.action}`}
          </div>
          <div style={{ fontSize: '0.85rem' }}>{result.error || result.message}</div>
          {result.hostname && <div style={{ fontSize: '0.78rem', color: 'var(--text-3)', marginTop: '0.25rem' }}>Host: {result.hostname}</div>}
        </div>
      )}

      <SectionCard title="Target">
        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
          <div style={{ flex: 1, minWidth: 220 }}>
            <input className="g-input" list="de-enrolled-agents" style={{ width: '100%' }} placeholder="Select or enter enrolled hostname" value={hostname} onChange={e => setHostname(e.target.value)} />
            <datalist id="de-enrolled-agents">
              {agents.map((a: any) => (
                <option key={a.id} value={a.hostname}>{a.hostname} ({a.os || 'endpoint'} · {a.status || 'unknown'})</option>
              ))}
            </datalist>
          </div>
          <input className="g-input" style={{ flex: 1, minWidth: 220 }} placeholder="Target (positive PID for Kill Process)" value={target} onChange={e => setTarget(e.target.value)} />
        </div>
      </SectionCard>

      {canManageAgents ? (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(270px,1fr))', gap: '0.75rem' }}>
          {ACTIONS.map(a => (
            <div key={a.id} className="g-card" style={{ padding: '1rem', borderLeft: `3px solid ${a.color}` }}>
              <div style={{ fontWeight: 600, marginBottom: '0.2rem' }}>{a.label}</div>
              <div style={{ fontSize: '0.78rem', color: 'var(--text-3)', marginBottom: '0.75rem' }}>{a.desc}</div>
              <ActionButton
                variant="primary"
                loading={loading[a.id]}
                onClick={() => {
                  if (a.destructive) setConfirmAction({ id: a.id, label: a.label });
                  else respond(a.id);
                }}
                style={{ background: a.color, border: 'none', width: '100%', justifyContent: 'center' }}
              >
                {loading[a.id] ? 'Executing…' : a.label}
              </ActionButton>
            </div>
          ))}
          <a href="/playbooks" className="g-btn g-btn-ghost" style={{ padding: '1rem', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>Run SOAR Playbook</a>
        </div>
      ) : (
        <div className="g-card" style={{ padding: '0.85rem 1rem', fontSize: '0.82rem', color: 'var(--text-3)' }}>
          Endpoint response actions require agent management permission.
        </div>
      )}
      <Modal
        open={Boolean(confirmAction)}
        onClose={() => setConfirmAction(null)}
        title="Confirm Defense Evasion Response"
        subtitle={confirmAction?.label}
        footer={
          <>
            <ActionButton variant="ghost" onClick={() => setConfirmAction(null)}>Cancel</ActionButton>
            <ActionButton
              variant="danger"
              loading={confirmAction ? loading[confirmAction.id] : false}
              onClick={async () => {
                const act = confirmAction;
                setConfirmAction(null);
                if (act) await respond(act.id);
              }}
            >
              Confirm Execute
            </ActionButton>
          </>
        }
      >
        <p style={{ fontSize: '0.82rem', color: 'var(--text-2)', lineHeight: 1.6 }}>
          Queue <strong style={{ color: 'var(--text-1)' }}>{confirmAction?.label}</strong> on host{' '}
          <code style={{ fontFamily: 'monospace' }}>{hostname || '(none)'}</code>
          {confirmAction?.id === 'kill_process' ? <> for PID <code style={{ fontFamily: 'monospace' }}>{target || '(none)'}</code></> : null}?
        </p>
      </Modal>

      <SectionCard title="AI-Assisted Analysis">
        <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '1rem' }}>
          <input className="g-input" style={{ flex: 1 }} placeholder="Describe an evasion event or ask about a technique…"
            value={aiQuery} onChange={e => setAiQuery(e.target.value)}
            onKeyDown={e => { if (e.key === 'Enter' && canWrite) runAI(); }} />
          {canWrite ? (
            <ActionButton variant="primary" onClick={runAI} disabled={aiLoading || !aiQuery.trim()}>
              {aiLoading ? 'Analyzing…' : 'Analyze'}
            </ActionButton>
          ) : (
            <span style={{ fontSize: '0.78rem', color: 'var(--text-3)', alignSelf: 'center' }}>Read-only role</span>
          )}
        </div>
        {aiResult && (
          <div style={{ background: aiResult.error ? 'rgba(239,68,68,0.1)' : 'rgba(99,102,241,0.07)', padding: '1rem', borderRadius: '6px', border: `1px solid ${aiResult.error ? 'rgba(239,68,68,0.3)' : 'rgba(99,102,241,0.2)'}` }}>
            {aiResult.error && <div style={{ color: '#ef4444', fontWeight: 600, fontSize: '0.85rem' }}>{aiResult.error}</div>}
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.5rem' }}>
              <span style={{ fontWeight: 600, color: '#ef4444' }}>{aiResult.verdict?.replace(/_/g, ' ').toUpperCase()}</span>
              {aiResult.confidence && <span style={{ fontSize: '0.78rem', color: '#22c55e' }}>Confidence: {aiResult.confidence}%</span>}
            </div>
            {aiResult.technique && <div style={{ fontSize: '0.82rem', marginBottom: '0.4rem' }}><strong>Technique:</strong> <code style={{ color: '#818cf8' }}>{aiResult.mitre_id}</code> {aiResult.technique}</div>}
            {aiResult.explanation && <div style={{ fontSize: '0.82rem', color: 'var(--text-2)', marginBottom: '0.5rem' }}>{aiResult.explanation}</div>}
            {aiResult.answer && <div style={{ fontSize: '0.82rem', color: 'var(--text-2)', marginBottom: '0.5rem' }}>{aiResult.answer}</div>}
            {aiResult.attack_chain && (
              <div style={{ marginBottom: '0.5rem' }}>
                <div style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-3)', marginBottom: '0.3rem' }}>Attack Chain</div>
                {aiResult.attack_chain.map((step: string, i: number) => (
                  <div key={i} style={{ fontSize: '0.78rem', color: '#f97316', paddingLeft: '0.5rem', borderLeft: '2px solid #f97316', marginBottom: '0.2rem' }}>{step}</div>
                ))}
              </div>
            )}
            {aiResult.indicators && (
              <div style={{ marginBottom: '0.5rem' }}>
                <div style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-3)', marginBottom: '0.3rem' }}>Indicators</div>
                {aiResult.indicators.map((ind: string, i: number) => (
                  <div key={i} style={{ fontSize: '0.78rem', color: '#ef4444', paddingLeft: '0.5rem', borderLeft: '2px solid #ef4444', marginBottom: '0.2rem' }}>{ind}</div>
                ))}
              </div>
            )}
            {aiResult.recommended_actions && (
              <div>
                <div style={{ fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-3)', marginBottom: '0.3rem' }}>Recommended Actions</div>
                {aiResult.recommended_actions.map((ra: string, i: number) => (
                  <div key={i} style={{ fontSize: '0.78rem', color: '#22c55e', paddingLeft: '0.5rem', borderLeft: '2px solid #22c55e', marginBottom: '0.2rem' }}>→ {ra}</div>
                ))}
              </div>
            )}
          </div>
        )}
      </SectionCard>

      <SectionCard
        title="Evasion Timeline"
        actions={<span style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>Recent observed events</span>}
      >
        {timeline.length === 0 ? (
          <div style={{ fontSize: '0.82rem', color: 'var(--text-3)' }}>No defense-evasion events recorded yet.</div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0' }}>
            {timeline.map((e: any, i: number) => (
              <div key={e.id} style={{ display: 'flex', gap: '0.75rem', alignItems: 'flex-start' }}>
                <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', flexShrink: 0 }}>
                  <div style={{ width: '12px', height: '12px', borderRadius: '50%', background: SEV_COLOR[e.severity] || '#666', marginTop: '4px', flexShrink: 0 }} />
                  {i < timeline.length - 1 && <div style={{ width: '2px', flex: 1, minHeight: '32px', background: 'var(--border)' }} />}
                </div>
                <div style={{ paddingBottom: '1rem', flex: 1 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.2rem', flexWrap: 'wrap', gap: '0.5rem' }}>
                    <span style={{ fontWeight: 600, fontSize: '0.85rem' }}>{e.technique}</span>
                    <div style={{ display: 'flex', gap: '0.5rem', fontSize: '0.72rem', color: 'var(--text-3)', alignItems: 'center' }}>
                      <StatusBadge status={e.status} />
                      <code style={{ color: '#818cf8' }}>{e.mitre_id}</code>
                      <span>{timeAgo(e.created_at)}</span>
                      {canWrite && (
                        e.status !== 'resolved' ? (
                          <ActionButton variant="ghost" style={{ padding: '0.15rem 0.45rem', fontSize: '0.68rem' }} onClick={() => triageTimeline(e.id, 'resolved')}>Resolve</ActionButton>
                        ) : (
                          <ActionButton variant="ghost" style={{ padding: '0.15rem 0.45rem', fontSize: '0.68rem' }} onClick={() => triageTimeline(e.id, 'open')}>Reopen</ActionButton>
                        )
                      )}
                    </div>
                  </div>
                  <div style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>{e.hostname && <strong style={{ color: 'var(--text-2)' }}>{e.hostname} · </strong>}{e.description}</div>
                  {e.cmdline && <code style={{ display: 'block', marginTop: '0.25rem', background: 'rgba(0,0,0,0.25)', padding: '0.25rem 0.5rem', borderRadius: '3px', fontSize: '0.7rem', wordBreak: 'break-all', color: 'var(--text-3)' }}>{e.cmdline}</code>}
                </div>
              </div>
            ))}
          </div>
        )}
      </SectionCard>

      <SectionCard
        title="Defense Evasion Report"
        actions={canWrite ? (
          <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
            <select className="g-input" value={reportType} onChange={e => setReportType(e.target.value as any)}>
              <option value="executive">Executive</option>
              <option value="technical">Technical</option>
              <option value="compliance">Compliance</option>
            </select>
            <ActionButton variant="primary" onClick={generateReport} disabled={reportLoading}>{reportLoading ? 'Generating…' : 'Generate Report'}</ActionButton>
          </div>
        ) : undefined}
      >
        {report?.error && (
          <div style={{ padding: '0.75rem', borderRadius: '6px', background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)', color: '#f87171', fontSize: '0.82rem' }}>
            {report.error}
          </div>
        )}
        {report && !report.error && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            <div style={{ fontWeight: 600, fontSize: '1rem' }}>{report.title}</div>
            <div style={{ fontSize: '0.85rem', color: 'var(--text-2)', lineHeight: 1.6 }}>{report.executive_summary}</div>
            {report.key_findings && (
              <div>
                <div style={{ fontWeight: 600, fontSize: '0.85rem', marginBottom: '0.35rem' }}>Key Findings</div>
                {report.key_findings.map((f: string, i: number) => (
                  <div key={i} style={{ fontSize: '0.82rem', color: '#ef4444', paddingLeft: '0.5rem', borderLeft: '2px solid #ef4444', marginBottom: '0.25rem' }}>• {f}</div>
                ))}
              </div>
            )}
            {report.mitre_techniques && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
                {report.mitre_techniques.map((t: string) => (
                  <code key={t} style={{ background: 'rgba(99,102,241,0.1)', color: '#818cf8', padding: '2px 7px', borderRadius: '3px', fontSize: '0.75rem' }}>{t}</code>
                ))}
              </div>
            )}
            {report.top_recommendations && (
              <div>
                <div style={{ fontWeight: 600, fontSize: '0.85rem', marginBottom: '0.35rem' }}>Top Recommendations</div>
                {report.top_recommendations.map((r: any, i: number) => (
                  <div key={i} style={{ padding: '0.5rem 0.75rem', marginBottom: '0.35rem', borderRadius: '4px', background: 'rgba(34,197,94,0.07)', borderLeft: '2px solid #22c55e' }}>
                    <span style={{ fontSize: '0.72rem', color: '#22c55e', marginRight: '0.4rem' }}>P{r.priority}</span>
                    <span style={{ fontSize: '0.82rem' }}>{r.action}</span>
                    <span style={{ fontSize: '0.72rem', color: 'var(--text-3)', marginLeft: '0.4rem' }}>({r.estimated_effort})</span>
                  </div>
                ))}
              </div>
            )}
            {report.metrics && (
              <div style={{ display: 'flex', gap: '1.5rem', paddingTop: '0.5rem', borderTop: '1px solid var(--border)', fontSize: '0.82rem', color: 'var(--text-3)' }}>
                <span>Events: <strong style={{ color: 'var(--text-1)' }}>{report.metrics.total_events}</strong></span>
                <span>Tamper: <strong style={{ color: '#ef4444' }}>{report.metrics.tamper_events}</strong></span>
                <span>Disabled Controls: <strong style={{ color: '#ef4444' }}>{report.metrics.disabled_controls}</strong></span>
              </div>
            )}
          </div>
        )}
      </SectionCard>
    </div>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────────
export default function DefenseEvasionPage() {
  const { profile } = useUser();
  const canManage = Boolean(profile && (profile.can_manage_integrations || profile.role === 'admin'));
  const [tab, setTab] = useState<Tab>('overview');
  const [dash, setDash] = useState<any>(null);
  const [collectors, setCollectors] = useState<any[]>([]);
  const [connectOpen, setConnectOpen] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [syncBanner, setSyncBanner] = useState<{ text: string; error?: boolean } | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const loaded = useRef<Record<string, boolean>>({});

  const reloadDash = useCallback(() => {
    defenseEvasionAPI.getDashboard().then(r => setDash(r.data));
  }, []);
  const reloadCollectors = useCallback(() => {
    defenseEvasionAPI.getCollectors().then(r => setCollectors(Array.isArray(r.data) ? r.data : []));
  }, []);

  useEffect(() => {
    reloadDash();
    reloadCollectors();
  }, [reloadDash, reloadCollectors]);

  const handleMutate = useCallback(() => {
    reloadDash();
    reloadCollectors();
    setRefreshKey(k => k + 1);
  }, [reloadDash, reloadCollectors]);

  const handleSyncAgents = async () => {
    setSyncing(true);
    setSyncBanner(null);
    try {
      const r = await defenseEvasionAPI.syncAgents();
      const s = r.data || {};
      setSyncBanner({
        text: `Synced ${s.agents_synced ?? 0} agent(s), ${s.controls_synced ?? 0} control(s), detected ${s.events_detected ?? 0} new evasion event(s), ${s.correlations_active ?? 0} active correlation(s).`,
      });
      handleMutate();
    } catch (e: any) {
      setSyncBanner({ text: e?.response?.data?.error || 'Failed to sync enrolled agents.', error: true });
    } finally {
      setSyncing(false);
    }
  };

  if (!loaded.current[tab]) loaded.current[tab] = true;

  const tabs = Object.keys(TAB_LABELS) as Tab[];

  return (
    <RootLayout
      title="Defense Evasion Detection"
      subtitle="Security control monitoring, tamper detection, AMSI/log/process evasion — MITRE TA0005"
      actions={
        <div style={{ display: 'flex', gap: '0.5rem' }}>
          <ActionButton variant="ghost" loading={syncing} onClick={handleSyncAgents}>
            <RefreshCw style={{ width: 13, height: 13 }} /> Sync Agents
          </ActionButton>
          {canManage && (
            <ActionButton variant="primary" onClick={() => setConnectOpen(true)}>
              <Plus style={{ width: 13, height: 13 }} /> Connect Collector
            </ActionButton>
          )}
        </div>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
        {syncBanner && (
          <div style={{
            padding: '0.7rem 1rem', borderRadius: 8, fontSize: '0.82rem',
            background: syncBanner.error ? 'rgba(239,68,68,0.1)' : 'rgba(34,197,94,0.1)',
            border: `1px solid ${syncBanner.error ? 'rgba(239,68,68,0.3)' : 'rgba(34,197,94,0.3)'}`,
            color: syncBanner.error ? '#f87171' : '#4ade80',
          }}>
            {syncBanner.text}
          </div>
        )}

        <div style={{ marginBottom: '0.5rem', borderBottom: '1px solid var(--border)', paddingBottom: '0.75rem' }}>
          <TabBar
            tabs={tabs.map(t => ({ key: t, label: TAB_LABELS[t], icon: TAB_ICONS[t] }))}
            active={tab}
            onChange={t => setTab(t as Tab)}
          />
        </div>

        <div style={{ display: loaded.current['overview'] && tab === 'overview' ? 'block' : 'none' }}>
          {loaded.current['overview'] && (
            <OverviewTab
              dash={dash}
              collectors={collectors}
              canManage={canManage}
              onOpenConnect={() => setConnectOpen(true)}
              onSyncAgents={handleSyncAgents}
              syncing={syncing}
              onReloadCollectors={() => { reloadCollectors(); reloadDash(); }}
            />
          )}
        </div>
        <div style={{ display: loaded.current['controls'] && tab === 'controls' ? 'block' : 'none' }}>
          {loaded.current['controls'] && <ControlsTab refreshKey={refreshKey} />}
        </div>
        <div style={{ display: loaded.current['tamper'] && tab === 'tamper' ? 'block' : 'none' }}>
          {loaded.current['tamper'] && <TamperTab refreshKey={refreshKey} onMutate={handleMutate} />}
        </div>
        <div style={{ display: loaded.current['evasion'] && tab === 'evasion' ? 'block' : 'none' }}>
          {loaded.current['evasion'] && <EvasionTab refreshKey={refreshKey} onMutate={handleMutate} />}
        </div>
        <div style={{ display: loaded.current['behavioral'] && tab === 'behavioral' ? 'block' : 'none' }}>
          {loaded.current['behavioral'] && <BehavioralTab refreshKey={refreshKey} />}
        </div>
        <div style={{ display: loaded.current['mitre'] && tab === 'mitre' ? 'block' : 'none' }}>
          {loaded.current['mitre'] && <MITRETab refreshKey={refreshKey} />}
        </div>
        <div style={{ display: loaded.current['intelligence'] && tab === 'intelligence' ? 'block' : 'none' }}>
          {loaded.current['intelligence'] && <IntelligenceTab refreshKey={refreshKey} />}
        </div>
        <div style={{ display: loaded.current['analytics'] && tab === 'analytics' ? 'block' : 'none' }}>
          {loaded.current['analytics'] && <AnalyticsTab refreshKey={refreshKey} />}
        </div>
        <div style={{ display: loaded.current['response'] && tab === 'response' ? 'block' : 'none' }}>
          {loaded.current['response'] && <ResponseTab refreshKey={refreshKey} onMutate={handleMutate} />}
        </div>
      </div>

      <ConnectDECollectorModal
        open={connectOpen}
        onClose={() => setConnectOpen(false)}
        onCreated={() => { reloadCollectors(); reloadDash(); }}
      />
    </RootLayout>
  );
}
