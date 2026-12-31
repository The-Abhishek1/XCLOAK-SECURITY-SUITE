'use client';
import { useState, useEffect, useCallback } from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { processInjectionAPI, agentsAPI } from '@/lib/api';
import { timeAgo } from '@/lib/utils';
import { MetricCard, DataTable, SectionCard, TabBar, ActionButton, Modal } from '@/components/design-system';
import { useUser } from '@/context/UserContext';
import {
  LayoutDashboard, Cpu, MemoryStick, Code2, Radar, BarChart3, Siren,
  Check, X, AlertTriangle, Plus, RefreshCw, Copy,
} from 'lucide-react';

type Tab = 'overview' | 'processes' | 'memory' | 'api' | 'intelligence' | 'analytics' | 'response';

const TAB_LABELS: Record<Tab, string> = {
  overview:     'Overview',
  processes:    'Processes',
  memory:       'Memory & Modules',
  api:          'API Monitor',
  intelligence: 'Intelligence',
  analytics:    'Analytics',
  response:     'Response',
};
const TAB_ICONS: Record<Tab, any> = {
  overview: LayoutDashboard, processes: Cpu, memory: MemoryStick, api: Code2,
  intelligence: Radar, analytics: BarChart3, response: Siren,
};

const SEV_COLOR: Record<string, string> = {
  critical: '#ef4444',
  high:     '#f97316',
  medium:   '#eab308',
  low:      '#22c55e',
  info:     '#3b82f6',
};

const RISK_COLOR = (score: number) =>
  score >= 80 ? '#ef4444' : score >= 60 ? '#f97316' : score >= 40 ? '#eab308' : '#22c55e';

const IS_RWX = (prot?: string) => {
  const p = (prot || '').toUpperCase();
  return p.includes('RWX') || p.includes('EXECUTE_READWRITE') || p === 'ERW';
};

function EmptyNote({ text }: { text: string }) {
  return <div style={{ fontSize: '0.8rem', color: 'var(--text-3)', padding: '0.5rem 0' }}>{text}</div>;
}

function buildPIPushSnippet(token: string, origin: string) {
  const base = origin || 'https://your-xcloak-host';
  return `curl -X POST "${base}/api/pi/ingest/push" \\
  -H "Content-Type: application/json" \\
  -H "X-PI-Token: ${token}" \\
  -d '{
    "processes": [{"hostname": "WIN-WKSTN-01", "name": "powershell.exe", "pid": 4420, "ppid": 1200, "username": "CORP\\\\jdoe", "cmdline": "powershell -enc ...", "integrity_level": "High", "risk_score": 88}],
    "injections": [{"src_pid": 4420, "src_name": "powershell.exe", "dst_pid": 880, "dst_name": "svchost.exe", "technique": "Process Hollowing", "api_call": "NtUnmapViewOfSection", "hostname": "WIN-WKSTN-01", "severity": "critical", "mitre_technique": "T1055.012"}],
    "memory": [{"pid": 880, "process_name": "svchost.exe", "hostname": "WIN-WKSTN-01", "region_type": "MEM_PRIVATE", "base_addr": "0x7ff600120000", "size_bytes": 65536, "protection": "PAGE_EXECUTE_READWRITE", "entropy": 7.64, "contains_shellcode": true, "is_backed": false}]
  }'`;
}

// ── Connect Telemetry Collector Modal ────────────────────────────────────────
function ConnectPICollectorModal({
  open, onClose, onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
}) {
  const [name, setName] = useState('');
  const [collectorType, setCollectorType] = useState('sysmon_etw');
  const [hostname, setHostname] = useState('');
  const [osPlatform, setOSPlatform] = useState('windows');
  const [saving, setSaving] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const reset = () => {
    setErr(null);
    setCreatedToken(null);
    setCopied(false);
    setName('');
    setHostname('');
    setCollectorType('sysmon_etw');
    setOSPlatform('windows');
  };

  const handleClose = () => { reset(); onClose(); };

  const submit = async () => {
    setErr(null);
    if (!name.trim()) { setErr('Collector name is required.'); return; }
    setSaving(true);
    try {
      const r = await processInjectionAPI.createCollector({
        name: name.trim(),
        collector_type: collectorType,
        hostname: hostname.trim(),
        os_platform: osPlatform,
      });
      setCreatedToken(r.data?.ingest_token || null);
      onCreated();
    } catch (e: any) {
      setErr(e?.response?.data?.error || 'Failed to create collector');
    } finally { setSaving(false); }
  };

  const copyText = (text: string) => {
    navigator.clipboard?.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : '';

  return (
    <Modal
      open={open}
      onClose={handleClose}
      title="Connect Process Injection / Memory Collector"
      subtitle="Generate a per-collector X-PI-Token for Windows Sysmon/ETW, HollowsHunter/PE-sieve, Moneta, or Linux eBPF sensors"
      footer={
        createdToken ? (
          <ActionButton variant="primary" onClick={handleClose}>Done</ActionButton>
        ) : (
          <>
            <ActionButton variant="ghost" onClick={handleClose}>Cancel</ActionButton>
            <ActionButton variant="primary" loading={saving} onClick={submit}>
              {saving ? 'Creating…' : 'Create Collector & Token'}
            </ActionButton>
          </>
        )
      }
    >
      {createdToken ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          <div style={{ padding: 12, borderRadius: 6, background: '#22c55e22', borderLeft: '3px solid #22c55e', fontSize: 12 }}>
            Collector created. Copy this one-time <code>X-PI-Token</code> now — it will not be shown again.
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
            <code style={{ flex: 1, padding: '8px 10px', background: 'var(--bg-2)', border: '1px solid var(--border)', borderRadius: 6, fontSize: 12, wordBreak: 'break-all' }}>
              {createdToken}
            </code>
            <ActionButton variant="ghost" onClick={() => copyText(createdToken)}>
              <Copy style={{ width: 13, height: 13 }} /> {copied ? 'Copied' : 'Copy'}
            </ActionButton>
          </div>
          <pre style={{ margin: 0, padding: 10, background: 'var(--bg-2)', border: '1px solid var(--border)', borderRadius: 6, fontSize: 11, overflowX: 'auto', whiteSpace: 'pre-wrap' }}>
            {buildPIPushSnippet(createdToken, origin)}
          </pre>
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {err && (
            <div style={{ padding: 10, borderRadius: 6, background: '#ef444422', borderLeft: '3px solid #ef4444', fontSize: 12, color: '#ef4444' }}>
              {err}
            </div>
          )}
          <div>
            <label style={{ fontSize: 11, color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Collector Name*</label>
            <input className="g-input" value={name} onChange={e => setName(e.target.value)} placeholder="DC01 Sysmon / HollowsHunter Forwarder" />
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
            <div>
              <label style={{ fontSize: 11, color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Collector Type</label>
              <select className="g-select" value={collectorType} onChange={e => setCollectorType(e.target.value)}>
                <option value="sysmon_etw">Windows Sysmon / ETW</option>
                <option value="hollows_hunter">HollowsHunter / PE-sieve</option>
                <option value="moneta">Moneta Memory Scanner</option>
                <option value="linux_ebpf">Linux eBPF / ptrace Sensor</option>
                <option value="velociraptor">Velociraptor / Custom EDR</option>
              </select>
            </div>
            <div>
              <label style={{ fontSize: 11, color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>OS Platform</label>
              <select className="g-select" value={osPlatform} onChange={e => setOSPlatform(e.target.value)}>
                <option value="windows">Windows</option>
                <option value="linux">Linux</option>
                <option value="macos">macOS</option>
              </select>
            </div>
          </div>
          <div>
            <label style={{ fontSize: 11, color: 'var(--text-3)', display: 'block', marginBottom: 4 }}>Default Hostname (optional)</label>
            <input className="g-input" value={hostname} onChange={e => setHostname(e.target.value)} placeholder="WIN-WKSTN-01" />
          </div>
        </div>
      )}
    </Modal>
  );
}

// ── Overview ─────────────────────────────────────────────────────────────────
function OverviewTab({
  dash, refreshKey, canWrite, canConnect, onOpenConnect, onSyncAgents, syncing, syncMsg, onMutated,
}: {
  dash: any;
  refreshKey: number;
  canWrite: boolean;
  canConnect: boolean;
  onOpenConnect: () => void;
  onSyncAgents: () => void;
  syncing: boolean;
  syncMsg: { ok: boolean; msg: string } | null;
  onMutated: () => void;
}) {
  const [collectors, setCollectors] = useState<any[]>([]);
  const [rotatedToken, setRotatedToken] = useState<{ name: string; token: string } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<any>(null);

  const loadCollectors = useCallback(() => {
    processInjectionAPI.getCollectors().then(r => setCollectors(r.data ?? []));
  }, []);

  useEffect(() => { loadCollectors(); }, [loadCollectors, refreshKey]);

  if (!dash) return <div style={{ color: 'var(--text-3)', padding: '2rem' }}>Loading…</div>;
  const hasData = Boolean(dash.has_data || dash.total_processes > 0 || dash.active_injections > 0);
  const cards = [
    { label: 'Open Alerts',          value: dash.injection_alerts,     color: '#ef4444' },
    { label: 'Active Injections',    value: dash.active_injections,    color: '#f97316' },
    { label: 'Suspicious Processes', value: dash.suspicious_processes, color: '#eab308' },
    { label: 'Signed Processes',     value: dash.protected_processes,  color: '#22c55e' },
    { label: 'Memory Anomalies',     value: dash.memory_modifications, color: '#f97316' },
    { label: 'High-Risk Hosts',      value: dash.high_risk_hosts,      color: '#ef4444' },
    { label: 'Enrolled Agents',      value: dash.enrolled_agents ?? 0, color: '#3b82f6' },
    { label: 'T1055 Observed',       value: `${dash.t1055_observed ?? 0}/${dash.t1055_total ?? 12}`, color: '#818cf8' },
  ];

  const handleRotate = async (col: any) => {
    try {
      const r = await processInjectionAPI.rotateCollectorToken(col.id);
      setRotatedToken({ name: col.name, token: r.data?.ingest_token });
      loadCollectors();
    } catch {}
  };

  const handleDelete = async (id: number) => {
    try {
      await processInjectionAPI.deleteCollector(id);
      loadCollectors();
      onMutated();
    } catch {}
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      {syncMsg && (
        <div style={{
          padding: 12, borderRadius: 6, fontSize: 12,
          background: syncMsg.ok ? '#22c55e22' : '#ef444422',
          borderLeft: `3px solid ${syncMsg.ok ? '#22c55e' : '#ef4444'}`,
        }}>
          {syncMsg.msg}
        </div>
      )}

      {!hasData && (
        <div className="g-card" style={{ padding: 18, borderLeft: '3px solid var(--accent)', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
          <div>
            <div style={{ fontWeight: 700, fontSize: 14, marginBottom: 4 }}>No process-injection telemetry ingested yet</div>
            <div style={{ fontSize: 12, color: 'var(--text-3)' }}>
              Import live running processes from your {dash.enrolled_agents ?? 0} enrolled Xcloak desktop agent(s), or create a headless <code>X-PI-Token</code> collector for Sysmon/ETW, HollowsHunter/PE-sieve, Moneta, or Linux eBPF sensors.
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8 }}>
            {canWrite && (
              <ActionButton variant="ghost" loading={syncing} onClick={onSyncAgents}>
                <RefreshCw style={{ width: 13, height: 13 }} /> Sync Enrolled Agents
              </ActionButton>
            )}
            {canConnect && (
              <ActionButton variant="primary" onClick={onOpenConnect}>
                <Plus style={{ width: 13, height: 13 }} /> Connect Collector
              </ActionButton>
            )}
          </div>
        </div>
      )}

      <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap' }}>
        {cards.map(c => <MetricCard key={c.label} label={c.label} value={c.value} color={c.color} />)}
      </div>

      <SectionCard title="Observed Injection Techniques">
        {(dash.injection_types || []).length === 0 ? (
          <EmptyNote text="No injection techniques observed yet." />
        ) : (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
            {(dash.injection_types || []).map((t: string) => (
              <span key={t} style={{
                background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)',
                color: '#ef4444', borderRadius: '4px', padding: '0.25rem 0.6rem', fontSize: '0.75rem',
              }}>{t}</span>
            ))}
          </div>
        )}
      </SectionCard>

      <SectionCard
        title={`Telemetry Collectors (${collectors.length})`}
        actions={canConnect ? (
          <ActionButton variant="primary" onClick={onOpenConnect}>
            <Plus style={{ width: 13, height: 13 }} /> Connect Collector
          </ActionButton>
        ) : undefined}
      >
        {collectors.length === 0 ? (
          <EmptyNote text="No external Sysmon/ETW, HollowsHunter, or eBPF collectors configured yet." />
        ) : (
          <DataTable<any>
            rows={collectors}
            rowKey={(c: any) => c.id}
            columns={[
              { key: 'name', header: 'Collector', render: (c: any) => <span style={{ fontWeight: 600 }}>{c.name}</span> },
              { key: 'type', header: 'Type', render: (c: any) => <code style={{ fontSize: 11 }}>{c.collector_type}</code> },
              { key: 'os', header: 'OS', render: (c: any) => <span style={{ fontSize: 12, textTransform: 'uppercase' }}>{c.os_platform}</span> },
              { key: 'host', header: 'Default Host', render: (c: any) => <code style={{ fontSize: 11 }}>{c.hostname || '—'}</code> },
              { key: 'events', header: 'Events', render: (c: any) => <span>{c.events_ingested}</span> },
              { key: 'status', header: 'Status', render: (c: any) => (
                <span style={{ fontSize: 11, fontWeight: 600, color: c.status === 'connected' ? '#22c55e' : '#eab308', textTransform: 'uppercase' }}>
                  {c.status.replace(/_/g, ' ')}
                </span>
              ) },
              { key: 'last_sync', header: 'Last Push', render: (c: any) => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{c.last_sync ? timeAgo(c.last_sync) : 'Never'}</span> },
              ...(canConnect ? [{
                key: 'actions',
                header: 'Actions',
                render: (c: any) => (
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button className="g-btn g-btn-ghost" onClick={() => handleRotate(c)} style={{ fontSize: 11, padding: '2px 8px' }}>Rotate Token</button>
                    <button className="g-btn g-btn-ghost" onClick={() => setDeleteTarget(c)} style={{ fontSize: 11, padding: '2px 8px', color: '#ef4444' }}>Delete</button>
                  </div>
                ),
              }] : []),
            ]}
          />
        )}
      </SectionCard>

      <Modal
        open={Boolean(rotatedToken)}
        onClose={() => setRotatedToken(null)}
        title="Rotated X-PI-Token"
        subtitle={rotatedToken?.name}
        footer={<ActionButton variant="primary" onClick={() => setRotatedToken(null)}>Close</ActionButton>}
      >
        {rotatedToken && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <code style={{ padding: 10, background: 'var(--bg-2)', border: '1px solid var(--border)', borderRadius: 6, fontSize: 12, wordBreak: 'break-all' }}>{rotatedToken.token}</code>
            <pre style={{ margin: 0, padding: 10, background: 'var(--bg-2)', border: '1px solid var(--border)', borderRadius: 6, fontSize: 11, overflowX: 'auto', whiteSpace: 'pre-wrap' }}>
              {buildPIPushSnippet(rotatedToken.token, typeof window !== 'undefined' ? window.location.origin : '')}
            </pre>
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title="Delete Telemetry Collector"
        subtitle={deleteTarget?.name}
        footer={
          <>
            <ActionButton variant="ghost" onClick={() => setDeleteTarget(null)}>Cancel</ActionButton>
            <ActionButton variant="danger" onClick={async () => { const id = deleteTarget?.id; setDeleteTarget(null); if (id != null) await handleDelete(id); }}>Delete</ActionButton>
          </>
        }
      >
        <p style={{ fontSize: 12, color: 'var(--text-2)' }}>Remove collector <strong>{deleteTarget?.name}</strong> and revoke its <code>X-PI-Token</code>?</p>
      </Modal>
    </div>
  );
}

// ── Processes ─────────────────────────────────────────────────────────────────
function ProcessesTab({
  refreshKey, canWrite, onSyncAgents, syncing,
}: {
  refreshKey: number;
  canWrite: boolean;
  onSyncAgents: () => void;
  syncing: boolean;
}) {
  const [processes, setProcesses] = useState<any[]>([]);
  const [tree, setTree] = useState<any[]>([]);
  const [hosts, setHosts] = useState<string[]>([]);
  const [hostFilter, setHostFilter] = useState('');
  const [searchQ, setSearchQ] = useState('');
  const [view, setView] = useState<'list' | 'tree'>('list');
  const [selected, setSelected] = useState<any>(null);
  const [suspicious, setSuspicious] = useState(false);

  useEffect(() => {
    processInjectionAPI.getProcesses().then(r => {
      const hset = new Set<string>();
      for (const p of (r.data || [])) if (p.hostname) hset.add(p.hostname);
      setHosts(Array.from(hset).sort());
    });
  }, [refreshKey]);

  useEffect(() => {
    processInjectionAPI.getProcesses({
      suspicious: suspicious ? 'true' : undefined,
      hostname: hostFilter || undefined,
      search: searchQ.trim() || undefined,
    }).then(r => setProcesses(r.data || []));
    processInjectionAPI.getProcessTree({ hostname: hostFilter || undefined }).then(r => setTree(r.data || []));
  }, [suspicious, hostFilter, searchQ, refreshKey]);

  // Key by hostname:pid so processes from multiple hosts never overwrite each other!
  const buildTree = (nodes: any[]) => {
    const map: Record<string, any> = {};
    nodes.forEach(n => {
      const key = `${n.hostname || ''}:${n.pid}`;
      map[key] = { ...n, _key: key, childNodes: [] };
    });
    const roots: any[] = [];
    nodes.forEach(n => {
      const key = `${n.hostname || ''}:${n.pid}`;
      const pkey = `${n.hostname || ''}:${n.ppid}`;
      if (map[pkey] && pkey !== key) map[pkey].childNodes.push(map[key]);
      else roots.push(map[key]);
    });
    return roots;
  };

  const renderNode = (node: any, depth = 0): React.ReactNode => (
    <div key={node._key} style={{ marginLeft: `${depth * 1.5}rem` }}>
      <div
        onClick={() => setSelected(node)}
        style={{
          padding: '0.4rem 0.75rem', marginBottom: '2px', borderRadius: '4px', cursor: 'pointer',
          background: selected?.id === node.id ? 'rgba(99,102,241,0.15)' : 'transparent',
          border: `1px solid ${node.risk_score > 60 ? 'rgba(239,68,68,0.4)' : 'transparent'}`,
          display: 'flex', alignItems: 'center', gap: '0.5rem',
        }}
      >
        <span style={{ color: RISK_COLOR(node.risk_score), fontFamily: 'monospace', fontSize: '0.8rem' }}>
          [{node.pid.toString().padStart(5)}]
        </span>
        <span style={{ fontWeight: node.risk_score > 60 ? 600 : 400 }}>{node.name}</span>
        {node.hostname && <span style={{ fontSize: '0.7rem', color: 'var(--text-3)' }}>@{node.hostname}</span>}
        {node.risk_score > 60 && (
          <span style={{ fontSize: '0.7rem', background: '#ef4444', color: '#fff', borderRadius: '3px', padding: '1px 5px', marginLeft: 'auto' }}>
            RISK {node.risk_score}
          </span>
        )}
      </div>
      {(node.childNodes || []).map((c: any) => renderNode(c, depth + 1))}
    </div>
  );

  const treeRoots = buildTree(tree);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center', flexWrap: 'wrap' }}>
        {(['list', 'tree'] as const).map(v => (
          <ActionButton key={v} variant={view === v ? 'primary' : 'ghost'} onClick={() => setView(v)}>
            {v === 'list' ? 'Process List' : 'Process Tree'}
          </ActionButton>
        ))}
        <input
          className="g-input"
          style={{ maxWidth: 240 }}
          placeholder="Search name, cmdline, user, hash…"
          value={searchQ}
          onChange={e => setSearchQ(e.target.value)}
        />
        <select className="g-select" style={{ width: 170 }} value={hostFilter} onChange={e => setHostFilter(e.target.value)}>
          <option value="">All Hosts</option>
          {hosts.map(h => <option key={h} value={h}>{h}</option>)}
        </select>
        <label style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', cursor: 'pointer', fontSize: '0.85rem' }}>
          <input type="checkbox" checked={suspicious} onChange={e => setSuspicious(e.target.checked)} />
          Suspicious only
        </label>
        {canWrite && (
          <ActionButton variant="ghost" loading={syncing} onClick={onSyncAgents} style={{ marginLeft: 'auto' }}>
            <RefreshCw style={{ width: 13, height: 13 }} /> Sync Enrolled Agents
          </ActionButton>
        )}
      </div>

      <div style={{ display: 'flex', gap: '1rem' }}>
        <div style={{ flex: 1 }}>
          {view === 'list' ? (
            <DataTable<any>
              rows={processes}
              rowKey={(p: any) => p.id}
              onRowClick={p => setSelected(p)}
              rowStyle={(p: any) => selected?.id === p.id ? { background: 'rgba(99,102,241,0.1)' } : undefined}
              columns={[
                { key: 'hostname', header: 'Host', render: (p: any) => <code style={{ fontSize: '0.75rem', color: 'var(--text-3)' }}>{p.hostname || '—'}</code> },
                { key: 'pid', header: 'PID', render: (p: any) => <span style={{ fontFamily: 'monospace', color: 'var(--text-3)' }}>{p.pid}</span> },
                { key: 'name', header: 'Name', render: (p: any) => <span style={{ fontWeight: p.risk_score > 60 ? 600 : 400, color: p.risk_score > 80 ? '#ef4444' : undefined }}>{p.name}</span> },
                { key: 'ppid', header: 'PPID', render: (p: any) => <span style={{ fontFamily: 'monospace', color: 'var(--text-3)' }}>{p.ppid}</span> },
                { key: 'username', header: 'User', render: (p: any) => <span style={{ fontSize: '0.8rem' }}>{p.username || '—'}</span> },
                { key: 'integrity_level', header: 'Integrity', render: (p: any) => (
                  <span style={{ fontSize: '0.75rem', padding: '2px 6px', borderRadius: '3px',
                    background: p.integrity_level === 'System' ? 'rgba(239,68,68,0.1)' : 'rgba(99,102,241,0.1)',
                    color: p.integrity_level === 'System' ? '#ef4444' : '#818cf8' }}>
                    {p.integrity_level || 'Medium'}
                  </span>
                ) },
                { key: 'risk_score', header: 'Risk', render: (p: any) => (
                  <span>
                    <span style={{ display: 'inline-block', width: '4rem', height: '6px', borderRadius: '3px',
                      background: `linear-gradient(to right, ${RISK_COLOR(p.risk_score)} ${p.risk_score}%, var(--bg-3) 0%)` }} />
                    <span style={{ marginLeft: '0.4rem', fontSize: '0.8rem', color: RISK_COLOR(p.risk_score) }}>{p.risk_score}</span>
                  </span>
                ) },
                { key: 'cmdline', header: 'Command', render: (p: any) => <span style={{ fontFamily: 'monospace', fontSize: '0.72rem', maxWidth: '280px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'block' }}>{p.cmdline || '—'}</span> },
              ]}
            />
          ) : (
            <div className="g-card" style={{ padding: '1rem', fontFamily: 'monospace', fontSize: '0.82rem' }}>
              {treeRoots.length === 0 ? (
                <EmptyNote text="No process tree data available. Sync enrolled agents or push process telemetry." />
              ) : treeRoots.map(n => renderNode(n))}
            </div>
          )}
        </div>

        {selected && (
          <div className="g-card" style={{ width: '320px', padding: '1rem', fontSize: '0.82rem', flexShrink: 0 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem' }}>
              <span style={{ fontWeight: 600, color: 'var(--accent)' }}>{selected.name} ({selected.pid})</span>
              <button className="g-btn g-btn-ghost" onClick={() => setSelected(null)} style={{ fontSize: 11, padding: '2px 6px' }}>Close</button>
            </div>
            {([
              ['Hostname', selected.hostname || '—'],
              ['PID', selected.pid], ['PPID', selected.ppid],
              ['Username', selected.username || '—'], ['Integrity', selected.integrity_level || '—'],
              ['Risk Score', selected.risk_score], ['SHA256', selected.sha256 || '—'],
              ['Signature', selected.signature || 'Unsigned'],
              ['Started', selected.start_time ? timeAgo(selected.start_time) : '—'],
              ['Path', selected.path || '—'],
            ] as [string, any][]).map(([k, v]) => (
              <div key={k} style={{ display: 'flex', gap: '0.5rem', marginBottom: '0.35rem', borderBottom: '1px solid var(--border)', paddingBottom: '0.35rem' }}>
                <span style={{ color: 'var(--text-3)', minWidth: '80px' }}>{k}</span>
                <span style={{ wordBreak: 'break-all', color: k === 'Risk Score' ? RISK_COLOR(Number(v)) : undefined, fontWeight: k === 'Risk Score' ? 600 : undefined }}>{v}</span>
              </div>
            ))}
            {selected.cmdline && (
              <div style={{ marginTop: '0.5rem', background: 'rgba(0,0,0,0.3)', padding: '0.5rem', borderRadius: '4px', fontSize: '0.72rem', wordBreak: 'break-all' }}>
                {selected.cmdline}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

// ── Memory & Modules ──────────────────────────────────────────────────────────
function MemoryTab({ refreshKey }: { refreshKey: number }) {
  const [memData, setMemData] = useState<any>(null);
  const [modules, setModules] = useState<any>(null);
  const [view, setView] = useState<'memory' | 'modules'>('memory');

  useEffect(() => {
    processInjectionAPI.getMemory().then(r => setMemData(r.data));
    processInjectionAPI.getModules().then(r => setModules(r.data));
  }, [refreshKey]);

  const regions = memData?.regions || [];
  const mods = modules?.modules || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      {memData && (
        <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
          <MetricCard label="RWX Pages" value={memData.rwx_pages} color="#ef4444" />
          <MetricCard label="Shellcode Regions" value={memData.shellcode} color="#f97316" />
          <MetricCard label="Unbacked Regions" value={memData.unbacked} color="#eab308" />
        </div>
      )}

      <div style={{ display: 'flex', gap: '0.75rem' }}>
        {(['memory', 'modules'] as const).map(v => (
          <ActionButton key={v} variant={view === v ? 'primary' : 'ghost'} onClick={() => setView(v)}>
            {v === 'memory' ? 'Memory Regions' : 'Module Analysis'}
          </ActionButton>
        ))}
      </div>

      {view === 'memory' ? (
        <DataTable<any>
          rows={regions}
          rowKey={(r: any, i: number) => r.id ?? i}
          rowStyle={(r: any) => r.is_suspicious ? { background: 'rgba(239,68,68,0.05)' } : undefined}
          columns={[
            { key: 'hostname', header: 'Host', render: (r: any) => <code style={{ fontSize: '0.75rem', color: 'var(--text-3)' }}>{r.hostname || '—'}</code> },
            { key: 'process_name', header: 'Process', render: (r: any) => <span>{r.process_name} <span style={{ color: 'var(--text-3)', fontSize: '0.75rem' }}>({r.pid})</span></span> },
            { key: 'base_addr', header: 'Base Address', render: (r: any) => <span style={{ fontFamily: 'monospace', fontSize: '0.8rem' }}>{r.base_addr}</span> },
            { key: 'size_bytes', header: 'Size', render: (r: any) => <span style={{ fontSize: '0.8rem' }}>{(r.size_bytes / 1024).toFixed(0)} KB</span> },
            { key: 'protection', header: 'Protection', render: (r: any) => (
              <span style={{ background: IS_RWX(r.protection) ? 'rgba(239,68,68,0.15)' : 'rgba(99,102,241,0.1)',
                color: IS_RWX(r.protection) ? '#ef4444' : '#818cf8', padding: '2px 6px', borderRadius: '3px', fontSize: '0.75rem', fontFamily: 'monospace' }}>
                {r.protection}
              </span>
            ) },
            { key: 'entropy', header: 'Entropy', render: (r: any) => <span style={{ color: r.entropy > 7 ? '#ef4444' : r.entropy > 6 ? '#f97316' : 'var(--text-2)' }}>{r.entropy?.toFixed(2)}</span> },
            { key: 'contains_shellcode', header: 'Shellcode', render: (r: any) => r.contains_shellcode ? <span style={{ color: '#ef4444', fontWeight: 700 }}>YES</span> : <span style={{ color: 'var(--text-3)' }}>No</span> },
            { key: 'is_backed', header: 'Backed', render: (r: any) => r.is_backed ? <span style={{ color: '#22c55e' }}>Backed</span> : <span style={{ color: '#ef4444' }}>Unbacked</span> },
            { key: 'region_type', header: 'Type', render: (r: any) => <span style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>{r.region_type}</span> },
          ]}
        />
      ) : (
        <DataTable<any>
          rows={mods}
          rowKey={(m: any, i: number) => m.id ?? i}
          rowStyle={(m: any) => m.suspicious ? { background: 'rgba(239,68,68,0.05)' } : undefined}
          columns={[
            { key: 'name', header: 'Module', render: (m: any) => <span style={{ fontWeight: m.suspicious ? 600 : 400, color: m.suspicious ? '#ef4444' : undefined }}>{m.name || '[hidden]'}</span> },
            { key: 'process', header: 'Process', render: (m: any) => <span>{m.process} <span style={{ color: 'var(--text-3)', fontSize: '0.75rem' }}>({m.pid})</span></span> },
            { key: 'path', header: 'Module Path', render: (m: any) => <code style={{ fontSize: '0.75rem', color: 'var(--text-3)' }}>{m.path || m.vendor || '—'}</code> },
            { key: 'signed', header: 'Signed', render: (m: any) => m.signed
              ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#22c55e' }}><Check style={{ width: 11, height: 11 }} /> Signed</span>
              : <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#ef4444' }}><X style={{ width: 11, height: 11 }} /> Unsigned</span> },
            { key: 'base_addr', header: 'Base Address', render: (m: any) => <span style={{ fontFamily: 'monospace', fontSize: '0.78rem' }}>{m.base_addr || '—'}</span> },
            { key: 'sha256', header: 'SHA256', render: (m: any) => <code style={{ fontSize: '0.72rem', color: 'var(--text-3)' }}>{m.sha256 ? m.sha256.slice(0, 16) + '…' : '—'}</code> },
            { key: 'flags', header: 'Flags', render: (m: any) => (
              <span>
                {m.hidden && <span style={{ background: 'rgba(239,68,68,0.15)', color: '#ef4444', padding: '1px 5px', borderRadius: '3px', fontSize: '0.72rem', marginRight: '4px' }}>HIDDEN</span>}
                {m.suspicious && !m.hidden && <span style={{ background: 'rgba(249,115,22,0.15)', color: '#f97316', padding: '1px 5px', borderRadius: '3px', fontSize: '0.72rem' }}>SUSPICIOUS</span>}
              </span>
            ) },
          ]}
        />
      )}
    </div>
  );
}

// ── API Monitor ───────────────────────────────────────────────────────────────
function APITab({ refreshKey, onMutated }: { refreshKey: number; onMutated: () => void }) {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const [apiData, setApiData] = useState<any>(null);
  const [behavioral, setBehavioral] = useState<any>(null);
  const [handles, setHandles] = useState<any>(null);
  const [view, setView] = useState<'calls' | 'behavioral' | 'handles'>('calls');
  const [suspOnly, setSuspOnly] = useState(false);
  const [apiNameFilter, setApiNameFilter] = useState('');
  const [triageErr, setTriageErr] = useState<string | null>(null);

  const loadBehavioral = useCallback(() => {
    processInjectionAPI.getBehavioral().then(r => setBehavioral(r.data));
  }, []);

  useEffect(() => {
    processInjectionAPI.getAPICalls({
      suspicious: suspOnly ? 'true' : undefined,
      api_name: apiNameFilter || undefined,
    }).then(r => setApiData(r.data));
  }, [suspOnly, apiNameFilter, refreshKey]);

  useEffect(() => {
    loadBehavioral();
    processInjectionAPI.getHandles().then(r => setHandles(r.data));
  }, [loadBehavioral, refreshKey]);

  const triageInjection = async (id: number, status: string) => {
    setTriageErr(null);
    try {
      await processInjectionAPI.updateInjection(id, { status });
      loadBehavioral();
      onMutated();
    } catch (e: any) {
      setTriageErr(e?.response?.data?.error || 'Failed to update injection status');
    }
  };

  const calls = apiData?.api_calls || [];
  const detections = behavioral?.detections || [];
  const handleList = handles?.handles || [];
  const monitored = apiData?.monitored_apis || [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <SectionCard title="Monitored Win32 APIs">
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.4rem' }}>
          {monitored.map((api: string) => (
            <button
              key={api}
              onClick={() => { setApiNameFilter(apiNameFilter === api ? '' : api); setView('calls'); }}
              style={{
                background: apiNameFilter === api ? 'var(--accent)' : 'rgba(99,102,241,0.1)',
                color: apiNameFilter === api ? '#fff' : '#818cf8',
                border: 'none', padding: '2px 8px', borderRadius: '4px', fontSize: '0.75rem', fontFamily: 'monospace', cursor: 'pointer',
              }}
            >{api}</button>
          ))}
        </div>
      </SectionCard>

      <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center', flexWrap: 'wrap' }}>
        {(['calls', 'behavioral', 'handles'] as const).map(v => (
          <ActionButton key={v} variant={view === v ? 'primary' : 'ghost'} onClick={() => setView(v)}>
            {v === 'calls' ? 'API Calls' : v === 'behavioral' ? 'Behavioral Detections' : 'Handle Analysis'}
          </ActionButton>
        ))}
        {view === 'calls' && (
          <label style={{ display: 'flex', alignItems: 'center', gap: 6, marginLeft: 'auto', fontSize: '0.82rem', cursor: 'pointer' }}>
            <input type="checkbox" checked={suspOnly} onChange={e => setSuspOnly(e.target.checked)} />
            Suspicious only
          </label>
        )}
      </div>

      {triageErr && (
        <div style={{ padding: 10, borderRadius: 6, background: '#ef444422', borderLeft: '3px solid #ef4444', fontSize: 12, color: '#ef4444' }}>
          {triageErr}
        </div>
      )}

      {view === 'calls' && (
        <DataTable<any>
          rows={calls}
          rowKey={(c: any, i: number) => c.id ?? i}
          rowStyle={(c: any) => c.is_suspicious ? { background: 'rgba(239,68,68,0.05)' } : undefined}
          columns={[
            { key: 'created_at', header: 'Time', render: (c: any) => <span style={{ fontSize: '0.78rem', color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{timeAgo(c.created_at)}</span> },
            { key: 'process_name', header: 'Process', render: (c: any) => <span>{c.process_name} <span style={{ color: 'var(--text-3)', fontSize: '0.75rem' }}>({c.pid})</span></span> },
            { key: 'api_name', header: 'API', render: (c: any) => (
              <code style={{ background: c.is_suspicious ? 'rgba(239,68,68,0.1)' : 'rgba(99,102,241,0.1)',
                color: c.is_suspicious ? '#ef4444' : '#818cf8', padding: '2px 6px', borderRadius: '3px', fontSize: '0.78rem' }}>
                {c.api_name}
              </code>
            ) },
            { key: 'target_pid', header: 'Target', render: (c: any) => <span style={{ fontSize: '0.8rem' }}>{c.target_pid ? `PID ${c.target_pid}` : '—'}</span> },
            { key: 'parameters', header: 'Parameters', render: (c: any) => <span style={{ fontFamily: 'monospace', fontSize: '0.7rem', maxWidth: '350px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', color: 'var(--text-3)', display: 'block' }}>{c.parameters}</span> },
            { key: 'is_suspicious', header: 'Risk', render: (c: any) => c.is_suspicious
              ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#ef4444', fontSize: '0.78rem' }}><AlertTriangle style={{ width: 11, height: 11 }} /> Suspicious</span>
              : <span style={{ color: 'var(--text-3)', fontSize: '0.78rem' }}>—</span> },
          ]}
        />
      )}

      {view === 'behavioral' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          {detections.length === 0 ? (
            <SectionCard title="Behavioral Injection Detections">
              <EmptyNote text="No behavioral process-injection detections recorded yet." />
            </SectionCard>
          ) : detections.map((d: any) => (
            <div key={d.id} className="g-card" style={{ padding: '1rem', borderLeft: `3px solid ${SEV_COLOR[d.severity] || '#666'}` }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem', gap: 8 }}>
                <span style={{ fontWeight: 600 }}>{d.rule}</span>
                <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', fontSize: '0.78rem' }}>
                  <span style={{ background: `${SEV_COLOR[d.severity]}20`, color: SEV_COLOR[d.severity], padding: '2px 8px', borderRadius: '3px' }}>{d.severity.toUpperCase()}</span>
                  <code style={{ background: 'rgba(99,102,241,0.1)', color: '#818cf8', padding: '2px 6px', borderRadius: '3px' }}>{d.mitre}</code>
                  {canWrite && (
                    <select
                      className="g-select"
                      style={{ width: 135, fontSize: 11, padding: '2px 6px' }}
                      value={d.status || 'open'}
                      onChange={e => triageInjection(d.id, e.target.value)}
                    >
                      <option value="open">Open</option>
                      <option value="investigating">Investigating</option>
                      <option value="contained">Contained</option>
                      <option value="resolved">Resolved</option>
                      <option value="false_positive">False Positive</option>
                    </select>
                  )}
                </div>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.4rem', fontSize: '0.82rem' }}>
                <span style={{ color: '#f97316', fontFamily: 'monospace' }}>{d.parent || 'unknown'}</span>
                <span style={{ color: 'var(--text-3)' }}>→</span>
                <span style={{ color: '#ef4444', fontFamily: 'monospace' }}>{d.child || 'target'}</span>
                <span style={{ marginLeft: 'auto', color: 'var(--text-3)' }}>{d.hostname}</span>
              </div>
              {d.cmdline && (
                <code style={{ display: 'block', background: 'rgba(0,0,0,0.3)', padding: '0.4rem 0.6rem', borderRadius: '4px', fontSize: '0.72rem', wordBreak: 'break-all' }}>{d.cmdline}</code>
              )}
            </div>
          ))}
        </div>
      )}

      {view === 'handles' && (
        <DataTable<any>
          rows={handleList}
          rowKey={(h: any, i: number) => h.id ?? i}
          rowStyle={(h: any) => h.suspicious ? { background: 'rgba(239,68,68,0.05)' } : undefined}
          columns={[
            { key: 'process', header: 'Process', render: (h: any) => <span>{h.process} <span style={{ color: 'var(--text-3)', fontSize: '0.75rem' }}>({h.pid})</span></span> },
            { key: 'handle_type', header: 'Handle Type', render: (h: any) => <span style={{ fontSize: '0.8rem' }}>{h.handle_type}</span> },
            { key: 'target', header: 'Target', render: (h: any) => <span style={{ fontWeight: h.suspicious ? 600 : 400 }}>{h.target} <span style={{ color: 'var(--text-3)', fontSize: '0.75rem' }}>({h.target_pid})</span></span> },
            { key: 'access', header: 'Access', render: (h: any) => <code style={{ fontSize: '0.72rem', color: '#818cf8' }}>{h.access}</code> },
            { key: 'suspicious', header: 'Risk', render: (h: any) => h.suspicious
              ? <span style={{ display: 'inline-flex', alignItems: 'center', gap: 3, color: '#ef4444' }}><AlertTriangle style={{ width: 11, height: 11 }} /> Suspicious</span>
              : <span style={{ color: '#22c55e' }}>OK</span> },
            { key: 'reason', header: 'Reason', render: (h: any) => <span style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>{h.reason}</span> },
          ]}
        />
      )}
    </div>
  );
}

// ── Intelligence ──────────────────────────────────────────────────────────────
function IntelligenceTab({ refreshKey }: { refreshKey: number }) {
  const [intel, setIntel] = useState<any>(null);
  const [mitre, setMitre] = useState<any>(null);
  const [view, setView] = useState<'intel' | 'mitre'>('intel');

  useEffect(() => {
    processInjectionAPI.getThreatIntel().then(r => setIntel(r.data));
    processInjectionAPI.getMITREMap().then(r => setMitre(r.data));
  }, [refreshKey]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <div style={{ display: 'flex', gap: '0.75rem' }}>
        {(['intel', 'mitre'] as const).map(v => (
          <ActionButton key={v} variant={view === v ? 'primary' : 'ghost'} onClick={() => setView(v)}>
            {v === 'intel' ? 'Threat Intelligence' : 'MITRE T1055 Map'}
          </ActionButton>
        ))}
      </div>

      {view === 'intel' && intel && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <SectionCard title={<span style={{ color: '#ef4444' }}>Malware Matches (IOC hashes matched across processes, injections &amp; modules)</span>}>
            {(intel.malware_matches ?? []).length === 0 && <EmptyNote text="No process, injected payload, or module hashes match an enabled tenant IOC yet." />}
            {intel.malware_matches?.map((m: any, i: number) => (
              <div key={i} style={{ padding: '0.75rem', background: 'rgba(239,68,68,0.07)', borderRadius: '6px', marginBottom: '0.5rem', border: '1px solid rgba(239,68,68,0.2)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.4rem' }}>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                    <span style={{ fontWeight: 600, color: '#ef4444' }}>{m.process}</span>
                    {m.source && <span style={{ fontSize: '0.7rem', padding: '1px 6px', borderRadius: 3, background: 'rgba(99,102,241,0.15)', color: '#818cf8', textTransform: 'uppercase' }}>{m.source}</span>}
                  </div>
                  <span style={{ fontSize: '0.78rem', color: '#f97316' }}>{m.severity} · {m.hits} hits</span>
                </div>
                <code style={{ fontSize: '0.7rem', color: 'var(--text-3)' }}>{m.sha256}</code>
              </div>
            ))}
          </SectionCard>
        </div>
      )}

      {view === 'mitre' && mitre && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div className="g-card" style={{ padding: '1.25rem', borderLeft: '4px solid var(--accent)' }}>
            <div style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>{mitre.parent?.tactic}</div>
            <div style={{ fontWeight: 700, fontSize: '1.1rem', marginTop: '0.25rem' }}>
              {mitre.parent?.technique_id} — {mitre.parent?.name}
            </div>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill,minmax(280px,1fr))', gap: '0.75rem' }}>
            {mitre.sub_techniques?.map((t: any) => (
              <div key={t.id} className="g-card" style={{
                padding: '0.85rem', borderLeft: `3px solid ${t.detected ? '#ef4444' : 'var(--border)'}`,
                opacity: t.detected ? 1 : 0.5,
              }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '0.25rem' }}>
                  <code style={{ fontSize: '0.78rem', color: t.detected ? '#ef4444' : 'var(--text-3)' }}>{t.id}</code>
                  {t.detected && <span style={{ background: 'rgba(239,68,68,0.15)', color: '#ef4444', padding: '1px 6px', borderRadius: '3px', fontSize: '0.7rem' }}>DETECTED ×{t.count}</span>}
                </div>
                <div style={{ fontSize: '0.82rem', fontWeight: t.detected ? 600 : 400 }}>{t.name}</div>
              </div>
            ))}
          </div>
          <SectionCard title="Related Techniques">
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
              {mitre.related?.map((r: any) => (
                <div key={r.id} style={{
                  padding: '0.5rem 0.75rem', borderRadius: '6px', fontSize: '0.8rem',
                  background: r.detected ? 'rgba(239,68,68,0.1)' : 'var(--bg-3)',
                  border: `1px solid ${r.detected ? 'rgba(239,68,68,0.3)' : 'var(--border)'}`,
                }}>
                  <code style={{ color: r.detected ? '#ef4444' : 'var(--text-3)' }}>{r.id}</code>
                  <span style={{ marginLeft: '0.4rem' }}>{r.name}</span>
                  <span style={{ marginLeft: '0.4rem', color: 'var(--text-3)', fontSize: '0.72rem' }}>({r.tactic})</span>
                  {r.detected && r.count > 0 && <span style={{ marginLeft: '0.4rem', color: '#ef4444', fontWeight: 700, fontSize: '0.72rem' }}>×{r.count}</span>}
                </div>
              ))}
            </div>
          </SectionCard>
        </div>
      )}
    </div>
  );
}

// ── Analytics ─────────────────────────────────────────────────────────────────
function AnalyticsTab({ refreshKey }: { refreshKey: number }) {
  const [data, setData] = useState<any>(null);
  useEffect(() => { processInjectionAPI.getAnalytics().then(r => setData(r.data)); }, [refreshKey]);
  if (!data) return <div style={{ color: 'var(--text-3)', padding: '2rem' }}>Loading…</div>;

  const maxTrend = Math.max(...(data.injection_trend?.map((p: any) => p.count) || [1]), 1);
  const maxTech = Math.max(...(data.top_techniques?.map((t: any) => t.count) || [1]), 1);
  const maxProc = Math.max(...(data.most_targeted_processes?.map((p: any) => p.count) || [1]), 1);
  const maxAPI = Math.max(...(data.most_used_apis?.map((a: any) => a.count) || [1]), 1);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <SectionCard title="Injection Trend (14d)">
        <div style={{ display: 'flex', alignItems: 'flex-end', gap: '4px', height: '120px' }}>
          {data.injection_trend?.map((p: any, i: number) => (
            <div key={i} style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '4px' }}>
              <div style={{
                width: '100%', background: p.count > 3 ? '#ef4444' : p.count > 1 ? '#f97316' : p.count > 0 ? '#3b82f6' : 'var(--border)',
                height: `${Math.max((p.count / maxTrend) * 80, p.count > 0 ? 6 : 2)}px`,
                borderRadius: '3px 3px 0 0',
              }} title={`${p.date}: ${p.count}`} />
              <div style={{ fontSize: '0.6rem', color: 'var(--text-3)', transform: 'rotate(-30deg)', whiteSpace: 'nowrap' }}>
                {p.date.slice(5)}
              </div>
            </div>
          ))}
        </div>
      </SectionCard>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
        <SectionCard title="Top Injection Techniques">
          {(data.top_techniques ?? []).length === 0 ? <EmptyNote text="No injection techniques recorded yet." /> : data.top_techniques?.map((t: any) => (
            <div key={t.technique} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.6rem' }}>
              <span style={{ minWidth: '170px', fontSize: '0.82rem' }}>{t.technique}</span>
              <div style={{ flex: 1, height: '8px', borderRadius: '4px', background: 'var(--bg-3)' }}>
                <div style={{ width: `${(t.count / maxTech) * 100}%`, height: '100%', borderRadius: '4px', background: SEV_COLOR[t.severity] || '#666' }} />
              </div>
              <span style={{ fontSize: '0.8rem', minWidth: '20px', textAlign: 'right' }}>{t.count}</span>
            </div>
          ))}
        </SectionCard>
        <SectionCard title="Most Targeted Processes">
          {(data.most_targeted_processes ?? []).length === 0 ? <EmptyNote text="No targeted processes recorded yet." /> : data.most_targeted_processes?.map((p: any) => (
            <div key={p.process} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.6rem' }}>
              <code style={{ minWidth: '120px', fontSize: '0.8rem' }}>{p.process}</code>
              <div style={{ flex: 1, height: '8px', borderRadius: '4px', background: 'var(--bg-3)' }}>
                <div style={{ width: `${(p.count / maxProc) * 100}%`, height: '100%', borderRadius: '4px', background: SEV_COLOR[p.risk] || '#666' }} />
              </div>
              <span style={{ fontSize: '0.8rem', minWidth: '20px', textAlign: 'right' }}>{p.count}</span>
            </div>
          ))}
        </SectionCard>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
        <SectionCard title="Most Used APIs">
          {(data.most_used_apis ?? []).length === 0 ? <EmptyNote text="No injection API calls recorded yet." /> : data.most_used_apis?.map((a: any) => (
            <div key={a.api} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.6rem' }}>
              <code style={{ minWidth: '180px', fontSize: '0.78rem', color: '#818cf8' }}>{a.api}</code>
              <div style={{ flex: 1, height: '8px', borderRadius: '4px', background: 'var(--bg-3)' }}>
                <div style={{ width: `${(a.count / maxAPI) * 100}%`, height: '100%', borderRadius: '4px', background: '#6366f1' }} />
              </div>
              <span style={{ fontSize: '0.8rem', minWidth: '20px', textAlign: 'right' }}>{a.count}</span>
            </div>
          ))}
        </SectionCard>
        <SectionCard title="High-Risk Hosts">
          {(data.high_risk_hosts ?? []).length === 0 ? <EmptyNote text="No hosts with injection detections yet." /> : data.high_risk_hosts?.map((h: any) => (
            <div key={h.hostname} style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.6rem' }}>
              <span style={{ minWidth: '140px', fontSize: '0.82rem', fontFamily: 'monospace' }}>{h.hostname}</span>
              <span style={{ fontSize: '0.72rem', color: '#ef4444', minWidth: '64px' }}>{h.injection_count} {h.injection_count === 1 ? 'event' : 'events'}</span>
              <div style={{ flex: 1, height: '8px', borderRadius: '4px', background: 'var(--bg-3)' }}>
                <div style={{ width: `${h.risk}%`, height: '100%', borderRadius: '4px', background: RISK_COLOR(h.risk) }} />
              </div>
              <span style={{ fontSize: '0.8rem', color: RISK_COLOR(h.risk), minWidth: '30px', textAlign: 'right' }}>{h.risk}</span>
            </div>
          ))}
        </SectionCard>
      </div>
    </div>
  );
}

// ── Response ──────────────────────────────────────────────────────────────────
function ResponseTab({ refreshKey, onMutated }: { refreshKey: number; onMutated: () => void }) {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const canManageAgents = Boolean(profile && (profile.can_manage_agents || profile.role === 'admin'));
  const [injData, setInjData] = useState<any>(null);
  const [agents, setAgents] = useState<any[]>([]);
  const [selectedInjIdx, setSelectedInjIdx] = useState(0);
  const [manualHost, setManualHost] = useState('');
  const [manualPid, setManualPid] = useState('');
  const [manualTarget, setManualTarget] = useState('');
  const [confirmAction, setConfirmAction] = useState<{ id: string; label: string } | null>(null);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [result, setResult] = useState<any>(null);
  const [loading, setLoading] = useState<Record<string, boolean>>({});
  const [reportType, setReportType] = useState('executive');
  const [reportLoading, setReportLoading] = useState(false);
  const [report, setReport] = useState<any>(null);
  const [aiQuery, setAiQuery] = useState('');
  const [aiResult, setAiResult] = useState<any>(null);
  const [aiLoading, setAiLoading] = useState(false);

  const loadTimeline = useCallback(() => {
    processInjectionAPI.getTimeline().then(r => setTimeline(r.data || []));
  }, []);

  useEffect(() => {
    processInjectionAPI.getInjections({ limit: 25 }).then(r => setInjData(r.data));
    agentsAPI.getAll().then((r: any) => setAgents(Array.isArray(r.data) ? r.data : (r.data?.agents || []))).catch(() => setAgents([]));
    loadTimeline();
  }, [loadTimeline, refreshKey]);

  const injections = injData?.injections || [];
  const selectedInj = injections[selectedInjIdx];
  const effectiveHostname = manualHost.trim() || selectedInj?.hostname || '';
  const effectivePid = manualPid.trim() ? parseInt(manualPid, 10) || 0 : (selectedInj?.dst_pid || 0);
  const effectiveTarget = manualTarget.trim() || selectedInj?.dst_name || '';

  const respond = async (action: string, target: string, pid: number, hostname: string) => {
    setLoading(l => ({ ...l, [action]: true }));
    try {
      const r = await processInjectionAPI.respond({ action, target, pid, hostname, reason: 'Manual response' });
      setResult(r.data);
      onMutated();
    } catch (err: any) {
      setResult({ action, error: err?.response?.data?.error || 'Action failed' });
    } finally {
      setLoading(l => ({ ...l, [action]: false }));
    }
  };

  const triageAlert = async (id: number, status: string) => {
    try {
      await processInjectionAPI.updateAlert(id, { status });
      loadTimeline();
      onMutated();
    } catch {}
  };

  const generateReport = async () => {
    setReportLoading(true);
    try {
      const r = await processInjectionAPI.generateReport({ report_type: reportType });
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
      const r = await processInjectionAPI.analyzeAI({ content: aiQuery });
      setAiResult(r.data);
    } catch (err: any) {
      setAiResult({ error: err?.response?.data?.error || 'Analysis failed' });
    } finally { setAiLoading(false); }
  };

  const ACTIONS = [
    { id: 'kill_process',     label: 'Kill Process',      desc: 'Queue kill_process approval task on target agent (requires PID > 0)', color: '#ef4444', destructive: true, requiresPid: true },
    { id: 'collect_process',  label: 'Collect Processes', desc: 'Queue live process inventory collection on agent', color: '#6366f1', destructive: false, requiresPid: false },
    { id: 'isolate_endpoint', label: 'Isolate Endpoint',  desc: 'Queue isolate_host approval task on target agent', color: '#a855f7', destructive: true, requiresPid: false },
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

      <SectionCard title="Response Target">
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
          {injections.length > 0 && (
            <select
              className="g-select"
              value={selectedInjIdx}
              onChange={e => {
                setSelectedInjIdx(Number(e.target.value));
                setManualHost('');
                setManualPid('');
                setManualTarget('');
              }}
            >
              {injections.map((item: any, idx: number) => (
                <option key={item.id ?? idx} value={idx}>
                  #{item.id} · {item.hostname} · {item.src_name} → {item.dst_name} (PID {item.dst_pid}) · {item.technique}
                </option>
              ))}
            </select>
          )}
          <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
            {agents.length > 0 && (
              <select
                className="g-select"
                style={{ minWidth: 180 }}
                value={manualHost}
                onChange={e => setManualHost(e.target.value)}
              >
                <option value="">Select Enrolled Agent…</option>
                {agents.map((a: any) => (
                  <option key={a.id} value={a.hostname}>{a.hostname} ({a.os || 'agent'})</option>
                ))}
              </select>
            )}
            <input className="g-input" style={{ flex: 1, minWidth: 160 }} placeholder={selectedInj?.hostname ? `Hostname (${selectedInj.hostname})` : 'Hostname*'} value={manualHost} onChange={e => setManualHost(e.target.value)} />
            <input className="g-input" style={{ width: 120 }} placeholder={selectedInj?.dst_pid ? `PID (${selectedInj.dst_pid})` : 'PID'} value={manualPid} onChange={e => setManualPid(e.target.value)} />
            <input className="g-input" style={{ flex: 1, minWidth: 160 }} placeholder={selectedInj?.dst_name ? `Process (${selectedInj.dst_name})` : 'Process name'} value={manualTarget} onChange={e => setManualTarget(e.target.value)} />
          </div>
        </div>
      </SectionCard>

      {canManageAgents ? (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(280px,1fr))', gap: '0.75rem' }}>
          {ACTIONS.map(a => (
            <div key={a.id} className="g-card" style={{ padding: '1rem', borderLeft: `3px solid ${a.color}` }}>
              <div style={{ fontWeight: 600, marginBottom: '0.25rem' }}>{a.label}</div>
              <div style={{ fontSize: '0.78rem', color: 'var(--text-3)', marginBottom: '0.75rem' }}>{a.desc}</div>
              <ActionButton
                variant="primary"
                loading={loading[a.id]}
                disabled={!effectiveHostname || (a.requiresPid && effectivePid <= 0)}
                onClick={() => {
                  if (a.destructive) setConfirmAction({ id: a.id, label: a.label });
                  else respond(a.id, effectiveTarget, effectivePid, effectiveHostname);
                }}
                style={{ background: a.color, border: 'none', width: '100%', justifyContent: 'center' }}
              >
                {loading[a.id] ? 'Executing…' : a.label}
              </ActionButton>
            </div>
          ))}
        </div>
      ) : (
        <div className="g-card" style={{ padding: '0.85rem 1rem', fontSize: '0.82rem', color: 'var(--text-3)' }}>
          Endpoint response actions require agent management permission.
        </div>
      )}
      <Modal
        open={Boolean(confirmAction)}
        onClose={() => setConfirmAction(null)}
        title="Confirm Endpoint Response"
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
                if (act) await respond(act.id, effectiveTarget, effectivePid, effectiveHostname);
              }}
            >
              Confirm Execute
            </ActionButton>
          </>
        }
      >
        <p style={{ fontSize: '0.82rem', color: 'var(--text-2)', lineHeight: 1.6 }}>
          Queue <strong style={{ color: 'var(--text-1)' }}>{confirmAction?.label}</strong> for host{' '}
          <code style={{ fontFamily: 'monospace' }}>{effectiveHostname}</code>
          {confirmAction?.id === 'kill_process' ? <> (PID <code style={{ fontFamily: 'monospace' }}>{effectivePid}</code>)</> : null}?
        </p>
      </Modal>
      <a href="/playbooks" className="g-btn g-btn-ghost" style={{ textAlign: 'center' as const, display: 'block' }}>Run SOAR Playbook</a>

      <SectionCard title="AI-Assisted Investigation">
        <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '1rem' }}>
          <input className="g-input" style={{ flex: 1 }} placeholder="Ask about an injection event, technique, or IOC…"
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
              <span style={{ fontWeight: 600, color: aiResult.verdict === 'malicious' ? '#ef4444' : '#f97316' }}>
                {aiResult.verdict?.toUpperCase()}
              </span>
              {aiResult.confidence && <span style={{ fontSize: '0.78rem', color: '#22c55e' }}>Confidence: {aiResult.confidence}%</span>}
            </div>
            {aiResult.technique && (
              <div style={{ fontSize: '0.82rem', marginBottom: '0.4rem' }}>
                <strong>Technique:</strong> <code style={{ color: '#818cf8' }}>{aiResult.mitre_technique}</code> {aiResult.technique}
              </div>
            )}
            {aiResult.explanation && <div style={{ fontSize: '0.82rem', color: 'var(--text-2)', marginBottom: '0.5rem' }}>{aiResult.explanation}</div>}
            {aiResult.answer && <div style={{ fontSize: '0.82rem', color: 'var(--text-2)', marginBottom: '0.5rem' }}>{aiResult.answer}</div>}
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

      <SectionCard title="Injection Timeline" actions={<span style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>Alerts, Memory &amp; Modules</span>}>
        {timeline.length === 0 ? (
          <EmptyNote text="No injection, shellcode memory, or suspicious module events recorded yet." />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            {timeline.map((e: any, i: number) => (
              <div key={`${e.source_type || 'alert'}-${e.id}-${i}`} style={{ padding: '0.75rem', borderRadius: '6px', background: 'var(--bg-3)', borderLeft: `3px solid ${SEV_COLOR[e.severity] || '#666'}` }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.25rem', gap: 8 }}>
                  <span style={{ fontWeight: 600, fontSize: '0.85rem' }}>{e.title}</span>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    {canWrite && (e.source_type === 'alert' || !e.source_type) && (
                      <select
                        className="g-select"
                        style={{ width: 130, fontSize: 11, padding: '2px 6px' }}
                        value={e.status || 'open'}
                        onChange={ev => triageAlert(e.id, ev.target.value)}
                      >
                        <option value="open">Open</option>
                        <option value="investigating">Investigating</option>
                        <option value="contained">Contained</option>
                        <option value="resolved">Resolved</option>
                        <option value="false_positive">False Positive</option>
                      </select>
                    )}
                    <span style={{ fontSize: '0.72rem', color: 'var(--text-3)' }}>{timeAgo(e.created_at)}</span>
                  </div>
                </div>
                <div style={{ fontSize: '0.78rem', color: 'var(--text-3)' }}>{e.description}</div>
                <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.3rem' }}>
                  <code style={{ fontSize: '0.7rem', color: '#818cf8' }}>{e.mitre_technique}</code>
                  <span style={{ fontSize: '0.7rem', color: 'var(--text-3)' }}>{e.hostname}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </SectionCard>

      <SectionCard
        title="Executive Report"
        actions={canWrite ? <ActionButton variant="primary" onClick={generateReport} disabled={reportLoading}>{reportLoading ? 'Generating…' : 'Generate Report'}</ActionButton> : undefined}
      >
        <div style={{ display: 'flex', gap: 8, marginBottom: 12 }}>
          {['executive', 'technical', 'incident'].map(t => (
            <ActionButton key={t} variant={reportType === t ? 'primary' : 'ghost'} onClick={() => setReportType(t)}>
              {t.charAt(0).toUpperCase() + t.slice(1)}
            </ActionButton>
          ))}
        </div>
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
                <span>Injections: <strong style={{ color: 'var(--text-1)' }}>{report.metrics.total_injections}</strong></span>
                <span>Critical Alerts: <strong style={{ color: '#ef4444' }}>{report.metrics.critical_alerts}</strong></span>
                <span>Affected Hosts: <strong style={{ color: 'var(--text-1)' }}>{report.metrics.affected_hosts}</strong></span>
              </div>
            )}
          </div>
        )}
      </SectionCard>
    </div>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────────
export default function ProcessInjectionPage() {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const canConnect = Boolean(profile && (profile.role === 'admin' || (profile as any).can_manage_integrations));
  const [tab, setTab] = useState<Tab>('overview');
  const [dash, setDash] = useState<any>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [connectOpen, setConnectOpen] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [syncMsg, setSyncMsg] = useState<{ ok: boolean; msg: string } | null>(null);

  const loadDash = useCallback(() => {
    processInjectionAPI.getDashboard().then(r => setDash(r.data));
  }, []);

  useEffect(() => { loadDash(); }, [loadDash, refreshKey]);

  const handleMutated = useCallback(() => {
    setRefreshKey(k => k + 1);
  }, []);

  const handleSyncAgents = async () => {
    setSyncing(true);
    setSyncMsg(null);
    try {
      const r = await processInjectionAPI.syncAgents();
      const d = r.data;
      setSyncMsg({
        ok: true,
        msg: `Synced ${d?.processes_synced ?? 0} live processes from ${d?.agents_synced ?? 0} enrolled agent(s) (${d?.suspicious_found ?? 0} suspicious).`,
      });
      handleMutated();
    } catch (e: any) {
      setSyncMsg({ ok: false, msg: e?.response?.data?.error || 'Agent process sync failed' });
    } finally { setSyncing(false); }
  };

  const tabs = Object.keys(TAB_LABELS) as Tab[];

  return (
    <RootLayout
      title="Process Injection Detection"
      subtitle="Memory forensics, API monitoring, and injection technique detection — MITRE T1055"
      actions={
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          {canWrite && (
            <ActionButton variant="ghost" loading={syncing} onClick={handleSyncAgents}>
              <RefreshCw style={{ width: 13, height: 13 }} /> Sync Agents
            </ActionButton>
          )}
          {canConnect && (
            <ActionButton variant="primary" onClick={() => setConnectOpen(true)}>
              <Plus style={{ width: 13, height: 13 }} /> Connect Collector
            </ActionButton>
          )}
        </div>
      }
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
        <div style={{ marginBottom: '1.5rem', borderBottom: '1px solid var(--border)', paddingBottom: '0.75rem' }}>
          <TabBar
            tabs={tabs.map(t => ({ key: t, label: TAB_LABELS[t], icon: TAB_ICONS[t] }))}
            active={tab}
            onChange={t => setTab(t as Tab)}
          />
        </div>

        {tab === 'overview' && (
          <OverviewTab
            dash={dash}
            refreshKey={refreshKey}
            canWrite={canWrite}
            canConnect={canConnect}
            onOpenConnect={() => setConnectOpen(true)}
            onSyncAgents={handleSyncAgents}
            syncing={syncing}
            syncMsg={syncMsg}
            onMutated={handleMutated}
          />
        )}
        {tab === 'processes' && <ProcessesTab refreshKey={refreshKey} canWrite={canWrite} onSyncAgents={handleSyncAgents} syncing={syncing} />}
        {tab === 'memory' && <MemoryTab refreshKey={refreshKey} />}
        {tab === 'api' && <APITab refreshKey={refreshKey} onMutated={handleMutated} />}
        {tab === 'intelligence' && <IntelligenceTab refreshKey={refreshKey} />}
        {tab === 'analytics' && <AnalyticsTab refreshKey={refreshKey} />}
        {tab === 'response' && <ResponseTab refreshKey={refreshKey} onMutated={handleMutated} />}
      </div>

      <ConnectPICollectorModal
        open={connectOpen}
        onClose={() => setConnectOpen(false)}
        onCreated={handleMutated}
      />
    </RootLayout>
  );
}
