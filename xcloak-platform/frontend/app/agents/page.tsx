'use client';

import { useEffect, useState, useCallback, useRef } from 'react';
import Link from 'next/link';
import { RootLayout } from '@/components/layout/RootLayout';
import { Modal } from '@/components/design-system';
import { agentsAPI, tasksAPI, agentGroupsAPI, authAPI } from '@/lib/api';
import { Agent, AgentGroup, FleetHealthSnapshot } from '@/types';
import { timeAgo } from '@/lib/utils';
import { Activity, AlertTriangle, CheckSquare, ChevronRight, Cpu, Heart, Layers, Play, Plus, Search, ShieldOff, X, Zap } from 'lucide-react';
import { FleetHealthPanel } from './FleetHealthPanel';
import { AgentGroupEditor } from './AgentGroupEditor';

interface AgentHealth {
  agent_id: number;
  health_score: number;
  health_status: string;
  heartbeat_gap_s: number;
  alert_rate_1h: number;
}

const COLLECTION_TASKS = [
  { v: 'collect_processes',       l: 'Collect Processes',       payload: 'none' },
  { v: 'collect_connections',     l: 'Collect Connections',     payload: 'none' },
  { v: 'collect_services',        l: 'Collect Services',        payload: 'none' },
  { v: 'collect_packages',        l: 'Collect Packages',        payload: 'none' },
  { v: 'collect_users',           l: 'Collect Users',           payload: 'none' },
  { v: 'collect_auth_logs',       l: 'Collect Auth Logs',       payload: 'none' },
  { v: 'collect_file_hashes',     l: 'Scan File Hashes',        payload: 'none' },
  { v: 'collect_file',            l: 'Download File',           payload: 'path',   placeholder: '/path/to/file' },
  { v: 'scan_yara',               l: 'YARA Scan',               payload: 'path',   placeholder: '/path/to/check' },
] as const;

// Bulk actions available from the top bar
const BULK_ACTIONS = [
  { v: 'isolate_host',      l: 'Isolate',         icon: ShieldOff,  danger: true  },
  { v: 'collect_packages',  l: 'Collect Packages', icon: Layers,     danger: false },
  { v: 'collect_processes', l: 'Collect Procs',    icon: Activity,   danger: false },
];

interface TaskItem {
  id: string;
  task_type: string;
  payload_value: string;
}

type StatusFilter = 'all' | 'current' | 'delayed' | 'offline' | 'awaiting_reconnect' | 'unavailable';
const heartbeat = (agent: Agent) => agent.heartbeat_state ?? 'unavailable';
const supportsDesktopTasks = (agent: Agent) => ['linux', 'windows'].includes(agent.platform_category || '');
type OSFilter = 'all' | 'windows' | 'linux' | 'macos' | 'android';
type RiskFilter = 'all' | 'high' | 'medium' | 'low' | 'unscored';

export default function AgentsPage() {
  const [agents, setAgents]       = useState<Agent[]>([]);
  const [health, setHealth]       = useState<Map<number, AgentHealth>>(new Map());
  const [fleet, setFleet]         = useState<FleetHealthSnapshot | null>(null);
  const [groups, setGroups]       = useState<AgentGroup[]>([]);
  const [canManageAgents, setCanManageAgents] = useState(false);
  const [groupsUnavailable, setGroupsUnavailable] = useState(false);
  const [agentsUnavailable, setAgentsUnavailable] = useState(false);
  const [groupEditor, setGroupEditor] = useState<AgentGroup | 'new' | null>(null);
  const [loading, setLoading]     = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [search, setSearch]       = useState('');
  const [modal, setModal]         = useState<Agent | null>(null);
  const [tasks, setTasks]         = useState<TaskItem[]>([{ id: '1', task_type: 'collect_processes', payload_value: '' }]);
  const [dispatching, setDispatching] = useState(false);
  const [toast, setToast]         = useState<string | null>(null);
  const [statusTab, setStatusTab] = useState<StatusFilter>('all');
  const [osFilter, setOsFilter]   = useState<OSFilter>('all');
  const [riskFilter, setRiskFilter] = useState<RiskFilter>('all');
  const [isolating, setIsolating] = useState<number | null>(null);
  const [confirmAction, setConfirmAction] = useState<{ title: string; body: string; cta: string; run: () => void } | null>(null);

  // Bulk selection
  const [selected, setSelected]   = useState<Set<number>>(new Set());
  const [bulkMode, setBulkMode]   = useState(false);
  const [bulkDispatching, setBulkDispatching] = useState(false);
  const [showBulkMenu, setShowBulkMenu] = useState(false);

  // Group filter
  const [activeGroup, setActiveGroup] = useState<number | null>(null);

  const request = useRef(0);
  const load = useCallback(async (spin = false) => {
    const version = ++request.current;
    if (spin) setRefreshing(true);
    try {
      const [agentRes, healthRes, groupRes, fleetRes, profileRes] = await Promise.allSettled([
        agentsAPI.getEnrolled(),
        agentsAPI.getHealth(),
        agentGroupsAPI.getAll(),
        agentsAPI.getFleetHealth(),
        authAPI.getProfile(),
      ]);
      if (version !== request.current) return;
      setAgents(agentRes.status === 'fulfilled' ? agentRes.value.data || [] : []);
      setAgentsUnavailable(agentRes.status === 'rejected');
      setCanManageAgents(profileRes.status === 'fulfilled' && profileRes.value.data.can_manage_agents === true);
      if (healthRes.status === 'fulfilled') {
        const hMap = new Map<number, AgentHealth>();
        (healthRes.value.data || []).forEach((h: AgentHealth) => hMap.set(h.agent_id, h));
        setHealth(hMap);
      } else setHealth(new Map());
      setGroups(groupRes.status === 'fulfilled' ? groupRes.value.data || [] : []);
      setGroupsUnavailable(groupRes.status === 'rejected');
      if (groupRes.status === 'fulfilled') {
        setActiveGroup(current => (groupRes.value.data as AgentGroup[]).some(group => group.id === current) ? current : null);
      }
      setFleet(fleetRes.status === 'fulfilled' ? fleetRes.value.data : null);
    } finally {
      if (version === request.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  // Close bulk dropdown on outside click
  useEffect(() => {
    if (!showBulkMenu) return;
    const close = () => setShowBulkMenu(false);
    document.addEventListener('click', close);
    return () => document.removeEventListener('click', close);
  }, [showBulkMenu]);

  const addTask = () => setTasks(p => [...p, { id: String(Date.now()), task_type: 'collect_processes', payload_value: '' }]);
  const removeTask = (id: string) => setTasks(p => p.filter(t => t.id !== id));
  const updateTask = (id: string, field: 'task_type' | 'payload_value', val: string) =>
    setTasks(p => p.map(t => t.id === id ? { ...t, [field]: val } : t));

  const buildPayload = (task: TaskItem): any => {
    const def = COLLECTION_TASKS.find(d => d.v === task.task_type);
    if (!def || def.payload === 'none') return {};
    if (def.payload === 'path') return { path: task.payload_value.trim() };
    return {};
  };

  const validTasks = tasks.every(task => COLLECTION_TASKS.find(def => def.v === task.task_type)?.payload === 'none' || task.payload_value.trim());
  const dispatchAll = async () => {
    if (!modal || !validTasks) return;
    setDispatching(true);
    let queued = 0, approvals = 0, failed = 0;
    for (const task of tasks) {
      try {
        const { data } = await tasksAPI.create({ agent_id: modal.id, task_type: task.task_type, payload: buildPayload(task) });
        if (data.status === 'pending_approval') approvals++;
        else queued++;
      } catch { failed++; }
    }
    setToast(`${queued} queued · ${approvals} awaiting approval · ${failed} failed`);
    setTimeout(() => setToast(null), 4000);
    setModal(null);
    setDispatching(false);
    setTasks([{ id: '1', task_type: 'collect_processes', payload_value: '' }]);
  };

  const executeIsolateAgent = async (agent: Agent) => {
    setIsolating(agent.id);
    try {
      const { data } = await tasksAPI.create({ agent_id: agent.id, task_type: 'isolate_host', payload: {} });
      notify(data.status === 'pending_approval' ? 'Isolation request awaiting approval' : 'Isolation request queued');
      void load();
    } catch { notify('Isolation dispatch failed'); }
    finally { setIsolating(null); }
  };

  const isolateAgent = (agent: Agent) => {
    setConfirmAction({
      title: `Isolate ${agent.hostname}?`,
      body: 'This will block all network traffic on the endpoint except communication with the XCloak server.',
      cta: 'Isolate Endpoint',
      run: () => { void executeIsolateAgent(agent); },
    });
  };

  const notify = (m: string) => { setToast(m); setTimeout(() => setToast(null), 4000); };

  const toggleSelect = (id: number) => {
    setSelected(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };

  const selectAll = () => setSelected(new Set(eligible.slice(0, 200).map(a => a.id)));
  const clearSelection = () => { setSelected(new Set()); setBulkMode(false); };

  const executeBulkDispatch = async (action: string) => {
    setBulkDispatching(true);
    setShowBulkMenu(false);
    try {
      const { data } = await agentsAPI.bulk({ agent_ids: Array.from(selected), action });
      notify(data.status === 'pending_approval' ? `${data.total} requests awaiting approval` : `${data.total} task${data.total === 1 ? '' : 's'} queued`);
      void load();
      clearSelection();
    } catch { notify('Bulk action failed'); }
    finally { setBulkDispatching(false); }
  };

  const bulkDispatch = (action: string, danger: boolean) => {
    if (selected.size === 0) return;
    if (danger) {
      setConfirmAction({
        title: `Run ${action.replace(/_/g, ' ')} on ${selected.size} endpoints?`,
        body: 'This action may disrupt network connectivity or active sessions on the selected endpoints.',
        cta: 'Confirm Action',
        run: () => { void executeBulkDispatch(action); },
      });
      return;
    }
    void executeBulkDispatch(action);
  };

  useEffect(() => {
    setSelected(new Set());
  }, [activeGroup, search, statusTab, osFilter, riskFilter]);

  const group = groups.find(group => group.id === activeGroup);
  const groupMembers = group ? new Set(group.agent_ids) : null;

  // ── Filtering ────────────────────────────────────────────────────
  const scopedAgents = agents
    .filter(a => {
      if (osFilter !== 'all') {
        // platform_category is derived server-side (services/platform_classifier.go)
        // from the full distro/OS name — e.g. Ubuntu's os-release PRETTY_NAME is
        // literally "Ubuntu 26.04 LTS" with no "Linux" substring, so matching on
        // the raw `os` string here missed most real Linux agents. Fall back to
        // the old substring check only for pre-classifier rows with no category.
        const category = a.platform_category?.toLowerCase();
        if (category) {
          if (category !== osFilter) return false;
        } else {
          const os = (a.os || '').toLowerCase();
          if (osFilter === 'windows' && !os.includes('windows')) return false;
          if (osFilter === 'linux' && !os.includes('linux')) return false;
          if (osFilter === 'macos' && !os.includes('mac')) return false;
          if (osFilter === 'android' && !os.includes('android')) return false;
        }
      }
      const score = a.risk_score;
      const risk = score == null ? 'unscored' : score >= 70 ? 'high' : score >= 40 ? 'medium' : 'low';
      if (riskFilter !== 'all' && riskFilter !== risk) return false;
      if (groupMembers && !groupMembers.has(a.id)) return false;
      const q = search.trim().toLowerCase();
      if (!q) return true;
      return (
        a.hostname?.toLowerCase().includes(q) ||
        a.ip_address?.toLowerCase().includes(q) ||
        a.os?.toLowerCase().includes(q) ||
        String(a.id).includes(q) ||
        a.machine_id?.toLowerCase().includes(q)
      );
    });

  const filtered = scopedAgents.filter(agent => statusTab === 'all' || heartbeat(agent) === statusTab);
  const eligible = filtered.filter(supportsDesktopTasks);
  const enrolledIDs = new Set(agents.map(agent => agent.id));
  const statusTabs: StatusFilter[] = ['all', 'current', 'delayed', 'offline'];
  if (statusTab === 'awaiting_reconnect' || agents.some(a => heartbeat(a) === 'awaiting_reconnect')) statusTabs.push('awaiting_reconnect');
  if (statusTab === 'unavailable' || agents.some(a => heartbeat(a) === 'unavailable')) statusTabs.push('unavailable');

  return (
    <RootLayout
      title="Agents"
      subtitle={loading || agentsUnavailable ? undefined : `${agents.length} enrolled endpoints`}
      actions={canManageAgents && (
        <Link href="/agents/onboard"
          className="g-btn g-btn-primary text-xs flex items-center gap-1.5">
          <Plus className="h-3.5 w-3.5" /> Enroll Agent
        </Link>
      )}
      onRefresh={() => load(true)} refreshing={refreshing}>

      {toast && (
        <div role="status" className="fixed bottom-5 right-5 z-50 g-panel px-4 py-3 text-sm" style={{ color: 'var(--text-1)', minWidth: 240 }}>
          {toast}
        </div>
      )}

      <div className="space-y-4">
        {fleet && Array.isArray(fleet.attention) && <FleetHealthPanel snapshot={fleet} />}
        {!loading && (!fleet || !Array.isArray(fleet.attention)) && <p role="status" className="text-xs">Fleet health is unavailable.</p>}

        {groupsUnavailable && <p role="alert" className="text-xs">Agent groups could not be loaded.</p>}
        {groups.length > 0 && (
          <div className="flex items-center gap-2 flex-wrap" role="group" aria-label="Filter endpoints by group">
            <Layers className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--text-3)' }} />
            <button
              onClick={() => setActiveGroup(null)}
              aria-pressed={activeGroup === null}
              className="text-[11px] px-2.5 py-1 rounded-lg font-medium transition-all"
              style={{
                background: activeGroup === null ? 'var(--accent-glow)' : 'transparent',
                color: activeGroup === null ? 'var(--accent)' : 'var(--text-3)',
                border: `1px solid ${activeGroup === null ? 'var(--accent-border)' : 'var(--border)'}`,
              }}>
              All Groups
            </button>
            {groups.map(g => (
              <button
                key={g.id}
                onClick={() => setActiveGroup(activeGroup === g.id ? null : g.id)}
                aria-pressed={activeGroup === g.id}
                className="text-[11px] px-2.5 py-1 rounded-lg font-medium transition-all flex items-center gap-1.5"
                style={{
                  background: activeGroup === g.id ? 'var(--accent-glow)' : 'transparent',
                  color: activeGroup === g.id ? 'var(--accent)' : 'var(--text-2)',
                  border: `1px solid ${activeGroup === g.id ? 'var(--accent-border)' : 'var(--border)'}`,
                }}>
                {g.name}
                <span className="text-[10px] opacity-60">({g.agent_ids.filter(id => enrolledIDs.has(id)).length})</span>
              </button>
            ))}
          </div>
        )}

        {canManageAgents && !groupsUnavailable && !agentsUnavailable && (
          <div className="flex flex-wrap gap-2">
            <button className="g-btn g-btn-ghost text-xs" onClick={() => setGroupEditor('new')}>New group</button>
            {group && <button className="g-btn g-btn-ghost text-xs" onClick={() => setGroupEditor(group)}>Edit group</button>}
          </div>
        )}
        {canManageAgents && groupEditor && (
          <AgentGroupEditor
            key={groupEditor === 'new' ? 'new' : groupEditor.id}
            group={groupEditor === 'new' ? null : groupEditor}
            agents={agents}
            onClose={() => setGroupEditor(null)}
            onSaved={saved => {
              setGroupEditor(null);
              setActiveGroup(saved?.id ?? null);
              void load();
            }}
          />
        )}

        {/* ── Search + Filters + Bulk bar ───────────────────────────── */}
        <div className="flex items-center gap-3 flex-wrap">
          {/* Search */}
          <div className="relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4" style={{ color: 'var(--text-3)' }} />
            <input
              aria-label="Search endpoints" value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Hostname, IP, OS, Agent ID…"
              className="g-input pl-9"
              style={{ minWidth: 220 }}
            />
          </div>

          {/* Status tabs */}
          <div role="group" aria-label="Heartbeat status" className="flex flex-wrap rounded-lg" style={{ border: '1px solid var(--border)' }}>
            {statusTabs.map(tab => {
              const count = tab === 'all' ? scopedAgents.length : scopedAgents.filter(a => heartbeat(a) === tab).length;
              return (
                <button key={tab} aria-pressed={statusTab === tab} onClick={() => setStatusTab(tab)}
                  className="px-3 py-1.5 text-[11px] font-semibold capitalize transition-all flex items-center gap-1.5"
                  style={{ background: statusTab === tab ? 'var(--accent)' : 'transparent', color: statusTab === tab ? '#fff' : 'var(--text-3)' }}>
                  {tab === 'current' && <span className="h-1.5 w-1.5 rounded-full" style={{ background: 'var(--green)' }} />}
                  {tab === 'offline' && <span className="h-1.5 w-1.5 rounded-full" style={{ background: 'var(--text-3)' }} />}
                  {tab.replaceAll('_', ' ')} <span className="opacity-70">({count})</span>
                </button>
              );
            })}
          </div>

          {/* OS filter */}
          <div role="group" aria-label="Operating system" className="flex flex-wrap rounded-lg" style={{ border: '1px solid var(--border)' }}>
            {([
              { v: 'all', l: 'All OS' },
              { v: 'windows', l: 'Win' },
              { v: 'linux', l: 'Linux' },
              { v: 'macos', l: 'macOS' },
              { v: 'android', l: 'Mobile' },
            ] as const).map(({ v, l }) => (
              <button key={v} aria-pressed={osFilter === v} onClick={() => setOsFilter(v)}
                className="px-3 py-1.5 text-[11px] font-medium transition-all"
                style={{ background: osFilter === v ? 'var(--accent)' : 'transparent', color: osFilter === v ? '#fff' : 'var(--text-3)' }}>
                {l}
              </button>
            ))}
          </div>

          {/* Risk filter */}
          <div role="group" aria-label="Endpoint risk" className="flex flex-wrap rounded-lg" style={{ border: '1px solid var(--border)' }}>
            {([
              { v: 'all', l: 'Any Risk' },
              { v: 'high', l: 'High' },
              { v: 'medium', l: 'Medium' },
              { v: 'low', l: 'Low' },
              { v: 'unscored', l: 'Unscored' },
            ] as const).map(({ v, l }) => (
              <button key={v} aria-pressed={riskFilter === v} onClick={() => setRiskFilter(v)}
                className="px-3 py-1.5 text-[11px] font-medium transition-all"
                style={{
                  background: riskFilter === v ? (v === 'high' ? '#f85149' : v === 'medium' ? '#fb923c' : v === 'low' ? '#22c55e' : 'var(--accent)') : 'transparent',
                  color: riskFilter === v ? '#fff' : 'var(--text-3)',
                }}>
                {l}
              </button>
            ))}
          </div>

          {/* Bulk mode toggle */}
          {canManageAgents && <button
            onClick={() => { setBulkMode(b => !b); if (bulkMode) clearSelection(); }}
            className="g-btn g-btn-ghost text-xs"
            style={{ color: bulkMode ? 'var(--accent)' : 'var(--text-2)' }}>
            <CheckSquare className="h-3.5 w-3.5" />
            {bulkMode ? 'Exit Bulk' : 'Bulk Select'}
          </button>}
        </div>

        {/* ── Bulk action bar (appears when items are selected) ─────── */}
        {canManageAgents && bulkMode && selected.size > 0 && (
          <div className="flex items-center gap-3 px-4 py-3 rounded-xl flex-wrap"
            style={{ background: 'var(--accent-glow)', border: '1px solid var(--accent-border)' }}>
            <span className="text-xs font-semibold" style={{ color: 'var(--accent)' }}>
              {selected.size} agent{selected.size !== 1 ? 's' : ''} selected
            </span>
            <div className="flex items-center gap-2 flex-wrap flex-1">
              {BULK_ACTIONS.map(({ v, l, icon: Icon, danger }) => (
                <button
                  key={v}
                  onClick={() => bulkDispatch(v, danger)}
                  disabled={bulkDispatching}
                  className="g-btn text-xs flex items-center gap-1.5"
                  style={{
                    background: danger ? 'rgba(248,81,73,0.1)' : 'var(--glass-bg)',
                    color: danger ? 'var(--red)' : 'var(--text-1)',
                    border: `1px solid ${danger ? 'rgba(248,81,73,0.3)' : 'var(--border)'}`,
                  }}>
                  <Icon className="h-3.5 w-3.5" />
                  {l}
                  {danger && <AlertTriangle className="h-3 w-3 opacity-60" />}
                </button>
              ))}
            </div>
            <button onClick={clearSelection} className="g-btn g-btn-ghost text-xs">
              <X className="h-3.5 w-3.5" /> Clear
            </button>
          </div>
        )}

        {/* ── Bulk select all / count row ───────────────────────────── */}
        {bulkMode && (
          <div className="flex items-center gap-3 text-xs" style={{ color: 'var(--text-3)' }}>
            <button onClick={selectAll} className="hover:underline" style={{ color: 'var(--accent)' }}>
              Select {Math.min(200, eligible.length)} eligible
            </button>
            <span>·</span>
            <span>{filtered.length} shown</span>
          </div>
        )}

        {/* ── Agent cards grid ─────────────────────────────────────── */}
        {loading ? (
          <div className="py-20 text-center text-sm animate-pulse" style={{ color: 'var(--text-3)' }}>Loading…</div>
        ) : filtered.length === 0 ? (
          <div className="py-20 text-center">
            <Cpu className="mx-auto h-10 w-10 mb-2" style={{ color: 'var(--text-3)' }} />
            <p role={agentsUnavailable ? 'alert' : undefined} className="text-sm" style={{ color: 'var(--text-2)' }}>
              {agentsUnavailable ? 'Agents could not be loaded. Use Refresh to retry.' : 'No agents match the current filters'}
            </p>
          </div>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
            {filtered.map(agent => {
              const isSelected = selected.has(agent.id);
              return (
                <div key={agent.id} role="region" aria-label={`Endpoint ${agent.hostname || agent.id}`}
                  className="g-card overflow-hidden transition-all"
                  style={{ outline: isSelected ? '2px solid var(--accent)' : undefined }}>
                  <div className="p-4" style={{ borderBottom: '1px solid var(--border)' }}>
                    <div className="flex items-start justify-between mb-3">
                      {/* Bulk checkbox */}
                      {bulkMode && supportsDesktopTasks(agent) && (
                        <button aria-label={`Select ${agent.hostname}`} aria-pressed={isSelected} disabled={!isSelected && selected.size >= 200} onClick={() => toggleSelect(agent.id)}
                          className="shrink-0 mr-2 mt-0.5 flex h-4 w-4 items-center justify-center rounded"
                          style={{
                            background: isSelected ? 'var(--accent-glow)' : 'transparent',
                            border: `1px solid ${isSelected ? 'var(--accent)' : 'var(--border-md)'}`,
                          }}>
                          {isSelected && <span style={{ color: 'var(--accent)', fontSize: 10 }}>✓</span>}
                        </button>
                      )}
                      <div className="flex items-center gap-2.5 min-w-0 flex-1">
                        <div className="min-w-0">
                          <p className="text-sm font-semibold truncate" style={{ color: 'var(--text-1)' }}>{agent.hostname}</p>
                          <p className="text-xs" style={{ color: 'var(--text-3)' }}>{agent.ip_address}</p>
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 flex-wrap justify-end shrink-0">
                        {agent.isolation_task_status && (
                          <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded flex items-center gap-1"
                            style={{ background: 'rgba(248,81,73,0.12)', color: 'var(--red)', border: '1px solid rgba(248,81,73,0.3)' }}>
                            <ShieldOff className="h-3 w-3" /> {agent.isolation_action === 'de_isolate' ? 'Remove isolation' : 'Isolation'} · {agent.isolation_task_status.replaceAll('_', ' ')}
                          </span>
                        )}
                        {(agent.open_alert_count ?? 0) > 0 && (
                          <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded"
                            style={{ background: 'rgba(251,146,60,0.12)', color: 'var(--orange)', border: '1px solid rgba(251,146,60,0.3)' }}>
                            {agent.open_alert_count} alert{agent.open_alert_count !== 1 ? 's' : ''}
                          </span>
                        )}
                        <span className={heartbeat(agent) === 'current' ? 's-online capitalize' : 's-offline capitalize'}>{heartbeat(agent).replaceAll('_', ' ')}</span>
                      </div>
                    </div>

                    <div className="space-y-1.5 text-xs">
                      {[
                        ['OS',        agent.os || '—'],
                        ['Last check-in', Date.parse(agent.last_seen) > 0 ? timeAgo(agent.last_seen) : 'Never'],
                      ].map(([k, v]) => (
                        <div key={k} className="flex justify-between">
                          <span style={{ color: 'var(--text-3)' }}>{k}</span>
                          <span style={{ color: 'var(--text-2)' }}>{v}</span>
                        </div>
                      ))}
                      {agent.load_avg_1m != null && (
                        <div className="flex justify-between items-center">
                          <span style={{ color: 'var(--text-3)' }}>Load avg</span>
                          <span className="mono tabular-nums" style={{ color: 'var(--text-2)' }}>
                            {[agent.load_avg_1m, agent.load_avg_5m, agent.load_avg_15m].map(value => value?.toFixed(2) ?? '—').join(' · ')}
                          </span>
                        </div>
                      )}
                      {agent.storage_free_gb != null && agent.storage_total_gb != null &&
                        agent.storage_free_gb >= 0 && agent.storage_total_gb > 0 && agent.storage_free_gb <= agent.storage_total_gb && (
                          <div className="flex justify-between gap-2">
                            <span style={{ color: 'var(--text-3)' }}>Last reported storage</span>
                            <span className="tabular-nums">{agent.storage_free_gb.toFixed(1)} of {agent.storage_total_gb.toFixed(1)} GB free</span>
                          </div>
                        )}
                      {agent.battery_level != null && agent.battery_level >= 0 && agent.battery_level <= 100 && (
                        <div className="flex justify-between items-center">
                          <span style={{ color: 'var(--text-3)' }}>Battery</span>
                          <span className="tabular-nums inline-flex items-center gap-1" style={{
                            color: agent.battery_level < 20 ? 'var(--red)' : agent.battery_level < 40 ? 'var(--orange)' : 'var(--green)'
                          }}>
                            {agent.battery_level}%{agent.battery_charging ? <Zap className="h-3 w-3" aria-label="Charging" /> : null}
                          </span>
                        </div>
                      )}
                      {agent.network_type && (
                        <div className="flex justify-between items-center">
                          <span style={{ color: 'var(--text-3)' }}>Network</span>
                          <span style={{ color: 'var(--text-2)' }}>{agent.network_type}</span>
                        </div>
                      )}
                      {(agent.version || (agent.risk_score !== undefined && agent.risk_score !== null)) && (
                        <div className="flex items-center justify-between gap-2 mt-1">
                          {agent.version ? (
                            <span className="mono text-[10px] px-1.5 py-0.5 rounded"
                              style={{ background: 'var(--glass-bg-2)', border: '1px solid var(--border)', color: 'var(--text-3)' }}>
                              v{agent.version}
                            </span>
                          ) : <span />}
                          {agent.risk_score !== undefined && agent.risk_score !== null && (
                            <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded"
                              style={{
                                background: agent.risk_score >= 70 ? 'var(--red-bg)' : agent.risk_score >= 40 ? 'rgba(251,146,60,0.12)' : 'rgba(52,211,153,0.1)',
                                color: agent.risk_score >= 70 ? 'var(--red)' : agent.risk_score >= 40 ? 'var(--orange)' : 'var(--green)',
                                border: `1px solid ${agent.risk_score >= 70 ? 'var(--red-border)' : agent.risk_score >= 40 ? 'rgba(251,146,60,0.3)' : 'rgba(52,211,153,0.3)'}`,
                              }}>
                              Risk {agent.risk_score}
                            </span>
                          )}
                        </div>
                      )}
                      {health.has(agent.id) && (() => {
                        const h = health.get(agent.id)!;
                        const color = h.health_score >= 80 ? 'var(--green)' : h.health_score >= 50 ? 'var(--orange)' : 'var(--red)';
                        return (
                          <div className="space-y-1.5 mt-2 pt-2" style={{ borderTop: '1px solid var(--border)' }}>
                            <div className="flex justify-between items-center">
                              <div className="flex items-center gap-1">
                                <Heart className="h-3 w-3" style={{ color }} />
                                <span style={{ color: 'var(--text-3)' }}>Health</span>
                              </div>
                              <div className="flex items-center gap-2">
                                <div className="w-16 h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--border)' }}>
                                  <div className="h-full rounded-full transition-all" style={{ width: `${h.health_score}%`, background: color }} />
                                </div>
                                <span className="font-bold tabular-nums text-[11px]" style={{ color }}>{h.health_score}</span>
                              </div>
                            </div>
                            {h.alert_rate_1h > 0 && (
                              <div className="flex justify-between items-center">
                                <div className="flex items-center gap-1">
                                  <Activity className="h-3 w-3" style={{ color: 'var(--orange)' }} />
                                  <span style={{ color: 'var(--text-3)' }}>Alert rate</span>
                                </div>
                                <span className="text-[11px] font-bold tabular-nums"
                                  style={{ color: h.alert_rate_1h > 10 ? 'var(--red)' : 'var(--orange)' }}>
                                  {h.alert_rate_1h}/h
                                </span>
                              </div>
                            )}
                          </div>
                        );
                      })()}
                    </div>
                  </div>

                  {/* Card footer actions */}
                  <div className="flex items-center px-4 py-2.5 gap-2">
                    {canManageAgents && supportsDesktopTasks(agent) && <button
                      onClick={() => {
                        setModal(agent);
                        setTasks([{ id: '1', task_type: 'collect_processes', payload_value: '' }]);
                      }}
                      className="g-btn g-btn-ghost text-xs" style={{ fontSize: 11 }}>
                      <Play className="h-3 w-3" /> Tasks
                    </button>}
                    {canManageAgents && supportsDesktopTasks(agent) && heartbeat(agent) === 'current' && (
                      <button
                        onClick={() => isolateAgent(agent)}
                        disabled={isolating === agent.id}
                        title="Network isolate this agent"
                        className="g-btn text-xs"
                        style={{ background: 'rgba(248,81,73,0.08)', color: 'var(--red)', border: '1px solid rgba(248,81,73,0.25)', fontSize: 11 }}>
                        <ShieldOff className="h-3 w-3" /> Isolate
                      </button>
                    )}
                    <div className="flex-1" />
                    <Link
                      href={`/agents/${agent.id}`}
                      className="g-btn text-xs"
                      style={{ background: 'var(--accent-glow)', color: 'var(--accent)', border: '1px solid var(--accent-border)', fontSize: 11 }}>
                      Details <ChevronRight className="h-3 w-3" />
                    </Link>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* ── Multi-task dispatch modal ─────────────────────────────────── */}
      {modal && (
        <div className="g-modal-backdrop" onClick={e => e.target === e.currentTarget && setModal(null)}>
          <div role="dialog" aria-label="Endpoint tasks" className="g-modal" style={{ maxWidth: 560 }}>
            <div className="flex items-center justify-between p-5" style={{ borderBottom: '1px solid var(--border)' }}>
              <div>
                <h2 className="text-sm font-semibold" style={{ color: 'var(--text-1)' }}>
                  {modal.hostname}
                </h2>
                <p className="text-xs mt-0.5" style={{ color: 'var(--text-3)' }}>{modal.ip_address} · {modal.os}</p>
              </div>
              <button onClick={() => setModal(null)} style={{ color: 'var(--text-2)', fontSize: 18, lineHeight: 1 }} title="Close">×</button>
            </div>

                <div className="p-5 space-y-3 max-h-[50vh] overflow-y-auto">
                  {tasks.map((task, idx) => {
                    const def = COLLECTION_TASKS.find(d => d.v === task.task_type);
                    return (
                      <div key={task.id} className="rounded-xl p-3 space-y-2"
                        style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)' }}>
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-medium shrink-0" style={{ color: 'var(--text-3)' }}>#{idx + 1}</span>
                          <select aria-label={`Task ${idx + 1}`} value={task.task_type}
                            onChange={e => updateTask(task.id, 'task_type', e.target.value)}
                            className="g-select flex-1" style={{ height: 34 }}>
                            {COLLECTION_TASKS.map(d => <option key={d.v} value={d.v}>{d.l}</option>)}
                          </select>
                          {tasks.length > 1 && (
                            <button aria-label={`Remove task ${idx + 1}`} onClick={() => removeTask(task.id)} className="shrink-0 p-1 rounded"
                              style={{ color: 'var(--text-3)', fontSize: 14, lineHeight: 1 }}
                              onMouseEnter={e => (e.currentTarget as HTMLElement).style.color = 'var(--red)'}
                              onMouseLeave={e => (e.currentTarget as HTMLElement).style.color = 'var(--text-3)'}
                              title="Remove">
                              ×
                            </button>
                          )}
                        </div>
                        {def && def.payload !== 'none' && (
                          <input value={task.payload_value}
                            onChange={e => updateTask(task.id, 'payload_value', e.target.value)}
                            placeholder={'placeholder' in def ? def.placeholder : ''}
                            className="g-input mono text-xs"
                            style={{ height: 32 }} />
                        )}
                      </div>
                    );
                  })}
                  <button onClick={addTask}
                    className="w-full g-btn g-btn-ghost text-xs justify-center"
                    style={{ border: '1px dashed var(--border)' }}>
                    <Plus className="h-3.5 w-3.5" /> Add another task
                  </button>
                </div>
                <div className="flex gap-3 p-5 pt-0">
                  <button onClick={() => setModal(null)} className="g-btn g-btn-ghost flex-1 justify-center">Cancel</button>
                  <button onClick={dispatchAll} disabled={dispatching || !validTasks} className="g-btn g-btn-primary flex-1 justify-center">
                    {dispatching ? 'Dispatching…' : `Dispatch ${tasks.length} Task${tasks.length !== 1 ? 's' : ''}`}
                  </button>
                </div>
          </div>
        </div>
      )}
      {confirmAction && (
        <Modal
          open={Boolean(confirmAction)}
          title={confirmAction.title}
          onClose={() => setConfirmAction(null)}>
          <div className="space-y-4">
            <p className="text-xs" style={{ color: 'var(--text-2)' }}>{confirmAction.body}</p>
            <div className="flex justify-end gap-2">
              <button type="button" className="g-btn g-btn-ghost text-xs" onClick={() => setConfirmAction(null)}>Cancel</button>
              <button
                type="button"
                className="g-btn text-xs"
                style={{ background: 'rgba(248,81,73,0.14)', color: 'var(--red)', border: '1px solid rgba(248,81,73,0.35)' }}
                onClick={() => {
                  const fn = confirmAction.run;
                  setConfirmAction(null);
                  fn();
                }}>
                {confirmAction.cta}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </RootLayout>
  );
}
