'use client';

import {
  useState, useEffect, useCallback, useMemo, useRef,
} from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { clustersAPI } from '@/lib/api';
import { timeAgo } from '@/lib/utils';
import Link from 'next/link';
import { MetricCard } from '@/components/design-system';
import { Activity, AlertTriangle, BarChart3, Brain, Check, CheckCircle2, Copy, Cpu, ExternalLink, GitMerge, Globe, Layers, Network, Play, Plus, RefreshCw, Search, Shield, Target, VolumeX, Zap } from 'lucide-react';

// ── Types ─────────────────────────────────────────────────────────────────────

type ViewTab = 'overview' | 'clusters' | 'campaign' | 'chain' | 'graph' | 'analytics' | 'ai';

interface Overview {
  total: number;
  active_clusters: number;
  new_clusters: number;
  high_risk: number;
  closed: number;
  campaigns: number;
  related_incidents: number;
  avg_cluster_size: string;
  cluster_confidence: number;
  trend: Array<{ day: string; count: number }>;
  status_breakdown: Record<string, number>;
  can_manage: boolean;
  can_suppress: boolean;
}

interface ClusterRow {
  id: number;
  cluster_key: string;
  mitre_technique: string;
  rule_name: string;
  alert_count: number;
  first_seen: string;
  last_seen: string;
  incident_id: number;
  merged_into_id: number;
  status: string;
  severity: string;
  host_count: number;
  risk_score: number;
  confidence: number;
  campaign: string;
}

interface ClusterDetail {
  cluster: ClusterRow;
  alerts: Array<{
    id: number; rule_name: string; severity: string; status: string;
    hostname: string; created_at: string; mitre_technique: string; mitre_tactic: string; source_ip: string;
  }>;
  hosts: Array<{ hostname: string; agent_id: number; count: number }>;
  ips: Array<{ ip: string; count: number }>;
  mitre: Array<{ technique: string; tactic: string; count: number }>;
}

interface TimelineEvent {
  id: number; rule_name: string; severity: string; hostname: string;
  time: string; mitre_technique: string; mitre_tactic: string;
  source_ip: string; status: string;
}

interface GraphNode { id: string; label: string; type: 'host' | 'rule' | 'ip' | 'incident'; count: number; }
interface GraphEdge { source: string; target: string; }

interface Analytics {
  size_distribution: Array<{ bucket: string; count: number }>;
  campaigns: Array<{ technique: string; campaign: string; clusters: number; alerts: number }>;
  top_clusters: Array<{ id: number; rule_name: string; alert_count: number; status: string; mitre_technique: string }>;
  avg_alert_span_hours: string;
}

interface Campaign {
  technique: string; campaign: string; cluster_count: number;
  total_alerts: number; latest: string; latest_cluster_id: number; has_open: boolean; risk_level: string;
}

interface AIResult { raw: string; parsed: Record<string, unknown>; action: string; }

// ── Constants ─────────────────────────────────────────────────────────────────

const SEV_COLOR: Record<string, string> = {
  critical: 'var(--red)', high: '#fb923c', medium: '#fbbf24',
  low: 'var(--accent)', informational: 'var(--text-3)',
};

const STATUS_COLOR: Record<string, string> = {
  open: '#fb923c', promoted: 'var(--accent)',
  suppressed: 'var(--text-3)', closed: 'var(--text-3)', merged: 'var(--text-3)',
};

const RISK_COLOR = (score: number) => {
  if (score >= 70) return 'var(--red)';
  if (score >= 40) return '#fb923c';
  if (score >= 20) return '#fbbf24';
  return 'var(--green)';
};

const TABS: Array<{ id: ViewTab; label: string; icon: React.ElementType }> = [
  { id: 'overview',  label: 'Overview',      icon: BarChart3 },
  { id: 'clusters',  label: 'Clusters',      icon: GitMerge },
  { id: 'campaign',  label: 'Campaigns',     icon: Target },
  { id: 'chain',     label: 'Observed Sequence',  icon: Layers },
  { id: 'graph',     label: 'Graph',         icon: Network },
  { id: 'analytics', label: 'Analytics',     icon: Activity },
  { id: 'ai',        label: 'AI Analysis',   icon: Brain },
];

function errorMessage(error: unknown, fallback: string) {
  const message = (error as { response?: { data?: { error?: unknown } } })?.response?.data?.error;
  return typeof message === 'string' ? message : fallback;
}

function sevBadge(sev: string) {
  const color = SEV_COLOR[sev] ?? 'var(--text-3)';
  return (
    <span className="px-2 py-0.5 rounded text-[10px] font-bold capitalize"
      style={{ background: `color-mix(in srgb, ${color} 15%, transparent)`, color }}>
      {sev || '—'}
    </span>
  );
}

function statusBadge(s: string) {
  const color = STATUS_COLOR[s] ?? 'var(--text-3)';
  return (
    <span className="px-2 py-0.5 rounded text-[10px] font-semibold capitalize"
      style={{ background: `color-mix(in srgb, ${color} 12%, transparent)`, color, border: `1px solid color-mix(in srgb, ${color} 30%, transparent)` }}>
      {s}
    </span>
  );
}

function MiniBar({ value, max, color }: { value: number; max: number; color: string }) {
  const pct = max > 0 ? Math.max(2, (value / max) * 100) : 2;
  return (
    <div className="h-1.5 flex-1 rounded-full overflow-hidden" style={{ background: 'var(--glass-bg-2)' }}>
      <div className="h-full rounded-full" style={{ width: `${pct}%`, background: color }} />
    </div>
  );
}

function RiskMeter({ score }: { score: number }) {
  return (
    <div className="flex items-center gap-1.5">
      <div className="h-1.5 w-16 rounded-full overflow-hidden" style={{ background: 'var(--glass-bg-2)' }}>
        <div className="h-full rounded-full transition-all"
          style={{ width: `${score}%`, background: RISK_COLOR(score) }} />
      </div>
      <span className="text-[11px] font-bold tabular-nums" style={{ color: RISK_COLOR(score) }}>{score}</span>
    </div>
  );
}

function CopyBtn({ text }: { text: string }) {
  const [feedback, setFeedback] = useState('');
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setFeedback('Copied');
    } catch {
      setFeedback('Unable to copy');
    }
  };
  return (
    <button onClick={copy} className="g-btn g-btn-ghost text-xs" aria-label="Copy analysis">
      {feedback === 'Copied' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
      <span aria-live="polite">{feedback || 'Copy'}</span>
    </button>
  );
}

// ── KPI Card ──────────────────────────────────────────────────────────────────

// ── Trend Sparkline ────────────────────────────────────────────────────────────

function TrendSparkline({ data }: { data: Array<{ day: string; count: number }> }) {
  const max = Math.max(...data.map(d => d.count), 1);
  if (!data.length || data.every(d => d.count === 0)) {
    return <div className="h-12 flex items-center justify-center text-[11px]" style={{ color: 'var(--text-3)' }}>No data</div>;
  }
  return (
    <div className="flex items-end gap-1 h-12">
      {data.map((d, i) => (
        <div key={i} className="flex-1 flex flex-col items-center gap-0.5 min-w-[6px]">
          <div className="w-full rounded-sm"
            title={`${d.day}: ${d.count}`}
            style={{ height: `${Math.max(4, (d.count / max) * 44)}px`, background: 'var(--accent)', opacity: 0.8 }} />
          <span className="text-[8px] truncate w-full text-center hidden sm:block" style={{ color: 'var(--text-3)' }}>
            {new Date(d.day).getDate()}
          </span>
        </div>
      ))}
    </div>
  );
}

// ── Cluster Detail Panel ───────────────────────────────────────────────────────

type DetailTab = 'members' | 'timeline' | 'graph' | 'intel';

function ClusterDetailPanel({ clusterId, initialTab, canManage, canSuppress, onClose, onChanged, onOpen }: {
  clusterId: number;
  initialTab: DetailTab;
  canManage: boolean;
  canSuppress: boolean;
  onClose: () => void;
  onChanged: () => void;
  onOpen: (id: number) => void;
}) {
  const [detail, setDetail] = useState<ClusterDetail | null>(null);
  const [timeline, setTimeline] = useState<TimelineEvent[] | null>(null);
  const [graphData, setGraphData] = useState<{ nodes: GraphNode[]; edges: GraphEdge[] } | null>(null);
  const [innerTab, setInnerTab] = useState(initialTab);
  const [actionLoading, setActionLoading] = useState('');
  const [notice, setNotice] = useState('');
  const [detailError, setDetailError] = useState('');
  const [viewError, setViewError] = useState('');
  const [actionError, setActionError] = useState('');
  const [revision, setRevision] = useState(0);
  const [mergeInput, setMergeInput] = useState('');
  const [showMerge, setShowMerge] = useState(false);

  useEffect(() => {
    let current = true;
    setDetailError('');
    clustersAPI.getDetail(clusterId).then(({ data }) => {
      if (current) setDetail(data);
    }).catch(error => {
      if (current) setDetailError(errorMessage(error, 'Unable to load cluster details.'));
    });
    return () => { current = false; };
  }, [clusterId, revision]);

  useEffect(() => {
    let current = true;
    setViewError('');
    if (innerTab === 'timeline') {
      setTimeline(null);
      clustersAPI.getTimeline(clusterId).then(({ data }) => {
        if (current) setTimeline(data.events);
      }).catch(error => {
        if (current) setViewError(errorMessage(error, 'Unable to load the timeline.'));
      });
    }
    if (innerTab === 'graph') {
      setGraphData(null);
      clustersAPI.getGraph(clusterId).then(({ data }) => {
        if (current) setGraphData(data);
      }).catch(error => {
        if (current) setViewError(errorMessage(error, 'Unable to load the graph.'));
      });
    }
    return () => { current = false; };
  }, [innerTab, clusterId, revision]);

  const doAction = async (action: 'promote' | 'close' | 'reopen' | 'suppress') => {
    setActionLoading(action);
    setActionError('');
    setNotice('');
    try {
      const { data } = action === 'suppress'
        ? await clustersAPI.suppress(clusterId)
        : await clustersAPI.bulkAction(clusterId, action);
      const outcomes = { close: 'Cluster closed', reopen: 'Cluster reopened', suppress: 'Cluster suppressed' };
      setNotice(action === 'promote' ? `Linked to incident #${data.incident_id}` : outcomes[action]);
      setRevision(value => value + 1);
      onChanged();
    } catch (error) {
      setActionError(errorMessage(error, 'Unable to update the cluster.'));
    } finally {
      setActionLoading('');
    }
  };

  const doMerge = async () => {
    const target = Number(mergeInput);
    setNotice('');
    if (!Number.isSafeInteger(target) || target <= 0 || target === clusterId) {
      setActionError('Enter the ID of a different cluster.');
      return;
    }
    setActionLoading('merge');
    setActionError('');
    try {
      await clustersAPI.merge(clusterId, target);
      setNotice(`Merged into cluster #${target}`);
      setShowMerge(false);
      setRevision(value => value + 1);
      onChanged();
    } catch (error) {
      setActionError(errorMessage(error, 'Unable to merge the clusters.'));
    } finally {
      setActionLoading('');
    }
  };

  if (!detail || detailError) return (
    <div role="dialog" aria-modal="true" aria-label="Cluster details" className="fixed inset-0 z-50 flex items-center justify-center"
      style={{ background: 'rgba(0,0,0,0.7)' }}>
      <div className="g-card p-5 flex items-center gap-4 text-sm">
        <span role={detailError ? 'alert' : 'status'}>{detailError || 'Loading cluster…'}</span>
        <button onClick={onClose} className="g-btn g-btn-ghost text-xs">Close</button>
      </div>
    </div>
  );

  const { cluster, alerts, hosts, ips, mitre } = detail;
  const maxIPs = Math.max(...ips.map(i => i.count), 1);
  const maxHosts = Math.max(...hosts.map(h => h.count), 1);

  return (
    <div role="dialog" aria-modal="true" aria-label="Cluster details"
      className="fixed inset-0 z-50 flex items-end sm:items-center justify-center p-0 sm:p-4"
      style={{ background: 'rgba(0,0,0,0.7)' }} onClick={e => e.target === e.currentTarget && onClose()}>
      <div className="w-full sm:max-w-4xl max-h-[90vh] flex flex-col rounded-t-xl sm:rounded-lg overflow-hidden"
        style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>

        {/* Header */}
        <div className="flex items-start gap-3 p-5 shrink-0" style={{ borderBottom: '1px solid var(--border)' }}>
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap mb-1">
              <h2 className="text-sm font-semibold truncate" style={{ color: 'var(--text-1)' }}>{cluster.rule_name || cluster.cluster_key}</h2>
              {statusBadge(cluster.status)}
              {sevBadge(cluster.severity)}
            </div>
            <div className="flex items-center gap-3 text-[11px] flex-wrap" style={{ color: 'var(--text-3)' }}>
              <span>{cluster.alert_count} alerts</span>
              <span>{hosts.length} hosts</span>
              {cluster.mitre_technique && <span className="font-mono" style={{ color: '#fbbf24' }}>{cluster.mitre_technique}</span>}
              <span>{cluster.campaign}</span>
              <RiskMeter score={cluster.risk_score} />
            </div>
          </div>
          {notice && <span role="status" className="text-xs px-2 py-1 rounded" style={{ color: 'var(--accent)' }}>{notice}</span>}
          <button onClick={onClose} style={{ color: 'var(--text-3)', fontSize: 18, lineHeight: 1 }} aria-label="Close details">×</button>
        </div>

        {/* Inner tabs */}
        <div className="xc-tabs px-5 pt-2 shrink-0">
          {(['members', 'timeline', 'graph', 'intel'] as const).map(t => (
            <button key={t} onClick={() => setInnerTab(t)} aria-pressed={innerTab === t}
              className={`xc-tab capitalize ${innerTab === t ? 'xc-tab-active' : ''}`}>
              {t}
            </button>
          ))}
        </div>

        {/* Content */}
        <div className="flex-1 overflow-y-auto p-5">

          {innerTab === 'members' && (
            <div className="space-y-4">
              {/* Alert list */}
              <div>
                <p className="text-[10px] uppercase tracking-wider font-semibold mb-2" style={{ color: 'var(--text-3)' }}>
                  Alerts ({alerts.length})
                </p>
                <div className="space-y-1">
                  {alerts.map(a => (
                    <div key={a.id} className="flex items-center gap-2 text-xs px-3 py-2 rounded-lg"
                      style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)' }}>
                      {sevBadge(a.severity)}
                      <span className="flex-1 truncate font-medium" style={{ color: 'var(--text-1)' }}>{a.rule_name}</span>
                      <span className="shrink-0" style={{ color: 'var(--text-3)' }}>@{a.hostname}</span>
                      {a.mitre_technique && <span className="font-mono text-[10px]" style={{ color: '#fbbf24' }}>{a.mitre_technique}</span>}
                      <span className="shrink-0 text-[10px]" style={{ color: 'var(--text-3)' }}>{timeAgo(a.created_at)}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Hosts + IPs */}
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <p className="text-[10px] uppercase tracking-wider font-semibold mb-2" style={{ color: 'var(--text-3)' }}>Hosts ({hosts.length})</p>
                  <div className="space-y-1.5">
                    {hosts.map(h => (
                      <div key={h.agent_id} className="flex items-center gap-2">
                        <Cpu className="w-3 h-3 shrink-0" style={{ color: 'var(--accent)' }} />
                        <span className="text-xs flex-1 truncate" style={{ color: 'var(--text-2)' }}>{h.hostname}</span>
                        <MiniBar value={h.count} max={maxHosts} color="var(--accent)" />
                        <span className="text-[11px] tabular-nums" style={{ color: 'var(--text-3)' }}>{h.count}</span>
                      </div>
                    ))}
                  </div>
                </div>
                <div>
                  <p className="text-[10px] uppercase tracking-wider font-semibold mb-2" style={{ color: 'var(--text-3)' }}>Agent IPs ({ips.length})</p>
                  <div className="space-y-1.5">
                    {ips.map(ip => (
                      <div key={ip.ip} className="flex items-center gap-2">
                        <Globe className="w-3 h-3 shrink-0" style={{ color: '#60a5fa' }} />
                        <span className="text-xs flex-1 font-mono truncate" style={{ color: 'var(--text-2)' }}>{ip.ip}</span>
                        <MiniBar value={ip.count} max={maxIPs} color="#60a5fa" />
                        <span className="text-[11px] tabular-nums" style={{ color: 'var(--text-3)' }}>{ip.count}</span>
                      </div>
                    ))}
                    {ips.length === 0 && <p className="text-xs" style={{ color: 'var(--text-3)' }}>No agent IP data</p>}
                  </div>
                </div>
              </div>

              {/* MITRE coverage */}
              {mitre.length > 0 && (
                <div>
                  <p className="text-[10px] uppercase tracking-wider font-semibold mb-2" style={{ color: 'var(--text-3)' }}>MITRE Techniques</p>
                  <div className="flex flex-wrap gap-2">
                    {mitre.map(m => (
                      <div key={`${m.technique}:${m.tactic}`} className="px-3 py-1.5 rounded-lg text-xs"
                        style={{ background: 'color-mix(in srgb, #fbbf24 12%, var(--glass-bg))', border: '1px solid rgba(251,191,36,0.3)' }}>
                        <span className="font-mono font-bold" style={{ color: '#fbbf24' }}>{m.technique}</span>
                        {m.tactic && <span className="ml-1.5" style={{ color: 'var(--text-3)' }}>{m.tactic}</span>}
                        <span className="ml-2 text-[10px]" style={{ color: 'var(--text-3)' }}>×{m.count}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {(innerTab === 'timeline' || innerTab === 'graph') && viewError && <p role="alert" className="text-xs text-[var(--red)]">{viewError}</p>}

          {innerTab === 'timeline' && !viewError && <ObservedTimeline events={timeline} />}

          {innerTab === 'graph' && !viewError && (
            graphData ? <ClusterGraphSVG nodes={graphData.nodes} edges={graphData.edges} />
              : <p role="status" className="text-xs py-8 text-center">Loading graph…</p>
          )}

          {innerTab === 'intel' && (
            <div className="space-y-4">
              <div className="g-card p-4">
                <p className="text-xs font-semibold mb-3" style={{ color: 'var(--text-1)' }}>Threat Intelligence Context</p>
                <div className="space-y-2 text-xs">
                  {[
                    { label: 'Campaign hypothesis', val: cluster.campaign },
                    { label: 'Risk Score',       val: `${cluster.risk_score}/100` },
                    { label: 'Grouping score',   val: `${cluster.confidence}/100` },
                    { label: 'MITRE Technique',  val: cluster.mitre_technique || '—' },
                    { label: 'Affected Hosts',   val: hosts.length.toString() },
                    { label: 'Agent IPs',       val: ips.length.toString() },
                    { label: 'First Seen',       val: new Date(cluster.first_seen).toLocaleString() },
                    { label: 'Last Seen',        val: new Date(cluster.last_seen).toLocaleString() },
                    { label: 'Duration',         val: (() => {
                      const ms = new Date(cluster.last_seen).getTime() - new Date(cluster.first_seen).getTime();
                      const h = Math.floor(ms / 3600000);
                      const m = Math.floor((ms % 3600000) / 60000);
                      return h > 0 ? `${h}h ${m}m` : `${m}m`;
                    })() },
                  ].map(row => (
                    <div key={row.label} className="flex justify-between items-center py-1" style={{ borderBottom: '1px solid var(--border)' }}>
                      <span style={{ color: 'var(--text-3)' }}>{row.label}</span>
                      <span className="font-medium" style={{ color: 'var(--text-1)' }}>{row.val}</span>
                    </div>
                  ))}
                </div>
              </div>

              {cluster.incident_id > 0 && (
                <Link href={`/incidents?id=${cluster.incident_id}`}
                  className="flex items-center justify-between g-card px-4 py-3 hover:opacity-80 transition-opacity">
                  <div>
                    <p className="text-xs font-semibold" style={{ color: 'var(--text-1)' }}>Linked Incident</p>
                    <p className="text-[11px]" style={{ color: 'var(--text-3)' }}>INC #{cluster.incident_id}</p>
                  </div>
                  <ExternalLink className="w-4 h-4" style={{ color: 'var(--accent)' }} />
                </Link>
              )}
            </div>
          )}
        </div>

        {cluster.merged_into_id > 0 && (
          <div className="px-5 pb-3">
            <button type="button" onClick={() => onOpen(cluster.merged_into_id)} className="g-btn g-btn-ghost text-xs">
              Open merge target #{cluster.merged_into_id}
            </button>
          </div>
        )}
        {canManage && cluster.status !== 'merged' && (
          <div className="px-5 py-4 shrink-0 flex flex-wrap items-center gap-2" style={{ borderTop: '1px solid var(--border)' }}>
            {cluster.status === 'open' && !cluster.incident_id && (
              <button onClick={() => doAction('promote')} disabled={!!actionLoading} className="g-btn g-btn-primary text-xs">
                <Zap className="w-3.5 h-3.5" /> Promote to Incident
              </button>
            )}
            {cluster.status !== 'closed' && (
              <button onClick={() => doAction('close')} disabled={!!actionLoading} className="g-btn g-btn-ghost text-xs">
                <CheckCircle2 className="w-3.5 h-3.5" /> Close Cluster
              </button>
            )}
            {['closed', 'suppressed'].includes(cluster.status) && (
              <button onClick={() => doAction('reopen')} disabled={!!actionLoading} className="g-btn g-btn-ghost text-xs">
                <RefreshCw className="w-3.5 h-3.5" /> Reopen
              </button>
            )}
            {canSuppress && cluster.status === 'open' && (
              <button onClick={() => doAction('suppress')} disabled={!!actionLoading} className="g-btn g-btn-ghost text-xs">
                <VolumeX className="w-3.5 h-3.5" /> Suppress
              </button>
            )}
            <button onClick={() => setShowMerge(!showMerge)} disabled={!!actionLoading}
              aria-expanded={showMerge} className="g-btn g-btn-ghost text-xs">
              <GitMerge className="w-3.5 h-3.5" /> Merge Into…
            </button>
            {showMerge && (
              <form className="flex items-center gap-2" onSubmit={event => { event.preventDefault(); void doMerge(); }}>
                <input id="cluster-merge-target" name="mergeTarget" value={mergeInput} onChange={e => setMergeInput(e.target.value)} aria-label="Merge target cluster ID"
                  inputMode="numeric" placeholder="Cluster ID" className="g-input text-xs w-24" />
                <button disabled={!!actionLoading} type="submit" className="g-btn g-btn-primary text-xs">Merge</button>
              </form>
            )}
            {actionError && <p role="alert" className="w-full text-xs text-[var(--red)]">{actionError}</p>}
          </div>
        )}
      </div>
    </div>
  );
}

// ── Cluster Graph SVG ──────────────────────────────────────────────────────────

function ClusterGraphSVG({ nodes, edges }: { nodes: GraphNode[]; edges: GraphEdge[] }) {
  const NODE_COLORS: Record<string, string> = {
    host: 'var(--accent)', rule: '#a78bfa', ip: '#60a5fa', incident: 'var(--red)',
  };

  const layout = useMemo(() => {
    const hosts     = nodes.filter(n => n.type === 'host');
    const rules     = nodes.filter(n => n.type === 'rule');
    const ips       = nodes.filter(n => n.type === 'ip');
    const incidents = nodes.filter(n => n.type === 'incident');
    const W = 700, H = 360;
    const pos: Record<string, { x: number; y: number }> = {};
    const spacing = (items: GraphNode[], x: number) => {
      items.forEach((n, i) => {
        pos[n.id] = { x, y: 40 + (i * Math.min(70, (H - 80) / Math.max(items.length, 1))) };
      });
    };
    spacing(ips, 70);
    spacing(hosts, 220);
    spacing(rules, 450);
    spacing(incidents, W - 70);
    return pos;
  }, [nodes]);

  if (!nodes.length) return (
    <div className="py-12 text-center text-xs" style={{ color: 'var(--text-3)' }}>
      No graph data for this cluster yet.
    </div>
  );

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-4 text-[10px] flex-wrap">
        {Object.entries({ ip: '#60a5fa', host: 'var(--accent)', rule: '#a78bfa', incident: 'var(--red)' }).map(([t, c]) => (
          <span key={t} className="flex items-center gap-1 capitalize">
            <span className="w-2.5 h-2.5 rounded-full inline-block" style={{ background: c }} />{t}
          </span>
        ))}
      </div>
      <svg width="100%" viewBox="0 0 700 360" className="rounded-lg"
        style={{ background: 'var(--bg-0)', border: '1px solid var(--border)' }}>
        {edges.map((e, i) => {
          const s = layout[e.source];
          const t = layout[e.target];
          if (!s || !t) return null;
          return <line key={i} x1={s.x} y1={s.y} x2={t.x} y2={t.y} stroke="var(--border)" strokeWidth={1.5} strokeOpacity={0.6} />;
        })}
        {nodes.map(n => {
          const p = layout[n.id];
          if (!p) return null;
          const color = NODE_COLORS[n.type] ?? 'var(--text-3)';
          const r = Math.min(20, 8 + n.count);
          return (
            <g key={n.id} transform={`translate(${p.x},${p.y})`}>
              <title>{n.label}{n.type !== 'incident' && ` · ${n.count} alerts`}</title>
              <circle r={r} fill={`color-mix(in srgb, ${color} 20%, var(--glass-bg))`} stroke={color} strokeWidth={1.5} />
              <text y={r + 11} textAnchor="middle" fontSize={9} fill="var(--text-2)" className="select-none">
                {n.label.slice(0, 14)}{n.label.length > 14 ? '…' : ''}
              </text>
            </g>
          );
        })}
        {/* Column labels */}
        {[{ x: 70, l: 'Agent IPs' }, { x: 220, l: 'Hosts' }, { x: 450, l: 'Rules' }, { x: 630, l: 'Incidents' }].map(s => (
          <text key={s.l} x={s.x} y={16} textAnchor="middle" fontSize={9} fill="var(--text-3)" className="select-none">{s.l}</text>
        ))}
      </svg>
    </div>
  );
}

function ObservedTimeline({ events }: { events: TimelineEvent[] | null }) {
  if (!events) return <p role="status" className="text-xs py-6">Loading timeline…</p>;
  if (!events.length) return <p className="text-xs py-6">This cluster has no member alerts.</p>;
  return (
    <ol aria-label="Recorded alerts" className="space-y-3 border-l border-[var(--border)] pl-4">
      {events.map(event => (
        <li key={event.id}>
          <div className="flex items-center gap-2 flex-wrap">
            <time dateTime={event.time} className="text-[11px] font-mono" style={{ color: 'var(--text-3)' }}>
              {new Date(event.time).toLocaleString()}
            </time>
            {sevBadge(event.severity)}
            {event.mitre_technique && <span className="font-mono text-[10px] text-[var(--yellow)]">{event.mitre_technique}</span>}
          </div>
          <p className="text-xs font-medium mt-0.5" style={{ color: 'var(--text-1)' }}>{event.rule_name}</p>
          <p className="text-[11px]" style={{ color: 'var(--text-3)' }}>
            {event.hostname || 'Unattributed host'}{event.source_ip && ` · Agent IP ${event.source_ip}`}
            {event.mitre_tactic && ` · ${event.mitre_tactic}`}
          </p>
        </li>
      ))}
    </ol>
  );
}

function ClusterEvidenceView({ clusters, view, revision }: {
  clusters: ClusterRow[];
  view: 'chain' | 'graph';
  revision: number;
}) {
  const [chosen, setChosen] = useState(0);
  const available = clusters.filter(cluster => cluster.alert_count > 0);
  const clusterId = available.some(cluster => cluster.id === chosen) ? chosen : available[0]?.id;
  const [timeline, setTimeline] = useState<TimelineEvent[] | null>(null);
  const [graph, setGraph] = useState<{ nodes: GraphNode[]; edges: GraphEdge[] } | null>(null);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!clusterId) return;
    let current = true;
    setError('');
    setTimeline(null);
    setGraph(null);
    if (view === 'chain') {
      clustersAPI.getTimeline(clusterId).then(({ data }) => {
        if (current) setTimeline(data.events);
      }).catch(error => {
        if (current) setError(errorMessage(error, 'Unable to load the timeline.'));
      });
    } else {
      clustersAPI.getGraph(clusterId).then(({ data }) => {
        if (current) setGraph(data);
      }).catch(error => {
        if (current) setError(errorMessage(error, 'Unable to load the graph.'));
      });
    }
    return () => { current = false; };
  }, [clusterId, view, revision]);

  return (
    <div className="g-card p-4 space-y-4">
      {!clusterId ? <p className="text-xs">No clusters with member alerts.</p> : (
        <>
          <label className="flex flex-wrap gap-2 items-center text-xs">
            Cluster
            <select id="clusters-evidence-select" name="clusterId" value={clusterId} onChange={event => setChosen(Number(event.target.value))} className="g-select text-xs">
              {available.map(cluster => (
                <option key={cluster.id} value={cluster.id}>#{cluster.id} · {cluster.rule_name || cluster.cluster_key}</option>
              ))}
            </select>
          </label>
          {error ? <p role="alert" className="text-xs text-[var(--red)]">{error}</p> :
            view === 'chain' ? <ObservedTimeline events={timeline} /> :
              graph ? <ClusterGraphSVG nodes={graph.nodes} edges={graph.edges} /> : <p role="status" className="text-xs">Loading graph…</p>}
        </>
      )}
    </div>
  );
}

function AIPanel({ clusters, canManage }: { clusters: ClusterRow[]; canManage: boolean }) {
  const [action, setAction] = useState('summarize');
  const [clusterId, setClusterId] = useState(0);
  const [context, setContext] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AIResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!canManage) {
    return (
      <div className="g-card p-6 text-xs" style={{ color: 'var(--text-3)' }}>
        AI cluster analysis requires analyst or admin permissions.
      </div>
    );
  }

  const AI_ACTIONS = [
    { id: 'summarize',       label: 'AI Summary',        icon: Brain,      desc: 'Summarize member alerts and review priorities' },
    { id: 'root_cause',      label: 'Root Cause',        icon: Search,     desc: 'Review possible causes and missing evidence' },
    { id: 'chain',           label: 'Observed Stages',      icon: Layers,     desc: 'Summarize recorded techniques in order' },
    { id: 'campaign_detect', label: 'Campaign Review',   icon: Target,     desc: 'Review evidence for a campaign hypothesis' },
  ];

  const run = async () => {
    setLoading(true); setError(null); setResult(null);
    try {
      const { data } = await clustersAPI.aiAnalysis(action, clusterId, context);
      setResult({ raw: JSON.stringify(data, null, 2), parsed: data, action });
    } catch (error) {
      setError(errorMessage(error, 'Unable to run AI analysis.'));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
        {AI_ACTIONS.map(a => (
          <button key={a.id} onClick={() => setAction(a.id)} disabled={loading} aria-pressed={action === a.id}
            className={`p-3 rounded-xl text-left transition-colors ${action === a.id ? 'g-btn g-btn-primary' : 'g-card'}`}>
            <a.icon className="w-4 h-4 mb-2" style={{ color: action === a.id ? 'white' : 'var(--accent)' }} />
            <p className="text-xs font-medium">{a.label}</p>
            <p className="text-[10px] mt-0.5" style={{ color: action === a.id ? 'rgba(255,255,255,0.7)' : 'var(--text-3)' }}>{a.desc}</p>
          </button>
        ))}
      </div>

      <div className="g-card p-4 space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label htmlFor="ai-cluster" className="text-xs mb-1 block">Cluster</label>
            <select id="ai-cluster" value={clusterId} disabled={loading} onChange={e => setClusterId(Number(e.target.value))} className="g-select w-full text-xs">
              <option value={0}>Most recent cluster with alerts</option>
              {clusters.filter(c => c.alert_count > 0).map(c => (
                <option key={c.id} value={c.id}>#{c.id} — {c.rule_name.slice(0, 40)} ({c.alert_count} alerts)</option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="ai-context" className="text-xs mb-1 block">Additional context</label>
            <textarea id="ai-context" maxLength={1500} disabled={loading} value={context} onChange={e => setContext(e.target.value)}
              placeholder="Environment notes, active incidents, threat intel context…"
              className="g-input w-full text-xs resize-none" rows={2} />
          </div>
        </div>
        <button onClick={run} disabled={loading || !clusters.some(cluster => cluster.alert_count > 0)} className="g-btn g-btn-primary text-xs">
          <Brain className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          {loading ? 'Analyzing…' : 'Run AI Analysis'}
        </button>
      </div>

      {error && <div role="alert" className="g-card p-3 text-xs" style={{ color: 'var(--red)' }}>{error}</div>}

      {result && (
        <div className="g-card p-4 space-y-3">
          <div className="flex items-center justify-between">
            <p className="text-xs font-semibold" style={{ color: 'var(--text-1)' }}>AI Result — {AI_ACTIONS.find(a => a.id === result.action)?.label}</p>
            <CopyBtn text={result.raw} />
          </div>
          <p className="text-xs" style={{ color: 'var(--text-3)' }}>Review the analysis against the original alerts.</p>
          <div className="space-y-3">
              {Object.entries(result.parsed).map(([key, val]) => (
                <div key={key}>
                  <p className="text-[10px] uppercase tracking-wider mb-1 font-semibold" style={{ color: 'var(--text-3)' }}>{key.replace(/_/g, ' ')}</p>
                  {Array.isArray(val) ? (
                    <ul className="space-y-1">
                      {(val as unknown[]).map((item, i) => (
                        <li key={i} className="flex items-start gap-1.5 text-xs">
                          <span className="w-1.5 h-1.5 rounded-full mt-1 shrink-0" style={{ background: 'var(--accent)' }} />
                          <span style={{ color: 'var(--text-2)' }}>{typeof item === 'object' ? JSON.stringify(item) : String(item)}</span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-xs" style={{ color: 'var(--text-2)' }}>{typeof val === 'object' ? JSON.stringify(val) : String(val)}</p>
                  )}
                </div>
              ))}
          </div>
        </div>
      )}
    </div>
  );
}

// ── Cluster Table ──────────────────────────────────────────────────────────────

function ClusterTable({ clusters, onSelect, onSuppress, onRunClustering, running, canManage, canSuppress }: {
  clusters: ClusterRow[];
  onSelect: (id: number) => void;
  onSuppress: (id: number) => void;
  onRunClustering: () => void;
  running: boolean;
  canManage: boolean;
  canSuppress: boolean;
}) {
  const [search, setSearch] = useState('');
  const [statusF, setStatusF] = useState('all');
  const [sortBy, setSortBy] = useState<'risk' | 'alerts' | 'time'>('risk');

  const filtered = useMemo(() => {
    let list = clusters;
    if (statusF && statusF !== 'all') list = list.filter(c => c.status === statusF);
    if (search) {
      const q = search.trim().toLowerCase();
      list = list.filter(c =>
        String(c.id) === q.replace(/^#/, '') ||
        c.rule_name.toLowerCase().includes(q) ||
        c.mitre_technique.toLowerCase().includes(q) ||
        c.campaign.toLowerCase().includes(q) ||
        c.cluster_key.toLowerCase().includes(q)
      );
    }
    switch (sortBy) {
      case 'risk':   return [...list].sort((a, b) => b.risk_score - a.risk_score);
      case 'alerts': return [...list].sort((a, b) => b.alert_count - a.alert_count);
      case 'time':   return [...list].sort((a, b) => new Date(b.last_seen).getTime() - new Date(a.last_seen).getTime());
      default: return list;
    }
  }, [clusters, statusF, search, sortBy]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-40">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5" style={{ color: 'var(--text-3)' }} />
          <input id="clusters-search" name="search" value={search} onChange={e => setSearch(e.target.value)} placeholder="Search clusters…"
            aria-label="Search clusters" className="g-input pl-8 py-1.5 text-xs w-full" />
        </div>
        <div className="flex gap-1">
          {(['all', 'open', 'promoted', 'suppressed', 'closed', 'merged'] as const).map(s => (
            <button key={s} onClick={() => setStatusF(s)} aria-pressed={statusF === s}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium capitalize transition-colors ${statusF === s ? 'g-btn g-btn-primary' : 'g-btn g-btn-ghost'}`}>
              {s}
            </button>
          ))}
        </div>
        <select id="clusters-sort" name="sortBy" aria-label="Sort clusters" value={sortBy} onChange={e => setSortBy(e.target.value as typeof sortBy)} className="g-select text-xs py-1">
          <option value="risk">Sort: Risk</option>
          <option value="alerts">Sort: Alerts</option>
          <option value="time">Sort: Recent</option>
        </select>
        <span className="text-xs ml-auto" style={{ color: 'var(--text-3)' }}>{filtered.length} clusters</span>
        {canManage && <button onClick={onRunClustering} disabled={running} className="g-btn g-btn-ghost text-xs">
          <RefreshCw className={`w-3.5 h-3.5 ${running ? 'animate-spin' : ''}`} />
          {running ? 'Clustering…' : 'Run Now'}
        </button>}
      </div>

      {filtered.length === 0 ? (
        <div className="g-card py-16 text-center">
          <GitMerge className="mx-auto h-10 w-10 mb-3 opacity-20" style={{ color: 'var(--text-3)' }} />
          <p className="text-sm" style={{ color: 'var(--text-3)' }}>
            {statusF === 'open' ? 'No open clusters.' : 'No clusters in this view.'}
          </p>
        </div>
      ) : (
        <div className="g-card overflow-x-auto">
          <table className="g-table w-full text-xs">
            <thead className="g-thead">
              <tr style={{ borderBottom: '1px solid var(--border)' }}>
                {['Cluster','Campaign hypothesis','MITRE','Alerts','Hosts','Risk','Grouping score','Status','Last Seen',''].map(h => (
                  <th key={h} className="px-3 py-2.5 text-left font-semibold" style={{ color: 'var(--text-3)' }}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filtered.map(c => (
                <tr key={c.id} className="g-tr cursor-pointer"
                  onClick={() => onSelect(c.id)}
                  style={{ opacity: c.status === 'suppressed' ? 0.5 : 1 }}>
                  <td className="px-3 py-3 max-w-[200px]">
                    <button type="button" className="block max-w-full text-left font-medium truncate" style={{ color: 'var(--text-1)' }}
                      onClick={event => { event.stopPropagation(); onSelect(c.id); }}>{c.rule_name || c.cluster_key}</button>
                    <span className="text-[10px]" style={{ color: 'var(--text-3)' }}>#{c.id}</span>
                    <p className="text-[10px]" style={{ color: 'var(--text-3)' }}>{sevBadge(c.severity)}</p>
                  </td>
                  <td className="px-3 py-3 whitespace-nowrap">
                    <span className="text-[10px] px-1.5 py-0.5 rounded"
                      style={{ background: 'var(--glass-bg-2)', color: 'var(--text-2)', border: '1px solid var(--border)' }}>
                      {c.campaign}
                    </span>
                  </td>
                  <td className="px-3 py-3">
                    {c.mitre_technique
                      ? <span className="font-mono text-[10px]" style={{ color: '#fbbf24' }}>{c.mitre_technique}</span>
                      : <span style={{ color: 'var(--text-3)' }}>—</span>}
                  </td>
                  <td className="px-3 py-3 font-bold tabular-nums" style={{ color: '#fbbf24' }}>{c.alert_count}</td>
                  <td className="px-3 py-3 tabular-nums" style={{ color: 'var(--text-2)' }}>{c.host_count}</td>
                  <td className="px-3 py-3"><RiskMeter score={c.risk_score} /></td>
                  <td className="px-3 py-3 tabular-nums" style={{ color: 'var(--text-3)' }}>{c.confidence}/100</td>
                  <td className="px-3 py-3">{statusBadge(c.status)}</td>
                  <td className="px-3 py-3 whitespace-nowrap" style={{ color: 'var(--text-3)' }}>{timeAgo(c.last_seen)}</td>
                  <td className="px-3 py-3">
                    {canSuppress && c.status === 'open' && (
                      <button onClick={e => { e.stopPropagation(); onSuppress(c.id); }}
                        className="p-1 rounded hover:opacity-70" aria-label={`Suppress cluster #${c.id}`} style={{ color: 'var(--text-3)' }}>
                        <VolumeX className="w-3.5 h-3.5" />
                      </button>
                    )}
                    {c.incident_id > 0 && (
                      <Link href={`/incidents?id=${c.incident_id}`} onClick={e => e.stopPropagation()}
                        className="flex items-center gap-0.5 text-[10px]" style={{ color: 'var(--accent)' }}>
                        INC#{c.incident_id} <ExternalLink className="w-2.5 h-2.5" />
                      </Link>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────

export default function ClustersPage() {
  const [tab, setTab] = useState<ViewTab>('overview');
  const [hours, setHours] = useState(24);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [clusters, setClusters] = useState<ClusterRow[]>([]);
  const [analytics, setAnalytics] = useState<Analytics | null>(null);
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [loadingTab, setLoadingTab] = useState(true);
  const [running, setRunning] = useState(false);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detailTab, setDetailTab] = useState<DetailTab>('members');
  const [revision, setRevision] = useState(0);
  const [notice, setNotice] = useState('');
  const [loadError, setLoadError] = useState('');
  const [actionError, setActionError] = useState('');
  const actionInProgress = useRef(false);
  const refresh = useCallback(() => setRevision(value => value + 1), []);

  useEffect(() => {
    let current = true;
    setLoadingTab(true);
    setLoadError('');
    const load = async () => {
      try {
        const [summary, list, stats, campaignData] = await Promise.all([
          clustersAPI.getOverview(hours),
          clustersAPI.getList('', 200),
          tab === 'analytics' ? clustersAPI.getAnalytics() : undefined,
          tab === 'campaign' ? clustersAPI.getCampaigns() : undefined,
        ]);
        if (!current) return;
        setOverview(summary.data);
        setClusters(list.data);
        if (stats) setAnalytics(stats.data);
        if (campaignData) setCampaigns(campaignData.data.campaigns);
      } catch (error) {
        if (current) setLoadError(errorMessage(error, 'Unable to load alert clusters.'));
      } finally {
        if (current) setLoadingTab(false);
      }
    };
    void load();
    return () => { current = false; };
  }, [tab, hours, revision]);

  const runClustering = async () => {
    if (actionInProgress.current) return;
    actionInProgress.current = true;
    setRunning(true);
    setNotice('');
    setActionError('');
    try {
      const { data } = await clustersAPI.analyze();
      setNotice(`Clustering completed. ${data.updated} clusters processed, ${data.promoted} promoted.`);
      refresh();
    } catch (error) {
      setActionError(errorMessage(error, 'Unable to run alert clustering.'));
    } finally {
      actionInProgress.current = false;
      setRunning(false);
    }
  };

  const suppress = async (id: number) => {
    if (actionInProgress.current) return;
    actionInProgress.current = true;
    setNotice('');
    setActionError('');
    try {
      await clustersAPI.suppress(id);
      setNotice(`Cluster #${id} suppressed`);
      refresh();
    } catch (error) {
      setActionError(errorMessage(error, 'Unable to suppress the cluster.'));
    } finally {
      actionInProgress.current = false;
    }
  };

  const openDetail = (id: number, view: DetailTab = 'members') => {
    setDetailTab(view);
    setSelectedId(id);
  };
  const windowLabel = hours === 168 ? '7d' : `${hours}h`;
  const highRiskClusters = useMemo(
    () => clusters.filter(c => c.status === 'open' && c.risk_score >= 70).sort((a, b) => b.risk_score - a.risk_score),
    [clusters],
  );
  const maxAnalyticCount = Math.max(...(analytics?.top_clusters.map(tc => tc.alert_count) ?? []), 1);
  const maxCampAlerts = Math.max(...campaigns.map(cp => cp.total_alerts), 1);
  const maxCampClusters = Math.max(...campaigns.map(cp => cp.cluster_count), 1);

  return (
    <RootLayout
      title="Alert Clusters"
      subtitle="Correlate alerts and review cluster evidence"
      actions={
        <div className="flex items-center gap-2">
          {tab === 'overview' && (
            <select id="clusters-window" name="hours" aria-label="New cluster window" value={hours} onChange={e => setHours(Number(e.target.value))}
              className="g-select text-xs py-1">
              {[6, 12, 24, 48, 168].map(h => <option key={h} value={h}>{h === 168 ? '7d' : `${h}h`}</option>)}
            </select>
          )}
          <button onClick={refresh} disabled={loadingTab} className="g-btn g-btn-ghost text-xs">
            <RefreshCw className={`w-3.5 h-3.5 ${loadingTab ? 'animate-spin' : ''}`} /> Refresh
          </button>
          {overview?.can_manage && <button onClick={runClustering} disabled={running} className="g-btn g-btn-primary text-xs">
            <Play className={`w-3.5 h-3.5 ${running ? 'animate-spin' : ''}`} />
            {running ? 'Clustering…' : 'Run Clustering'}
          </button>}
        </div>
      }>

      {notice && <p role="status" className="g-card mb-3 px-3 py-2 text-xs">{notice}</p>}
      {actionError && <p role="alert" className="g-card mb-3 px-3 py-2 text-xs text-[var(--red)]">{actionError}</p>}
      {loadError && <p role="alert" className="g-card mb-3 px-3 py-2 text-xs text-[var(--red)]">{loadError}</p>}
      {loadingTab && <p role="status" className="mb-2 text-xs">Loading alert clusters…</p>}

      {selectedId !== null && (
        <ClusterDetailPanel key={selectedId} clusterId={selectedId} initialTab={detailTab}
          canManage={!!overview?.can_manage} canSuppress={!!overview?.can_suppress}
          onClose={() => setSelectedId(null)} onChanged={refresh} onOpen={openDetail} />
      )}

      {/* Tab bar */}
      <div className="xc-tabs mb-4">
        {TABS.map(t => (
          <button key={t.id} onClick={() => setTab(t.id)} aria-pressed={tab === t.id}
            className={`xc-tab ${tab === t.id ? 'xc-tab-active' : ''}`}>
            <t.icon className="w-3.5 h-3.5" />
            {t.label}
          </button>
        ))}
      </div>

      {/* ── Overview ── */}
      {tab === 'overview' && (
        <div className="space-y-4">
          {overview ? (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <MetricCard layout="icon-chip" label="Active Clusters"   value={overview.active_clusters}    color="var(--accent)"   icon={GitMerge} />
                <MetricCard layout="icon-chip" label={`New (${windowLabel})`}         value={overview.new_clusters}        color="#fbbf24"         icon={Plus} />
                <MetricCard layout="icon-chip" label="High Risk"         value={overview.high_risk}           color="var(--red)"      icon={AlertTriangle} />
                <MetricCard layout="icon-chip" label="Open campaign hypotheses" value={overview.campaigns} color="#a78bfa" icon={Target} />
                <MetricCard layout="icon-chip" label="Related Incidents" value={overview.related_incidents}   color="#fb923c"         icon={Zap} />
                <MetricCard layout="icon-chip" label="Avg Cluster Size"  value={overview.avg_cluster_size}    color="var(--text-2)"   icon={Layers} />
                <MetricCard layout="icon-chip" label="Clusters with 3+ alerts" value={`${overview.cluster_confidence}%`} color="var(--green)" icon={Shield} />
                <MetricCard layout="icon-chip" label="Total"             value={overview.total}               color="var(--text-3)"   icon={Activity} />
              </div>

              {/* Trend */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="g-card p-4">
                  <p className="text-xs font-semibold mb-3" style={{ color: 'var(--text-1)' }}>7-day Cluster Trend (UTC)</p>
                  <TrendSparkline data={overview.trend} />
                </div>
                <div className="g-card p-4">
                  <p className="text-xs font-semibold mb-3" style={{ color: 'var(--text-1)' }}>Status Breakdown</p>
                  <div className="space-y-2">
                    {Object.entries(overview.status_breakdown).map(([s, n]) => {
                      const max = Math.max(...Object.values(overview.status_breakdown), 1);
                      return (
                        <div key={s} className="flex items-center gap-3">
                          <span className="text-xs capitalize w-20 shrink-0">{statusBadge(s)}</span>
                          <MiniBar value={n} max={max} color={STATUS_COLOR[s] ?? 'var(--text-3)'} />
                          <span className="text-[11px] font-bold tabular-nums w-6 text-right shrink-0"
                            style={{ color: STATUS_COLOR[s] ?? 'var(--text-3)' }}>{n}</span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* Top high-risk open clusters */}
              {highRiskClusters.length > 0 && (
                <div className="g-card p-4">
                  <p className="text-xs font-semibold mb-3" style={{ color: 'var(--red)' }}>
                    High-Risk Open Clusters (risk ≥ 70)
                  </p>
                  <div className="space-y-2">
                    {highRiskClusters.slice(0, 5).map(c => (
                      <button type="button" key={c.id} className="flex w-full items-center gap-3 text-left hover:opacity-80 transition-opacity"
                        onClick={() => openDetail(c.id)}>
                        <RiskMeter score={c.risk_score} />
                        <span className="flex-1 text-xs truncate font-medium" style={{ color: 'var(--text-1)' }}>{c.rule_name}</span>
                        {sevBadge(c.severity)}
                        <span className="text-[11px] tabular-nums" style={{ color: '#fbbf24' }}>{c.alert_count} alerts</span>
                        <span className="text-[10px]" style={{ color: 'var(--text-3)' }}>{timeAgo(c.last_seen)}</span>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Info box */}
              <div className="g-card p-4 text-xs" style={{ color: 'var(--text-3)' }}>
                <span className="font-semibold" style={{ color: 'var(--text-2)' }}>Auto-clustering: </span>
                Groups recent alerts by recorded technique or rule and agent. Open clusters with three or more member alerts qualify for automatic promotion. The scheduled job checks the past 24 hours every 15 minutes.
              </div>
            </>
          ) : (
            null
          )}
        </div>
      )}

      {/* ── Clusters table ── */}
      {tab === 'clusters' && (
        <>
          {overview && overview.total > clusters.length && (
            <p className="text-xs mb-2" style={{ color: 'var(--text-3)' }}>Showing the {clusters.length} most recent clusters of {overview.total}.</p>
          )}
          <ClusterTable clusters={clusters} onSelect={openDetail} onSuppress={suppress} onRunClustering={runClustering}
            running={running} canManage={!!overview?.can_manage} canSuppress={!!overview?.can_suppress} />
        </>
      )}

      {/* ── Campaigns ── */}
      {tab === 'campaign' && (
        <div className="space-y-4">
          {campaigns.length > 0 ? (
            <>
              <p className="text-xs" style={{ color: 'var(--text-3)' }}>Campaign hypotheses are grouped by recorded MITRE technique. The badge reflects alert volume.</p>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {campaigns.map(cp => (
                  <div key={cp.technique} className="g-card p-4">
                    <div className="flex items-start justify-between mb-2">
                      <div>
                        <p className="text-sm font-semibold" style={{ color: 'var(--text-1)' }}>{cp.campaign}</p>
                        <p className="font-mono text-[11px]" style={{ color: '#fbbf24' }}>{cp.technique}</p>
                      </div>
                      {sevBadge(cp.risk_level)}
                    </div>
                    <div className="space-y-1.5 mt-3">
                      <div className="flex items-center gap-2">
                        <span className="text-[10px] w-16 shrink-0" style={{ color: 'var(--text-3)' }}>Clusters</span>
                        <MiniBar value={cp.cluster_count} max={maxCampClusters} color="var(--accent)" />
                        <span className="text-[11px] tabular-nums font-bold" style={{ color: 'var(--accent)' }}>{cp.cluster_count}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="text-[10px] w-16 shrink-0" style={{ color: 'var(--text-3)' }}>Alerts</span>
                        <MiniBar value={cp.total_alerts} max={maxCampAlerts} color="#fbbf24" />
                        <span className="text-[11px] tabular-nums font-bold" style={{ color: '#fbbf24' }}>{cp.total_alerts}</span>
                      </div>
                    </div>
                    <div className="flex items-center justify-between mt-3 text-[10px]" style={{ color: 'var(--text-3)' }}>
                      <span>Last: {timeAgo(cp.latest)}</span>
                      {cp.has_open && <span style={{ color: '#fb923c' }}>Open cluster</span>}
                    </div>
                    <button className="g-btn g-btn-ghost text-xs mt-2" onClick={() => openDetail(cp.latest_cluster_id, 'timeline')}>
                      View latest cluster’s alerts
                    </button>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <div className="py-16 text-center text-sm" style={{ color: 'var(--text-3)' }}>
              No clusters with mapped campaign hypotheses.
            </div>
          )}
        </div>
      )}

      {(tab === 'chain' || tab === 'graph') && (
        <ClusterEvidenceView key={tab} clusters={clusters} view={tab} revision={revision} />
      )}

      {/* ── Analytics ── */}
      {tab === 'analytics' && (
        <div className="space-y-4">
          {analytics ? (
            <>
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                {/* Size distribution */}
                <div className="g-card p-4">
                  <p className="text-xs font-semibold mb-3" style={{ color: 'var(--text-1)' }}>Cluster Size Distribution</p>
                  <div className="space-y-2">
                    {analytics.size_distribution.map(s => {
                      const max = Math.max(...analytics.size_distribution.map(x => x.count), 1);
                      return (
                        <div key={s.bucket} className="flex items-center gap-3">
                          <span className="text-xs font-mono w-12 shrink-0" style={{ color: 'var(--text-3)' }}>{s.bucket}</span>
                          <MiniBar value={s.count} max={max} color="var(--accent)" />
                          <span className="text-[11px] tabular-nums w-6 text-right shrink-0 font-bold" style={{ color: 'var(--accent)' }}>{s.count}</span>
                        </div>
                      );
                    })}
                  </div>
                  <div className="mt-4 pt-3" style={{ borderTop: '1px solid var(--border)' }}>
                    <p className="text-[10px]" style={{ color: 'var(--text-3)' }}>Average member alert span <span className="font-semibold" style={{ color: 'var(--text-2)' }}>{analytics.avg_alert_span_hours}h</span></p>
                  </div>
                </div>

                {/* Campaign breakdown */}
                <div className="g-card p-4 lg:col-span-2">
                  <p className="text-xs font-semibold mb-3" style={{ color: 'var(--text-1)' }}>Campaign Breakdown (open clusters)</p>
                  <div className="space-y-2">
                    {analytics.campaigns.map(cp => {
                      const max = Math.max(...analytics.campaigns.map(x => x.alerts), 1);
                      return (
                        <div key={cp.technique} className="flex items-center gap-3">
                          <span className="font-mono text-[10px] w-14 shrink-0" style={{ color: '#fbbf24' }}>{cp.technique || '—'}</span>
                          <span className="text-[10px] w-24 shrink-0 truncate" style={{ color: 'var(--text-3)' }}>{cp.campaign}</span>
                          <MiniBar value={cp.alerts} max={max} color={cp.campaign === 'Ransomware' ? 'var(--red)' : 'var(--accent)'} />
                          <span className="text-[11px] tabular-nums w-8 text-right shrink-0" style={{ color: 'var(--text-2)' }}>{cp.clusters}</span>
                          <span className="text-[11px] tabular-nums w-10 text-right shrink-0 font-bold" style={{ color: '#fbbf24' }}>{cp.alerts}</span>
                        </div>
                      );
                    })}
                    {analytics.campaigns.length === 0 && (
                      <p className="text-xs" style={{ color: 'var(--text-3)' }}>No open cluster campaigns</p>
                    )}
                  </div>
                </div>
              </div>

              {/* Top clusters */}
              <div className="g-card p-4">
                <p className="text-xs font-semibold mb-3" style={{ color: 'var(--text-1)' }}>Top Clusters by Alert Count</p>
                <div className="space-y-2">
                  {analytics.top_clusters.map(tc => (
                    <button type="button" key={tc.id} className="flex w-full items-center gap-3 text-left hover:opacity-80 transition-opacity"
                      onClick={() => openDetail(tc.id)}>
                      <span className="text-[11px] font-mono w-8 shrink-0" style={{ color: 'var(--text-3)' }}>#{tc.id}</span>
                      <span className="flex-1 text-xs truncate" style={{ color: 'var(--text-1)' }}>{tc.rule_name}</span>
                      {statusBadge(tc.status)}
                      {tc.mitre_technique && <span className="font-mono text-[10px]" style={{ color: '#fbbf24' }}>{tc.mitre_technique}</span>}
                      <MiniBar value={tc.alert_count} max={maxAnalyticCount} color={tc.status === 'open' ? 'var(--red)' : 'var(--accent)'} />
                      <span className="text-[11px] font-bold tabular-nums" style={{ color: '#fbbf24' }}>{tc.alert_count}</span>
                    </button>
                  ))}
                </div>
              </div>
            </>
          ) : (
            null
          )}
        </div>
      )}

      {/* ── AI ── */}
      {tab === 'ai' && <AIPanel clusters={clusters} canManage={!!overview?.can_manage} />}
    </RootLayout>
  );
}
