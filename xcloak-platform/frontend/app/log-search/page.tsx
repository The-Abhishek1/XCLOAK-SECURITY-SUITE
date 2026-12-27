'use client';

import {
  useState, useEffect, useCallback, useRef, useMemo, ReactNode,
} from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { Modal } from '@/components/design-system';
import { logSearchAPI, agentsAPI } from '@/lib/api';
import { useUser } from '@/context/UserContext';
import type { Agent, UserProfile } from '@/types';
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, Tooltip, ResponsiveContainer, Legend,
} from 'recharts';
import { AlertCircle, AlertTriangle, AlignLeft, ArrowRight, BarChart2, BookOpen, Bookmark as BookmarkIcon, BookmarkCheck, Calendar, Check, ChevronDown, ChevronRight, ChevronUp, Clock, Code, Copy, Download, ExternalLink, Eye, EyeOff, FileJson, FileText, Filter, GitMerge, Globe, Hash, Layers, Link2, Monitor, Play, Plus, RefreshCw, Search, ShieldAlert, SlidersHorizontal, Sparkles, Star, Table2, Terminal, Trash2, TrendingUp, User, X } from 'lucide-react';

// ─────────────────────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────────────────────

interface LogEntry {
  id: number; agent_id: number; log_source: string;
  log_message: string; parsed_fields: string; collected_at: string;
}
interface SavedLogSearch {
  id: number; name: string; query: string; time_range: string;
  run_count: number; shared_with_viewers: boolean; last_run_at?: string; created_by?: string; filters?: { agent_id?: number; source?: string };
}
interface FieldMeta {
  name: string; type: string; count: number;
  null_count: number; unique_count: number;
  top_values: { value: string; count: number }[];
}
interface SearchTemplate {
  id: string; name: string; category: string;
  description: string; query: string; time_range: string; tags: string[];
}
interface ScheduledSearch {
  id: number; name: string; query: string; time_range: string;
  schedule: string; action: string; enabled: boolean; created_at: string;
  last_run_at?: string; last_total?: number | null; last_error?: string;
}
interface QueryTerm { type: 'text'|'field'|'regex'; field?: string; value: string; negate: boolean; }
interface PipeCmd   { type: 'stats'|'top'|'timechart'|'correlate'; field?: string; n?: number; span?: string; within?: number; }
interface AggRow    { label: string; count: number; }
interface CorrGroup { value: string; count: number; span_min: number; events: LogEntry[]; }
interface Pivot     { field: string; value: string; }
interface Bookmark  { id: string; type: 'event'|'query'; label: string; query?: string; logId?: number; ts: number; }

type ViewMode   = 'table' | 'json' | 'raw' | 'parsed' | 'viz';
type RightTab   = 'context' | 'intelligence' | 'related';
type VizType    = 'bar' | 'pie' | 'area';
type LeftTab    = 'fields' | 'saved' | 'templates' | 'bookmarks' | 'scheduled';

const LS_HIST = 'xcloak_search_history';
const LS_BM   = 'xcloak_log_bookmarks';
const LIMIT   = 100;

const TIME_RANGES = [
  { label: '5m', value: '5m' }, { label: '15m', value: '15m' },
  { label: '1h', value: '1h' }, { label: '6h', value: '6h' },
  { label: '24h', value: '24h' }, { label: 'Today', value: 'today' },
  { label: 'Yesterday', value: 'yesterday' }, { label: '7d', value: '7d' },
  { label: '30d', value: '30d' },
];

const CHART_COLORS = ['var(--accent)', 'var(--green)', 'var(--orange)', 'var(--yellow)', 'var(--red)', '#a78bfa', '#34d399'];

const SEV_COLOR: Record<string, string> = {
  critical: 'var(--red)', error: 'var(--red)', warn: 'var(--yellow)',
  warning: 'var(--yellow)', info: 'var(--text-3)',
};

// ─────────────────────────────────────────────────────────────────────────────
// Query parser
// ─────────────────────────────────────────────────────────────────────────────

function parseQStr(input: string): { base: string; terms: QueryTerm[]; pipes: PipeCmd[] } {
  const parts: string[] = [];
  let start = 0, quoted = false;
  for (let i = 0; i < input.length; i++) {
    if (quoted && input[i] === '\\') {
      i++;
    } else if (input[i] === '"') {
      quoted = !quoted;
    } else if (input[i] === '|' && !quoted) {
      parts.push(input.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(input.slice(start));
  const [base, ...commands] = parts;
  const pipes: PipeCmd[] = commands.map(command => {
    const text = command.trim();
    const stats = text.match(/^stats\s+count\s+by\s+(\w+)$/i);
    if (stats) return { type: 'stats', field: stats[1] };
    const top = text.match(/^top\s+(?:(\d+)\s+)?(\w+)$/i);
    if (top) return { type: 'top', n: Math.min(100, Number(top[1] || 10)), field: top[2] };
    const timechart = text.match(/^timechart(?:\s+span=(5m|15m|1h|1d))?$/i);
    if (timechart) return { type: 'timechart', span: timechart[1] || '1h' };
    const correlate = text.match(/^correlate\s+(\w+)\s+within\s+(\d+)m$/i);
    if (correlate) return { type: 'correlate', field: correlate[1], within: Number(correlate[2]) };
    throw new Error('Unsupported pipeline command');
  });
  const terms: QueryTerm[] = [...base.matchAll(/"([^"]+)"|([^\s():]+)(?![^\s():]*:)/g)]
    .filter(match => !['AND', 'OR', 'NOT'].includes(match[0].toUpperCase()))
    .map(match => ({ type: 'text', value: match[1] || match[2], negate: false }));
  return { base: base.trim(), terms, pipes };
}

function queryForPivots(base: string, pivots: Pivot[]) {
  return [base && `(${base})`, ...pivots.map(({ field, value }) => `${field}:${JSON.stringify(value)}`)].filter(Boolean).join(' AND ');
}

interface SearchSnapshot {
  query: string;
  filters: Record<string, string | number | undefined>;
  total: number;
}

interface SearchResult {
  logs: LogEntry[];
  total: number;
  page: number;
  from: string;
  to: string;
  snapshot_id: string;
  metadata_only: boolean;
}

function actionError(err: any, fallback: string) {
  return typeof err?.response?.data?.error === 'string' ? err.response.data.error : fallback;
}

function computeAgg(logs: LogEntry[], cmd: PipeCmd): AggRow[] {
  const counts = new Map<string, number>();
  for (const log of logs) {
    let v = '';
    try { v = (JSON.parse(log.parsed_fields || '{}') as any)[cmd.field!] ?? ''; } catch {}
    if (!v) v = cmd.field === 'log_source' ? log.log_source : '(empty)';
    counts.set(v, (counts.get(v) ?? 0) + 1);
  }
  return Array.from(counts.entries()).map(([label, count]) => ({ label, count }))
    .sort((a, b) => b.count - a.count).slice(0, cmd.n ?? 20);
}

function computeCorr(logs: LogEntry[], field: string, withinMin: number): CorrGroup[] {
  const groups = new Map<string, LogEntry[]>();
  for (const log of logs) {
    let v = ''; try { v = (JSON.parse(log.parsed_fields || '{}') as any)[field] ?? ''; } catch {}
    if (!v) continue;
    if (!groups.has(v)) groups.set(v, []);
    groups.get(v)!.push(log);
  }
  const result: CorrGroup[] = [];
  for (const [value, evts] of groups) {
    if (evts.length < 2) continue;
    const times = evts.map(e => new Date(e.collected_at).getTime()).sort((a, b) => a - b);
    const span = (times[times.length - 1] - times[0]) / 60000;
    if (span <= withinMin) result.push({ value, count: evts.length, span_min: Math.round(span), events: evts });
  }
  return result.sort((a, b) => b.count - a.count);
}

function severityOf(log: LogEntry): string {
  try {
    const severity = JSON.parse(log.parsed_fields || '{}')?.severity;
    return typeof severity === 'string' ? severity.toLowerCase() : '';
  } catch { return ''; }
}

const chartSpanMs = { '5m': 300000, '15m': 900000, '1h': 3600000, '1d': 86400000 } as const;

function logVolume(logs: LogEntry[], span: number) {
  const buckets = new Map<number, number>();
  for (const log of logs) {
    const bucket = Math.floor(Date.parse(log.collected_at) / span) * span;
    if (Number.isFinite(bucket)) buckets.set(bucket, (buckets.get(bucket) ?? 0) + 1);
  }
  return [...buckets.entries()].sort(([a], [b]) => a - b)
    .map(([time, count]) => ({ hour: new Date(time).toISOString(), count }));
}

interface Indicator { type: string; value: string }
interface IndicatorMatch extends Indicator { severity: string }

const indicatorTypes: Record<string, string> = {
  src_ip: 'ip', dst_ip: 'ip', domain: 'domain', url: 'url', hash: 'hash',
};

function indicatorsFor(log: LogEntry) {
  try {
    const fields = JSON.parse(log.parsed_fields || '{}');
    return Object.entries(indicatorTypes).flatMap(([field, type]) => {
      const value = fields?.[field];
      return typeof value === 'string' && value.length > 0 && value.length <= 512 ? [{ type, value, field }] : [];
    });
  } catch { return []; }
}

function indicatorKey(item: Indicator) {
  return `${item.type}:${item.value}`;
}

function LogIntelligence({ logs, onPivot, showUnmatched }: {
  logs: LogEntry[]; onPivot: (field: string, value: string) => void; showUnmatched?: boolean;
}) {
  const indicators = useMemo(() => [...new Map(logs.flatMap(indicatorsFor).map(item => [indicatorKey(item), item])).values()], [logs]);
  const [result, setResult] = useState<{ request: Indicator[]; rows?: Map<string, IndicatorMatch>; error?: string }>();
  useEffect(() => {
    if (indicators.length === 0) return;
    let active = true;
    logSearchAPI.getIOCMatches(indicators).then(({ data }) => {
      if (active) setResult({ request: indicators, rows: new Map((data.matches as IndicatorMatch[]).map(item => [indicatorKey(item), item])) });
    }).catch(() => {
      if (active) setResult({ request: indicators, error: 'Could not compare indicators against the tenant IOC list.' });
    });
    return () => { active = false; };
  }, [indicators]);
  if (indicators.length === 0) return <p className="text-xs">No indicator fields in the selected events.</p>;
  if (result?.request !== indicators) return <p role="status" className="text-xs">Checking the tenant IOC list…</p>;
  if (result.error) return <p role="alert" className="text-xs">{result.error}</p>;
  const rows = showUnmatched ? indicators : indicators.filter(item => result.rows?.has(indicatorKey(item)));
  return <div className="space-y-2">
    <p className="text-xs">Checked {indicators.length} distinct indicators against active tenant IOCs.</p>
    {rows.length === 0 && <p className="text-xs">No matching IOCs.</p>}
    {rows.map(item => {
      const match = result.rows?.get(indicatorKey(item));
      return <div key={indicatorKey(item)} className="g-card flex flex-wrap items-center justify-between gap-2 p-2 text-xs">
        <span className="break-all">{item.type} · {item.value}</span>
        <span>{match ? `Matched · ${match.severity || 'severity unspecified'}` : 'No match'}</span>
        <button className="g-btn g-btn-ghost text-xs" onClick={() => onPivot(item.field, item.value)}>Filter value</button>
      </div>;
    })}
  </div>;
}

function hlText(text: string, term: string): ReactNode {
  if (!term) return text;
  try {
    const esc = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const parts = text.split(new RegExp(`(${esc})`, 'gi'));
    return parts.map((p, i) =>
      p.toLowerCase() === term.toLowerCase()
        ? <mark key={i} style={{ background: 'var(--yellow)', color: 'var(--bg-0)', borderRadius: 2 }}>{p}</mark>
        : p
    );
  } catch { return text; }
}

function readStorage<T>(key: string, scope: string | null): T[] {
  if (!scope) return [];
  try {
    const value: unknown = JSON.parse(localStorage.getItem(`${key}:${scope}`) ?? '[]');
    return Array.isArray(value) ? value : [];
  } catch { return []; }
}

function writeStorage<T>(key: string, scope: string | null, rows: T[]) {
  if (!scope) return;
  try { localStorage.setItem(`${key}:${scope}`, JSON.stringify(rows)); } catch {}
}

// ─────────────────────────────────────────────────────────────────────────────
// Field type icon
// ─────────────────────────────────────────────────────────────────────────────

function FieldTypeIcon({ type }: { type: string }) {
  const icons: Record<string, ReactNode> = {
    ip: <Globe className="h-2.5 w-2.5" />, number: <Hash className="h-2.5 w-2.5" />,
    date: <Calendar className="h-2.5 w-2.5" />, keyword: <AlignLeft className="h-2.5 w-2.5" />,
    text: <FileText className="h-2.5 w-2.5" />,
  };
  return <span style={{ color: 'var(--text-3)' }}>{icons[type] ?? <Hash className="h-2.5 w-2.5" />}</span>;
}

// ─────────────────────────────────────────────────────────────────────────────
// Field Explorer
// ─────────────────────────────────────────────────────────────────────────────

function FieldExplorer({ fields, onAddFilter, sample }: {
  fields: FieldMeta[]; sample: number | null; onAddFilter: (field: string, value: string) => void;
}) {
  const [search, setSearch] = useState('');
  const [expanded, setExpanded] = useState<string | null>(null);
  const filtered = fields.filter(f => f.name.toLowerCase().includes(search.toLowerCase()));
  return (
    <div className="space-y-2">
      {sample !== null && <p className="text-[10px]">Fields in the latest {sample.toLocaleString()} stored events</p>}
      <input id="log-search-field-filter" name="fieldFilter" value={search} onChange={e => setSearch(e.target.value)}
        placeholder="Filter fields…" className="g-input text-xs h-7 w-full" />
      <div className="space-y-0.5 max-h-[400px] overflow-y-auto">
        {filtered.map(f => (
          <div key={f.name}>
            <button className="w-full flex items-center gap-1.5 px-1.5 py-1 rounded text-left hover:bg-[var(--glass-hover)] transition-colors"
              onClick={() => setExpanded(e => e === f.name ? null : f.name)}>
              <FieldTypeIcon type={f.type} />
              <span className="text-[10px] font-mono flex-1 truncate" style={{ color: 'var(--text-1)' }}>{f.name}</span>
              <span className="text-[9px] shrink-0" style={{ color: 'var(--text-3)' }}>{f.count.toLocaleString()}</span>
              {expanded === f.name
                ? <ChevronUp className="h-2.5 w-2.5 shrink-0" style={{ color: 'var(--text-3)' }} />
                : <ChevronDown className="h-2.5 w-2.5 shrink-0" style={{ color: 'var(--text-3)' }} />}
            </button>
            {expanded === f.name && (
              <div className="ml-4 mb-1 rounded-lg overflow-hidden" style={{ border: '1px solid var(--border)' }}>
                <div className="flex justify-between px-2 py-1.5 text-[9px]" style={{ borderBottom: '1px solid var(--border)', background: 'var(--bg-0)' }}>
                  <span style={{ color: 'var(--text-3)' }}>Unique: <strong style={{ color: 'var(--text-2)' }}>{f.unique_count}</strong></span>
                  <span style={{ color: 'var(--text-3)' }}>Null: <strong style={{ color: 'var(--text-2)' }}>{f.null_count}</strong></span>
                </div>
                {(f.top_values ?? []).map(tv => {
                  const pct = f.count > 0 ? (tv.count / f.count) * 100 : 0;
                  return (
                    <button key={tv.value} onClick={() => onAddFilter(f.name, tv.value)}
                      className="w-full flex items-center gap-2 px-2 py-1 text-left hover:bg-[var(--glass-hover)] transition-colors group">
                      <div className="flex-1 min-w-0">
                        <span className="text-[10px] font-mono truncate block" style={{ color: 'var(--accent)' }}>{tv.value}</span>
                        <div className="h-1 mt-0.5 rounded-full" style={{ background: 'var(--border)' }}>
                          <div className="h-full rounded-full" style={{ width: `${pct}%`, background: 'var(--accent)' }} />
                        </div>
                      </div>
                      <span className="text-[9px] shrink-0" style={{ color: 'var(--text-3)' }}>{tv.count}</span>
                      <Plus className="h-3 w-3 opacity-0 group-hover:opacity-100 shrink-0" style={{ color: 'var(--accent)' }} />
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        ))}
        {filtered.length === 0 && <p className="text-[10px] text-center py-4" style={{ color: 'var(--text-3)' }}>No fields found</p>}
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Context / right panel
// ─────────────────────────────────────────────────────────────────────────────

function ContextPanel({ log, allLogs, tab, onTabChange, onPivot, bookmarks, onBookmark }: {
  log: LogEntry | null; allLogs: LogEntry[]; tab: RightTab;
  onTabChange: (t: RightTab) => void; onPivot: (f: string, v: string) => void;
  bookmarks: Bookmark[]; onBookmark: (bm: Bookmark) => void;
}) {
  const [copied, setCopied] = useState(false);
  let fields: Record<string, string> = {};
  if (log) { try { fields = JSON.parse(log.parsed_fields || '{}'); } catch {} }

  const isBookmarked = log ? bookmarks.some(b => b.logId === log.id) : false;
  const addBookmark = () => {
    if (!log) return;
    const bm: Bookmark = { id: String(Date.now()), type: 'event', label: log.log_message.slice(0, 60), logId: log.id, ts: Date.now() };
    onBookmark(bm);
  };

  const related = log ? allLogs.filter(l => l.id !== log.id && l.agent_id === log.agent_id && l.log_source === log.log_source).slice(0, 5) : [];
  const logForIntel = useMemo(() => log ? [log] : [], [log]);

  const TABS: { id: RightTab; label: string }[] = [
    { id: 'context', label: 'Detail' }, { id: 'related', label: 'Related' }, { id: 'intelligence', label: 'Intel' },
  ];

  return (
    <div className="flex flex-col h-full">
      <div className="flex shrink-0" style={{ borderBottom: '1px solid var(--border)' }}>
        {TABS.map(t => (
          <button key={t.id} onClick={() => onTabChange(t.id)}
            className="flex-1 py-2.5 text-[10px] font-semibold transition-colors"
            style={{ color: tab === t.id ? 'var(--accent)' : 'var(--text-3)', borderBottom: `2px solid ${tab === t.id ? 'var(--accent)' : 'transparent'}`, background: tab === t.id ? 'var(--accent-glow)' : 'transparent' }}>
            {t.label}
          </button>
        ))}
      </div>
      <div className="flex-1 overflow-y-auto p-3 space-y-3">
        {!log ? (
          <p className="text-[11px] text-center py-8" style={{ color: 'var(--text-3)' }}>Select a log to inspect</p>
        ) : tab === 'context' ? (
          <>
            <div className="flex gap-1.5 flex-wrap">
              <button onClick={addBookmark} className="g-btn g-btn-ghost text-[10px] h-7 flex items-center gap-1">
                {isBookmarked ? <BookmarkCheck className="h-3 w-3" style={{ color: 'var(--yellow)' }} /> : <BookmarkIcon className="h-3 w-3" />}
                {isBookmarked ? 'Saved' : 'Bookmark'}
              </button>
              <button onClick={async () => { try { await navigator.clipboard.writeText(JSON.stringify(log, null, 2)); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { setCopied(false); } }}
                className="g-btn g-btn-ghost text-[10px] h-7 flex items-center gap-1">
                {copied ? <Check className="h-3 w-3" style={{ color: 'var(--green)' }} /> : <Copy className="h-3 w-3" />} Copy
              </button>
            </div>
            <div>
              <p className="text-[9px] uppercase font-semibold mb-1" style={{ color: 'var(--text-3)' }}>Raw Message</p>
              <pre className="text-[10px] font-mono leading-relaxed whitespace-pre-wrap break-all p-2 rounded-lg"
                style={{ background: 'rgba(0,0,0,0.3)', border: '1px solid var(--border)', color: 'var(--text-1)' }}>
                {log.log_message}
              </pre>
            </div>
            <div>
              <p className="text-[9px] uppercase font-semibold mb-1" style={{ color: 'var(--text-3)' }}>Metadata</p>
              {[['Source', log.log_source], ['Agent', String(log.agent_id)], ['Time', new Date(log.collected_at).toLocaleString()]].map(([k,v]) => (
                <div key={k} className="flex gap-2 text-[10px] py-0.5">
                  <span className="w-14 shrink-0" style={{ color: 'var(--text-3)' }}>{k}</span>
                  <span className="font-mono" style={{ color: 'var(--text-1)' }}>{v}</span>
                </div>
              ))}
            </div>
            {Object.keys(fields).length > 0 && (
              <div>
                <p className="text-[9px] uppercase font-semibold mb-1.5" style={{ color: 'var(--text-3)' }}>Parsed Fields</p>
                <div className="space-y-0.5">
                  {Object.entries(fields).map(([k, v]) => (
                    <button key={k} onClick={() => onPivot(k, String(v))}
                      className="w-full flex items-center gap-2 text-[10px] text-left px-1.5 py-1 rounded hover:bg-[var(--glass-hover)] transition-colors group">
                      <span className="w-24 shrink-0 font-semibold" style={{ color: 'var(--text-3)' }}>{k}</span>
                      <span className="font-mono flex-1 truncate" style={{ color: 'var(--accent)' }}>{String(v)}</span>
                      <Plus className="h-3 w-3 opacity-0 group-hover:opacity-100 shrink-0" style={{ color: 'var(--text-3)' }} />
                    </button>
                  ))}
                </div>
              </div>
            )}
            <button className="g-btn g-btn-ghost text-xs" onClick={() => onPivot('log_source', log.log_source)}>
              Find events from this source
            </button>
          </>
        ) : tab === 'related' ? (
          <>
            <p className="text-[9px] uppercase font-semibold" style={{ color: 'var(--text-3)' }}>Same agent and source on this page</p>
            {related.length === 0
              ? <p className="text-[10px]" style={{ color: 'var(--text-3)' }}>No related logs on this page</p>
              : related.map(l => (
                <div key={l.id} className="text-[10px] font-mono p-1.5 rounded" style={{ background: 'var(--bg-0)', border: '1px solid var(--border)' }}>
                  <span style={{ color: 'var(--text-3)' }}>{new Date(l.collected_at).toLocaleTimeString()} </span>
                  <span style={{ color: 'var(--text-2)' }}>{l.log_message.slice(0, 80)}</span>
                </div>
              ))}
          </>
        ) : (
          <LogIntelligence logs={logForIntel} onPivot={onPivot} showUnmatched />

        )}
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Log row variants
// ─────────────────────────────────────────────────────────────────────────────

function LogRow({ log, search, onPivot, selected, onSelect, onCtxMenu }: {
  log: LogEntry; search: string; onPivot: (f: string, v: string) => void;
  selected: boolean; onSelect: () => void; onCtxMenu: (e: React.MouseEvent) => void;
}) {
  const [open, setOpen] = useState(false);
  const sev = severityOf(log);
  const sevCol = SEV_COLOR[sev];
  let fields: Record<string, string> = {};
  try { fields = JSON.parse(log.parsed_fields || '{}'); } catch {}
  const fieldEntries = Object.entries(fields).filter(([k]) => k !== 'extra');
  return (
    <div style={{ borderBottom: '1px solid var(--border)', background: selected ? 'var(--accent-glow)' : undefined, borderLeft: `2px solid ${selected ? 'var(--accent)' : 'transparent'}` }}
      onContextMenu={onCtxMenu}>
      <button className="w-full text-left px-3 py-1.5 flex items-start gap-2 transition-colors hover:bg-[var(--glass-hover)]"
        onClick={() => { setOpen(o => !o); onSelect(); }}>
        <span className="mt-1.5 shrink-0">
          {open ? <ChevronDown className="h-3 w-3" style={{ color: 'var(--text-3)' }} />
                : <ChevronRight className="h-3 w-3" style={{ color: 'var(--text-3)' }} />}
        </span>
        {sevCol && <span className="mt-2.5 h-1.5 w-1.5 rounded-full shrink-0" style={{ background: sevCol }} />}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5 mb-0.5">
            <span className="text-[10px] font-mono shrink-0" style={{ color: 'var(--text-3)' }}>
              {new Date(log.collected_at).toLocaleString()}
            </span>
            <span className="text-[10px] px-1.5 py-0.5 rounded shrink-0"
              style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)', color: 'var(--text-2)' }}>
              {log.log_source}
            </span>
            {sevCol && <span className="text-[9px] px-1 py-0.5 rounded font-semibold shrink-0"
              style={{ background: `${sevCol}22`, color: sevCol }}>{sev}</span>}
            {Object.entries(fields).slice(0, 3).map(([k, v]) => (
              <span key={k} className="text-[9px] px-1.5 rounded shrink-0" style={{ background: 'var(--bg-1)', border: '1px solid var(--border)', color: 'var(--text-3)' }}>
                {k}:<span style={{ color: 'var(--accent)' }}>{String(v).slice(0,20)}</span>
              </span>
            ))}
          </div>
          <p className="text-[11px] font-mono leading-snug" style={{ color: 'var(--text-1)' }}>
            {open ? log.log_message : (log.log_message.length > 180 ? log.log_message.slice(0, 180) + '…' : log.log_message)}
          </p>
        </div>
      </button>
      {open && (
        <div className="px-8 pb-2 space-y-2">
          {search && (
            <pre className="text-[10px] font-mono leading-relaxed p-2 rounded overflow-x-auto whitespace-pre-wrap break-all"
              style={{ background: 'var(--bg-0)', border: '1px solid var(--border)', color: 'var(--text-2)' }}>
              {hlText(log.log_message, search)}
            </pre>
          )}
          {fieldEntries.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {fieldEntries.map(([k, v]) => (
                <button key={k} onClick={() => onPivot(k, String(v))}
                  className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[9px] font-mono hover:opacity-80 transition-opacity"
                  style={{ background: 'var(--bg-2)', border: '1px solid var(--border)', color: 'var(--accent)' }}
                  title={`Add ${k}:${v} to query`}>
                  <span style={{ color: 'var(--text-3)', fontSize: 8 }}>{k}</span> {String(v)} <Link2 className="h-2.5 w-2.5 ml-0.5" />
                </button>
              ))}
            </div>
          )}
          <div className="flex items-center gap-4 text-[10px]" style={{ color: 'var(--text-3)' }}>
            <span>ID:{log.id}</span><span>Agent:{log.agent_id}</span>
            <button onClick={() => window.open('/timeline', '_blank', 'noopener,noreferrer')} className="flex items-center gap-1 hover:opacity-70" style={{ color: 'var(--accent)' }}>
              <ExternalLink className="h-3 w-3" /> Timeline
            </button>
            <button onClick={() => window.open('/alerts', '_blank', 'noopener,noreferrer')} className="flex items-center gap-1 hover:opacity-70" style={{ color: 'var(--accent)' }}>
              <Plus className="h-3 w-3" /> Open Alerts
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

function TableView({ logs, search, onPivot, selected, onSelect, onCtxMenu }: {
  logs: LogEntry[]; search: string; onPivot: (f: string, v: string) => void;
  selected: LogEntry | null; onSelect: (l: LogEntry) => void; onCtxMenu: (e: React.MouseEvent, l: LogEntry) => void;
}) {
  const COLS = ['Time', 'Source', 'Sev', 'Host', 'User', 'Message'];
  return (
    <div role="table" aria-label="Log results" style={{ fontSize: 11, fontFamily: 'monospace' }}>
      <div role="row" className="flex sticky top-0 z-10" style={{ background: 'var(--bg-1)', borderBottom: '1px solid var(--border)' }}>
        {COLS.map((c, i) => (
          <div key={c} role="columnheader" className="px-2 py-1.5 text-[9px] font-semibold uppercase shrink-0"
            style={{ color: 'var(--text-3)', width: [80, 100, 48, 100, 80][i], flex: i === 5 ? 1 : undefined }}>
            {c}
          </div>
        ))}
      </div>
      {logs.map((l, i) => {
        let fields: Record<string, string> = {};
        try { fields = JSON.parse(l.parsed_fields || '{}'); } catch {}
        const sev = severityOf(l);
        const sevCol = SEV_COLOR[sev];
        const isSel = selected?.id === l.id;
        return (
          <div key={l.id} role="row" tabIndex={0} className="flex items-center cursor-pointer transition-colors"
            style={{ background: isSel ? 'var(--accent-glow)' : i % 2 === 0 ? 'transparent' : 'var(--thead-bg)', borderLeft: `2px solid ${isSel ? 'var(--accent)' : 'transparent'}`, borderBottom: '1px solid var(--border)' }}
            onClick={() => onSelect(l)} onKeyDown={e => {
              if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(l); }
            }} onContextMenu={e => onCtxMenu(e, l)}>
            <div role="cell" className="px-2 py-1 shrink-0 truncate" style={{ width: 80, color: 'var(--text-3)' }}>{new Date(l.collected_at).toLocaleTimeString('en', { hour12: false })}</div>
            <div role="cell" className="px-2 py-1 shrink-0 truncate" style={{ width: 100, color: 'var(--accent)' }}>{l.log_source}</div>
            <div role="cell" className="px-2 py-1 shrink-0" style={{ width: 48, color: sevCol || 'var(--text-3)', fontSize: 9, fontWeight: 700 }}>{sev || '—'}</div>
            <div role="cell" className="px-2 py-1 shrink-0 truncate" style={{ width: 100, color: 'var(--text-2)' }}>{fields.hostname || '—'}</div>
            <div role="cell" className="px-2 py-1 shrink-0 truncate" style={{ width: 80, color: fields.user ? 'var(--accent)' : 'var(--text-3)' }}>{fields.user || fields.target_user || '—'}</div>
            <div role="cell" className="px-2 py-1 flex-1 truncate" style={{ color: 'var(--text-1)' }}>{hlText(l.log_message.slice(0, 120), search)}</div>
          </div>
        );
      })}
    </div>
  );
}

function JsonView({ logs, selected, onSelect }: { logs: LogEntry[]; selected: LogEntry | null; onSelect: (l: LogEntry) => void }) {
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  return (
    <div className="p-2 space-y-1">
      {logs.map(l => {
        const isExp = expanded.has(l.id);
        const isSel = selected?.id === l.id;
        let parsed: Record<string, string> = {};
        try { parsed = JSON.parse(l.parsed_fields || '{}'); } catch {}
        return (
          <div key={l.id} className="rounded overflow-hidden cursor-pointer"
            style={{ border: `1px solid ${isSel ? 'var(--accent)' : 'var(--border)'}`, background: isSel ? 'var(--accent-glow)' : 'transparent' }}>
            <div className="flex items-center gap-2 px-2 py-1.5" onClick={() => { setExpanded(s => { const n = new Set(s); n.has(l.id) ? n.delete(l.id) : n.add(l.id); return n; }); onSelect(l); }}>
              {isExp ? <ChevronDown className="h-3 w-3 shrink-0" style={{ color: 'var(--text-3)' }} /> : <ChevronRight className="h-3 w-3 shrink-0" style={{ color: 'var(--text-3)' }} />}
              <span className="text-[10px] font-mono" style={{ color: 'var(--text-3)' }}>{new Date(l.collected_at).toLocaleTimeString('en', { hour12: false })}</span>
              <span className="text-[10px] font-mono flex-1 truncate" style={{ color: 'var(--text-1)' }}>{l.log_message.slice(0, 100)}</span>
            </div>
            {isExp && (
              <pre className="text-[10px] font-mono p-3 overflow-x-auto"
                style={{ background: 'rgba(0,0,0,0.3)', color: 'var(--text-2)', borderTop: '1px solid var(--border)' }}>
                {JSON.stringify({ id: l.id, ts: l.collected_at, source: l.log_source, parsed, message: l.log_message }, null, 2)}
              </pre>
            )}
          </div>
        );
      })}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Histogram
// ─────────────────────────────────────────────────────────────────────────────

function Histogram({ volume, drillIdx, onDrill }: {
  volume: { hour: string; count: number }[] | null | undefined; drillIdx: number | null; onDrill?: (i: number | null) => void;
}) {
  const safeVolume = volume ?? [];
  const max = Math.max(...safeVolume.map(h => h.count), 1);
  return (
    <div className="flex items-end gap-0.5 h-12 px-1">
      {safeVolume.map((h, i) => (
        <button key={i} title={`${new Date(h.hour).toLocaleTimeString()} — ${h.count} events`}
          disabled={!onDrill} onClick={() => onDrill?.(drillIdx === i ? null : i)}
          className="flex-1 rounded-t-sm transition-all hover:opacity-100"
          style={{ height: `${Math.max(4, (h.count / max) * 100)}%`, background: 'var(--accent)', opacity: drillIdx === null ? (0.3 + (h.count / max) * 0.7) : (drillIdx === i ? 1 : 0.2) }} />
      ))}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Visualization panel
// ─────────────────────────────────────────────────────────────────────────────

function VizPanel({ aggRows, field, vizType, setVizType }: {
  aggRows: AggRow[]; field: string; vizType: VizType; setVizType: (v: VizType) => void;
}) {
  const chartData = aggRows.slice(0, 12).map(r => ({ name: r.label || '(empty)', value: r.count }));
  return (
    <div className="p-4 space-y-3">
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold" style={{ color: 'var(--text-2)' }}>
          Distribution by <code className="font-mono">{field}</code>
        </span>
        <div className="flex rounded-lg overflow-hidden" style={{ border: '1px solid var(--border)' }}>
          {(['bar', 'pie', 'area'] as VizType[]).map(v => (
            <button key={v} onClick={() => setVizType(v)}
              className="px-2.5 py-1 text-[10px] transition-colors"
              style={{ background: vizType === v ? 'var(--accent-glow)' : 'transparent', color: vizType === v ? 'var(--accent)' : 'var(--text-3)' }}>
              {v}
            </button>
          ))}
        </div>
      </div>
      <ResponsiveContainer width="100%" height={200}>
        {vizType === 'bar' ? (
          <BarChart data={chartData} margin={{ top: 4, right: 4, bottom: 30, left: 4 }}>
            <XAxis dataKey="name" tick={{ fontSize: 9, fill: 'var(--text-3)' }} angle={-35} textAnchor="end" interval={0} />
            <YAxis tick={{ fontSize: 9, fill: 'var(--text-3)' }} />
            <Tooltip contentStyle={{ background: 'var(--bg-1)', border: '1px solid var(--border)', fontSize: 10 }} />
            <Bar dataKey="value" fill="var(--accent)" radius={[3,3,0,0]} />
          </BarChart>
        ) : vizType === 'pie' ? (
          <PieChart>
            <Pie data={chartData} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={80} label={({ name, percent }) => `${name} ${(percent*100).toFixed(0)}%`} labelLine={false}>
              {chartData.map((_, i) => <Cell key={i} fill={CHART_COLORS[i % CHART_COLORS.length]} />)}
            </Pie>
            <Tooltip contentStyle={{ background: 'var(--bg-1)', border: '1px solid var(--border)', fontSize: 10 }} />
          </PieChart>
        ) : (
          <AreaChart data={chartData} margin={{ top: 4, right: 4, bottom: 4, left: 4 }}>
            <XAxis dataKey="name" tick={{ fontSize: 9, fill: 'var(--text-3)' }} />
            <YAxis tick={{ fontSize: 9, fill: 'var(--text-3)' }} />
            <Tooltip contentStyle={{ background: 'var(--bg-1)', border: '1px solid var(--border)', fontSize: 10 }} />
            <defs><linearGradient id="vizGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="5%" stopColor="var(--accent)" stopOpacity={0.4} /><stop offset="95%" stopColor="var(--accent)" stopOpacity={0} /></linearGradient></defs>
            <Area type="monotone" dataKey="value" stroke="var(--accent)" fill="url(#vizGrad)" strokeWidth={2} dot={false} />
          </AreaChart>
        )}
      </ResponsiveContainer>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Context menu
// ─────────────────────────────────────────────────────────────────────────────

function CtxMenu({ x, y, log, onClose, onPivot, onBookmark, bookmarked, onBuildDetection, canEdit }: {
  x: number; y: number; log: LogEntry; onClose: () => void;
  onPivot: (f: string, v: string) => void; onBookmark: () => void; bookmarked: boolean;
  onBuildDetection: () => void; canEdit: boolean;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const h = () => onClose();
    const timer = setTimeout(() => document.addEventListener('click', h), 0);
    return () => { clearTimeout(timer); document.removeEventListener('click', h); };
  }, [onClose]);
  let fields: Record<string, string> = {};
  try { fields = JSON.parse(log.parsed_fields || '{}'); } catch {}
  const items = [
    { label: bookmarked ? 'Remove Bookmark' : 'Bookmark Event', icon: BookmarkIcon, action: onBookmark },
    { label: 'Copy Raw', icon: Copy, action: () => navigator.clipboard.writeText(log.log_message) },
    { label: 'Copy JSON', icon: FileJson, action: () => navigator.clipboard.writeText(JSON.stringify(log, null, 2)) },
    { label: '─', icon: null, action: () => {} },
    ...(fields.src_ip ? [{ label: `Filter src_ip:${fields.src_ip}`, icon: Filter, action: () => onPivot('src_ip', fields.src_ip) }] : []),
    ...(fields.hostname ? [{ label: `Filter host:${fields.hostname}`, icon: Monitor, action: () => onPivot('hostname', fields.hostname) }] : []),
    ...(fields.user || fields.target_user ? [{ label: `Filter user:${fields.user || fields.target_user}`, icon: User, action: () => onPivot('user', fields.user || fields.target_user) }] : []),
    { label: '─', icon: null, action: () => {} },
    { label: 'Open Timeline', icon: TrendingUp, action: () => window.open('/timeline', '_blank', 'noopener,noreferrer') },
    ...(canEdit ? [{ label: 'Draft a detection rule', icon: Code, action: onBuildDetection }] : []),
    { label: 'Find events from this source', icon: Search, action: () => onPivot('log_source', log.log_source) },
  ];
  return (
    <div ref={ref} style={{ position: 'fixed', top: y, left: x, zIndex: 9999, background: 'var(--bg-2)', border: '1px solid var(--border-md)', borderRadius: 8, minWidth: 210, padding: '4px 0', boxShadow: 'var(--shadow-md)' }}>
      {items.map(({ label, icon: Icon, action }, i) =>
        label === '─' ? <div key={i} style={{ borderTop: '1px solid var(--border)', margin: '3px 0' }} /> : (
          <button key={i} onClick={e => { e.stopPropagation(); action(); onClose(); }}
            className="w-full flex items-center gap-2 px-3 py-1.5 text-[11px] text-left transition-colors"
            style={{ color: 'var(--text-1)' }}
            onMouseEnter={e => (e.currentTarget as HTMLElement).style.background = 'var(--accent-glow)'}
            onMouseLeave={e => (e.currentTarget as HTMLElement).style.background = 'transparent'}>
            {Icon && <Icon className="h-3 w-3 shrink-0" style={{ color: 'var(--text-3)' }} />} {label}
          </button>
        )
      )}
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Detection builder modal
// ─────────────────────────────────────────────────────────────────────────────

function DetectionModal({ query, samples, onClose }: { query: string; samples: string[]; onClose: () => void }) {
  const [type, setType] = useState<'sigma'|'alert'>('sigma');
  const [name, setName] = useState('');
  const [result, setResult] = useState('');
  const [loading, setLoading] = useState(false);

  const build = async () => {
    if (!name.trim()) return;
    setLoading(true);
    try {
      const r = await logSearchAPI.buildDetection(type, query, name, samples.slice(0, 5));
      setResult((r as any).data?.rule ?? '');
    } catch { setResult('AI service unavailable'); }
    finally { setLoading(false); }
  };

  return (
    <div className="g-modal-backdrop" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-label="Detection Builder" className="g-modal" style={{ maxWidth: 600 }} onClick={e => e.stopPropagation()}>
        <div className="p-4 flex items-center justify-between" style={{ borderBottom: '1px solid var(--border)' }}>
          <span className="text-sm font-semibold" style={{ color: 'var(--text-1)' }}>Detection Builder</span>
          <button onClick={onClose} aria-label="Close" style={{ color: 'var(--text-3)', fontSize: 18, lineHeight: 1 }} title="Close">×</button>
        </div>
        <div className="p-4 space-y-3">
          <div className="flex gap-2">
            {(['sigma', 'alert'] as const).map(t => (
              <button key={t} onClick={() => setType(t)}
                className={`flex-1 py-2 rounded-lg text-xs font-semibold transition-colors`}
                style={{ background: type === t ? 'var(--accent-glow)' : 'var(--bg-1)', color: type === t ? 'var(--accent)' : 'var(--text-3)', border: `1px solid ${type === t ? 'var(--accent-border)' : 'var(--border)'}` }}>
                {t === 'sigma' ? 'Sigma Rule' : 'Alert Rule'}
              </button>
            ))}
          </div>
          <input id="log-search-detection-name" name="ruleName" value={name} onChange={e => setName(e.target.value)} placeholder="Rule name…" className="g-input w-full" />
          <div className="rounded-lg p-2.5" style={{ background: 'var(--bg-0)', border: '1px solid var(--border)' }}>
            <p className="text-[9px] uppercase mb-1" style={{ color: 'var(--text-3)' }}>Search Query</p>
            <code className="text-[10px] font-mono" style={{ color: 'var(--accent)' }}>{query || '(all)'}</code>
          </div>
          <button onClick={build} disabled={loading || !name.trim()} className="w-full g-btn g-btn-primary flex items-center justify-center gap-2 disabled:opacity-40">
            {loading ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5" />}
            {loading ? 'Generating…' : 'Generate with AI'}
          </button>
          {result && (
            <div>
              <div className="flex items-center justify-between mb-1">
                <p className="text-[9px] uppercase" style={{ color: 'var(--text-3)' }}>Generated Draft</p>
                <button onClick={() => navigator.clipboard.writeText(result)} className="text-[10px] flex items-center gap-1" style={{ color: 'var(--accent)' }}>
                  <Copy className="h-3 w-3" /> Copy
                </button>
              </div>
              <pre className="text-[10px] font-mono p-3 rounded-lg overflow-x-auto"
                style={{ background: 'rgba(0,0,0,0.4)', border: '1px solid var(--border)', color: 'var(--text-2)' }}>
                {result}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Main page
// ─────────────────────────────────────────────────────────────────────────────

export default function LogSearchPage() {
  const { profile } = useUser();
  const key = profile ? `${profile.tenant_id}:${profile.id}:${profile.role}` : 'loading';
  return <LogSearchWorkspace key={key} profile={profile} />;
}

function LogSearchWorkspace({ profile }: { profile: UserProfile | null }) {
  const queryRef = useRef<HTMLInputElement>(null);

  // Core search state
  const [query,      setQuery]      = useState('');
  const [agentID,    setAgentID]    = useState(0);
  const [timeRange,  setTimeRange]  = useState('24h');
  const [source,     setSource]     = useState('');
  const [pivots,     setPivots]     = useState<Pivot[]>([]);
  const [drillIdx,   setDrillIdx]   = useState<number | null>(null);

  // AI
  const [nlQuestion, setNlQuestion] = useState('');
  const [showAI,     setShowAI]     = useState(false);
  const [aiLoading,  setAiLoading]  = useState(false);
  const [aiExplain,  setAiExplain]  = useState('');

  // Results
  const [allLogs,    setAllLogs]    = useState<LogEntry[]>([]);
  const [loading,    setLoading]    = useState(false);
  const [error,      setError]      = useState('');
  const [page,       setPage]       = useState(0);
  const [searchTime, setSearchTime] = useState<number | null>(null);
  const [snapshot,   setSnapshot]   = useState<SearchSnapshot | null>(null);
  const viewer = profile?.role === 'viewer';
  const canEdit = Boolean(profile?.role) && !viewer;
  const [exportOpen, setExportOpen] = useState(false);
  const [notice,     setNotice]     = useState('');
  const requestNumber = useRef(0);
  const storageScope = useRef<string | null>(null);

  // Meta
  const [agents,     setAgents]     = useState<Agent[]>([]);
  const [saved,      setSaved]      = useState<SavedLogSearch[]>([]);
  const [fields,     setFields]     = useState<FieldMeta[]>([]);
  const [templates,  setTemplates]  = useState<SearchTemplate[]>([]);
  const [scheduled,  setScheduled]  = useState<ScheduledSearch[]>([]);
  const [history,    setHistory]    = useState<string[]>([]);
  const [bookmarks,  setBookmarks]  = useState<Bookmark[]>([]);

  // View
  const [viewMode,     setViewMode]    = useState<ViewMode>('raw');
  const [activeTab,    setActiveTab]   = useState<'events'|'statistics'|'viz'|'ioc'>('events');
  const [leftTab,      setLeftTab]     = useState<LeftTab>('saved');
  const [showLeftPanel,setShowLeftPanel] = useState(false);
  const [rightPanel,   setRightPanel]  = useState(false);
  const [rightTab,    setRightTab]    = useState<RightTab>('context');
  const [selectedLog, setSelectedLog] = useState<LogEntry | null>(null);
  const [showSave,    setShowSave]    = useState(false);
  const [saveName,    setSaveName]    = useState('');
  const [shareSaved, setShareSaved] = useState(false);
  const [saving,      setSaving]      = useState(false);
  const [showDetect,  setShowDetect]  = useState(false);
  const [showSchedule,setShowSchedule]= useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [ctxMenu,     setCtxMenu]     = useState<{ x: number; y: number; log: LogEntry } | null>(null);
  const [pinnedIds,   setPinnedIds]   = useState<Set<number>>(new Set());
  const [vizType,     setVizType]     = useState<VizType>('bar');
  const [schedForm,   setSchedForm]   = useState({ name: '', schedule: 'daily' });
  const [scheduleBusy, setScheduleBusy] = useState<number | null>(null);
  const [metadataError, setMetadataError] = useState<Partial<Record<LeftTab, string>>>({});
  const [fieldSample, setFieldSample] = useState<number | null>(null);

  // Parsed query
  const [parsedQ, setParsedQ] = useState<{ terms: QueryTerm[]; pipes: PipeCmd[] }>({ terms: [], pipes: [] });

  // Autocomplete
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const [showSuggest, setShowSuggest] = useState(false);

  useEffect(() => {
    if (!profile) return;
    let active = true;
    // The full-log namespace keeps existing analyst bookmarks. Viewer access
    // has its own history, including when the same account changes role.
    const account = `${profile.tenant_id}:${profile.id}`;
    const scope = viewer ? `${account}:viewer` : account;
    storageScope.current = scope;
    setHistory(readStorage<string>(LS_HIST, scope));
    setBookmarks(readStorage<Bookmark>(LS_BM, scope));

    const loadError = (tab: LeftTab, message: string) => {
      if (active) setMetadataError(previous => ({ ...previous, [tab]: message }));
    };
    agentsAPI.getAll().then(({ data }) => { if (active) setAgents(data || []); }).catch(() => {});
    logSearchAPI.getSavedSearches().then(({ data }) => { if (active) setSaved(data); })
      .catch(() => loadError('saved', 'Could not load saved searches.'));
    logSearchAPI.getTemplates().then(({ data }) => { if (active) setTemplates(data.templates); })
      .catch(() => loadError('templates', 'Could not load templates.'));
    logSearchAPI.getFields().then(({ data }) => {
      if (active) {
        setFields(data.fields);
        setFieldSample(data.total_docs);
      }
    }).catch(() => loadError('fields', 'Could not load parsed fields.'));
    if (canEdit) {
      logSearchAPI.getScheduled().then(({ data }) => { if (active) setScheduled(data.searches); })
        .catch(() => loadError('scheduled', 'Could not load scheduled searches.'));
    }
    const reqRef = requestNumber;
    return () => {
      active = false;
      reqRef.current++;
    };
  }, [profile, viewer, canEdit]);

  // Autocomplete suggestions from fields + history
  useEffect(() => {
    if (!query || query.length < 2) { setSuggestions([]); return; }
    const q = query.toLowerCase();
    const fieldSuggs = fields.filter(f => f.name.startsWith(q)).map(f => `${f.name}:`);
    const histSuggs  = history.filter(h => h.toLowerCase().includes(q) && h !== query);
    setSuggestions([...fieldSuggs, ...histSuggs].slice(0, 8));
  }, [query, fields, history]);

  const runSearch = useCallback(async (pg = 0, qOverride?: string, rangeOverride?: string, pivotOverride = pivots, savedSearch?: SavedLogSearch, paging = pg > 0) => {
    const id = ++requestNumber.current;
    const q = paging && snapshot ? snapshot.query : qOverride ?? query;
    setLoading(true);
    setShowSuggest(false);
    setExportOpen(false);
    setError('');
    setNotice('');
    setSelectedLog(null);
    setDrillIdx(null);
    setAiExplain('');
    const started = Date.now();
    try {
      const parsed = parseQStr(q);
      const filters = paging && snapshot ? snapshot.filters : {
        q: queryForPivots(parsed.base, pivotOverride), range: rangeOverride ?? timeRange,
        agent_id: agentID || undefined, source: source || undefined,
      };
      const response = savedSearch
        ? await logSearchAPI.runSaved(savedSearch.id)
        : await logSearchAPI.search({ ...filters, page: pg, limit: LIMIT });
      if (id !== requestNumber.current) return;
      const result: SearchResult = response.data;
      const applied = savedSearch
        ? { q: parsed.base, agent_id: savedSearch.filters?.agent_id, source: savedSearch.filters?.source }
        : filters;
      setSnapshot({ query: q, filters: { ...applied, range: undefined,
        from: result.from?.startsWith('0001-') ? undefined : result.from, to: result.to,
        snapshot_id: result.snapshot_id, metadata_only: result.metadata_only ? '1' : undefined }, total: result.total });
      setParsedQ(parsed);
      setAllLogs(result.logs);
      setPage(result.page);
      setSearchTime(Date.now() - started);
      if (!paging) {
        if (q.trim()) setHistory(previous => {
          const next = [q, ...previous.filter(value => value !== q)].slice(0, 30);
          writeStorage(LS_HIST, storageScope.current, next);
          return next;
        });
        setActiveTab(parsed.pipes.some(p => p.type === 'stats' || p.type === 'top' || p.type === 'correlate') ? 'statistics' :
          parsed.pipes.some(p => p.type === 'timechart') ? 'viz' : 'events');
      }
    } catch (err) {
      if (id !== requestNumber.current) return;
      setSnapshot(null);
      setAllLogs([]);
      setError(actionError(err, err instanceof Error && err.message === 'Unsupported pipeline command' ? err.message : 'Search failed'));
    } finally {
      if (id === requestNumber.current) setLoading(false);
    }
  }, [query, agentID, timeRange, source, pivots, snapshot]);

  const derivedHourlyVolume = useMemo(() => logVolume(allLogs, chartSpanMs['1h']), [allLogs]);

  const filteredLogs = useMemo(() => {
    const hour = drillIdx !== null ? derivedHourlyVolume[drillIdx] : undefined;
    if (!hour) return allLogs;
    const start = Date.parse(hour.hour);
    return allLogs.filter(log => {
      const time = Date.parse(log.collected_at);
      return time >= start && time < start + 3600000;
    });
  }, [allLogs, drillIdx, derivedHourlyVolume]);

  const aggPipe    = parsedQ.pipes.find(p => p.type === 'stats' || p.type === 'top');
  const corrPipe   = parsedQ.pipes.find(p => p.type === 'correlate');
  const aggRows    = useMemo(() => aggPipe ? computeAgg(filteredLogs, aggPipe) : [], [filteredLogs, aggPipe]);
  const corrGroups = useMemo(() => corrPipe ? computeCorr(filteredLogs, corrPipe.field!, corrPipe.within ?? 5) : [], [filteredLogs, corrPipe]);
  const textSearch = parsedQ.terms.find(term => term.type === 'text' && !term.negate)?.value ?? '';

  const statTopSources = useMemo(() => computeAgg(filteredLogs, { type: 'stats', field: 'log_source' }).slice(0, 8), [filteredLogs]);
  const statTopIPs     = useMemo(() => computeAgg(filteredLogs, { type: 'top', n: 8, field: 'src_ip' }).slice(0, 8), [filteredLogs]);
  const statAuthResult = useMemo(() => computeAgg(filteredLogs, { type: 'stats', field: 'auth_result' }).slice(0, 6), [filteredLogs]);
  const statEventIDs   = useMemo(() => computeAgg(filteredLogs, { type: 'top', n: 8, field: 'event_id' }).slice(0, 8), [filteredLogs]);

  const applyPivots = (next: Pivot[]) => {
    setPivots(next);
    void runSearch(0, undefined, undefined, next);
  };

  const addPivot = (field: string, value: string) => {
    if (pivots.some(p => p.field === field && p.value === value)) return;
    applyPivots([...pivots, { field, value }]);
  };

  const refreshSaved = async () => setSaved((await logSearchAPI.getSavedSearches()).data);
  const handleSave = async () => {
    if (!saveName.trim() || saving) return;
    setSaving(true);
    setError('');
    try {
      const parsed = parseQStr(query);
      const suffix = parsed.pipes.length ? query.trimStart().slice(parsed.base.length).trimStart() : '';
      await logSearchAPI.saveSearch({ name: saveName, query: queryForPivots(parsed.base, pivots) + (suffix ? ` ${suffix}` : ''), time_range: timeRange, filters: { agent_id: agentID, source }, shared_with_viewers: shareSaved });
      await refreshSaved();
      setSaveName('');
      setShareSaved(false);
      setShowSave(false);
    } catch (err) { setError(actionError(err, 'Could not save search')); }
    finally { setSaving(false); }
  };

  const handleRunSaved = async (savedSearch: SavedLogSearch) => {
    setQuery(savedSearch.query);
    setTimeRange(savedSearch.time_range || '24h');
    setAgentID(savedSearch.filters?.agent_id ?? 0);
    setSource(savedSearch.filters?.source ?? '');
    setPivots([]);
    await runSearch(0, savedSearch.query, savedSearch.time_range, [], savedSearch);
    try { await refreshSaved(); } catch (err) { setError(actionError(err, 'Could not refresh saved searches')); }
  };

  const [pendingShare, setPendingShare] = useState<SavedLogSearch | null>(null);
  const [pendingDeleteSaved, setPendingDeleteSaved] = useState<SavedLogSearch | null>(null);
  const [pendingDeleteSchedule, setPendingDeleteSchedule] = useState<ScheduledSearch | null>(null);

  const applySavedVisibility = async (item: SavedLogSearch, share: boolean) => {
    setError('');
    try {
      const { data } = await logSearchAPI.setSavedVisibility(item.id, share);
      setSaved(rows => rows.map(row => row.id === item.id ? data : row));
    } catch (err) {
      setError(actionError(err, 'Could not change viewer visibility'));
    }
  };

  const toggleSavedVisibility = async (item: SavedLogSearch) => {
    const share = !item.shared_with_viewers;
    if (share) {
      setPendingShare(item);
      return;
    }
    await applySavedVisibility(item, false);
  };

  const deleteSaved = async (id: number) => {
    try {
      await logSearchAPI.deleteSearch(id);
      setSaved(rows => rows.filter(row => row.id !== id));
    } catch (err) { setError(actionError(err, 'Could not delete saved search')); }
  };

  const handleAIQuery = async () => {
    if (!nlQuestion.trim()) return;
    setAiLoading(true);
    try {
      const r = await logSearchAPI.aiQuery(nlQuestion);
      const q = (r as any).data?.query ?? '';
      setQuery(q); setShowAI(false); setNlQuestion('');
      await runSearch(0, q);
    } catch { setError('AI query failed'); }
    finally { setAiLoading(false); }
  };

  const handleAIExplain = async () => {
    setAiLoading(true);
    try {
      const r = await logSearchAPI.aiExplain(snapshot?.query ?? query, snapshot?.total ?? filteredLogs.length, filteredLogs.slice(0, 10).map(l => l.log_message));
      setAiExplain((r as any).data?.explanation ?? '');
    } catch { setAiExplain('AI service unavailable'); }
    finally { setAiLoading(false); }
  };

  const handleCreateScheduled = async () => {
    if (!schedForm.name.trim() || scheduleBusy !== null) return;
    setScheduleBusy(0);
    setError('');
    try {
      const parsed = parseQStr(query);
      const { data } = await logSearchAPI.createScheduled({ ...schedForm,
        query: queryForPivots(parsed.base, pivots), time_range: timeRange, agent_id: agentID, source });
      setScheduled(rows => [data, ...rows]);
      setMetadataError(previous => ({ ...previous, scheduled: undefined }));
      setShowSchedule(false);
      setSchedForm({ name: '', schedule: 'daily' });
    } catch (err) { setError(actionError(err, 'Could not schedule search')); }
    finally { setScheduleBusy(null); }
  };

  const runSchedule = async (id: number) => {
    setScheduleBusy(id);
    setError('');
    try {
      const { data } = await logSearchAPI.runScheduled(id);
      setScheduled(rows => rows.map(row => row.id === id ? data : row));
    } catch (err) { setError(actionError(err, 'Could not run scheduled search')); }
    finally { setScheduleBusy(null); }
  };

  const deleteSchedule = async (id: number) => {
    setScheduleBusy(id);
    setError('');
    try {
      await logSearchAPI.deleteScheduled(id);
      setScheduled(rows => rows.filter(row => row.id !== id));
    } catch (err) { setError(actionError(err, 'Could not delete scheduled search')); }
    finally { setScheduleBusy(null); }
  };

  const refreshSchedules = async () => {
    try {
      setScheduled((await logSearchAPI.getScheduled()).data.searches);
      setMetadataError(previous => ({ ...previous, scheduled: undefined }));
    } catch { setMetadataError(previous => ({ ...previous, scheduled: 'Could not load scheduled searches.' })); }
  };

  const toggleBookmark = (bm: Bookmark) => {
    const next = bookmarks.some(b => b.id === bm.id)
      ? bookmarks.filter(b => b.id !== bm.id)
      : [...bookmarks, bm];
    setBookmarks(next); writeStorage(LS_BM, storageScope.current, next);
  };

  const bookmarkQuery = () => {
    const existing = bookmarks.find(item => item.type === 'query' && item.query === query);
    toggleBookmark(existing ?? { id: String(Date.now()), type: 'query', label: query.slice(0, 60) || '(all)', query, ts: Date.now() });
  };

  const exportLogs = useCallback(async (format: 'csv' | 'json' | 'ndjson' | 'snapshot') => {
    if (!snapshot) return;
    setExportOpen(false);
    try {
      const { data, headers } = await logSearchAPI.export(snapshot.filters, format);
      const url = URL.createObjectURL(data);
      const link = document.createElement('a');
      link.href = url;
      link.download = `logs-${Date.now()}.${format === 'snapshot' ? 'json' : format}`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setNotice(`Exported ${headers['x-exported-count']} of ${headers['x-total-matches']} matching events`);
    } catch (err) {
      const body = (err as { response?: { data?: unknown } })?.response?.data;
      if (body instanceof Blob) {
        const parsed: { error?: string } = await body.text().then(value => JSON.parse(value)).catch(() => ({}));
        setError(parsed.error || 'Could not export search results');
      } else {
        setError(actionError(err, 'Could not export search results'));
      }
    }
  }, [snapshot]);

  const pagedLogs = filteredLogs;
  const totalPages = Math.ceil((snapshot?.total ?? 0) / LIMIT);

  const LEFT_TABS: { id: LeftTab; label: string; icon: any }[] = [
    { id: 'fields',    label: 'Fields',    icon: Hash },
    { id: 'saved',     label: 'Saved',     icon: Star },
    { id: 'templates', label: 'Templates', icon: BookOpen },
    { id: 'bookmarks', label: 'Bookmarks', icon: BookmarkIcon },
    ...(canEdit ? [{ id: 'scheduled' as const, label: 'Scheduled', icon: Clock }] : []),
  ];

  const savedPanel = (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between mb-2">
        <span className="text-[10px] font-semibold uppercase" style={{ color: 'var(--text-3)' }}>Saved Searches</span>
        {canEdit && <button onClick={() => setShowSave(true)} className="text-[10px] px-2 py-1 rounded" style={{ background: 'var(--accent-glow)', color: 'var(--accent)', border: '1px solid var(--accent-border)' }}>+ Save</button>}
      </div>
      {saved.length === 0 && <p className="text-[10px] text-center py-4" style={{ color: 'var(--text-3)' }}>No saved searches</p>}
      {[...saved].sort((a, b) => Number(pinnedIds.has(b.id)) - Number(pinnedIds.has(a.id))).map(s => (
        <div key={s.id} className="group flex items-start gap-1 rounded-lg p-2 transition-colors hover:bg-[var(--glass-hover)]">
          <button onClick={() => { void handleRunSaved(s); setShowLeftPanel(false); }} className="flex-1 text-left min-w-0">
            <p className="text-[11px] font-medium truncate" style={{ color: 'var(--text-1)' }}>{s.name}</p>
            <p className="text-[9px] font-mono truncate" style={{ color: 'var(--text-3)' }}>{s.query || '(all)'} · {s.time_range}</p>
            <p className="text-[9px]" style={{ color: 'var(--text-3)' }}>{s.run_count} runs</p>
          </button>
          <div className="flex flex-wrap gap-1">
            <button onClick={() => setPinnedIds(p => { const n = new Set(p); n.has(s.id) ? n.delete(s.id) : n.add(s.id); return n; })}
              className="g-btn g-btn-ghost text-[10px] py-0.5 px-1.5" title={pinnedIds.has(s.id) ? 'Unpin' : 'Pin'}
              style={{ color: pinnedIds.has(s.id) ? 'var(--yellow)' : 'var(--text-3)' }}>
              {pinnedIds.has(s.id) ? '★' : '☆'}
            </button>
            {canEdit && <button onClick={() => void toggleSavedVisibility(s)}
              aria-label={`${s.shared_with_viewers ? 'Stop sharing' : 'Share'} saved search ${s.name}`}
              aria-pressed={s.shared_with_viewers} className="g-btn g-btn-ghost text-[10px] py-0.5 px-1.5">
              {s.shared_with_viewers ? 'Shared' : 'Share'}
            </button>}
            {canEdit && <button aria-label={`Delete saved search ${s.name}`} onClick={() => setPendingDeleteSaved(s)}
              className="g-btn g-btn-ghost text-[10px] py-0.5 px-1.5" style={{ color: 'var(--red)' }} title="Delete"><Trash2 className="h-3 w-3" /></button>}
          </div>
        </div>
      ))}
    </div>
  );

  // Keyboard shortcuts
  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement || e.target instanceof HTMLSelectElement) return;
      if (e.key === 'Enter' && e.target === document.body) runSearch(0);
      if (e.key === 'Escape') { setCtxMenu(null); setShowAI(false); }
      if (canEdit && e.ctrlKey && e.key === 's') { e.preventDefault(); setShowSave(true); }
      if (e.ctrlKey && e.key === 'e') { e.preventDefault(); exportLogs('csv'); }
    };
    document.addEventListener('keydown', h);
    return () => document.removeEventListener('keydown', h);
  }, [canEdit, exportLogs, runSearch]);

  // ── Render ────────────────────────────────────────────────────────────────

  return (
    <RootLayout title="Log Search" subtitle="Search and investigate stored log events">

      {/* ── Mobile toggle bar ── */}
      <div className="flex items-center gap-2 mb-2 lg:hidden flex-wrap">
        <button onClick={() => setShowLeftPanel(p => !p)}
          className={`g-btn text-xs ${showLeftPanel ? 'g-btn-primary' : 'g-btn-ghost'} flex items-center gap-1.5`}>
          <SlidersHorizontal className="h-3.5 w-3.5" />
          {showLeftPanel ? 'Hide Sidebar' : 'Sidebar'}
        </button>
        <button onClick={() => setRightPanel(p => !p)}
          className={`g-btn text-xs ${rightPanel ? 'g-btn-primary' : 'g-btn-ghost'} flex items-center gap-1.5`}>
          {rightPanel ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
          {rightPanel ? 'Hide Detail' : 'Show Detail'}
        </button>
        {selectedLog && !rightPanel && (
          <button onClick={() => setRightPanel(true)}
            className="g-btn g-btn-primary text-xs flex items-center gap-1.5 ml-auto">
            <Eye className="h-3.5 w-3.5" /> View Selected
          </button>
        )}
      </div>

      {/* ── Mobile sidebar drawer ── */}
      {showLeftPanel && (
        <div className="lg:hidden mb-3 rounded-lg overflow-hidden" style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>
          <div className="flex overflow-x-auto" style={{ borderBottom: '1px solid var(--border)' }}>
            {LEFT_TABS.map(t => (
              <button key={t.id} onClick={() => setLeftTab(t.id)}
                className="flex items-center gap-1.5 px-3 py-2.5 shrink-0 text-xs transition-colors"
                style={{ color: leftTab === t.id ? 'var(--accent)' : 'var(--text-3)', borderBottom: `2px solid ${leftTab === t.id ? 'var(--accent)' : 'transparent'}`, background: leftTab === t.id ? 'var(--accent-glow)' : 'transparent' }}>
                <t.icon className="h-3.5 w-3.5" /> {t.label}
              </button>
            ))}
          </div>
          <div className="p-3 max-h-64 overflow-y-auto">
            {metadataError[leftTab] && <p role="alert" className="text-xs">{metadataError[leftTab]}</p>}
            {leftTab === 'fields' && <FieldExplorer fields={fields} onAddFilter={addPivot} sample={fieldSample} />}
            {leftTab === 'saved' && savedPanel}
            {leftTab === 'templates' && (
              <div className="grid grid-cols-2 gap-2">
                {templates.map(t => (
                  <button key={t.id} onClick={() => { setQuery(t.query); setTimeRange(t.time_range); runSearch(0, t.query, t.time_range); setShowLeftPanel(false); }}
                    className="text-left rounded-lg p-2.5 hover:bg-[var(--glass-hover)] transition-colors"
                    style={{ border: '1px solid var(--border)' }}>
                    <p className="text-xs font-semibold" style={{ color: 'var(--text-1)' }}>{t.name}</p>
                    <p className="text-[9px] mt-0.5" style={{ color: 'var(--text-3)' }}>{t.category}</p>
                  </button>
                ))}
              </div>
            )}
            {leftTab === 'bookmarks' && (
              <div className="space-y-1">
                {bookmarks.length === 0 && <p className="text-xs text-center py-3" style={{ color: 'var(--text-3)' }}>No bookmarks yet</p>}
                {bookmarks.map(bm => (
                  <div key={bm.id} className="flex items-center gap-2 rounded-lg px-2 py-1.5" style={{ border: '1px solid var(--border)' }}>
                    <span className="text-[9px] px-1 rounded" style={{ background: 'var(--accent-glow)', color: 'var(--accent)' }}>{bm.type}</span>
                    <span className="flex-1 text-[10px] font-mono truncate" style={{ color: 'var(--text-2)' }}>{bm.label}</span>
                    {bm.query && <button onClick={() => { setQuery(bm.query!); runSearch(0, bm.query!); }} className="text-[10px]" style={{ color: 'var(--accent)' }}>Run</button>}
                    <button aria-label={`Remove bookmark ${bm.label}`} className="px-1" onClick={() => toggleBookmark(bm)}>×</button>
                  </div>
                ))}
              </div>
            )}
            {leftTab === 'scheduled' && <section className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <button className="g-btn g-btn-ghost text-xs" onClick={refreshSchedules}>Refresh schedules</button>
                {canEdit && <button className="g-btn g-btn-ghost text-xs" onClick={() => setShowSchedule(true)}>New schedule</button>}
              </div>
              {scheduled.length === 0 && !metadataError.scheduled && <p className="text-xs">No scheduled searches</p>}
              {scheduled.map(item => <article className="g-card space-y-2 p-2 text-xs" key={item.id}>
                <p className="break-words font-semibold">{item.name}</p>
                <p className="break-words text-[var(--text-3)]">{item.schedule} · {item.time_range}</p>
                <p>{item.action !== 'dashboard' ? 'Unsupported action' : item.last_error ||
                  (item.last_total == null ? 'Waiting for first run' : `${item.last_total} matches`)}</p>
                {item.last_run_at && <time className="block" title={item.last_run_at} dateTime={item.last_run_at}>{new Date(item.last_run_at).toLocaleString()}</time>}
                {canEdit && <div className="flex flex-wrap gap-1">
                  {item.action === 'dashboard' && item.enabled && <button className="g-btn g-btn-ghost text-xs"
                    disabled={scheduleBusy !== null} onClick={() => runSchedule(item.id)}>Run now</button>}
                  <button aria-label={`Delete schedule ${item.name}`} className="g-btn g-btn-ghost text-xs"
                    disabled={scheduleBusy !== null} onClick={() => setPendingDeleteSchedule(item)}>Delete</button>
                </div>}
              </article>)}
            </section>}
          </div>
        </div>
      )}

      {/* ── Main three-column layout ── */}
      <div className="flex min-h-0 flex-col gap-3 lg:h-[calc(100vh-130px)] lg:flex-row">

        {/* ── Left sidebar (desktop only) ── */}
        <div className="hidden lg:flex flex-col shrink-0" style={{ width: 240, background: 'var(--bg-1)', border: '1px solid var(--border)', borderRadius: 'var(--radius)', overflow: 'hidden' }}>
          {/* Tab strip */}
          <div className="flex shrink-0 overflow-x-auto" style={{ borderBottom: '1px solid var(--border)' }}>
            {LEFT_TABS.map(t => (
              <button key={t.id} onClick={() => setLeftTab(t.id)}
                className="flex flex-col items-center gap-0.5 px-2 py-2 shrink-0 transition-colors"
                style={{ color: leftTab === t.id ? 'var(--accent)' : 'var(--text-3)', borderBottom: `2px solid ${leftTab === t.id ? 'var(--accent)' : 'transparent'}`, background: leftTab === t.id ? 'var(--accent-glow)' : 'transparent' }}>
                <t.icon className="h-3.5 w-3.5" />
                <span style={{ fontSize: 8 }}>{t.label}</span>
              </button>
            ))}
          </div>

          <div className="flex-1 overflow-y-auto p-3">
            {metadataError[leftTab] && <p role="alert" className="text-xs">{metadataError[leftTab]}</p>}

            {/* Fields */}
            {leftTab === 'fields' && (
              <FieldExplorer fields={fields} onAddFilter={addPivot} sample={fieldSample} />
            )}

            {/* Saved searches */}
            {leftTab === 'saved' && savedPanel}

            {/* Templates */}
            {leftTab === 'templates' && (
              <div className="space-y-1.5">
                <p className="text-[10px] font-semibold uppercase mb-2" style={{ color: 'var(--text-3)' }}>Hunt Templates</p>
                {templates.map(t => (
                  <button key={t.id} onClick={() => { setQuery(t.query); setTimeRange(t.time_range); runSearch(0, t.query, t.time_range); }}
                    className="w-full text-left rounded-lg p-2.5 transition-colors hover:bg-[var(--glass-hover)]"
                    style={{ border: '1px solid var(--border)' }}>
                    <p className="text-[11px] font-semibold" style={{ color: 'var(--text-1)' }}>{t.name}</p>
                    <p className="text-[9px] mt-0.5" style={{ color: 'var(--text-3)' }}>{t.description}</p>
                    <div className="flex flex-wrap gap-1 mt-1">
                      {t.tags.map(tag => (
                        <span key={tag} className="text-[8px] px-1 rounded" style={{ background: 'var(--accent-glow)', color: 'var(--accent)', border: '1px solid var(--accent-border)' }}>{tag}</span>
                      ))}
                    </div>
                  </button>
                ))}
              </div>
            )}

            {/* Bookmarks */}
            {leftTab === 'bookmarks' && (
              <div className="space-y-1.5">
                <p className="text-[10px] font-semibold uppercase mb-2" style={{ color: 'var(--text-3)' }}>Bookmarks</p>
                {bookmarks.length === 0 && <p className="text-[10px] text-center py-4" style={{ color: 'var(--text-3)' }}>No bookmarks yet</p>}
                {bookmarks.map(bm => (
                  <div key={bm.id} className="group flex items-start gap-2 rounded-lg p-2 hover:bg-[var(--glass-hover)] transition-colors">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-1 mb-0.5">
                        <span className="text-[8px] px-1 rounded" style={{ background: bm.type === 'query' ? 'var(--accent-glow)' : 'rgba(234,179,8,0.15)', color: bm.type === 'query' ? 'var(--accent)' : 'var(--yellow)', border: `1px solid ${bm.type === 'query' ? 'var(--accent-border)' : 'rgba(234,179,8,0.3)'}` }}>{bm.type}</span>
                      </div>
                      <p className="text-[10px] font-mono truncate" style={{ color: 'var(--text-2)' }}>{bm.label}</p>
                      {bm.query && (
                        <button onClick={() => { setQuery(bm.query!); runSearch(0, bm.query!); }} className="text-[9px] mt-0.5" style={{ color: 'var(--accent)' }}>Run query</button>
                      )}
                    </div>
                    <button aria-label={`Remove bookmark ${bm.label}`} onClick={() => toggleBookmark(bm)} className="px-1 shrink-0">×</button>
                  </div>
                ))}
              </div>
            )}

            {/* Scheduled searches */}
            {leftTab === 'scheduled' && <section className="space-y-2">
              <div className="flex items-center justify-between gap-2">
                <button className="g-btn g-btn-ghost text-xs" onClick={refreshSchedules}>Refresh schedules</button>
                {canEdit && <button className="g-btn g-btn-ghost text-xs" onClick={() => setShowSchedule(true)}>New schedule</button>}
              </div>
              {scheduled.length === 0 && !metadataError.scheduled && <p className="text-xs">No scheduled searches</p>}
              {scheduled.map(item => <article className="g-card space-y-2 p-2 text-xs" key={item.id}>
                <p className="break-words font-semibold">{item.name}</p>
                <p className="break-words text-[var(--text-3)]">{item.schedule} · {item.time_range}</p>
                <p>{item.action !== 'dashboard' ? 'Unsupported action' : item.last_error ||
                  (item.last_total == null ? 'Waiting for first run' : `${item.last_total} matches`)}</p>
                {item.last_run_at && <time className="block" title={item.last_run_at} dateTime={item.last_run_at}>{new Date(item.last_run_at).toLocaleString()}</time>}
                {canEdit && <div className="flex flex-wrap gap-1">
                  {item.action === 'dashboard' && item.enabled && <button className="g-btn g-btn-ghost text-xs"
                    disabled={scheduleBusy !== null} onClick={() => runSchedule(item.id)}>Run now</button>}
                  <button aria-label={`Delete schedule ${item.name}`} className="g-btn g-btn-ghost text-xs"
                    disabled={scheduleBusy !== null} onClick={() => setPendingDeleteSchedule(item)}>Delete</button>
                </div>}
              </article>)}
            </section>}
          </div>

          {/* Search History */}
          <div className="shrink-0 p-2" style={{ borderTop: '1px solid var(--border)' }}>
            <button onClick={() => setShowHistory(h => !h)} className="w-full flex items-center justify-between text-[10px] px-1 py-1"
              style={{ color: 'var(--text-3)' }}>
              <span className="flex items-center gap-1"><Clock className="h-3 w-3" /> History ({history.length})</span>
              {showHistory ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
            </button>
            {showHistory && (
              <div className="space-y-0.5 mt-1 max-h-32 overflow-y-auto">
                {history.slice(0, 10).map((h, i) => (
                  <button key={i} onClick={() => { setQuery(h); runSearch(0, h); setShowHistory(false); }}
                    className="w-full text-left text-[10px] font-mono px-1.5 py-1 rounded truncate hover:bg-[var(--glass-hover)] transition-colors"
                    style={{ color: 'var(--text-2)' }}>{h}</button>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* ── Center: search + results ── */}
        <div className="flex-1 flex flex-col gap-2 min-w-0 min-h-0">

          {/* Query bar */}
          <div className="rounded-lg p-3 space-y-2 shrink-0" style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}
            onBlur={event => { if (!event.currentTarget.contains(event.relatedTarget)) setShowSuggest(false); }}>
            {/* Query language + action toolbar */}
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-medium" title="Use quoted phrases, AND, OR, NOT, parentheses and * wildcards">Log query</span>
              {canEdit && <button onClick={() => setShowAI(s => !s)}
                className={`g-btn text-xs ${showAI ? 'g-btn-primary' : 'g-btn-ghost'} flex items-center gap-1.5`}>
                <Sparkles className="h-3.5 w-3.5" /> <span className="hidden sm:inline">AI Search</span><span className="sm:hidden">AI</span>
              </button>}
              <button onClick={bookmarkQuery} aria-pressed={bookmarks.some(b => b.type === 'query' && b.query === query)}
                className="g-btn g-btn-ghost text-xs flex items-center gap-1.5">
                Bookmark query
              </button>
              {canEdit && <button onClick={() => setShowDetect(true)} disabled={allLogs.length === 0}
                className="g-btn g-btn-ghost text-xs flex items-center gap-1.5 disabled:opacity-40">
                <Code className="h-3.5 w-3.5" /> <span className="hidden md:inline">Build Detection</span>
              </button>}
              {canEdit && <button onClick={() => setShowSchedule(true)} className="g-btn g-btn-ghost text-xs flex items-center gap-1.5">
                <Calendar className="h-3.5 w-3.5" /> <span>Schedule</span>
              </button>}
            </div>

            {/* AI prompt panel */}
            {canEdit && showAI && (
              <div className="flex gap-2 p-2 rounded-xl" style={{ background: 'rgba(99,102,241,0.08)', border: '1px solid rgba(99,102,241,0.3)' }}>
                <Sparkles className="h-4 w-4 shrink-0 mt-2" style={{ color: 'var(--accent)' }} />
                <input id="log-search-ai-prompt" name="nlQuestion" value={nlQuestion} onChange={e => setNlQuestion(e.target.value)}
                  onKeyDown={e => e.key === 'Enter' && handleAIQuery()}
                  placeholder='e.g. "Show all suspicious PowerShell executions in the last 24h"'
                  className="flex-1 bg-transparent text-sm outline-none font-mono" style={{ color: 'var(--text-1)' }} />
                <button onClick={handleAIQuery} disabled={aiLoading || !nlQuestion.trim()}
                  className="g-btn g-btn-primary text-xs disabled:opacity-40 flex items-center gap-1.5">
                  {aiLoading ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <ArrowRight className="h-3.5 w-3.5" />}
                  Convert
                </button>
              </div>
            )}

            {viewer && <p className="text-xs" style={{ color: 'var(--text-3)' }}>
              Search by log source or a field from the Fields panel. Shared searches use the same metadata view.
            </p>}

            {/* Main query input */}
            <div className="relative">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4" style={{ color: 'var(--text-3)' }} />
                <input id="log-search-query" name="query" ref={queryRef} value={query}
                  onChange={e => { setQuery(e.target.value); setShowSuggest(true); }}
                  onFocus={() => setShowSuggest(true)}
                  onKeyDown={e => {
                    if (e.key === 'Escape') setShowSuggest(false);
                    if (e.key === 'Enter') { runSearch(0); setShowSuggest(false); }
                  }}
                  className="g-input pl-9 pr-24 font-mono text-sm w-full"
                  maxLength={4096} aria-label="Log query" placeholder='log_source:auth.log AND "session opened" | stats count by user' />
                <div className="absolute right-3 top-1/2 -translate-y-1/2 flex items-center gap-1">
                  {query && <button aria-label="Clear query" className="px-2" onClick={() => setQuery('')}>×</button>}
                </div>
            </div>

            {/* Filters row */}
            <div className="space-y-2">
              {/* Time range — scrollable on small screens */}
              <div className="flex items-center gap-2">
                <SlidersHorizontal className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--text-3)' }} />
                <div className="flex-1 overflow-x-auto" style={{ scrollbarWidth: 'none' }}>
                  <div className="flex rounded-lg overflow-hidden w-max" style={{ border: '1px solid var(--border)' }}>
                    {TIME_RANGES.map(r => (
                      <button key={r.value} title={r.value === 'today' || r.value === 'yesterday' ? 'UTC calendar day' : undefined} onClick={() => setTimeRange(r.value)}
                        className="px-2 py-1 text-[10px] font-medium transition-colors whitespace-nowrap"
                        style={{ background: timeRange === r.value ? 'var(--accent)' : 'transparent', color: timeRange === r.value ? 'var(--primary-foreground)' : 'var(--text-3)', borderRight: '1px solid var(--border)' }}>
                        {r.label}
                      </button>
                    ))}
                  </div>
                </div>
                <button onClick={() => runSearch(0)} disabled={loading}
                  className="g-btn g-btn-primary text-xs px-4 flex items-center gap-1.5 shrink-0">
                  {loading ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                  <span>Run</span>
                </button>
              </div>
              {/* Agent + source filters */}
              <div className="flex flex-wrap items-center gap-2">
                <select id="log-search-agent" name="agentId" aria-label="Agent" className="g-select text-xs py-1 flex-1 min-w-[120px]" value={agentID} onChange={e => setAgentID(+e.target.value)}>
                  <option value={0}>All agents</option>
                  {agents.map(a => <option key={a.id} value={a.id}>{a.hostname}</option>)}
                </select>
                <input id="log-search-source" name="source" className="g-input text-xs py-1 flex-1 min-w-[100px] max-w-[200px]" placeholder="Log source…" value={source}
                  onChange={e => setSource(e.target.value)} onKeyDown={e => e.key === 'Enter' && runSearch(0)} />
                {(query || agentID > 0 || source || pivots.length > 0) && (
                  <button onClick={() => { setQuery(''); setAgentID(0); setSource(''); setPivots([]); setDrillIdx(null); setAllLogs([]); setSnapshot(null); setSelectedLog(null); setError(''); ++requestNumber.current; setLoading(false); }}
                    className="text-xs flex items-center gap-1" style={{ color: 'var(--text-3)' }}>
                    <X className="h-3 w-3" /> Clear all
                  </button>
                )}
              </div>
            </div>

            {/* Pivot chips */}
            {pivots.length > 0 && (
              <div className="flex items-center gap-2 flex-wrap pt-1" style={{ borderTop: '1px solid var(--border)' }}>
                <span className="text-[10px]" style={{ color: 'var(--text-3)' }}>Filters:</span>
                {pivots.map((p, i) => (
                  <span key={i} className="flex items-center gap-1 text-[11px] px-2 py-0.5 rounded-lg"
                    style={{ background: 'var(--accent-glow)', border: '1px solid var(--accent-border)', color: 'var(--accent)' }}>
                    {p.field}:{p.value}
                    <button onClick={() => applyPivots(pivots.filter((_, j) => j !== i))} className="ml-0.5">
                      <X className="h-2.5 w-2.5" />
                    </button>
                  </span>
                ))}
                <button onClick={() => applyPivots([])} className="text-[10px]" style={{ color: 'var(--text-3)' }}>Clear</button>
              </div>
            )}
            {/* Autocomplete */}
            {showSuggest && suggestions.length > 0 && (
              <div className="mt-1 max-h-36 overflow-y-auto rounded-lg"
                style={{ background: 'var(--bg-2)', border: '1px solid var(--border-md)', boxShadow: 'var(--shadow-md)' }}>
                {suggestions.map((s, i) => (
                  <button key={i} onClick={() => { setQuery(s); queryRef.current?.focus(); setShowSuggest(false); }}
                    className="w-full text-left px-3 py-1.5 text-xs font-mono transition-colors"
                    style={{ color: 'var(--text-1)' }}
                    onMouseEnter={e => (e.currentTarget as HTMLElement).style.background = 'var(--accent-glow)'}
                    onMouseLeave={e => (e.currentTarget as HTMLElement).style.background = 'transparent'}>
                    {s}
                  </button>
                ))}
              </div>
            )}
          </div>

          {notice && <p role="status" className="text-xs">{notice}</p>}

          {/* Error */}
          {error && (
            <div role="alert" className="flex items-center gap-2 px-3 py-2 rounded-xl text-xs shrink-0"
              style={{ background: 'rgba(248,81,73,0.1)', color: 'var(--red)', border: '1px solid rgba(248,81,73,0.3)' }}>
              <AlertCircle className="h-4 w-4 shrink-0" /> {error}
            </div>
          )}

          {/* Stats bar */}
          {allLogs.length > 0 && (
            <div className="flex items-center gap-4 px-3 py-2 rounded-xl shrink-0 flex-wrap"
              style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>
              {[
                { label: 'Matched', value: (snapshot?.total ?? 0).toLocaleString(), color: 'var(--accent)' },
                { label: 'Shown on this page', value: filteredLogs.length.toLocaleString(), color: 'var(--text-2)' },
                ...(searchTime !== null ? [{ label: 'Search time', value: `${searchTime}ms`, color: 'var(--green)' }] : []),
              ].map(({ label, value, color }) => (
                <span key={label} className="text-[11px]">
                  <span style={{ color: 'var(--text-3)' }}>{label}: </span>
                  <strong style={{ color }}>{value}</strong>
                </span>
              ))}
              {drillIdx !== null && (
                <button onClick={() => setDrillIdx(null)} className="text-[10px] underline ml-auto" style={{ color: 'var(--accent)' }}>Clear drill-down</button>
              )}
            </div>
          )}

          {/* Histogram */}
          {allLogs.length > 0 && (
            <div className="px-3 py-2 rounded-xl shrink-0" style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>
              <p className="mb-1 text-[10px] text-[var(--text-3)]">Events by hour on this page</p>
              <Histogram volume={derivedHourlyVolume} drillIdx={drillIdx} onDrill={setDrillIdx} />
            </div>
          )}

          {/* AI explanation */}
          {aiExplain && (
            <div className="rounded-xl px-4 py-3 shrink-0"
              style={{ background: 'rgba(99,102,241,0.08)', border: '1px solid rgba(99,102,241,0.3)' }}>
              <div className="flex items-center gap-2 mb-2">
                <Sparkles className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
                <span className="text-[10px] font-semibold uppercase" style={{ color: 'var(--accent)' }}>AI Analysis</span>
                <button onClick={() => setAiExplain('')} aria-label="Close AI explanation" className="ml-auto px-2">×</button>
              </div>
              <p className="text-[11px] leading-relaxed whitespace-pre-wrap" style={{ color: 'var(--text-1)' }}>{aiExplain}</p>
            </div>
          )}

          {/* Results area */}
          {allLogs.length > 0 ? (
            <div className="flex-1 rounded-lg overflow-hidden flex flex-col min-h-0" style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>
              {/* Tab + controls strip */}
              <div className="shrink-0" style={{ borderBottom: '1px solid var(--border)' }}>
                {/* Tabs — scrollable on mobile */}
                <div className="flex items-center justify-between">
                  <div className="xc-tabs border-b-0">
                    {([
                      { id: 'events',     label: 'Events',  Icon: Search },
                      { id: 'statistics', label: 'Stats',   Icon: BarChart2 },
                      { id: 'viz',        label: 'Viz',     Icon: TrendingUp },
                      { id: 'ioc',        label: 'IOC',     Icon: ShieldAlert },
                    ] as const).map(tab => (
                      <button key={tab.id} onClick={() => setActiveTab(tab.id)}
                        className={`xc-tab ${activeTab === tab.id ? 'xc-tab-active' : ''}`}>
                        <tab.Icon className="h-3.5 w-3.5" />
                        <span className="hidden sm:inline">{tab.label}</span>
                        {tab.id === 'events' && <span className="text-[10px] px-1.5 rounded-full tabular-nums" style={{ background: 'var(--bg-0)', color: 'var(--text-3)' }}>{filteredLogs.length}</span>}
                      </button>
                    ))}
                  </div>
                  {/* Right controls */}
                  <div className="flex items-center gap-1 pr-2 shrink-0">
                    {activeTab === 'events' && (
                      <div className="flex rounded-lg overflow-hidden" style={{ border: '1px solid var(--border)' }}>
                        {([['raw', 'Raw'], ['table', 'Table'], ['json', 'JSON']] as const).map(([m, label]) => (
                          <button key={m} onClick={() => setViewMode(m)} aria-label={`Show ${m} view`} aria-pressed={viewMode === m}
                            className="flex items-center gap-1 px-2 py-1 text-[10px] transition-colors"
                            style={{ background: viewMode === m ? 'var(--accent-glow)' : 'transparent', color: viewMode === m ? 'var(--accent)' : 'var(--text-3)', borderRight: m !== 'json' ? '1px solid var(--border)' : undefined }}>
                            {label}
                          </button>
                        ))}
                      </div>
                    )}
                    {canEdit && filteredLogs.length > 0 && (
                      <button onClick={handleAIExplain} disabled={aiLoading}
                        className="g-btn g-btn-ghost text-[11px] flex items-center gap-1 disabled:opacity-40" title="Send sample log messages to the configured AI provider">
                        <Sparkles className="h-3 w-3" /> {aiLoading ? 'Explaining…' : 'Explain'}
                      </button>
                    )}
                    <div className="relative">
                      <button aria-label="Export matches" aria-expanded={exportOpen} className="g-btn g-btn-ghost text-[11px]" onClick={() => setExportOpen(open => !open)}>
                        Export
                      </button>
                      {exportOpen && <div className="absolute right-0 top-full z-50 rounded-lg bg-[var(--bg-1)] p-2 shadow-lg">
                        <p className="px-2 text-[10px] whitespace-nowrap">Up to 1,000 matches</p>
                        {([['csv', 'CSV'], ['json', 'JSON'], ['ndjson', 'NDJSON'], ['snapshot', 'Search snapshot']] as const).map(([format, label]) =>
                          <button key={format} className="g-btn g-btn-ghost w-full text-xs" onClick={() => exportLogs(format)}>{label}</button>)}
                      </div>}
                    </div>
                    <button onClick={() => setRightPanel(p => !p)} aria-label="Toggle event details" className="g-btn g-btn-ghost text-[11px] hidden lg:flex items-center gap-1">
                      Details
                    </button>
                  </div>
                </div>
              </div>

              {/* Events tab */}
              {activeTab === 'events' && (
                <>
                  <div className="max-h-[60vh] flex-1 overflow-y-auto lg:max-h-none">
                    {pagedLogs.length === 0 ? (
                      <div className="py-16 text-center">
                        <Search className="mx-auto h-8 w-8 mb-2 opacity-20" style={{ color: 'var(--text-3)' }} />
                        <p className="text-sm" style={{ color: 'var(--text-3)' }}>No logs matched</p>
                      </div>
                    ) : viewMode === 'table' ? (
                      <TableView logs={pagedLogs} search={textSearch} onPivot={addPivot}
                        selected={selectedLog} onSelect={l => { setSelectedLog(l); setRightPanel(true); }}
                        onCtxMenu={(e, l) => { e.preventDefault(); setCtxMenu({ x: e.clientX, y: e.clientY, log: l }); }} />
                    ) : viewMode === 'json' ? (
                      <JsonView logs={pagedLogs} selected={selectedLog} onSelect={l => { setSelectedLog(l); setRightPanel(true); }} />
                    ) : (
                      pagedLogs.map(l => (
                        <LogRow key={l.id} log={l} search={textSearch} onPivot={addPivot}
                          selected={selectedLog?.id === l.id}
                          onSelect={() => { setSelectedLog(l); setRightPanel(true); }}
                          onCtxMenu={e => { e.preventDefault(); setCtxMenu({ x: e.clientX, y: e.clientY, log: l }); }} />
                      ))
                    )}
                  </div>
                  {totalPages > 1 && (
                    <div className="flex items-center justify-between px-4 py-2 shrink-0" style={{ borderTop: '1px solid var(--border)' }}>
                      <button disabled={loading || page === 0} onClick={() => runSearch(page - 1, undefined, undefined, pivots, undefined, true)} className="g-btn g-btn-ghost text-xs disabled:opacity-40">← Prev</button>
                      <span className="text-xs" style={{ color: 'var(--text-3)' }}>Page {page + 1}/{totalPages} · {(snapshot?.total ?? 0).toLocaleString()} results</span>
                      <button disabled={loading || page >= totalPages - 1} onClick={() => runSearch(page + 1)} className="g-btn g-btn-ghost text-xs disabled:opacity-40">Next →</button>
                    </div>
                  )}
                </>
              )}

              {/* Statistics tab */}
              {activeTab === 'statistics' && (
                <div className="flex-1 overflow-y-auto p-4 space-y-6">
                  <p className="text-xs">Statistics for this result page</p>
                  {corrPipe && corrGroups.length > 0 && (
                    <div>
                      <p className="text-xs font-semibold mb-3 flex items-center gap-2" style={{ color: 'var(--text-2)' }}>
                        <GitMerge className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
                        Correlation by <code className="font-mono">{corrPipe.field}</code> within {corrPipe.within}m
                      </p>
                      <div className="space-y-2">
                        {corrGroups.map(g => (
                          <div key={g.value} className="rounded-xl p-3" style={{ background: 'var(--bg-0)', border: '1px solid var(--border)' }}>
                            <div className="flex justify-between mb-1.5">
                              <span className="font-mono text-xs font-semibold" style={{ color: 'var(--accent)' }}>{g.value}</span>
                              <span className="text-xs" style={{ color: 'var(--text-3)' }}>{g.count} events · span {g.span_min}m</span>
                            </div>
                            {g.events.slice(0, 2).map(e => (
                              <p key={e.id} className="text-[10px] font-mono truncate" style={{ color: 'var(--text-3)' }}>
                                {new Date(e.collected_at).toLocaleTimeString()} · {e.log_message.slice(0, 100)}
                              </p>
                            ))}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                  {aggPipe && aggRows.length > 0 && (
                    <div>
                      <p className="text-xs font-semibold mb-3 flex items-center gap-2" style={{ color: 'var(--text-2)' }}>
                        <Layers className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />
                        Count by <code className="font-mono">{aggPipe.field}</code>
                      </p>
                      <div className="space-y-1.5">
                        {aggRows.map(r => {
                          const max = aggRows[0].count;
                          return (
                            <div key={r.label} className="flex items-center gap-3">
                              <span className="text-[11px] font-mono truncate" style={{ color: 'var(--text-2)', width: 140, flexShrink: 0 }}>{r.label || '(empty)'}</span>
                              <div className="flex-1 h-4 rounded overflow-hidden" style={{ background: 'var(--bg-0)' }}>
                                <div className="h-full rounded" style={{ width: `${(r.count/max)*100}%`, background: 'var(--accent)' }} />
                              </div>
                              <span className="text-[11px] font-mono w-10 text-right shrink-0" style={{ color: 'var(--text-1)' }}>{r.count.toLocaleString()}</span>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
                  {!aggPipe && !corrPipe && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                      {[
                        { label: 'Top Sources',    rows: statTopSources },
                        { label: 'Top Source IPs', rows: statTopIPs },
                        { label: 'Auth Results',   rows: statAuthResult },
                        { label: 'Event IDs',      rows: statEventIDs },
                      ].map(panel => panel.rows.length > 0 && (
                        <div key={panel.label} className="rounded-xl p-3" style={{ background: 'var(--bg-0)', border: '1px solid var(--border)' }}>
                          <p className="text-xs font-semibold mb-2" style={{ color: 'var(--text-2)' }}>{panel.label}</p>
                          {panel.rows.map(r => {
                            const max = panel.rows[0]?.count ?? 1;
                            return (
                              <div key={r.label} className="flex items-center gap-2 mb-1">
                                <span className="text-[10px] font-mono truncate" style={{ color: 'var(--text-2)', width: 100, flexShrink: 0 }}>{r.label || '(empty)'}</span>
                                <div className="flex-1 h-3 rounded overflow-hidden" style={{ background: 'var(--border)' }}>
                                  <div className="h-full rounded" style={{ width: `${(r.count/max)*100}%`, background: 'var(--accent)' }} />
                                </div>
                                <span className="text-[10px] font-mono w-8 text-right shrink-0" style={{ color: 'var(--text-3)' }}>{r.count}</span>
                              </div>
                            );
                          })}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {activeTab === 'viz' && (
                <div className="flex-1 overflow-y-auto p-4">
                  <p className="mb-2 text-xs">Visualization for this result page</p>
                  {(() => {
                    const chart = parsedQ.pipes.find(pipe => pipe.type === 'timechart');
                    if (chart) {
                      const span = chart.span as keyof typeof chartSpanMs;
                      const rows = logVolume(filteredLogs, chartSpanMs[span]);
                      return <Histogram volume={rows} drillIdx={null} />;
                    }
                    const field = aggPipe?.field ?? 'log_source';
                    return <VizPanel aggRows={aggPipe ? aggRows : statTopSources} field={field} vizType={vizType} setVizType={setVizType} />;
                  })()}
                </div>
              )}
              {activeTab === 'ioc' && (
                <div className="flex-1 overflow-y-auto p-4">
                  <LogIntelligence logs={filteredLogs} onPivot={addPivot} />
                </div>
              )}
            </div>
          ) : (
            !loading && (
              <div className="flex-1 rounded-lg flex flex-col items-center justify-center"
                style={{ background: 'var(--bg-1)', border: '1px solid var(--border)' }}>
                <Search className="h-10 w-10 mb-3 opacity-20" style={{ color: 'var(--text-3)' }} />
                <p className="text-sm font-medium" style={{ color: 'var(--text-2)' }}>{snapshot ? 'No logs matched' : 'Run a search to see results'}</p>
                <p className="text-xs mt-1" style={{ color: 'var(--text-3)' }}>
                  Try <code className="font-mono" style={{ color: 'var(--accent)' }}>auth_result:failure | stats count by src_ip</code>
                </p>
                <p className="text-[10px] mt-3" style={{ color: 'var(--text-3)' }}>
                  Or use the AI Search button to query in natural language
                </p>
              </div>
            )
          )}
        </div>

        {rightPanel && (
          <aside aria-label="Event details" className="flex max-h-[55vh] w-full shrink-0 flex-col overflow-hidden rounded-lg border border-[var(--border)] bg-[var(--bg-1)] lg:max-h-none lg:w-[280px]">
            <ContextPanel
              log={selectedLog} allLogs={allLogs} tab={rightTab} onTabChange={setRightTab}
              onPivot={addPivot} bookmarks={bookmarks} onBookmark={toggleBookmark}
            />
          </aside>
        )}
      </div>

      {/* ── Save modal ── */}
      {showSave && (
        <div className="g-modal-backdrop" onClick={() => setShowSave(false)}>
          <div role="dialog" aria-modal="true" aria-label="Save Search" className="g-modal" style={{ maxWidth: 420 }} onClick={e => e.stopPropagation()}>
            <div className="p-4 flex items-center justify-between" style={{ borderBottom: '1px solid var(--border)' }}>
              <span className="text-sm font-semibold" style={{ color: 'var(--text-1)' }}>Save Search</span>
              <button onClick={() => setShowSave(false)} aria-label="Close Save Search" className="px-2">×</button>
            </div>
            <div className="p-4 space-y-3">
              <input id="log-search-save-name" name="saveName" autoFocus className="g-input w-full" aria-label="Search name" placeholder="Search name…" value={saveName}
                onChange={e => setSaveName(e.target.value)} onKeyDown={e => e.key === 'Enter' && handleSave()} />
              <label className="flex items-center gap-2 text-xs">
                <input id="log-search-share-viewers" name="shareSaved" type="checkbox" checked={shareSaved} onChange={event => setShareSaved(event.target.checked)} />
                Share with viewers
              </label>
              {shareSaved && <p className="text-xs">Use explicit metadata fields such as severity or log_source. The search name, query, and filters will be visible to viewers.</p>}
              {error && <p role="alert" className="text-xs text-[var(--red)]">{error}</p>}
              {query && <p className="text-[11px] font-mono" style={{ color: 'var(--text-3)' }}>{query} · {timeRange}</p>}
            </div>
            <div className="flex gap-2 px-4 pb-4">
              <button onClick={() => setShowSave(false)} className="g-btn g-btn-ghost flex-1 justify-center">Cancel</button>
              <button onClick={handleSave} disabled={saving || !saveName.trim()} className="g-btn g-btn-primary flex-1 justify-center disabled:opacity-40">Save</button>
            </div>
          </div>
        </div>
      )}

      {/* ── Schedule modal ── */}
      {showSchedule && (
        <div className="g-modal-backdrop" onClick={() => setShowSchedule(false)}>
          <div role="dialog" aria-modal="true" aria-label="Schedule Search" className="g-modal" style={{ maxWidth: 440 }} onClick={e => e.stopPropagation()}>
            <div className="p-4 flex items-center justify-between" style={{ borderBottom: '1px solid var(--border)' }}>
              <span className="text-sm font-semibold" style={{ color: 'var(--text-1)' }}>Schedule Search</span>
              <button onClick={() => setShowSchedule(false)} aria-label="Close Schedule Search" className="px-2">×</button>
            </div>
            <div className="p-4 space-y-3">
              <input id="log-search-schedule-name" name="scheduleName" className="g-input w-full" placeholder="Search name…"
                value={schedForm.name} onChange={e => setSchedForm(f => ({ ...f, name: e.target.value }))} />
              <label className="block text-xs">Frequency
                <select id="log-search-schedule-freq" name="scheduleFrequency" className="g-select mt-1 w-full" value={schedForm.schedule}
                  onChange={e => setSchedForm(f => ({ ...f, schedule: e.target.value }))}>
                  {['hourly','daily','weekly'].map(value => <option key={value}>{value}</option>)}
                </select>
              </label>
              <p className="text-xs">Record a match count at each run.</p>
              {error && <p role="alert" className="text-xs text-[var(--red)]">{error}</p>}
              {query && <div className="rounded-lg p-2" style={{ background: 'var(--bg-0)', border: '1px solid var(--border)' }}>
                <p className="text-[9px] uppercase mb-1" style={{ color: 'var(--text-3)' }}>Query</p>
                <code className="text-[10px] font-mono" style={{ color: 'var(--accent)' }}>{query || '(all)'}</code>
              </div>}
            </div>
            <div className="flex gap-2 px-4 pb-4">
              <button onClick={() => setShowSchedule(false)} className="g-btn g-btn-ghost flex-1 justify-center">Cancel</button>
              <button onClick={handleCreateScheduled} disabled={scheduleBusy !== null || !schedForm.name.trim()} className="g-btn g-btn-primary flex-1 justify-center disabled:opacity-40">Schedule</button>
            </div>
          </div>
        </div>
      )}

      {/* ── Detection builder modal ── */}
      {showDetect && (
        <DetectionModal
          query={String(snapshot?.filters.q ?? '')}
          samples={filteredLogs.slice(0, 10).map(l => l.log_message)}
          onClose={() => setShowDetect(false)}
        />
      )}

      {/* ── Context menu ── */}
      {ctxMenu && (
        <CtxMenu x={ctxMenu.x} y={ctxMenu.y} log={ctxMenu.log}
          bookmarked={bookmarks.some(b => b.logId === ctxMenu.log.id)}
          onClose={() => setCtxMenu(null)}
          onPivot={addPivot}
          onBookmark={() => toggleBookmark({ id: String(Date.now()), type: 'event', label: ctxMenu.log.log_message.slice(0, 60), logId: ctxMenu.log.id, ts: Date.now() })}
          onBuildDetection={() => setShowDetect(true)}
          canEdit={canEdit}
        />
      )}
      {pendingDeleteSaved && (
        <Modal
          open={Boolean(pendingDeleteSaved)}
          title={`Delete saved search "${pendingDeleteSaved.name}"?`}
          onClose={() => setPendingDeleteSaved(null)}>
          <div className="space-y-4">
            <p className="text-xs" style={{ color: 'var(--text-2)' }}>
              This will permanently remove this saved search.
            </p>
            <div className="flex justify-end gap-2">
              <button type="button" className="g-btn g-btn-ghost text-xs" onClick={() => setPendingDeleteSaved(null)}>Cancel</button>
              <button
                type="button"
                className="g-btn g-btn-danger text-xs"
                onClick={() => {
                  const target = pendingDeleteSaved;
                  setPendingDeleteSaved(null);
                  void deleteSaved(target.id);
                }}>
                Delete
              </button>
            </div>
          </div>
        </Modal>
      )}
      {pendingDeleteSchedule && (
        <Modal
          open={Boolean(pendingDeleteSchedule)}
          title={`Delete scheduled search "${pendingDeleteSchedule.name}"?`}
          onClose={() => setPendingDeleteSchedule(null)}>
          <div className="space-y-4">
            <p className="text-xs" style={{ color: 'var(--text-2)' }}>
              This will permanently remove this scheduled search.
            </p>
            <div className="flex justify-end gap-2">
              <button type="button" className="g-btn g-btn-ghost text-xs" onClick={() => setPendingDeleteSchedule(null)}>Cancel</button>
              <button
                type="button"
                className="g-btn g-btn-danger text-xs"
                onClick={() => {
                  const target = pendingDeleteSchedule;
                  setPendingDeleteSchedule(null);
                  void deleteSchedule(target.id);
                }}>
                Delete
              </button>
            </div>
          </div>
        </Modal>
      )}
      {pendingShare && (
        <Modal
          open={Boolean(pendingShare)}
          title={`Share "${pendingShare.name}" with viewers?`}
          onClose={() => setPendingShare(null)}>
          <div className="space-y-4">
            <p className="text-xs" style={{ color: 'var(--text-2)' }}>
              Share this search name, query, and filters with viewers in your organization?
            </p>
            <div className="flex justify-end gap-2">
              <button type="button" className="g-btn g-btn-ghost text-xs" onClick={() => setPendingShare(null)}>Cancel</button>
              <button
                type="button"
                className="g-btn g-btn-primary text-xs"
                onClick={() => {
                  const target = pendingShare;
                  setPendingShare(null);
                  void applySavedVisibility(target, true);
                }}>
                Share Search
              </button>
            </div>
          </div>
        </Modal>
      )}
    </RootLayout>
  );
}
