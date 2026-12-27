'use client';

import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { elasticAPI } from '@/lib/api';
import { csvCell } from '@/lib/csv';
import {
  BarChart, Bar, PieChart, Pie, Cell, XAxis, YAxis, Tooltip, ResponsiveContainer,
} from 'recharts';
import { Activity, AlertCircle, ArrowUpDown, BookOpen, Bot, Braces, Check, ChevronDown, ChevronRight, ChevronUp, Clock, Code2, Copy, Database, DatabaseZap, Download, FileJson, Filter, Hash, Layers, Lightbulb, Play, RefreshCw, Save, Server, Table2, Terminal, Wand2 } from '@/lib/icon-stubs';
import { Trash2 } from 'lucide-react';

// ── Types ─────────────────────────────────────────────────────────────────────

interface ESHit {
  _index: string; _id: string; _score: number | null; _source?: Record<string, unknown>; fields?: Record<string, unknown>;
}
interface ESResult {
  took: number; timed_out: boolean; total: number | null;
  hits: { total?: { value: number; relation?: string }; hits: ESHit[] };
  aggregations?: Record<string, unknown>;
  _shards?: { total: number; successful: number; skipped: number; failed: number };
  error?: string;
}
interface ESIndex {
  index: string; docs_count: string; store_size: string; health: string;
  status?: string; pri?: number; rep?: number; creation_date?: string;
}
interface SavedQuery {
  id: string; name: string; index: string; dsl: string;
  created_at: string; starred: boolean; folder: string;
}
interface EditorTab { id: string; name: string; index: string; dsl: string; }
interface HistoryEntry { dsl: string; index: string; ts: string; total: string; took: number; }

// ── Query library ─────────────────────────────────────────────────────────────

interface LibEntry { id: string; name: string; folder: string; desc: string; dsl: string; }

const LIB: LibEntry[] = [
  // Threat Hunting
  { id:'th1', folder:'Threat Hunting', name:'Failed Logins (SSH + Windows)',
    desc:'Auth failures from SSH, PAM, and Windows 4625',
    dsl: JSON.stringify({ query:{ bool:{ should:[{ match_phrase:{ log_message:'Failed password' } },{ match_phrase:{ log_message:'authentication failure' } },{ term:{ 'parsed_fields.event_id':'4625' } }], minimum_should_match:1, filter:[{ range:{ collected_at:{ gte:'now-24h' } } }] } }, aggs:{ by_ip:{ terms:{ field:'parsed_fields.src_ip.keyword', size:20 } }, by_user:{ terms:{ field:'parsed_fields.user.keyword', size:10 } } }, sort:[{ collected_at:{ order:'desc' } }], size:100 }, null, 2) },
  { id:'th2', folder:'Threat Hunting', name:'PowerShell Execution (4103/4104)',
    desc:'PowerShell script block and module logging events',
    dsl: JSON.stringify({ query:{ bool:{ should:[{ match_phrase:{ log_message:'powershell.exe' } },{ match_phrase:{ log_message:'Invoke-Expression' } },{ term:{ 'parsed_fields.event_id':'4104' } }], minimum_should_match:1 } }, sort:[{ collected_at:{ order:'desc' } }], size:50 }, null, 2) },
  { id:'th3', folder:'Threat Hunting', name:'Encoded / Obfuscated Commands',
    desc:'-EncodedCommand, FromBase64String, bypass flags',
    dsl: JSON.stringify({ query:{ bool:{ should:[{ match_phrase:{ log_message:'-EncodedCommand' } },{ match_phrase:{ log_message:'FromBase64String' } },{ match_phrase:{ log_message:'-ExecutionPolicy Bypass' } }], minimum_should_match:1 } }, sort:[{ collected_at:{ order:'desc' } }], size:50 }, null, 2) },
  { id:'th4', folder:'Threat Hunting', name:'LSASS Memory Access',
    desc:'Credential dumping via LSASS — mimikatz, procdump patterns',
    dsl: JSON.stringify({ query:{ bool:{ should:[{ match_phrase:{ log_message:'lsass' } },{ match_phrase:{ log_message:'mimikatz' } },{ match_phrase:{ log_message:'sekurlsa' } },{ term:{ 'parsed_fields.event_id':'4656' } }], minimum_should_match:1 } }, sort:[{ collected_at:{ order:'desc' } }], size:50 }, null, 2) },
  { id:'th5', folder:'Threat Hunting', name:'Suspicious DNS (DGA / exfil)',
    desc:'NXDOMAIN storms, long subdomains, unusual TLDs',
    dsl: JSON.stringify({ query:{ bool:{ filter:[{ term:{ log_source:'named' } }] } }, aggs:{ top_queries:{ terms:{ field:'parsed_fields.query_name.keyword', size:30 } }, nxdomain:{ filter:{ match_phrase:{ log_message:'NXDOMAIN' } } } }, sort:[{ collected_at:{ order:'desc' } }], size:50 }, null, 2) },
  { id:'th6', folder:'Threat Hunting', name:'C2 Beaconing (periodic outbound)',
    desc:'Regular-interval outbound connections to same dest IP',
    dsl: JSON.stringify({ query:{ bool:{ filter:[{ range:{ collected_at:{ gte:'now-6h' } } }], should:[{ match_phrase:{ log_message:'CONNECT' } },{ match_phrase:{ log_message:'outbound' } }], minimum_should_match:1 } }, aggs:{ by_dest:{ terms:{ field:'parsed_fields.dst_ip.keyword', size:20 }, aggs:{ over_time:{ date_histogram:{ field:'collected_at', fixed_interval:'5m' } } } } }, size:0 }, null, 2) },
  { id:'th7', folder:'Threat Hunting', name:'Kerberoasting (Event 4769 RC4)',
    desc:'TGS requests with RC4-HMAC encryption (0x17)',
    dsl: JSON.stringify({ query:{ bool:{ must:[{ term:{ 'parsed_fields.event_id':'4769' } }], should:[{ match_phrase:{ log_message:'0x17' } },{ match_phrase:{ log_message:'RC4-HMAC' } }], minimum_should_match:1 } }, aggs:{ by_user:{ terms:{ field:'parsed_fields.user.keyword', size:10 } } }, sort:[{ collected_at:{ order:'desc' } }], size:100 }, null, 2) },
  { id:'th8', folder:'Threat Hunting', name:'DCSync (4662 — DS-Replication)',
    desc:'Domain controller replication right abuse',
    dsl: JSON.stringify({ query:{ bool:{ must:[{ term:{ 'parsed_fields.event_id':'4662' } }], should:[{ match_phrase:{ log_message:'1131f6aa' } },{ match_phrase:{ log_message:'DS-Replication' } }], minimum_should_match:1 } }, sort:[{ collected_at:{ order:'desc' } }], size:50 }, null, 2) },
  // Incident Response
  { id:'ir1', folder:'Incident Response', name:'New Service Installed (7045)',
    desc:'New Windows service creation — persistence detection',
    dsl: JSON.stringify({ query:{ bool:{ should:[{ term:{ 'parsed_fields.event_id':'7045' } },{ match_phrase:{ log_message:'New service was installed' } }], minimum_should_match:1 } }, sort:[{ collected_at:{ order:'desc' } }], size:50 }, null, 2) },
  { id:'ir2', folder:'Incident Response', name:'Lateral Movement via RDP (4624 T3)',
    desc:'Remote interactive logons — lateral movement indicator',
    dsl: JSON.stringify({ query:{ bool:{ must:[{ term:{ 'parsed_fields.event_id':'4624' } }], filter:[{ match_phrase:{ log_message:'RemoteInteractive' } }] } }, aggs:{ by_src:{ terms:{ field:'parsed_fields.src_ip.keyword', size:20 } } }, sort:[{ collected_at:{ order:'desc' } }], size:100 }, null, 2) },
  { id:'ir3', folder:'Incident Response', name:'Account Created / Added to Admins',
    desc:'4720 (created), 4732 (added to local admins)',
    dsl: JSON.stringify({ query:{ bool:{ should:[{ term:{ 'parsed_fields.event_id':'4720' } },{ term:{ 'parsed_fields.event_id':'4732' } },{ term:{ 'parsed_fields.event_id':'4728' } }], minimum_should_match:1 } }, sort:[{ collected_at:{ order:'desc' } }], size:50 }, null, 2) },
  { id:'ir4', folder:'Incident Response', name:'Data Exfiltration (large outbound)',
    desc:'High-volume outbound transfers — zip, tar, large bytes',
    dsl: JSON.stringify({ query:{ bool:{ should:[{ match_phrase:{ log_message:'zip' } },{ match_phrase:{ log_message:'tar.gz' } },{ range:{ 'parsed_fields.bytes':{ gte:10485760 } } }], minimum_should_match:1 } }, sort:[{ collected_at:{ order:'desc' } }], size:50 }, null, 2) },
  // Detection Engineering
  { id:'de1', folder:'Detection Engineering', name:'High-Volume Auth Failures (threshold)',
    desc:'Aggregation: IPs with >20 failures in 1h',
    dsl: JSON.stringify({ query:{ bool:{ should:[{ match_phrase:{ log_message:'Failed password' } },{ term:{ 'parsed_fields.event_id':'4625' } }], minimum_should_match:1, filter:[{ range:{ collected_at:{ gte:'now-1h' } } }] } }, aggs:{ by_ip:{ terms:{ field:'parsed_fields.src_ip.keyword', size:50 }, aggs:{ per_minute:{ date_histogram:{ field:'collected_at', fixed_interval:'1m' } } } } }, size:0 }, null, 2) },
  { id:'de2', folder:'Detection Engineering', name:'Web Shell Detection',
    desc:'Suspicious web server processes — cmd.exe, powershell as children',
    dsl: JSON.stringify({ query:{ bool:{ should:[{ match_phrase:{ log_message:'cmd.exe' } },{ match_phrase:{ log_message:'/bin/bash' } },{ match_phrase:{ log_message:'whoami' } }], minimum_should_match:1, filter:[{ term:{ log_source:'nginx' } }] } }, sort:[{ collected_at:{ order:'desc' } }], size:50 }, null, 2) },
  // Compliance
  { id:'co1', folder:'Compliance', name:'Admin Login Audit (4672)',
    desc:'Special privileges assigned — admin logons',
    dsl: JSON.stringify({ query:{ bool:{ should:[{ term:{ 'parsed_fields.event_id':'4672' } },{ match_phrase:{ log_message:'SeDebugPrivilege' } }], minimum_should_match:1, filter:[{ range:{ collected_at:{ gte:'now-7d' } } }] } }, aggs:{ by_user:{ terms:{ field:'parsed_fields.user.keyword', size:20 } }, by_day:{ date_histogram:{ field:'collected_at', calendar_interval:'1d' } } }, sort:[{ collected_at:{ order:'desc' } }], size:100 }, null, 2) },
  { id:'co2', folder:'Compliance', name:'Account Lockouts (4740)',
    desc:'Account lockout events for compliance report',
    dsl: JSON.stringify({ query:{ bool:{ should:[{ term:{ 'parsed_fields.event_id':'4740' } },{ match_phrase:{ log_message:'account is locked out' } }], minimum_should_match:1 } }, aggs:{ by_user:{ terms:{ field:'parsed_fields.user.keyword', size:20 } } }, sort:[{ collected_at:{ order:'desc' } }], size:100 }, null, 2) },
  // Daily
  { id:'da1', folder:'Daily', name:'Last 1 Hour — All Events',
    desc:'Recent log activity across all sources',
    dsl: JSON.stringify({ query:{ range:{ collected_at:{ gte:'now-1h' } } }, aggs:{ by_source:{ terms:{ field:'log_source', size:20 } }, over_time:{ date_histogram:{ field:'collected_at', fixed_interval:'5m' } } }, sort:[{ collected_at:{ order:'desc' } }], size:50 }, null, 2) },
  { id:'da2', folder:'Daily', name:'Top Log Sources (24h)',
    desc:'Event distribution across all log sources',
    dsl: JSON.stringify({ query:{ range:{ collected_at:{ gte:'now-24h' } } }, aggs:{ by_source:{ terms:{ field:'log_source', size:30 } } }, size:0 }, null, 2) },
];

const LIB_FOLDERS = [...new Set(LIB.map(q => q.folder))];

// ── ECS field explorer ────────────────────────────────────────────────────────

interface ESField {
  type?: string;
  properties?: Record<string, ESField>;
  fields?: Record<string, ESField>;
}
interface FieldDef { path: string; type: string; }

function flattenMapping(properties: Record<string, ESField>, prefix = ''): FieldDef[] {
  return Object.entries(properties).flatMap(([name, field]) => {
    const path = prefix ? `${prefix}.${name}` : name;
    return [
      ...(field.type && field.type !== 'object' && field.type !== 'nested' ? [{ path, type: field.type }] : []),
      ...flattenMapping(field.properties ?? {}, path),
      ...flattenMapping(field.fields ?? {}, path),
    ];
  });
}
const TYPE_COLOR: Record<string, string> = {
  keyword: 'var(--blue)', text: 'var(--green)', date: 'var(--yellow)',
  long: 'var(--orange)', integer: 'var(--orange)', ip: 'var(--accent)',
};

// ── Aggregation builder templates ─────────────────────────────────────────────

const AGG_TEMPLATES = [
  { name:'Terms (top N)',        key:'top_terms',   agg:{ terms:{ field:'log_source', size:10 } } },
  { name:'Date Histogram',       key:'over_time',   agg:{ date_histogram:{ field:'collected_at', fixed_interval:'1h' } } },
  { name:'Avg',                  key:'avg_field',   agg:{ avg:{ field:'parsed_fields.bytes' } } },
  { name:'Cardinality (unique)', key:'unique_vals', agg:{ cardinality:{ field:'parsed_fields.src_ip.keyword' } } },
  { name:'Top Hits',             key:'top_events',  agg:{ top_hits:{ size:3, _source:['log_message','collected_at'] } } },
  { name:'Filter bucket',        key:'failures',    agg:{ filter:{ term:{ 'parsed_fields.auth_result':'failure' } } } },
];

// ── Utilities ─────────────────────────────────────────────────────────────────

type ResultView = 'hits' | 'json' | 'aggs' | 'chart';
interface Execution {
  running?: boolean;
  error?: string;
  result?: ESResult;
  view?: ResultView;
  submitted?: EditorTab;
}

function parseDSL(input: string): Record<string, unknown> {
  const value: unknown = JSON.parse(input);
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Enter a JSON object for the query.');
  }
  return value as Record<string, unknown>;
}

function displayTotal(result: ESResult): string {
  if (result.total == null) return 'Unknown';
  return `${result.hits.total?.relation === 'gte' ? '≥' : ''}${result.total.toLocaleString()}`;
}

function queryError(error: unknown, fallback: string): string {
  const backend = (error as { response?: { data?: { error?: string } } })?.response?.data?.error;
  return typeof backend === 'string' ? backend : fallback;
}

function hitSource(hit: ESHit): Record<string, unknown> {
  return hit._source ?? hit.fields ?? {};
}

type CopyStatus = 'idle' | 'copied' | 'failed';

async function copyText(text: string, setStatus: (status: CopyStatus) => void) {
  try {
    await navigator.clipboard.writeText(text);
    setStatus('copied');
  } catch {
    setStatus('failed');
  }
  setTimeout(() => setStatus('idle'), 1500);
}

function flatSrc(src: Record<string, unknown>, prefix = ''): [string, string][] {
  const out: [string, string][] = [];
  for (const [k, v] of Object.entries(src)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object' && !Array.isArray(v)) out.push(...flatSrc(v as Record<string, unknown>, key));
    else out.push([key, v === null ? '—' : Array.isArray(v) ? JSON.stringify(v) : String(v)]);
  }
  return out;
}

function tryGenCode(index: string, dsl: string, lang: 'curl' | 'python' | 'js', host: string): string {
  let parsed: Record<string, unknown>;
  try { parsed = parseDSL(dsl); } catch { return '// Enter a valid JSON query first'; }
  const payload = JSON.stringify({ index: index || undefined, dsl: parsed }, null, 2);
  const url = `${host}/api/elastic/query`;
  const shellPayload = "'" + payload.replace(/'/g, "'\\''") + "'";
  if (lang === 'curl') return [
    `curl --fail-with-body "${url}"`,
    '-H "Authorization: Bearer $XCLOAK_API_TOKEN"',
    '-H "Content-Type: application/json"',
    `--data-raw ${shellPayload}`,
  ].join(' \\\n  ');
  if (lang === 'python') return `import json, os, requests\n\nresp = requests.post(\n    "${url}",\n    json=json.loads(${JSON.stringify(payload)}),\n    headers={"Authorization": "Bearer " + os.environ["XCLOAK_API_TOKEN"]},\n    timeout=15,\n)\nresp.raise_for_status()\nprint(resp.json())`;
  return `const resp = await fetch("${url}", {\n  method: "POST",\n  headers: { "Content-Type": "application/json" },\n  credentials: "include",\n  body: JSON.stringify(${payload}),\n});\nconsole.log(await resp.json());`;
}

const CHART_COLORS = ['var(--accent)','var(--blue)','var(--green)','var(--orange)','var(--red)','var(--yellow)','#a855f7','#ec4899'];

function hColor(h: string) {
  return h === 'green' ? 'var(--green)' : h === 'yellow' ? 'var(--yellow)' : 'var(--red)';
}

// ── Sub-components ────────────────────────────────────────────────────────────

function HitRow({ hit, idx, hiddenCols, allCols }: {
  hit: ESHit; idx: number; hiddenCols: Set<string>; allCols: string[];
}) {
  const [open, setOpen]   = useState(false);
  const [json, setJson]   = useState(false);
  const [copied, setCopied] = useState<CopyStatus>('idle');
  const source = hitSource(hit);
  const flat = flatSrc(source);
  const visibleCols = allCols.filter(c => !hiddenCols.has(c));
  const val = (col: string) => flat.find(([k]) => k === col)?.[1] ?? '';

  return (
    <div style={{ borderBottom:'1px solid var(--border)' }}>
      <button className="w-full text-left flex items-start gap-2 hover:bg-[var(--glass-hover)] transition-colors"
        style={{ minHeight:32 }} aria-expanded={open} onClick={() => setOpen(o => !o)}>
        <span className="text-[10px] font-mono px-2 py-2 shrink-0 w-8 text-right" style={{ color:'var(--text-3)' }}>{idx+1}</span>
        <span className="mt-2 shrink-0">
          {open ? <ChevronDown className="h-3 w-3" style={{ color:'var(--text-3)' }} />
                : <ChevronRight className="h-3 w-3" style={{ color:'var(--text-3)' }} />}
        </span>
        <div className="flex items-center gap-3 flex-1 min-w-0 py-1.5 overflow-hidden">
          {visibleCols.slice(0,6).map(col => {
            const v = val(col);
            if (!v || v === 'undefined') return null;
            return (
              <span key={col} className="shrink-0 text-[11px] font-mono" style={{ color:'var(--text-2)' }}>
                {col === 'collected_at' ? new Date(v).toLocaleTimeString() : v.length > 40 ? v.slice(0,40)+'…' : v}
              </span>
            );
          })}
          {!visibleCols.length && (
            <span className="text-[11px] font-mono truncate" style={{ color:'var(--text-2)' }}>
              {String(source.log_message ?? JSON.stringify(source)).slice(0,120)}
            </span>
          )}
        </div>
        <span className="text-[10px] font-mono shrink-0 px-2 py-2" style={{ color:'var(--text-3)' }}>
          {hit._score?.toFixed(2) ?? '—'}
        </span>
      </button>

      {open && (
        <div className="px-8 pb-3">
          <div className="rounded-xl overflow-hidden" style={{ border:'1px solid var(--border)' }}>
            <div className="flex items-center gap-2 px-3 py-2" style={{ background:'var(--glass-bg)', borderBottom:'1px solid var(--border)' }}>
              <span className="text-[10px] font-mono" style={{ color:'var(--text-3)' }}>{hit._index} · {hit._id}</span>
              <div className="flex gap-1 ml-auto">
                {(['Table','JSON'] as const).map(m => (
                  <button key={m} onClick={() => setJson(m==='JSON')}
                    className="text-[10px] px-2 py-0.5 rounded"
                    style={{ background:((m==='JSON')===json)?'var(--accent-glow)':'transparent', color:((m==='JSON')===json)?'var(--accent)':'var(--text-3)', border:`1px solid ${((m==='JSON')===json)?'var(--accent-border)':'transparent'}` }}>
                    {m}
                  </button>
                ))}
                <button onClick={() => void copyText(JSON.stringify(source, null, 2), setCopied)}
                  className="text-[10px] px-2 py-0.5 rounded flex items-center gap-1"
                  style={{ background:'transparent', color:'var(--text-3)', border:'1px solid var(--border)' }}>
                  {copied === 'copied' ? 'Copied' : copied === 'failed' ? 'Copy failed' : 'Copy'}
                </button>
              </div>
            </div>
            {json ? (
              <pre className="p-3 text-[10px] font-mono overflow-x-auto max-h-80 whitespace-pre-wrap break-all"
                style={{ color:'var(--text-1)' }}>
                {JSON.stringify(source, null, 2)}
              </pre>
            ) : (
              <div className="grid grid-cols-2 gap-0 max-h-80 overflow-y-auto">
                {flat.map(([k,v],i) => (
                  <div key={k} className="flex items-start gap-2 px-3 py-1.5 text-[11px]"
                    style={{ background:i%2===0?'transparent':'var(--thead-bg)', borderBottom:'1px solid var(--border)' }}>
                    <span className="font-mono shrink-0 w-40 truncate" style={{ color:'var(--text-3)' }} title={k}>{k}</span>
                    <span className="font-mono break-all" style={{ color:'var(--text-1)' }}>{v}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function AggsView({ aggs }: { aggs: Record<string, unknown> }) {
  return (
    <div className="p-4 space-y-5">
      {Object.entries(aggs).map(([name, agg]) => {
        const a = agg as Record<string, unknown>;
        if (Array.isArray(a?.buckets)) {
          const buckets = a.buckets as Array<{ key: unknown; key_as_string?: string; doc_count: number }>;
          const max = Math.max(...buckets.map(b => b.doc_count), 1);
          return (
            <div key={name}>
              <p className="text-xs font-semibold mb-2" style={{ color:'var(--text-2)' }}>{name}</p>
              <div className="space-y-1.5">
                {buckets.slice(0,20).map(b => (
                  <div key={String(b.key)} className="flex items-center gap-3">
                    <span className="text-[11px] font-mono w-36 shrink-0 truncate" style={{ color:'var(--text-2)' }}>
                      {String(b.key_as_string ?? b.key)}
                    </span>
                    <div className="flex-1 h-4 rounded overflow-hidden" style={{ background:'var(--bg-1)' }}>
                      <div className="h-full rounded" style={{ width:`${(b.doc_count/max)*100}%`, background:'var(--accent)' }} />
                    </div>
                    <span className="text-[11px] font-mono tabular-nums w-10 text-right shrink-0" style={{ color:'var(--text-1)' }}>
                      {b.doc_count.toLocaleString()}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          );
        }
        if (typeof (a as Record<string,unknown>)?.value === 'number') {
          return (
            <div key={name} className="rounded-xl px-4 py-3 flex items-center justify-between"
              style={{ background:'var(--glass-bg)', border:'1px solid var(--border)' }}>
              <span className="text-xs font-medium" style={{ color:'var(--text-2)' }}>{name}</span>
              <span className="text-lg font-bold tabular-nums" style={{ color:'var(--accent)' }}>
                {Number((a as Record<string,unknown>).value).toLocaleString()}
              </span>
            </div>
          );
        }
        return null;
      })}
    </div>
  );
}

function ChartView({ aggs }: { aggs: Record<string, unknown> }) {
  const [chartType, setChartType] = useState<'bar'|'pie'>('bar');
  const firstBucket = Object.values(aggs).find((a): a is Record<string,unknown> =>
    !!a && typeof a === 'object' && Array.isArray((a as Record<string,unknown>).buckets)
  );
  if (!firstBucket) {
    return <p className="text-sm text-center py-8" style={{ color:'var(--text-3)' }}>No bucket aggregations to chart</p>;
  }
  const buckets = firstBucket.buckets as Array<{ key: unknown; key_as_string?: string; doc_count: number }>;
  const data = buckets.slice(0,15).map(b => ({
    name: String(b.key_as_string ?? b.key).slice(0,20),
    value: b.doc_count,
  }));
  return (
    <div className="p-4">
      <div className="flex gap-2 mb-4">
        {(['bar','pie'] as const).map(t => (
          <button key={t} onClick={() => setChartType(t)}
            className="text-[11px] px-3 py-1 rounded-lg transition-colors"
            style={{ background:chartType===t?'var(--accent-glow)':'transparent', color:chartType===t?'var(--accent)':'var(--text-3)', border:`1px solid ${chartType===t?'var(--accent-border)':'var(--border)'}` }}>
            {t === 'bar' ? 'Bar Chart' : 'Pie Chart'}
          </button>
        ))}
      </div>
      <ResponsiveContainer width="100%" height={280}>
        {chartType === 'bar' ? (
          <BarChart data={data} margin={{ top:4, right:8, bottom:40, left:8 }}>
            <XAxis dataKey="name" tick={{ fontSize:9, fill:'var(--text-3)' }} angle={-35} textAnchor="end" interval={0} />
            <YAxis tick={{ fontSize:9, fill:'var(--text-3)' }} />
            <Tooltip contentStyle={{ background:'var(--bg-1)', border:'1px solid var(--border)', fontSize:11 }} />
            <Bar dataKey="value" radius={[3,3,0,0]}>
              {data.map((_, i) => <Cell key={i} fill={CHART_COLORS[i % CHART_COLORS.length]} />)}
            </Bar>
          </BarChart>
        ) : (
          <PieChart>
            <Pie data={data} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={100}>
              {data.map((_, i) => <Cell key={i} fill={CHART_COLORS[i % CHART_COLORS.length]} />)}
            </Pie>
            <Tooltip contentStyle={{ background:'var(--bg-1)', border:'1px solid var(--border)', fontSize:11 }} />
          </PieChart>
        )}
      </ResponsiveContainer>
    </div>
  );
}

// ── Defaults ──────────────────────────────────────────────────────────────────

const DEFAULT_DSL = JSON.stringify(
  { query:{ match_all:{} }, sort:[{ collected_at:{ order:'desc' } }], size:20 },
  null, 2
);
const LS_SAVED = 'xcloak_es_saved_v2';

// ── Main page ─────────────────────────────────────────────────────────────────

export default function ElasticQueryPage() {
  // Tabs
  const [tabs, setTabs] = useState<EditorTab[]>([{ id:'t1', name:'Query 1', index:'', dsl:DEFAULT_DSL }]);
  const [activeTabId, setActiveTabId] = useState('t1');
  const activeTab = tabs.find(t => t.id === activeTabId) ?? tabs[0];
  const updateTab = (id: string, patch: Partial<EditorTab>) =>
    setTabs(ts => ts.map(t => t.id === id ? { ...t, ...patch } : t));

  // Cluster
  const [indices,       setIndices]       = useState<ESIndex[]>([]);
  const [clusterStatus, setClusterStatus] = useState<Record<string,unknown>|null>(null);
  const [mappedFields, setMappedFields] = useState<FieldDef[]>([]);
  const [loadingMapping, setLoadingMapping] = useState(false);
  const [mappingError, setMappingError] = useState('');
  const [indexError, setIndexError] = useState('');

  // Keep results and pending requests scoped to the originating editor tab.
  const [executions, setExecutions] = useState<Record<string, Execution>>({});
  const pendingRuns = useRef(new Map<string, AbortController>());
  const execution = executions[activeTab.id];
  const result = execution?.result;
  const running = execution?.running;
  const error = execution?.error;
  const resultTab = execution?.view ?? 'hits';
  const setResultTab = (view: ResultView) =>
    setExecutions(prev => ({ ...prev, [activeTab.id]: { ...prev[activeTab.id], view } }));
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [sortField,  setSortField]  = useState<string|null>(null);
  const [sortDir,    setSortDir]    = useState<'asc'|'desc'>('asc');
  const [hiddenCols, setHiddenCols] = useState<Set<string>>(new Set());
  const [showColMenu, setShowColMenu] = useState(false);

  // Sidebar
  const [sidebarTab,  setSidebarTab]  = useState<'library'|'fields'|'history'>('library');
  const [libFolder,   setLibFolder]   = useState('Threat Hunting');
  const [libSearch,   setLibSearch]   = useState('');
  const [fieldSearch, setFieldSearch] = useState('');

  // Save / saved queries
  const [savedQueries, setSavedQueries] = useState<SavedQuery[]>([]);
  const [showSave, setShowSave] = useState(false);
  const [saveName, setSaveName] = useState('');
  const [saveFolder, setSaveFolder] = useState('Personal');
  const [savedError, setSavedError] = useState('');

  // Panels
  const [showAI,           setShowAI]           = useState(false);
  const [showRestAPI,      setShowRestAPI]      = useState(false);
  const [showExplain,      setShowExplain]      = useState(false);
  const [explainResult,    setExplainResult]    = useState<Record<string,unknown>|null>(null);
  const [showIndexExp,     setShowIndexExp]     = useState(false);
  const [showAggBuilder,   setShowAggBuilder]   = useState(false);

  // AI
  const [aiPrompt,  setAiPrompt]  = useState('');
  const [aiLoading, setAiLoading] = useState(false);
  const [aiDsl,     setAiDsl]     = useState('');
  const [aiExpl,    setAiExpl]    = useState('');
  const [aiError, setAiError] = useState('');
  const [explainError, setExplainError] = useState('');

  // REST API
  const [restLang, setRestLang] = useState<'curl'|'python'|'js'>('curl');
  const [copied,   setCopied]   = useState<CopyStatus>('idle');
  const [fieldCopy, setFieldCopy] = useState<CopyStatus>('idle');

  const host = typeof window !== 'undefined' ? window.location.origin : '';

  const queryRestricted = clusterStatus?.query_allowed === false;
  const mappingIndex = activeTab.index || indices.find(i => i.index.startsWith('xcloak-logs-'))?.index;
  const codeTab = execution?.submitted ?? activeTab;

  useEffect(() => {
    const controller = new AbortController();
    async function loadMeta() {
      try {
        const { data } = await elasticAPI.health(controller.signal);
        if (controller.signal.aborted) return;
        if (!data) throw new Error('Elasticsearch status unavailable');
        setClusterStatus(data);
        if (data.query_allowed === false || data.enabled === false || data.status === 'unavailable' || data.status === 'not_configured') return;
      } catch {
        if (!controller.signal.aborted) setClusterStatus({ status: 'unavailable' });
        return;
      }
      try {
        const { data } = await elasticAPI.indices(controller.signal);
        if (!controller.signal.aborted) setIndices(data?.indices ?? []);
      } catch {
        if (!controller.signal.aborted) setIndexError('Elasticsearch indices could not be loaded.');
      }
    }
    void loadMeta();
    return () => controller.abort();
  }, []);

  useEffect(() => {
    try {
      const raw = localStorage.getItem(LS_SAVED);
      if (raw) {
        const saved: unknown = JSON.parse(raw);
        if (Array.isArray(saved)) setSavedQueries(saved as SavedQuery[]);
      }
    } catch { /* Browser storage may be disabled. */ }
  }, []);

  useEffect(() => {
    setMappedFields([]);
    setMappingError('');
    setLoadingMapping(false);
    if (sidebarTab !== 'fields' || !mappingIndex || queryRestricted) return;

    const controller = new AbortController();
    setLoadingMapping(true);
    elasticAPI.mapping(mappingIndex, controller.signal).then(({ data }) => {
      if (controller.signal.aborted) return;
      const properties = data?.[mappingIndex]?.mappings?.properties ?? data?.mapping?.properties ?? {};
      setMappedFields(flattenMapping(properties));
    }).catch((err: unknown) => {
      if (!controller.signal.aborted) setMappingError(queryError(err, 'Index mapping could not be loaded.'));
    }).finally(() => {
      if (!controller.signal.aborted) setLoadingMapping(false);
    });
    return () => controller.abort();
  }, [mappingIndex, queryRestricted, sidebarTab]);

  useEffect(() => {
    const requests = pendingRuns.current;
    return () => { requests.forEach(controller => controller.abort()); requests.clear(); };
  }, []);

  const runQuery = useCallback(async (tab: EditorTab) => {
    if (queryRestricted || pendingRuns.current.has(tab.id)) return;
    let dsl: Record<string, unknown>;
    try { dsl = parseDSL(tab.dsl); } catch {
      setExecutions(prev => ({ ...prev, [tab.id]: { error: 'Enter a valid JSON object for the query.' } }));
      return;
    }
    const controller = new AbortController();
    pendingRuns.current.set(tab.id, controller);
    setExecutions(prev => ({ ...prev, [tab.id]: { running: true } }));
    try {
      const { data } = await elasticAPI.query({ index: tab.index || undefined, dsl }, controller.signal);
      if (controller.signal.aborted) return;
      if (!data || data.error) throw new Error(data?.error || 'Search response was empty');
      const result = data as ESResult;
      const view = result.aggregations && Object.keys(result.aggregations).length ? 'aggs' : 'hits';
      setExecutions(prev => ({ ...prev, [tab.id]: { result, view, submitted: tab } }));
      setHistory(prev => [{
        dsl: tab.dsl, index: tab.index, ts: new Date().toLocaleTimeString(),
        total: displayTotal(result), took: result.took,
      }, ...prev.slice(0, 49)]);
    } catch (err) {
      if (!controller.signal.aborted) {
        setExecutions(prev => ({ ...prev, [tab.id]: { error: queryError(err, err instanceof Error ? err.message : 'Query failed') } }));
      }
    } finally {
      if (pendingRuns.current.get(tab.id) === controller) pendingRuns.current.delete(tab.id);
    }
  }, [queryRestricted]);

  useEffect(() => {
    const handleShortcut = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') {
        event.preventDefault();
        void runQuery(activeTab);
      }
    };
    window.addEventListener('keydown', handleShortcut);
    return () => window.removeEventListener('keydown', handleShortcut);
  }, [activeTab, runQuery]);

  const formatDSL = () => {
    try { updateTab(activeTabId, { dsl: JSON.stringify(parseDSL(activeTab.dsl), null, 2) }); } catch { /* Leave invalid drafts intact. */ }
  };

  const isValidDSL = useMemo(() => {
    try { parseDSL(activeTab.dsl); return true; } catch { return false; }
  }, [activeTab.dsl]);

  const runExplain = async () => {
    let dsl: Record<string, unknown>;
    try { dsl = parseDSL(activeTab.dsl); } catch { return; }
    setShowExplain(true); setExplainResult(null); setExplainError('');
    try {
      const { data } = await elasticAPI.explain({ index: activeTab.index, dsl });
      if (!data) throw new Error();
      setExplainResult(data as Record<string, unknown>);
    } catch (err) {
      setExplainError(queryError(err, 'Could not explain this query.'));
    }
  };

  const runAI = async () => {
    if (!aiPrompt.trim() || aiLoading) return;
    setAiLoading(true); setAiDsl(''); setAiExpl(''); setAiError('');
    try {
      const { data } = await elasticAPI.aiQuery(aiPrompt);
      const dsl = parseDSL(JSON.stringify(data?.dsl));
      setAiDsl(JSON.stringify(dsl, null, 2));
      setAiExpl(data.explanation ?? '');
    } catch (err) {
      setAiError(queryError(err, 'AI query generation failed.'));
    } finally {
      setAiLoading(false);
    }
  };

  const acceptAiDsl = (run: boolean) => {
    const next = { ...activeTab, dsl: aiDsl };
    updateTab(activeTabId, { dsl: next.dsl });
    setShowAI(false); setAiDsl(''); setAiPrompt('');
    if (run) void runQuery(next);
  };

  // ── Save ───────────────────────────────────────────────────────────────────
  const persistSaved = (queries: SavedQuery[]) => {
    try {
      localStorage.setItem(LS_SAVED, JSON.stringify(queries));
    } catch {
      setSavedError('Browser storage is unavailable. Saved queries could not be updated.');
      return false;
    }
    setSavedQueries(queries);
    setSavedError('');
    return true;
  };

  const doSave = () => {
    if (!saveName.trim()) return;
    const q: SavedQuery = {
      id: Date.now().toString(), name: saveName.trim(),
      index: activeTab.index, dsl: activeTab.dsl,
      created_at: new Date().toISOString(), starred: false, folder: saveFolder,
    };
    if (!persistSaved([q, ...savedQueries])) return;
    setSidebarTab('library');
    setShowSave(false); setSaveName('');
  };

  const toggleStar = (id: string) => {
    const next = savedQueries.map(q => q.id === id ? { ...q, starred: !q.starred } : q);
    persistSaved(next);
  };

  const deleteSaved = (id: string) => {
    const next = savedQueries.filter(q => q.id !== id);
    persistSaved(next);
  };

  // ── Tabs ───────────────────────────────────────────────────────────────────
  const addTab = () => {
    const id = `t${Date.now()}`;
    setTabs(ts => [...ts, { id, name:`Query ${ts.length+1}`, index:activeTab.index, dsl:DEFAULT_DSL }]);
    setActiveTabId(id);
  };
  const closeTab = (id: string) => {
    if (tabs.length === 1) return;
    const next = tabs.filter(t => t.id !== id);
    setTabs(next);
    pendingRuns.current.get(id)?.abort();
    pendingRuns.current.delete(id);
    setExecutions(prev => { const next = { ...prev }; delete next[id]; return next; });
    if (activeTabId === id) setActiveTabId(next[next.length-1].id);
  };

  // ── Results derived ────────────────────────────────────────────────────────
  const hits = useMemo(() => {
    const h = result?.hits?.hits ?? [];
    if (!sortField) return h;
    return [...h].sort((a, b) => {
      const av = String(flatSrc(hitSource(a)).find(([k]) => k === sortField)?.[1] ?? '');
      const bv = String(flatSrc(hitSource(b)).find(([k]) => k === sortField)?.[1] ?? '');
      return sortDir === 'asc' ? av.localeCompare(bv) : bv.localeCompare(av);
    });
  }, [result, sortField, sortDir]);

  const allCols = useMemo(() => {
    if (!hits.length) return [];
    const keys = new Set<string>();
    for (const h of hits.slice(0,20)) flatSrc(hitSource(h)).forEach(([k]) => keys.add(k));
    return [...keys].slice(0,16);
  }, [hits]);

  const aggs = result?.aggregations ?? null;

  // ── Export ─────────────────────────────────────────────────────────────────
  const exportData = (fmt: 'csv' | 'json') => {
    if (!result) return;
    const records = fmt === 'csv' ? hits.map(h => Object.fromEntries(flatSrc(hitSource(h)))) : [];
    const exportFields = [...new Set(records.flatMap(Object.keys))];
    const content = fmt === 'json'
      ? JSON.stringify(result.hits.hits, null, 2)
      : [
          ['_id', '_index', '_score', ...exportFields],
          ...hits.map((h, index) => [h._id, h._index, h._score?.toString() ?? '', ...exportFields.map(field => records[index][field] ?? '')]),
        ].map(r => r.map(csvCell).join(',')).join('\n');
    const blob = new Blob([content], { type: fmt === 'csv' ? 'text/csv' : 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = `es-results.${fmt}`; a.click();
    URL.revokeObjectURL(a.href);
  };

  // ── Filtered sidebar items ─────────────────────────────────────────────────
  const filteredLib = useMemo(() => {
    const byFolder = LIB.filter(q => q.folder === libFolder);
    return libSearch
      ? byFolder.filter(q => q.name.toLowerCase().includes(libSearch.toLowerCase()) || q.desc.toLowerCase().includes(libSearch.toLowerCase()))
      : byFolder;
  }, [libFolder, libSearch]);

  const filteredFields = useMemo(() => mappedFields.filter(
    f => f.path.toLowerCase().includes(fieldSearch.toLowerCase()) || f.type.toLowerCase().includes(fieldSearch.toLowerCase()),
  ), [mappedFields, fieldSearch]);

  const esNotConfigured = clusterStatus?.enabled === false || clusterStatus?.status === 'not_configured';
  const esUnavailable = esNotConfigured || clusterStatus?.status === 'unavailable';
  const statusColor = esNotConfigured ? 'var(--text-3)'
    : (clusterStatus?.status === 'green') ? 'var(--green)'
    : (clusterStatus?.status === 'yellow') ? 'var(--yellow)'
    : clusterStatus ? 'var(--red)' : 'var(--text-3)';

  if (queryRestricted) {
    return (
      <RootLayout title="ES Query" subtitle="Elasticsearch">
        <div className="g-card p-4 text-sm">
          Raw Elasticsearch queries require analyst access. Viewers can use <a href="/log-search" className="underline">Log Search</a>.
        </div>
      </RootLayout>
    );
  }

  // ── Render ─────────────────────────────────────────────────────────────────
  return (
    <RootLayout title="ES Query" subtitle="Elasticsearch · raw DSL · index explorer · AI assistant · aggregations">
      <div className="flex flex-col gap-4">

        {/* Top action bar */}
        <div className="g-card px-4 py-3 flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1.5 text-[11px] shrink-0">
            <span className="h-2 w-2 rounded-full" style={{ background: statusColor }} />
            <span style={{ color: statusColor }}>
              {esNotConfigured
                ? 'Elasticsearch not configured'
                : clusterStatus?.status === 'unavailable'
                ? 'Elasticsearch unavailable'
                : clusterStatus
                ? `${String(clusterStatus.cluster_name)} · ${String(clusterStatus.status)} · ${String(clusterStatus.number_of_nodes)}N`
                : 'Connecting…'}
            </span>
          </div>

          <select
            id="es-query-index"
            name="index"
            value={activeTab.index}
            onChange={e => updateTab(activeTabId, { index: e.target.value })}
            aria-label="Elasticsearch index"
            className="g-select text-xs py-1 max-w-[220px]">
            <option value="">Default (tenant logs)</option>
            {indices.map(i => <option key={i.index} value={i.index}>{i.index}</option>)}
          </select>

          <div className="flex-1" />

          <div className="flex items-center gap-2 flex-wrap">
            <button onClick={formatDSL} disabled={!isValidDSL} className="g-btn g-btn-ghost text-xs py-1">
              <Code2 className="h-3.5 w-3.5" /> Format
            </button>
            <button onClick={runExplain} disabled={!isValidDSL || esUnavailable} className="g-btn g-btn-ghost text-xs py-1 disabled:opacity-40">
              <Lightbulb className="h-3.5 w-3.5" /> Explain
            </button>
            <button onClick={() => setShowAggBuilder(v => !v)} className="g-btn g-btn-ghost text-xs py-1">
              <Layers className="h-3.5 w-3.5" /> Agg Builder
            </button>
            <button onClick={() => { setShowSave(true); setSaveName(activeTab.name); }} className="g-btn g-btn-ghost text-xs py-1">
              <Save className="h-3.5 w-3.5" /> Save
            </button>
            <button onClick={() => setShowAI(v => !v)}
              className="g-btn text-xs py-1 px-3"
              style={{ background:showAI?'var(--accent-glow)':'var(--glass-bg)', color:showAI?'var(--accent)':'var(--text-2)', border:`1px solid ${showAI?'var(--accent-border)':'var(--border)'}` }}>
              <Bot className="h-3.5 w-3.5" /> AI Assist
            </button>
            <button onClick={() => void runQuery(activeTab)} disabled={running || !isValidDSL || esUnavailable} className="g-btn g-btn-primary text-xs px-4 disabled:opacity-40">
              {running
                ? <><RefreshCw className="h-3.5 w-3.5 animate-spin" /> Running…</>
                : <><Play className="h-3.5 w-3.5" /> Run <span className="opacity-60 text-[10px] ml-1">⌘↵</span></>}
            </button>
          </div>
        </div>

        {!!savedError && !showSave && <p className="g-card p-3 text-xs" role="alert">{savedError}</p>}

        {/* Editor tab strip */}
        <div className="flex items-center" style={{ borderBottom:'1px solid var(--border)' }}>
          {tabs.map(t => (
            <div key={t.id} className="flex items-center shrink-0"
              style={{ borderRight:'1px solid var(--border)', background:activeTabId===t.id?'var(--bg-1)':'transparent' }}>
              <button onClick={() => setActiveTabId(t.id)}
                className="text-[11px] px-4 py-2 flex items-center gap-1.5"
                style={{ color: activeTabId===t.id ? 'var(--accent)' : 'var(--text-3)' }}>
                {t.name}
                {!isValidDSL && activeTabId===t.id && <AlertCircle className="h-3 w-3" style={{ color: 'var(--red)' }} />}
              </button>
              {tabs.length > 1 && (
                <button onClick={e => { e.stopPropagation(); closeTab(t.id); }}
                  className="px-2 py-2 hover:opacity-70" style={{ color:'var(--text-3)' }} title="Close tab" aria-label="Close tab">
                  ×
                </button>
              )}
            </div>
          ))}
          <button onClick={addTab} className="px-3 py-2 hover:opacity-70" style={{ color:'var(--text-3)', fontSize: 16 }} title="New query tab" aria-label="New query tab">
            +
          </button>
        </div>

        {/* Main body: sidebar + editor area */}
        <div className="flex flex-col gap-4 lg:flex-row">

          {/* Sidebar */}
          <aside className="shrink-0 space-y-2 lg:w-56">
            <div className="g-card flex overflow-hidden" style={{ padding:0 }}>
              {([
                ['library', 'Library',  BookOpen],
                ['fields',  'Fields',   Hash],
                ['history', 'History',  Clock],
              ] as const).map(([id, label, Icon]) => (
                <button key={id} onClick={() => setSidebarTab(id)}
                  className="flex-1 flex flex-col items-center py-2 text-[10px] font-medium transition-colors"
                  style={{
                    background: sidebarTab===id ? 'var(--accent-glow)' : 'transparent',
                    color:      sidebarTab===id ? 'var(--accent)' : 'var(--text-3)',
                    borderRight:'1px solid var(--border)',
                  }}>
                  <Icon className="h-3.5 w-3.5 mb-0.5" />
                  {label}
                </button>
              ))}
            </div>

            {/* Library tab */}
            {sidebarTab === 'library' && (
              <div className="g-card p-3 space-y-3" style={{ maxHeight:'65vh', overflow:'hidden', display:'flex', flexDirection:'column' }}>
                <input id="es-query-lib-search" name="libSearch" className="g-input text-xs py-1" placeholder="Search queries…"
                  value={libSearch} onChange={e => setLibSearch(e.target.value)} />
                <div className="flex flex-wrap gap-1">
                  {LIB_FOLDERS.map(f => (
                    <button key={f} onClick={() => setLibFolder(f)}
                      className="text-[9px] px-2 py-0.5 rounded-full transition-colors"
                      style={{ background:libFolder===f?'var(--accent)':'var(--glass-bg)', color:libFolder===f?'var(--primary-foreground)':'var(--text-3)', border:'1px solid var(--border)' }}>
                      {f}
                    </button>
                  ))}
                </div>
                <div className="space-y-1 overflow-y-auto flex-1">
                  {filteredLib.map(q => (
                    <button key={q.id}
                      onClick={() => updateTab(activeTabId, { dsl: q.dsl, name: q.name })}
                      className="w-full text-left px-2.5 py-2 rounded-lg hover:bg-[var(--glass-hover)] transition-colors">
                      <p className="text-[11px] font-medium leading-tight" style={{ color:'var(--text-1)' }}>{q.name}</p>
                      <p className="text-[10px] mt-0.5 leading-tight" style={{ color:'var(--text-3)' }}>{q.desc}</p>
                    </button>
                  ))}
                  {!filteredLib.length && (
                    <p className="text-[10px] text-center py-3" style={{ color:'var(--text-3)' }}>No queries found</p>
                  )}
                </div>
                {savedQueries.length > 0 && (
                  <div style={{ borderTop:'1px solid var(--border)', paddingTop:8 }}>
                    <p className="text-[10px] font-bold uppercase tracking-wider mb-1.5" style={{ color:'var(--text-3)' }}>Saved</p>
                    {savedQueries.slice(0,8).map(q => (
                      <div key={q.id} className="group flex items-center gap-1 py-1">
                        <button onClick={() => toggleStar(q.id)} className="g-btn g-btn-ghost text-[10px] py-0.5 px-1 shrink-0"
                          title={q.starred ? 'Unstar' : 'Star'} style={{ color: q.starred ? 'var(--yellow)' : 'var(--text-3)' }}>
                          {q.starred ? '★' : '☆'}
                        </button>
                        <button onClick={() => updateTab(activeTabId, { dsl:q.dsl, index:q.index, name:q.name })}
                          className="flex-1 text-left text-[10px] truncate hover:opacity-80" style={{ color:'var(--text-2)' }}>
                          {q.name}
                        </button>
                        <button onClick={() => deleteSaved(q.id)} className="g-btn g-btn-ghost text-[10px] py-0.5 px-1 opacity-0 group-hover:opacity-100 shrink-0"
                          style={{ color:'var(--red)' }} title="Delete"><Trash2 className="h-3 w-3" /></button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* Fields tab */}
            {sidebarTab === 'fields' && (
              <div className="g-card p-3 space-y-2" style={{ maxHeight:'65vh', display:'flex', flexDirection:'column' }}>
                <input id="es-query-field-search" name="fieldSearch" className="g-input text-xs py-1" placeholder="Search fields…"
                  value={fieldSearch} onChange={e => setFieldSearch(e.target.value)} />
                <div className="overflow-y-auto flex-1 space-y-0.5">
                  {filteredFields.map(f => (
                    <button key={f.path}
                      onClick={() => void copyText(f.path, setFieldCopy)}
                      title={`Copy ${f.path}`}
                      className="w-full text-left px-2 py-1.5 rounded hover:bg-[var(--glass-hover)] transition-colors group">
                      <div className="flex items-center gap-1.5">
                        <span className="text-[9px] px-1 rounded shrink-0 font-mono"
                          style={{ background:`${TYPE_COLOR[f.type] ?? 'var(--text-3)'}22`, color:TYPE_COLOR[f.type]??'var(--text-3)', border:`1px solid ${TYPE_COLOR[f.type]??'var(--border)'}44` }}>
                          {f.type}
                        </span>
                        <span className="text-[10px] font-mono truncate" style={{ color:'var(--text-1)' }}>{f.path}</span>
                        <Copy className="h-2.5 w-2.5 opacity-0 group-hover:opacity-60 shrink-0 ml-auto" style={{ color:'var(--text-3)' }} />
                      </div>
                    </button>
                  ))}
                </div>
                {loadingMapping && <p className="text-[10px]" role="status">Loading mapping…</p>}
                {mappingError && <p className="text-[10px]" role="alert">{mappingError}</p>}
                {fieldCopy !== 'idle' && <p className="text-[10px]" role="status">{fieldCopy === 'copied' ? 'Field path copied.' : 'Could not copy field path.'}</p>}
                {!loadingMapping && !mappingError && !filteredFields.length && (
                  <p className="text-[10px]">{mappingIndex ? 'No mapped fields match.' : 'Choose a tenant index with data.'}</p>
                )}
              </div>
            )}

            {/* History tab */}
            {sidebarTab === 'history' && (
              <div className="g-card p-2 space-y-1" style={{ maxHeight:'65vh', overflowY:'auto' }}>
                {!history.length && (
                  <p className="text-[10px] text-center py-4" style={{ color:'var(--text-3)' }}>Run a query to see history</p>
                )}
                {history.map((h, i) => (
                  <button key={i} onClick={() => updateTab(activeTabId, { dsl:h.dsl, index:h.index })}
                    className="w-full text-left px-2.5 py-2 rounded-lg hover:bg-[var(--glass-hover)] transition-colors">
                    <div className="flex items-center gap-2 mb-0.5">
                      <Clock className="h-3 w-3 shrink-0" style={{ color:'var(--text-3)' }} />
                      <span className="text-[10px]" style={{ color:'var(--text-3)' }}>{h.ts}</span>
                      <span className="text-[10px] ml-auto font-mono" style={{ color:'var(--accent)' }}>{h.took}ms</span>
                    </div>
                    <p className="text-[10px] font-mono truncate" style={{ color:'var(--text-2)' }}>
                      {h.dsl.replace(/\s+/g,' ').slice(0,60)}
                    </p>
                    <p className="text-[9px] mt-0.5" style={{ color:'var(--text-3)' }}>
                      {h.total} hits · {h.index || 'auto'}
                    </p>
                  </button>
                ))}
              </div>
            )}
          </aside>

          {/* Editor + results */}
          <div className="flex-1 min-w-0 space-y-4">

            {/* AI Assistant panel */}
            {showAI && (
              <div className="g-card p-4 space-y-3">
                <div className="flex items-center gap-2 mb-1">
                  <Bot className="h-4 w-4" style={{ color:'var(--accent)' }} />
                  <p className="text-xs font-semibold" style={{ color:'var(--text-1)' }}>AI Query Assistant</p>
                  <p className="text-[10px]" style={{ color:'var(--text-3)' }}>Describe what to find — AI generates ES DSL</p>
                  <button onClick={() => setShowAI(false)} className="g-btn g-btn-ghost text-sm py-0.5 px-1.5 ml-auto" style={{ color:'var(--text-3)' }} title="Close">×</button>
                </div>
                <div className="flex gap-2">
                  <input id="es-query-ai-prompt" name="aiPrompt" value={aiPrompt} onChange={e => setAiPrompt(e.target.value)}
                    onKeyDown={e => e.key==='Enter' && runAI()}
                    placeholder='e.g. "Find PowerShell attacks yesterday" or "LSASS access last 6h"'
                    className="g-input flex-1 text-sm" />
                  <button onClick={runAI} disabled={aiLoading || !aiPrompt.trim()} className="g-btn g-btn-primary px-4">
                    {aiLoading
                      ? 'Generating…'
                      : <><Wand2 className="h-3.5 w-3.5" /> Generate</>}
                  </button>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {[
                    'Find PowerShell attacks yesterday',
                    'Show users logging in from two countries',
                    'LSASS access attempts last 6h',
                    'C2 beaconing in last hour',
                    'Kerberoasting events',
                  ].map(ex => (
                    <button key={ex} onClick={() => setAiPrompt(ex)}
                      className="text-[10px] px-2.5 py-1 rounded-full"
                      style={{ background:'var(--glass-bg)', color:'var(--text-3)', border:'1px solid var(--border)' }}>
                      {ex}
                    </button>
                  ))}
                </div>
                {aiError && <p className="text-xs" role="alert">{aiError}</p>}
                {aiDsl && (
                  <div className="space-y-2">
                    {aiExpl && <p className="text-[11px] italic" style={{ color:'var(--text-3)' }}>{aiExpl}</p>}
                    <pre className="rounded-xl p-3 text-[11px] font-mono overflow-x-auto max-h-52 whitespace-pre-wrap"
                      style={{ background:'var(--bg-0)', border:'1px solid var(--border)', color:'var(--text-1)' }}>
                      {aiDsl}
                    </pre>
                    <div className="flex gap-2">
                      <button onClick={() => acceptAiDsl(false)} className="g-btn g-btn-primary text-xs">
                        <Check className="h-3.5 w-3.5" /> Use this DSL
                      </button>
                      <button onClick={() => acceptAiDsl(true)} className="g-btn g-btn-ghost text-xs">
                        <Play className="h-3.5 w-3.5" /> Use &amp; Run
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Agg Builder */}
            {showAggBuilder && (
              <div className="g-card p-4">
                <div className="flex items-center gap-2 mb-3">
                  <Layers className="h-3.5 w-3.5" style={{ color:'var(--accent)' }} />
                  <p className="text-xs font-semibold" style={{ color:'var(--text-1)' }}>Aggregation Builder</p>
                  <button onClick={() => setShowAggBuilder(false)} className="g-btn g-btn-ghost text-sm py-0.5 px-1.5 ml-auto" style={{ color:'var(--text-3)' }} title="Close">×</button>
                </div>
                <div className="grid grid-cols-3 gap-2">
                  {AGG_TEMPLATES.map(a => (
                    <button key={a.key}
                      onClick={() => {
                        try {
                          const parsed = JSON.parse(activeTab.dsl);
                          parsed.aggs = { ...(parsed.aggs ?? {}), [a.key]: a.agg };
                          updateTab(activeTabId, { dsl: JSON.stringify(parsed, null, 2) });
                        } catch {}
                        setShowAggBuilder(false);
                      }}
                      className="text-left px-3 py-2.5 rounded-xl hover:opacity-80 transition-opacity"
                      style={{ background:'var(--glass-bg)', border:'1px solid var(--border)' }}>
                      <p className="text-[11px] font-medium" style={{ color:'var(--text-1)' }}>{a.name}</p>
                      <p className="text-[9px] font-mono mt-0.5 truncate" style={{ color:'var(--text-3)' }}>{a.key}</p>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {/* DSL Editor */}
            <div className="g-card overflow-hidden">
              <div className="flex items-center gap-2 px-4 py-2" style={{ borderBottom:'1px solid var(--border)' }}>
                <Code2 className="h-3.5 w-3.5" style={{ color:'var(--text-3)' }} />
                <span className="text-[11px] font-medium" style={{ color:'var(--text-2)' }}>Elasticsearch DSL</span>
                {!isValidDSL && (
                  <span className="text-[10px] px-2 py-0.5 rounded"
                    style={{ background:'rgba(248,81,73,0.1)', color:'var(--red)', border:'1px solid rgba(248,81,73,0.3)' }}>
                    Invalid JSON
                  </span>
                )}
                <div className="flex-1" />
                <button onClick={() => void copyText(activeTab.dsl, setCopied)}
                  className="g-btn g-btn-ghost text-[10px] py-0.5 px-2">
                  {copied === 'copied' ? 'Copied' : copied === 'failed' ? 'Copy failed' : 'Copy'}
                </button>
                <button onClick={() => updateTab(activeTabId, { dsl: DEFAULT_DSL })}
                  className="g-btn g-btn-ghost text-[10px] py-0.5 px-2" title="Reset to default">
                  Reset
                </button>
              </div>
              <textarea
                id="es-query-dsl"
                name="dsl"
                aria-label="Query DSL"
                value={activeTab.dsl}
                onChange={e => updateTab(activeTabId, { dsl: e.target.value })}
                spellCheck={false}
                className="w-full font-mono text-xs resize-none"
                style={{ minHeight:280, background:'var(--bg-0)', color:'var(--text-1)', padding:'12px 16px', outline:'none', border:'none', lineHeight:1.6 }}
              />
            </div>

            {/* Error */}
            {error && (
              <div role="alert" className="flex items-start gap-2 px-4 py-3 rounded-xl text-xs"
                style={{ background:'rgba(248,81,73,0.08)', color:'var(--red)', border:'1px solid rgba(248,81,73,0.25)' }}>
                <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
                <p className="font-mono">{error}</p>
              </div>
            )}

            {/* Results */}
            {result && !result.error && (
              <div className="g-card overflow-hidden">
                {/* Stats bar */}
                <div className="flex flex-wrap items-center gap-4 px-4 py-2.5"
                  style={{ borderBottom:'1px solid var(--border)', background:'var(--glass-bg)' }}>
                  {[
                    { label:'Hits',    val:`${displayTotal(result)} (${result.hits.hits.length} shown)` },
                    { label:'Time',    val:`${result.took}ms`, color:'var(--accent)' },
                    { label:'Shards',  val:`${result._shards?.successful ?? '?'}/${result._shards?.total ?? '?'}` },
                    { label:'Timeout', val:result.timed_out ? 'YES' : 'No', color:result.timed_out?'var(--red)':undefined },
                  ].map(s => (
                    <div key={s.label} className="flex items-center gap-1.5 text-[11px]">
                      <span style={{ color:'var(--text-3)' }}>{s.label}:</span>
                      <span className="font-mono font-semibold" style={{ color:s.color??'var(--text-1)' }}>{s.val}</span>
                    </div>
                  ))}
                  <div className="flex-1" />
                  <button onClick={() => setShowRestAPI(true)} className="g-btn g-btn-ghost text-[10px] py-1">
                    <Terminal className="h-3 w-3" /> API Code
                  </button>
                  <button onClick={() => exportData('csv')} disabled={hits.length === 0} className="g-btn g-btn-ghost text-[10px] py-1 disabled:opacity-40">
                    <Download className="h-3 w-3" /> CSV
                  </button>
                  <button onClick={() => exportData('json')} disabled={hits.length === 0} className="g-btn g-btn-ghost text-[10px] py-1 disabled:opacity-40">
                    <FileJson className="h-3 w-3" /> JSON
                  </button>
                </div>

                {execution?.submitted && (execution.submitted.dsl !== activeTab.dsl || execution.submitted.index !== activeTab.index) && (
                  <p role="status" className="px-4 py-2 text-xs">Showing results from this tab’s last run.</p>
                )}
                {(result.timed_out || !!result._shards?.failed) && (
                  <p role="status" className="px-4 py-2 text-xs">Elasticsearch returned partial results.</p>
                )}

                {/* Result tabs */}
                <div className="flex items-center justify-between px-4" style={{ borderBottom:'1px solid var(--border)' }}>
                  <div className="xc-tabs border-b-0">
                    {([
                      { id:'hits',  label:'Hits',        Icon:Table2,     count:hits.length },
                      { id:'json',  label:'Raw JSON',     Icon:Braces,     count:0 },
                      { id:'aggs',  label:'Aggregations', Icon:Activity,   count:aggs?Object.keys(aggs).length:0 },
                      { id:'chart', label:'Chart',        Icon:DatabaseZap, count:0 },
                    ] as const).map(t => (
                      <button key={t.id} onClick={() => setResultTab(t.id)}
                        className={`xc-tab ${resultTab===t.id ? 'xc-tab-active' : ''}`}>
                        <t.Icon className="h-3.5 w-3.5" />
                        {t.label}
                        {t.count > 0 && <span className="text-[10px] opacity-65 tabular-nums">{t.count}</span>}
                      </button>
                    ))}
                  </div>
                  {resultTab === 'hits' && (
                    <button onClick={() => setShowColMenu(v => !v)} className="g-btn g-btn-ghost text-[10px] py-1 mr-2">
                      <Filter className="h-3 w-3" /> Columns
                    </button>
                  )}
                </div>

                {/* Column chooser */}
                {showColMenu && resultTab === 'hits' && (
                  <div className="flex flex-wrap gap-2 px-4 py-3" style={{ borderBottom:'1px solid var(--border)', background:'var(--glass-bg)' }}>
                    {allCols.map(col => (
                      <button key={col}
                        onClick={() => setHiddenCols(s => { const n=new Set(s); n.has(col)?n.delete(col):n.add(col); return n; })}
                        className="text-[10px] px-2 py-0.5 rounded-full font-mono transition-colors"
                        style={{ background:hiddenCols.has(col)?'var(--glass-bg)':'var(--accent-glow)', color:hiddenCols.has(col)?'var(--text-3)':'var(--accent)', border:`1px solid ${hiddenCols.has(col)?'var(--border)':'var(--accent-border)'}`, opacity:hiddenCols.has(col)?0.5:1 }}>
                        {col}
                      </button>
                    ))}
                    <button onClick={() => setHiddenCols(new Set())} className="text-[10px] px-2 py-0.5 underline" style={{ color:'var(--text-3)' }}>
                      Show all
                    </button>
                  </div>
                )}

                {/* Results body */}
                <div className="max-h-[520px] overflow-y-auto">
                  {resultTab === 'hits' && !hits.length && (
                    <div className="py-16 text-center">
                      <Database className="h-8 w-8 mx-auto mb-2 opacity-20" style={{ color:'var(--text-3)' }} />
                      <p className="text-sm" style={{ color:'var(--text-3)' }}>No documents matched</p>
                    </div>
                  )}
                  {resultTab === 'hits' && hits.length > 0 && (
                    <>
                      <div className="flex items-center gap-2 px-4 py-1.5 sticky top-0"
                        style={{ background:'var(--bg-1)', borderBottom:'1px solid var(--border)', zIndex:5 }}>
                        <span className="w-8 shrink-0" />
                        <span className="w-3 shrink-0" />
                        {allCols.filter(c => !hiddenCols.has(c)).slice(0,6).map(col => (
                          <button key={col}
                            onClick={() => { if (sortField===col) setSortDir(d => d==='asc'?'desc':'asc'); else { setSortField(col); setSortDir('asc'); } }}
                            className="flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider shrink-0"
                            style={{ color:sortField===col?'var(--accent)':'var(--text-3)' }}>
                            {col.split('.').pop()}
                            <ArrowUpDown className="h-2.5 w-2.5 opacity-60" />
                          </button>
                        ))}
                        <span className="ml-auto text-[10px] shrink-0" style={{ color:'var(--text-3)' }}>_score</span>
                      </div>
                      {hits.map((h, i) => (
                        <HitRow key={`${h._id}-${i}`} hit={h} idx={i}
                          hiddenCols={hiddenCols} allCols={allCols} />
                      ))}
                    </>
                  )}
                  {resultTab === 'json' && (
                    <pre className="p-4 text-[11px] font-mono overflow-x-auto" style={{ color:'var(--text-1)' }}>
                      {JSON.stringify(result, null, 2)}
                    </pre>
                  )}
                  {resultTab === 'aggs' && aggs && <AggsView aggs={aggs} />}
                  {resultTab === 'aggs' && !aggs && (
                    <div className="py-12 text-center">
                      <Activity className="h-8 w-8 mx-auto mb-2 opacity-20" style={{ color:'var(--text-3)' }} />
                      <p className="text-sm" style={{ color:'var(--text-3)' }}>Add an <code className="font-mono">aggs</code> block to your DSL</p>
                    </div>
                  )}
                  {resultTab === 'chart' && aggs && <ChartView aggs={aggs} />}
                  {resultTab === 'chart' && !aggs && (
                    <div className="py-12 text-center">
                      <DatabaseZap className="h-8 w-8 mx-auto mb-2 opacity-20" style={{ color:'var(--text-3)' }} />
                      <p className="text-sm" style={{ color:'var(--text-3)' }}>No aggregations available to chart</p>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Index Explorer */}
        <div className="g-card overflow-hidden">
          <button className="w-full flex items-center gap-2 px-4 py-3 hover:bg-[var(--glass-hover)] transition-colors"
            onClick={() => setShowIndexExp(v => !v)} aria-expanded={showIndexExp}>
            <Server className="h-3.5 w-3.5" style={{ color:'var(--text-3)' }} />
            <span className="text-xs font-semibold" style={{ color:'var(--text-2)' }}>
              Index Explorer ({indices.length} indices)
            </span>
            <div className="flex-1" />
            {showIndexExp
              ? <ChevronUp   className="h-3.5 w-3.5" style={{ color:'var(--text-3)' }} />
              : <ChevronDown className="h-3.5 w-3.5" style={{ color:'var(--text-3)' }} />}
          </button>
          {showIndexExp && (
            <div className="overflow-x-auto">
              {indexError && <p role="alert" className="px-4 py-2 text-xs">{indexError}</p>}
              {!indexError && !indices.length && <p className="px-4 py-2 text-xs">No tenant indices are available.</p>}
              <table className="g-table w-full text-xs">
                <thead className="g-thead">
                  <tr style={{ borderTop:'1px solid var(--border)', borderBottom:'1px solid var(--border)' }}>
                    {['Health','Index','Status','Docs','Size','Pri','Rep',''].map(h => (
                      <th key={h} className="text-left px-4 py-2 text-[10px] font-semibold uppercase tracking-wider"
                        style={{ color:'var(--text-3)' }}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {indices.map(idx => (
                    <tr key={idx.index} className="g-tr">
                      <td className="px-4 py-2.5">
                        <span className="h-2 w-2 rounded-full inline-block" style={{ background:hColor(idx.health) }} />
                      </td>
                      <td className="px-4 py-2.5 font-mono" style={{ color:'var(--accent)' }}>{idx.index}</td>
                      <td className="px-4 py-2.5">
                        <span className="text-[10px] px-1.5 py-0.5 rounded"
                          style={{ background:'var(--glass-bg)', color:'var(--text-3)', border:'1px solid var(--border)' }}>
                          {idx.status || '—'}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 tabular-nums" style={{ color:'var(--text-2)' }}>
                        {idx.docs_count ? Number(idx.docs_count).toLocaleString() : '—'}
                      </td>
                      <td className="px-4 py-2.5" style={{ color:'var(--text-2)' }}>{idx.store_size}</td>
                      <td className="px-4 py-2.5" style={{ color:'var(--text-3)' }}>{idx.pri ?? '—'}</td>
                      <td className="px-4 py-2.5" style={{ color:'var(--text-3)' }}>{idx.rep ?? '—'}</td>
                      <td className="px-4 py-2.5">
                        <div className="flex items-center gap-2">
                          <button
                            onClick={() => updateTab(activeTabId, { index: idx.index })}
                            className="text-[10px] px-2 py-0.5 rounded transition-colors"
                            style={{ background:activeTab.index===idx.index?'var(--accent-glow)':'var(--glass-bg)', color:activeTab.index===idx.index?'var(--accent)':'var(--text-3)', border:`1px solid ${activeTab.index===idx.index?'var(--accent-border)':'var(--border)'}` }}>
                            {activeTab.index===idx.index ? 'selected' : 'use'}
                          </button>
                          <button onClick={() => { updateTab(activeTabId, { index: idx.index }); setSidebarTab('fields'); }}
                            className="text-[10px] px-2 py-0.5 rounded"
                            style={{ background:'var(--glass-bg)', color:'var(--text-3)', border:'1px solid var(--border)' }}>
                            mapping
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Save modal */}
      {showSave && (
        <div className="g-modal-backdrop" onClick={() => setShowSave(false)}>
          <div className="g-modal" style={{ maxWidth:400 }} onClick={e => e.stopPropagation()}>
            <div className="flex items-center justify-between p-5" style={{ borderBottom:'1px solid var(--border)' }}>
              <h2 className="text-sm font-semibold" style={{ color:'var(--text-1)' }}>Save Query</h2>
              <button onClick={() => setShowSave(false)} className="g-btn g-btn-ghost text-sm py-0.5 px-1.5" style={{ color:'var(--text-3)' }} title="Close">×</button>
            </div>
            <div className="p-5 space-y-3">
              <div>
                <label className="text-xs mb-1 block" style={{ color:'var(--text-3)' }}>Name</label>
                <input id="es-query-save-name" name="saveName" autoFocus value={saveName} onChange={e => setSaveName(e.target.value)}
                  onKeyDown={e => e.key==='Enter' && doSave()}
                  placeholder="e.g. SSH Brute Force Hunt" className="g-input w-full" />
              </div>
              <div>
                <label className="text-xs mb-1 block" style={{ color:'var(--text-3)' }}>Folder</label>
                <select id="es-query-save-folder" name="saveFolder" value={saveFolder} onChange={e => setSaveFolder(e.target.value)} className="g-select w-full text-xs">
                  {['Personal','Threat Hunting','Incident Response','Detection Engineering','Compliance','Daily','Shared'].map(f => (
                    <option key={f}>{f}</option>
                  ))}
                </select>
              </div>
              <p className="text-[11px]" style={{ color:'var(--text-3)' }}>Saved in this browser.</p>
              {savedError && <p className="text-xs" role="alert">{savedError}</p>}
            </div>
            <div className="flex gap-3 px-5 pb-5">
              <button onClick={() => setShowSave(false)} className="g-btn g-btn-ghost flex-1 justify-center">Cancel</button>
              <button onClick={doSave} disabled={!saveName.trim()} className="g-btn g-btn-primary flex-1 justify-center">
                <Save className="h-3.5 w-3.5" /> Save
              </button>
            </div>
          </div>
        </div>
      )}

      {/* REST API Generator modal */}
      {showRestAPI && (
        <div className="g-modal-backdrop" onClick={() => setShowRestAPI(false)}>
          <div className="g-modal" style={{ maxWidth:620 }} onClick={e => e.stopPropagation()}>
            <div className="flex items-center justify-between px-5 py-4" style={{ borderBottom:'1px solid var(--border)' }}>
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4" style={{ color:'var(--accent)' }} />
                <h2 className="text-sm font-semibold" style={{ color:'var(--text-1)' }}>REST API Code Generator</h2>
              </div>
              <button onClick={() => setShowRestAPI(false)} className="g-btn g-btn-ghost text-sm py-0.5 px-1.5" style={{ color:'var(--text-3)' }} title="Close">×</button>
            </div>
            <div className="p-5 space-y-4">
              <div className="flex gap-2">
                {(['curl','python','js'] as const).map(l => (
                  <button key={l} onClick={() => setRestLang(l)}
                    className="text-xs px-3 py-1 rounded-lg transition-colors"
                    style={{ background:restLang===l?'var(--accent)':'var(--glass-bg)', color:restLang===l?'var(--primary-foreground)':'var(--text-2)', border:'1px solid var(--border)' }}>
                    {l === 'js' ? 'JavaScript' : l === 'python' ? 'Python' : 'cURL'}
                  </button>
                ))}
              </div>
              <div className="relative group">
                <pre className="rounded-xl p-4 text-[11px] font-mono overflow-x-auto max-h-80 whitespace-pre-wrap break-all"
                  style={{ background:'var(--bg-0)', border:'1px solid var(--border)', color:'var(--text-1)' }}>
                  {tryGenCode(codeTab.index, codeTab.dsl, restLang, host)}
                </pre>
                <button
                  onClick={() => void copyText(tryGenCode(codeTab.index, codeTab.dsl, restLang, host), setCopied)}
                  className="absolute top-2 right-2 px-2 py-1 rounded text-[10px] opacity-0 group-hover:opacity-100 transition-opacity"
                  style={{ background:'var(--glass-bg)', border:'1px solid var(--border)', color: copied === 'copied' ? 'var(--green)' : 'var(--text-3)' }}>
                  {copied === 'copied' ? 'Copied' : copied === 'failed' ? 'Copy failed' : 'Copy'}
                </button>
              </div>
              <p className="text-[11px]" style={{ color:'var(--text-3)' }}>
                {restLang === 'js' ? 'Run this from the dashboard while signed in.' : 'Set XCLOAK_API_TOKEN to an analyst API key or access token.'}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Explain modal */}
      {showExplain && (
        <div className="g-modal-backdrop" onClick={() => setShowExplain(false)}>
          <div className="g-modal" style={{ maxWidth:560 }} onClick={e => e.stopPropagation()}>
            <div className="flex items-center justify-between px-5 py-4" style={{ borderBottom:'1px solid var(--border)' }}>
              <div className="flex items-center gap-2">
                <Lightbulb className="h-4 w-4" style={{ color:'var(--yellow)' }} />
                <h2 className="text-sm font-semibold" style={{ color:'var(--text-1)' }}>Query Explain</h2>
              </div>
              <button onClick={() => setShowExplain(false)} className="g-btn g-btn-ghost text-sm py-0.5 px-1.5" style={{ color:'var(--text-3)' }} title="Close">×</button>
            </div>
            {explainError ? (
              <p role="alert" className="p-5 text-xs">{explainError}</p>
            ) : !explainResult ? (
              <div className="py-10 text-center">
                <RefreshCw className="h-5 w-5 animate-spin mx-auto" style={{ color:'var(--text-3)' }} />
              </div>
            ) : (
              <div className="p-5 space-y-4 overflow-y-auto max-h-[70vh]">
                <p className="text-xs">{explainResult.source === 'static' ? 'General guidance' : 'AI guidance'}. Run the query to measure execution.</p>
                {([
                  ['Parsed Query',   JSON.stringify(explainResult.parsed_query, null, 2)],
                  ['Execution Plan', String(explainResult.execution_plan ?? '')],
                  ['Scoring',        String(explainResult.scoring ?? '')],
                  ['Analyzer',       String(explainResult.analyzer ?? '')],
                  ['Optimizations',  (Array.isArray(explainResult.optimizations) ? explainResult.optimizations : []).join('\n')],
                ] as [string,string][]).map(([label, val]) => (
                  <div key={label}>
                    <p className="text-[10px] font-bold uppercase tracking-wider mb-1.5" style={{ color:'var(--text-3)' }}>{label}</p>
                    <pre className="rounded-xl p-3 text-[11px] font-mono whitespace-pre-wrap break-all overflow-x-auto"
                      style={{ background:'var(--bg-0)', border:'1px solid var(--border)', color:'var(--text-1)' }}>
                      {val}
                    </pre>
                  </div>
                ))}
                {typeof explainResult.cost_estimate === 'object' && explainResult.cost_estimate !== null && (
                  <div className="grid grid-cols-3 gap-3">
                    {[
                      { label:'Docs Scanned',   val:String((explainResult.cost_estimate as Record<string,unknown>).docs_scanned ?? '?') },
                      { label:'Shards Queried', val:String((explainResult.cost_estimate as Record<string,unknown>).shards_queried ?? '?') },
                      { label:'Est. Time',      val:`${String((explainResult.cost_estimate as Record<string,unknown>).estimated_ms ?? '?')}ms` },
                    ].map(s => (
                      <div key={s.label} className="rounded-xl px-3 py-2.5 text-center"
                        style={{ background:'var(--glass-bg)', border:'1px solid var(--border)' }}>
                        <p className="text-[10px]" style={{ color:'var(--text-3)' }}>{s.label}</p>
                        <p className="text-base font-bold tabular-nums" style={{ color:'var(--accent)' }}>{s.val}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </RootLayout>
  );
}
