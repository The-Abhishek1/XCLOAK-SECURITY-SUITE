'use client';

import { useEffect, useState, useCallback, useMemo } from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { Modal } from '@/components/design-system';
import { useUser } from '@/context/UserContext';
import { insiderThreatAPI, casesAPI } from '@/lib/api';
import { timeAgo } from '@/lib/utils';
import Link from 'next/link';
import { Activity, AlertTriangle, BarChart2, Bot, Check, CheckCircle2, ChevronRight, Clock, Cloud, Crosshair, Download, Eye, FileText, Filter, GitBranch, Globe2, Layers, Loader2, LogOut, Plus, Printer, RefreshCw, Scale, Search, Shield, ShieldAlert, Star, Trash2, TrendingUp, Usb, UserX, Users, X, XCircle, Zap, Lock } from '@/lib/icon-stubs';

// ── Types ─────────────────────────────────────────────────────────────────────

interface InsiderScore {
  username: string; score: number; risk_level: string;
  contributors: Record<string, number>;
  alert_fired: boolean; score_date: string;
}

interface UserDetail {
  score_detail: InsiderScore;
  ueba_score: number;
  flags: string[];
  event_counts: Array<{ category: string; count: number }>;
  case_titles: string[];
  alert_count: number;
}

interface AIAnalysis {
  narrative: string;
  data_theft_risk: number;
  credential_abuse_risk: number;
  privilege_abuse_risk: number;
  compliance_risk: number;
  overall_insider_risk: number;
  key_indicators: string[];
  mitre_techniques: string[];
  recommendation: string;
  similar_cases: string;
}

interface PolicyViolation {
  id: number; username: string; event_type: string; severity: string;
  description: string; source_ip: string; detected_at: string; policy: string;
}

interface Policy {
  id: number; name: string; event_type: string;
  threshold: number; severity: string; enabled: boolean; created_at: string;
}

interface WatchEntry {
  username: string; category: string; added_at: string; added_by: string; score: number;
}

interface Analytics {
  active_cases: number; high_risk_count: number; insider_score: number;
  policy_violations: number; exfil_events: number; usb_events: number; cloud_uploads: number;
  top_users: InsiderScore[]; trend: Array<{ day: string; avg_score: number; count: number }>;
  top_violations: Array<{ event_type: string; count: number }>;
}

// ── Constants ─────────────────────────────────────────────────────────────────

const RISK_COLOR = (score: number) =>
  score >= 80 ? 'var(--red)' : score >= 60 ? 'var(--orange)' : score >= 30 ? 'var(--yellow)' : 'var(--green)';

const RISK_LABEL = (score: number) =>
  score >= 80 ? 'Critical' : score >= 60 ? 'High' : score >= 30 ? 'Medium' : 'Low';

const RL_COLOR: Record<string, string> = {
  critical: 'var(--red)', high: 'var(--orange)', medium: 'var(--yellow)', low: 'var(--green)',
};

const SEV_COLOR: Record<string, string> = {
  critical: 'var(--red)', high: 'var(--orange)', medium: 'var(--yellow)', low: 'var(--green)', info: 'var(--text-3)',
};

const MITRE_COLORS = ['var(--red)', 'var(--orange)', 'var(--yellow)', 'var(--accent)', 'var(--green)'];

const WATCH_CATEGORIES = ['Executive', 'Finance', 'HR', 'Developer', 'Contractor', 'Departing Employee', 'Privileged User', 'Third-Party', 'General'];

const CONTRIB_META: Record<string, { label: string; max: number; color: string }> = {
  off_hours_auth:     { label: 'Off-Hours Auth',       max: 20, color: 'var(--orange)' },
  failed_auth:        { label: 'Failed Auth',           max: 15, color: 'var(--red)' },
  data_exfil:         { label: 'Data Exfiltration',    max: 25, color: 'var(--red)' },
  sensitive_access:   { label: 'Sensitive Access',     max: 15, color: 'var(--yellow)' },
  privesc_attempt:    { label: 'Priv Escalation',      max: 15, color: 'var(--orange)' },
  anomalous_location: { label: 'Anomalous Location',   max: 10, color: 'var(--yellow)' },
};

// ── Small helpers ─────────────────────────────────────────────────────────────

function RiskGauge({ score }: { score: number }) {
  const color = RISK_COLOR(score);
  const circ = 2 * Math.PI * 36;
  const offset = circ * (1 - score / 100);
  return (
    <div className="relative h-24 w-24 shrink-0">
      <svg className="h-24 w-24 -rotate-90" viewBox="0 0 80 80">
        <circle cx="40" cy="40" r="36" fill="none" strokeWidth="8" stroke="var(--border)" />
        <circle cx="40" cy="40" r="36" fill="none" strokeWidth="8"
          stroke={color} strokeLinecap="round" strokeDasharray={circ} strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 0.8s ease' }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-2xl font-bold tabular-nums" style={{ color }}>{score}</span>
        <span className="text-[9px] font-semibold" style={{ color: 'var(--text-3)' }}>/100</span>
      </div>
    </div>
  );
}

function RiskBadge({ score, level }: { score?: number; level?: string }) {
  const s = score ?? 0;
  const l = level ?? RISK_LABEL(s);
  const color = RL_COLOR[l.toLowerCase()] ?? RISK_COLOR(s);
  return (
    <span className="text-[10px] px-2 py-0.5 rounded font-bold"
      style={{ background: `${color}18`, color, border: `1px solid ${color}44` }}>
      {l}
    </span>
  );
}

function FlagChip({ flag }: { flag: string }) {
  return (
    <span className="text-[9px] px-1.5 py-0.5 rounded font-medium capitalize"
      style={{ background: 'var(--orange)18', color: 'var(--orange)', border: '1px solid var(--orange)33' }}>
      {flag.replace(/_/g, ' ')}
    </span>
  );
}

function SectionHeader({ icon: Icon, title, action }: { icon: any; title: string; action?: React.ReactNode }) {
  return (
    <div className="flex items-center gap-2 px-4 py-2.5 shrink-0"
      style={{ borderBottom: '1px solid var(--border)', background: 'var(--glass-bg)' }}>
      <Icon className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--accent)' }} />
      <span className="text-[10px] font-bold uppercase tracking-wider flex-1" style={{ color: 'var(--text-3)' }}>{title}</span>
      {action}
    </div>
  );
}

function Spinner() {
  return <Loader2 className="h-4 w-4 animate-spin mx-auto" style={{ color: 'var(--text-3)' }} />;
}

function Empty({ icon: Icon, text }: { icon: any; text: string }) {
  return (
    <div className="py-8 text-center space-y-2">
      <Icon className="h-7 w-7 mx-auto opacity-15" style={{ color: 'var(--text-3)' }} />
      <p className="text-xs" style={{ color: 'var(--text-3)' }}>{text}</p>
    </div>
  );
}

// ── Risk Score Breakdown ──────────────────────────────────────────────────────

function RiskBreakdown({ detail, ai }: { detail: UserDetail | null; ai: AIAnalysis | null }) {
  if (!detail) return <div className="p-4"><Spinner /></div>;
  const sd = detail.score_detail;
  const aiMetrics = ai ? [
    { label: 'Data Theft Risk',      val: ai.data_theft_risk,        color: 'var(--red)' },
    { label: 'Credential Abuse',     val: ai.credential_abuse_risk,  color: 'var(--orange)' },
    { label: 'Privilege Abuse',      val: ai.privilege_abuse_risk,   color: 'var(--yellow)' },
    { label: 'Compliance Risk',      val: ai.compliance_risk,        color: 'var(--accent)' },
    { label: 'Overall Insider Risk', val: ai.overall_insider_risk,   color: RL_COLOR[sd.risk_level] ?? 'var(--text-2)' },
  ] : [];

  return (
    <div className="p-4 space-y-4">
      <div className="flex items-center gap-4">
        <RiskGauge score={sd.score} />
        <div className="flex-1 space-y-1.5">
          <div>
            <p className="text-lg font-bold" style={{ color: RL_COLOR[sd.risk_level] ?? 'var(--text-1)' }}>
              {sd.risk_level?.toUpperCase()} RISK
            </p>
            <p className="text-xs" style={{ color: 'var(--text-3)' }}>
              Score date: {sd.score_date}
              {sd.alert_fired && <span className="ml-2 text-[10px] px-1.5 py-0.5 rounded" style={{ background: 'var(--red)18', color: 'var(--red)' }}>Alert Fired</span>}
            </p>
          </div>
          <div className="flex flex-wrap gap-1">
            {(detail.flags ?? []).map(f => <FlagChip key={f} flag={f} />)}
          </div>
        </div>
      </div>

      <div className="space-y-2">
        <p className="text-[10px] font-bold uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>Signal Breakdown</p>
        {Object.entries(CONTRIB_META).map(([key, meta]) => {
          const val = (sd.contributors?.[key] ?? 0) as number;
          const pct = (val / meta.max) * 100;
          return (
            <div key={key}>
              <div className="flex items-center justify-between mb-0.5">
                <span className="text-[11px]" style={{ color: 'var(--text-2)' }}>{meta.label}</span>
                <span className="text-[10px] font-mono" style={{ color: val > 0 ? meta.color : 'var(--text-3)' }}>{val}/{meta.max}</span>
              </div>
              <div className="h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--border)' }}>
                <div className="h-full rounded-full" style={{ width: `${pct}%`, background: meta.color }} />
              </div>
            </div>
          );
        })}
      </div>

      {aiMetrics.length > 0 && (
        <div className="space-y-2 pt-2" style={{ borderTop: '1px solid var(--border)' }}>
          <p className="text-[10px] font-bold uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>AI Risk Breakdown</p>
          {aiMetrics.map(m => (
            <div key={m.label}>
              <div className="flex items-center justify-between mb-0.5">
                <span className="text-[11px]" style={{ color: 'var(--text-2)' }}>{m.label}</span>
                <span className="text-[10px] font-bold font-mono" style={{ color: m.color }}>{m.val}</span>
              </div>
              <div className="h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--border)' }}>
                <div className="h-full rounded-full" style={{ width: `${m.val}%`, background: m.color }} />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// ── Timeline feed ─────────────────────────────────────────────────────────────

const ET_ICONS: Record<string, any> = {
  failed_login: XCircle, login: CheckCircle2, off_hours_login: Clock,
  priv_escalation: TrendingUp, usb_copy: Usb, cloud_upload: Cloud,
  exfiltration: Download, sensitive_file: FileText, source_code: GitBranch,
  mass_file_access: Layers, mass_file_deletion: Trash2, print: Printer,
  analyst_action: Shield, legal_hold: Scale, rare_network: Globe2,
  brute_force: Zap, encryption: Lock,
};

function TimelineFeed({ events, loading }: { events: any[]; loading: boolean }) {
  if (loading) return <div className="p-6"><Spinner /></div>;
  if (events.length === 0) return <Empty icon={Clock} text="No events." />;
  return (
    <div className="relative px-4 py-3 space-y-3">
      <div className="absolute left-6 top-0 bottom-0 w-px" style={{ background: 'var(--border)' }} />
      {events.map((ev, i) => {
        const Icon = ET_ICONS[ev.event_type] ?? Activity;
        const color = SEV_COLOR[ev.severity] ?? 'var(--text-3)';
        return (
          <div key={i} className="relative pl-5">
            <div className="absolute left-0 top-0.5 h-4 w-4 rounded-full flex items-center justify-center"
              style={{ background: `${color}18`, border: `1px solid ${color}44` }}>
              <Icon className="h-2.5 w-2.5" style={{ color }} />
            </div>
            <div className="flex items-start justify-between gap-2">
              <div>
                <span className="text-[10px] font-bold uppercase" style={{ color: 'var(--text-3)' }}>
                  {ev.event_type?.replace(/_/g, ' ')}
                </span>
                {ev.source_ip && <span className="text-[10px] ml-2 font-mono" style={{ color: 'var(--text-3)' }}>from {ev.source_ip}</span>}
                <p className="text-xs mt-0.5" style={{ color: 'var(--text-1)' }}>{ev.description}</p>
              </div>
              <span className="text-[10px] shrink-0" style={{ color: 'var(--text-3)' }}>{timeAgo(ev.detected_at)}</span>
            </div>
          </div>
        );
      })}
    </div>
  );
}

// ── Behavioral Indicators ─────────────────────────────────────────────────────
// DataExfilCard, USBCloudCard, and SensitiveAccessCard were removed outright —
// every check in all three (USB copy, cloud upload, mass file access/deletion,
// source code access, exfiltration, encryption, print jobs, HR/finance/payroll/
// credential access, etc.) referenced event types or profile flags that
// services/ueba_service.go (the only place UEBAEvent/UserRiskProfile.Flags
// are ever constructed) never produces — confirmed by grepping every
// `EventType:`/`flags = append` in that file. Those "policies" exist as
// configuration (see insider_threat_enterprise.go's default policy list) but
// nothing in the agent or backend actually collects USB/cloud-upload/print/
// file-access telemetry to trigger them, so the checks could never fire.
// This card is trimmed to the 4 indicators backed by a real signal.
function BehavioralIndicatorsCard({ events, detail }: { events: any[]; detail: UserDetail | null }) {
  const evTypes = new Set(events.map(e => e.event_type));
  const indicators = [
    { label: 'Working Outside Normal Hours', detected: evTypes.has('off_hours_login'), color: 'var(--orange)' },
    { label: 'Repeated Policy Violations',   detected: (detail?.event_counts?.length ?? 0) > 3, color: 'var(--orange)' },
    { label: 'Privileged User Activity',     detected: evTypes.has('priv_escalation') || evTypes.has('sudo'), color: 'var(--red)' },
    { label: 'Brute Force Attempt',          detected: evTypes.has('brute_force'), color: 'var(--red)' },
  ];
  const triggered = indicators.filter(i => i.detected);
  return (
    <div className="p-3">
      {triggered.length === 0
        ? <p className="text-xs py-4 text-center" style={{ color: 'var(--text-3)' }}>No behavioral indicators — within normal baseline.</p>
        : (
          <div className="grid grid-cols-2 gap-1.5">
            {triggered.map(ind => (
              <div key={ind.label} className="flex items-center gap-1.5 rounded-lg px-2.5 py-1.5"
                style={{ background: `${ind.color}10`, border: `1px solid ${ind.color}33` }}>
                <AlertTriangle className="h-3 w-3 shrink-0" style={{ color: ind.color }} />
                <span className="text-[10px]" style={{ color: 'var(--text-1)' }}>{ind.label}</span>
              </div>
            ))}
          </div>
        )
      }
    </div>
  );
}

// ── Evidence Panel ────────────────────────────────────────────────────────────

function EvidencePanel({ detail, events }: { detail: UserDetail | null; events: any[] }) {
  const evidenceItems = [
    ...events.slice(0, 5).map(e => ({
      type: 'UEBA Event', title: e.event_type?.replace(/_/g, ' '), desc: e.description,
      time: e.detected_at, icon: Activity, color: SEV_COLOR[e.severity] ?? 'var(--text-3)',
    })),
    ...(detail?.case_titles ?? []).map(t => ({
      type: 'Case', title: t, desc: 'Linked investigation case',
      time: new Date().toISOString(), icon: Scale, color: 'var(--accent)',
    })),
  ];
  if (evidenceItems.length === 0) return <Empty icon={FileText} text="No evidence collected yet." />;
  return (
    <div className="p-3 space-y-2">
      <p className="text-[10px]" style={{ color: 'var(--text-3)' }}>Evidence items automatically collected from UEBA + cases. Legal hold preserves integrity.</p>
      {evidenceItems.map((item, i) => (
        <div key={i} className="flex items-start gap-2.5 rounded-lg px-3 py-2"
          style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)' }}>
          <div className="h-6 w-6 rounded-lg flex items-center justify-center shrink-0"
            style={{ background: `${item.color}18`, border: `1px solid ${item.color}44` }}>
            <item.icon className="h-3.5 w-3.5" style={{ color: item.color }} />
          </div>
          <div className="flex-1 min-w-0">
            <p className="text-[10px] font-bold uppercase" style={{ color: 'var(--text-3)' }}>{item.type}</p>
            <p className="text-xs font-medium truncate capitalize" style={{ color: 'var(--text-1)' }}>{item.title}</p>
            <p className="text-[10px] truncate" style={{ color: 'var(--text-3)' }}>{item.desc}</p>
          </div>
          <span className="text-[9px] shrink-0" style={{ color: 'var(--text-3)' }}>{timeAgo(item.time)}</span>
        </div>
      ))}
    </div>
  );
}

// ── AI Analysis Panel ─────────────────────────────────────────────────────────

function AIAnalysisPanel({ username, canWrite, onResult }: { username: string; canWrite: boolean; onResult: (ai: AIAnalysis) => void }) {
  const [ai,       setAi]       = useState<AIAnalysis | null>(null);
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState('');

  const run = async () => {
    if (!canWrite || loading) return;
    setLoading(true); setError(''); setAi(null);
    try {
      const r = await insiderThreatAPI.aiAnalysis(username);
      const data = r.data as AIAnalysis;
      setAi(data);
      onResult(data);
    } catch { setError('AI analysis unavailable'); }
    finally { setLoading(false); }
  };

  return (
    <div className="p-4 space-y-3">
      {loading && <div className="flex justify-center py-4"><Spinner /></div>}
      {error && <p role="alert" className="text-xs" style={{ color: 'var(--red)' }}>{error}</p>}
      {!loading && !ai && (
        <div className="text-center py-6 space-y-2">
          <Bot className="h-8 w-8 mx-auto opacity-15" style={{ color: 'var(--accent)' }} />
          <p className="text-xs" style={{ color: 'var(--text-3)' }}>
            {canWrite ? 'AI will analyze patterns, compare with peers, and flag insider threat indicators.' : 'AI risk analysis requires analyst or admin permissions.'}
          </p>
          {canWrite && <button onClick={run} className="g-btn g-btn-primary text-xs mx-auto">
            <Bot className="h-3.5 w-3.5" /> Run AI Risk Analysis
          </button>}
        </div>
      )}
      {ai && (
        <div className="space-y-3">
          <div className="rounded-xl p-3" style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)' }}>
            <p className="text-xs leading-relaxed italic" style={{ color: 'var(--text-1)' }}>"{ai.narrative}"</p>
          </div>
          {ai.key_indicators?.length > 0 && (
            <div>
              <p className="text-[10px] font-bold uppercase tracking-wider mb-1.5" style={{ color: 'var(--text-3)' }}>Key Indicators</p>
              {ai.key_indicators.map((ind, i) => (
                <div key={i} className="flex gap-2 text-xs py-1">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--orange)' }} />
                  <span style={{ color: 'var(--text-2)' }}>{ind}</span>
                </div>
              ))}
            </div>
          )}
          {ai.mitre_techniques?.length > 0 && (
            <div className="flex flex-wrap gap-2">
              {ai.mitre_techniques.map((t, i) => (
                <span key={t} className="text-[10px] px-2.5 py-1 rounded-lg font-mono font-medium"
                  style={{ background: `${MITRE_COLORS[i % MITRE_COLORS.length]}18`, color: MITRE_COLORS[i % MITRE_COLORS.length], border: `1px solid ${MITRE_COLORS[i % MITRE_COLORS.length]}44` }}>
                  {t}
                </span>
              ))}
            </div>
          )}
          {ai.recommendation && (
            <div className="rounded-xl p-3" style={{ background: 'var(--accent-glow)', border: '1px solid var(--accent-border)' }}>
              <p className="text-[10px] font-semibold mb-1" style={{ color: 'var(--text-3)' }}>Recommendation</p>
              <p className="text-xs" style={{ color: 'var(--accent)' }}>{ai.recommendation}</p>
            </div>
          )}
          {ai.similar_cases && (
            <div className="rounded-xl p-3" style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)' }}>
              <p className="text-[10px] font-semibold mb-1" style={{ color: 'var(--text-3)' }}>Similar Historical Pattern</p>
              <p className="text-xs" style={{ color: 'var(--text-2)' }}>{ai.similar_cases}</p>
            </div>
          )}
          {canWrite && <button onClick={run} className="g-btn g-btn-ghost text-[10px] w-full justify-center">
            <RefreshCw className="h-3 w-3" /> Re-analyze
          </button>}
        </div>
      )}
    </div>
  );
}

// ── Policy Violations Table ───────────────────────────────────────────────────

function PolicyViolationsPanel({ violations }: { violations: PolicyViolation[] }) {
  if (violations.length === 0) return <Empty icon={Shield} text="No policy violations in last 30 days." />;
  return (
    <div className="overflow-x-auto">
      <table className="g-table w-full text-xs">
        <thead className="g-thead">
          <tr style={{ borderBottom: '1px solid var(--border)' }}>
            {['Policy', 'Event', 'User', 'Time'].map(h => (
              <th key={h} className="text-left px-3 py-2 text-[10px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {violations.slice(0, 20).map((v, i) => (
            <tr key={i} style={{ borderBottom: '1px solid var(--border)' }}>
              <td className="px-3 py-2">
                <span className="text-[10px] px-1.5 py-0.5 rounded" style={{ background: `${SEV_COLOR[v.severity] ?? 'var(--text-3)'}18`, color: SEV_COLOR[v.severity] ?? 'var(--text-3)' }}>
                  {v.policy}
                </span>
              </td>
              <td className="px-3 py-2 font-mono text-[10px] capitalize" style={{ color: 'var(--text-2)' }}>
                {v.event_type.replace(/_/g, ' ')}
              </td>
              <td className="px-3 py-2 font-mono font-medium" style={{ color: 'var(--accent)' }}>{v.username}</td>
              <td className="px-3 py-2" style={{ color: 'var(--text-3)' }}>{timeAgo(v.detected_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ── Response Actions ──────────────────────────────────────────────────────────
// Same finding and fix as UEBA's ResponseActionsPanel: every action except
// Force Logout returned a canned success string with no real backend effect
// (no IdP call, no agent task, no legal-hold record, no playbook run) while
// logging a fake "completed" entry into the user's own timeline. Removed
// everything except the one action with a real effect.

function ResponseActionsPanel({ username, canWrite, onAction }: { username: string; canWrite: boolean; onAction: (msg: string) => void }) {
  const [running, setRunning] = useState(false);
  const [confirmLogout, setConfirmLogout] = useState(false);

  const dispatch = async () => {
    if (!canWrite || running) return;
    setRunning(true);
    try {
      const r = await insiderThreatAPI.responseAction(username, 'force_logout', {});
      onAction((r.data as any)?.result ?? 'force_logout dispatched');
    } catch { onAction('Action failed'); }
    finally { setRunning(false); }
  };

  if (!canWrite) {
    return <p className="p-4 text-xs" style={{ color: 'var(--text-3)' }}>Response actions require analyst or admin permissions.</p>;
  }

  return (
    <div className="p-3">
      <button onClick={() => setConfirmLogout(true)} disabled={running}
        className="flex items-center gap-2 rounded-lg px-3 py-2 text-left hover:bg-[var(--glass-hover)] transition-colors"
        style={{ background: 'var(--glass-bg)', border: '1px solid var(--red)33' }}>
        {running
          ? <Loader2 className="h-3.5 w-3.5 animate-spin shrink-0" style={{ color: 'var(--red)' }} />
          : <LogOut className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--red)' }} />}
        <div className="min-w-0">
          <p className="text-[10px] font-medium truncate" style={{ color: 'var(--text-1)' }}>Force Logout</p>
          <p className="text-[9px]" style={{ color: 'var(--text-3)' }}>Revoke all sessions</p>
        </div>
      </button>
      {confirmLogout && (
        <Modal open={confirmLogout} title={`Force logout ${username}?`} onClose={() => setConfirmLogout(false)}>
          <div className="space-y-4">
            <p className="text-xs" style={{ color: 'var(--text-2)' }}>
              This will immediately revoke all active sessions for <strong>{username}</strong>.
            </p>
            <div className="flex justify-end gap-2">
              <button type="button" className="g-btn g-btn-ghost text-xs" onClick={() => setConfirmLogout(false)}>Cancel</button>
              <button
                type="button"
                className="g-btn text-xs"
                style={{ background: 'rgba(248,81,73,0.14)', color: 'var(--red)', border: '1px solid rgba(248,81,73,0.35)' }}
                onClick={() => {
                  setConfirmLogout(false);
                  void dispatch();
                }}>
                Force Logout
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}

// ── Open Cases Panel ──────────────────────────────────────────────────────────

function OpenCasesPanel({ username, caseTitles, canWrite }: { username: string; caseTitles: string[]; canWrite: boolean }) {
  const [creating, setCreating] = useState(false);
  const [created, setCreated] = useState(false);
  const [error, setError] = useState('');

  const openCase = async () => {
    if (!canWrite || creating) return;
    setCreating(true);
    setError('');
    try {
      await casesAPI.create({
        title: `Insider Threat Investigation — ${username}`,
        description: `Automated case opened from insider threat monitoring for user ${username}.`,
        severity: 'high',
        status: 'open',
        phase: 'detection',
      });
      setCreated(true);
    } catch { setError('Could not open case.'); }
    finally { setCreating(false); }
  };

  return (
    <div className="p-4 space-y-3">
      {caseTitles.length === 0
        ? (
          <div className="text-center py-4 space-y-2">
            <Scale className="h-7 w-7 mx-auto opacity-15" style={{ color: 'var(--text-3)' }} />
            <p className="text-xs" style={{ color: 'var(--text-3)' }}>No open cases for this user.</p>
          </div>
        )
        : caseTitles.map((t, i) => (
          <div key={i} className="flex items-center gap-2.5 rounded-lg px-3 py-2.5"
            style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)' }}>
            <Scale className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--accent)' }} />
            <span className="text-xs flex-1 truncate" style={{ color: 'var(--text-1)' }}>{t}</span>
          </div>
        ))
      }
      {error && <p role="alert" className="text-xs" style={{ color: 'var(--red)' }}>{error}</p>}
      {canWrite && (created
        ? <p className="text-xs" style={{ color: 'var(--green)' }}>Case opened successfully.</p>
        : (
          <button onClick={openCase} disabled={creating} className="g-btn g-btn-primary text-xs w-full justify-center">
            {creating ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
            Open Insider Threat Case
          </button>
        )
      )}
      <Link href="/cases" className="g-btn g-btn-ghost text-xs w-full justify-center">
        <Eye className="h-3.5 w-3.5" /> View All Cases
      </Link>
    </div>
  );
}

// ── User Detail Panel ─────────────────────────────────────────────────────────

function UserDetailPanel({ score, canWrite, onClose }: { score: InsiderScore; canWrite: boolean; onClose: () => void }) {
  const [detail,     setDetail]     = useState<UserDetail | null>(null);
  const [timeline,   setTimeline]   = useState<any[]>([]);
  const [violations, setViolations] = useState<PolicyViolation[]>([]);
  const [aiResult,   setAiResult]   = useState<AIAnalysis | null>(null);
  const [loadingD,   setLoadingD]   = useState(true);
  const [loadingT,   setLoadingT]   = useState(true);
  const [loadingV,   setLoadingV]   = useState(true);
  const [toast,      setToast]      = useState<string | null>(null);

  const notify = (m: string) => { setToast(m); setTimeout(() => setToast(null), 3000); };

  useEffect(() => {
    setDetail(null); setTimeline([]); setViolations([]); setAiResult(null);
    setLoadingD(true); setLoadingT(true); setLoadingV(true);

    insiderThreatAPI.getUserDetail(score.username).then(r => setDetail(r.data)).catch(() => setDetail(null)).finally(() => setLoadingD(false));
    insiderThreatAPI.getUserTimeline(score.username).then(r => setTimeline(r.data?.events ?? [])).catch(() => setTimeline([])).finally(() => setLoadingT(false));
    insiderThreatAPI.getPolicyViolations(score.username).then(r => setViolations(r.data?.violations ?? [])).catch(() => setViolations([])).finally(() => setLoadingV(false));
  }, [score.username]);

  const CARD = 'g-card flex flex-col overflow-hidden';

  return (
    <div className="flex flex-col h-full overflow-y-auto" style={{ background: 'var(--bg-0)' }}>
      {toast && (
        <div className="fixed bottom-4 right-4 z-50 px-4 py-2 rounded-lg text-sm font-medium shadow-xl"
          style={{ background: 'var(--accent)', color: 'var(--primary-foreground)' }}>{toast}</div>
      )}

      {/* Header */}
      <div className="sticky top-0 z-30 flex items-center gap-3 px-4 py-3"
        style={{ background: 'var(--bg-1)', borderBottom: '1px solid var(--border)' }}>
        <div className="h-9 w-9 rounded-full flex items-center justify-center text-sm font-bold shrink-0"
          style={{ background: `${RL_COLOR[score.risk_level] ?? 'var(--text-3)'}22`, color: RL_COLOR[score.risk_level] ?? 'var(--text-3)', border: `1px solid ${RL_COLOR[score.risk_level] ?? 'var(--border)'}44` }}>
          {score.username.charAt(0).toUpperCase()}
        </div>
        <div className="flex-1 min-w-0">
          <p className="text-sm font-bold" style={{ color: 'var(--text-1)' }}>{score.username}</p>
          <p className="text-[11px]" style={{ color: 'var(--text-3)' }}>Score: {score.score}/100 · {score.score_date}</p>
        </div>
        <RiskBadge level={score.risk_level} />
        {score.alert_fired && (
          <span className="flex items-center gap-1 text-[10px] px-2 py-0.5 rounded"
            style={{ background: 'var(--red)18', color: 'var(--red)', border: '1px solid var(--red)33' }}>
            <ShieldAlert className="h-3 w-3" /> Alert Fired
          </span>
        )}
        <button onClick={onClose} className="g-btn g-btn-ghost text-xs" title="Close">×</button>
      </div>

      <div className="p-4 space-y-3 max-w-[1400px] mx-auto w-full">

        {/* Row 1: Risk Score + Dashboard KPIs */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <div className={CARD}>
            <SectionHeader icon={BarChart2} title="Insider Risk Score Breakdown" />
            <div className="flex-1 overflow-y-auto" style={{ maxHeight: 440 }}>
              {loadingD ? <div className="p-4"><Spinner /></div> : <RiskBreakdown detail={detail} ai={aiResult} />}
            </div>
          </div>
          <div className={CARD}>
            <SectionHeader icon={Activity} title="Activity Summary" />
            <div className="p-4 space-y-3">
              {loadingD ? <Spinner /> : (
                <>
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                    {[
                      { l: 'UEBA Score',    v: detail?.ueba_score ?? 0,  c: RISK_COLOR(detail?.ueba_score ?? 0) },
                      { l: 'Alerts (30d)',  v: detail?.alert_count ?? 0, c: 'var(--orange)' },
                      { l: 'Violations',   v: violations.length,          c: 'var(--red)' },
                      { l: 'Open Cases',   v: detail?.case_titles?.length ?? 0, c: 'var(--accent)' },
                      { l: 'Event Types',  v: detail?.event_counts?.length ?? 0, c: 'var(--text-2)' },
                      { l: 'Timeline',     v: timeline.length,             c: 'var(--text-2)' },
                    ].map(s => (
                      <div key={s.l} className="rounded-xl px-3 py-2.5 text-center"
                        style={{ background: 'var(--glass-bg)', border: `1px solid ${s.c}33` }}>
                        <p className="text-lg font-bold tabular-nums" style={{ color: s.c }}>{s.v}</p>
                        <p className="text-[9px]" style={{ color: 'var(--text-3)' }}>{s.l}</p>
                      </div>
                    ))}
                  </div>
                  <div>
                    <p className="text-[10px] font-bold uppercase tracking-wider mb-2" style={{ color: 'var(--text-3)' }}>Quick Investigations</p>
                    <div className="grid grid-cols-2 gap-1.5">
                      {[
                        { label: 'View Alerts',    href: `/alerts?username=${score.username}`,    icon: ShieldAlert },
                        { label: 'Search Logs',    href: `/log-search?q=${score.username}`,       icon: Search },
                        { label: 'Threat Hunt',    href: `/hunt-workbench?q=${encodeURIComponent(score.username)}`, icon: Crosshair },
                        { label: 'Attack Path',    href: `/attack-path`,                           icon: GitBranch },
                        { label: 'View Cases',     href: `/cases`,                                 icon: Scale },
                        { label: 'Full Timeline',  href: `/timeline?username=${score.username}`,   icon: Clock },
                      ].map(a => (
                        <Link key={a.label} href={a.href}
                          className="flex items-center gap-1.5 rounded-lg px-2.5 py-2 text-xs hover:bg-[var(--glass-hover)] transition-colors"
                          style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)', color: 'var(--text-2)' }}>
                          <a.icon className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--accent)' }} />
                          {a.label}
                        </Link>
                      ))}
                    </div>
                  </div>
                </>
              )}
            </div>
          </div>
        </div>

        {/* Row 2: Timeline + Behavioral Indicators */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <div className={CARD} style={{ maxHeight: 420 }}>
            <SectionHeader icon={Clock} title={`User Activity Timeline (${timeline.length})`} />
            <div className="flex-1 overflow-y-auto">
              <TimelineFeed events={timeline} loading={loadingT} />
            </div>
          </div>
          <div className={CARD}>
            <SectionHeader icon={AlertTriangle} title="Behavioral Indicators" />
            {loadingD ? <div className="p-4"><Spinner /></div>
              : <BehavioralIndicatorsCard events={timeline} detail={detail} />}
          </div>
        </div>

        {/* Row 3: Privileged User Monitoring */}
        <div className="grid grid-cols-1 gap-3">
          <div className={CARD}>
            <SectionHeader icon={TrendingUp} title="Privileged User Monitoring" />
            <div className="p-3 space-y-2">
              {/* service_account/cloud_admin/rare_admin/account_creation event
                  types have no detector anywhere (same audit as the cards
                  above) — removed. "Policy Change" rewired from a dead
                  'policy_change' type to the real 'priv_change' one
                  ueba_service.go actually emits for platform privilege
                  actions. */}
              {[
                { label: 'Domain Admin Activity', et: 'priv_escalation',  color: 'var(--red)' },
                { label: 'Sudo / RunAs',           et: 'sudo',             color: 'var(--orange)' },
                { label: 'Policy Change',          et: 'priv_change',      color: 'var(--yellow)' },
              ].map(p => {
                const detected = timeline.some(e => e.event_type === p.et);
                return (
                  <div key={p.label} className="flex items-center gap-2.5 text-[11px]">
                    {detected
                      ? <AlertTriangle className="h-3 w-3 shrink-0" style={{ color: p.color }} />
                      : <Check className="h-3 w-3 shrink-0" style={{ color: 'var(--text-3)' }} />}
                    <span style={{ color: detected ? p.color : 'var(--text-3)' }}>{p.label}</span>
                    {detected && <span className="ml-auto font-bold" style={{ color: p.color }}>Detected</span>}
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Row 5: Evidence + Related Alerts */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <div className={CARD} style={{ maxHeight: 380 }}>
            <SectionHeader icon={FileText} title="Evidence & Legal Hold" />
            <div className="flex-1 overflow-y-auto">
              {loadingD ? <div className="p-4"><Spinner /></div>
                : <EvidencePanel detail={detail} events={timeline.slice(0, 8)} />}
            </div>
          </div>
          <div className={CARD} style={{ maxHeight: 380 }}>
            <SectionHeader icon={ShieldAlert} title="Related Alerts" />
            <div className="p-4 space-y-2">
              {!loadingD && detail && (
                <div className="flex items-center gap-2 mb-2">
                  <span className="text-2xl font-bold" style={{ color: detail.alert_count > 0 ? 'var(--red)' : 'var(--green)' }}>
                    {detail.alert_count}
                  </span>
                  <span className="text-sm" style={{ color: 'var(--text-3)' }}>alerts in last 30 days</span>
                </div>
              )}
              <Link href={`/alerts?username=${encodeURIComponent(score.username)}`}
                className="g-btn g-btn-ghost text-xs w-full justify-center">
                <Eye className="h-3.5 w-3.5" /> View Alerts
              </Link>
              <Link href={`/incidents?username=${encodeURIComponent(score.username)}`}
                className="g-btn g-btn-ghost text-xs w-full justify-center">
                <Shield className="h-3.5 w-3.5" /> View Incidents
              </Link>
              {(detail?.event_counts ?? []).slice(0, 5).map(ec => (
                <div key={ec.category} className="flex items-center justify-between py-1.5" style={{ borderBottom: '1px solid var(--border)' }}>
                  <span className="text-xs capitalize" style={{ color: 'var(--text-2)' }}>{ec.category.replace(/_/g, ' ')}</span>
                  <span className="text-xs font-bold tabular-nums" style={{ color: 'var(--orange)' }}>{ec.count}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Row 6: Policy Violations + Open Cases */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <div className={CARD} style={{ maxHeight: 360 }}>
            <SectionHeader icon={Shield} title={`Policy Violations (${violations.length})`} />
            <div className="flex-1 overflow-y-auto">
              {loadingV ? <div className="p-4"><Spinner /></div>
                : <PolicyViolationsPanel violations={violations} />}
            </div>
          </div>
          <div className={CARD} style={{ maxHeight: 360 }}>
            <SectionHeader icon={Scale} title="Case Management" />
            {loadingD ? <div className="p-4"><Spinner /></div>
              : <OpenCasesPanel username={score.username} caseTitles={detail?.case_titles ?? []} canWrite={canWrite} />}
          </div>
        </div>

        {/* Row 7: AI Analysis (full width) */}
        <div className={CARD}>
          <SectionHeader icon={Bot} title="AI Risk Analysis" />
          <AIAnalysisPanel username={score.username} canWrite={canWrite} onResult={setAiResult} />
        </div>

        {/* Row 8: Response Actions (full width) */}
        <div className={CARD}>
          <SectionHeader icon={Zap} title="Response Actions" />
          <ResponseActionsPanel username={score.username} canWrite={canWrite} onAction={notify} />
        </div>

      </div>
    </div>
  );
}

// ── Analytics Dashboard ───────────────────────────────────────────────────────

function AnalyticsDashboard({ analytics }: { analytics: Analytics | null }) {
  if (!analytics) return <div className="p-8"><Spinner /></div>;
  const maxTrend = Math.max(...(analytics.trend ?? []).map(t => t.avg_score), 1);
  return (
    <div className="p-4 space-y-5">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        {[
          { l: 'Active Cases',           v: analytics.active_cases,      c: 'var(--accent)' },
          { l: 'Policy Violations (7d)', v: analytics.policy_violations, c: 'var(--red)' },
          { l: 'Exfil Events (7d)',      v: analytics.exfil_events,      c: 'var(--red)' },
          { l: 'USB Events (7d)',        v: analytics.usb_events,        c: 'var(--orange)' },
          { l: 'Cloud Uploads (7d)',     v: analytics.cloud_uploads,     c: 'var(--yellow)' },
          { l: 'High Risk Users',   v: analytics.high_risk_count,    c: 'var(--orange)' },
          { l: 'Avg Insider Score', v: `${analytics.insider_score}%`, c: RISK_COLOR(analytics.insider_score) },
        ].map(s => (
          <div key={s.l} className="g-card px-3 py-2.5 text-center">
            <p className="text-lg font-bold tabular-nums" style={{ color: s.c }}>{s.v}</p>
            <p className="text-[9px]" style={{ color: 'var(--text-3)' }}>{s.l}</p>
          </div>
        ))}
      </div>

      {analytics.trend.length > 0 && (
        <div>
          <p className="text-[10px] font-bold uppercase tracking-wider mb-2" style={{ color: 'var(--text-3)' }}>Insider Risk Score Trend (14 days)</p>
          <div className="flex items-end gap-0.5 h-16">
            {analytics.trend.map(t => (
              <div key={t.day} title={`${t.day}: avg ${t.avg_score}`}
                className="flex-1 rounded-t" style={{ height: `${(t.avg_score / maxTrend) * 100}%`, background: RISK_COLOR(t.avg_score), opacity: 0.8, minHeight: '2px' }} />
            ))}
          </div>
        </div>
      )}

      {analytics.top_violations.length > 0 && (
        <div>
          <p className="text-[10px] font-bold uppercase tracking-wider mb-2" style={{ color: 'var(--text-3)' }}>Top Violation Types (7d)</p>
          <div className="space-y-1.5">
            {analytics.top_violations.slice(0, 6).map((v, i) => (
              <div key={v.event_type} className="flex items-center gap-2">
                <span className="text-[10px] w-4 font-mono" style={{ color: 'var(--text-3)' }}>{i + 1}.</span>
                <span className="text-[11px] flex-1 capitalize" style={{ color: 'var(--text-2)' }}>{v.event_type.replace(/_/g, ' ')}</span>
                <span className="text-[10px] font-bold" style={{ color: 'var(--orange)' }}>{v.count}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

// ── Policy Engine Panel ───────────────────────────────────────────────────────

function PolicyEnginePanel({ policies, canWrite, onAdd }: { policies: Policy[]; canWrite: boolean; onAdd: () => void }) {
  const [newName, setNewName] = useState('');
  const [newType, setNewType] = useState('usb_copy');
  const [newSev, setNewSev] = useState('high');
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState('');

  const EVENT_TYPES = ['usb_copy', 'cloud_upload', 'mass_file_access', 'mass_file_deletion',
    'source_code', 'priv_escalation', 'off_hours_login', 'sensitive_file', 'brute_force', 'encryption', 'print'];

  const submit = async () => {
    if (!canWrite || !newName.trim() || adding) return;
    setAdding(true);
    setError('');
    try {
      await insiderThreatAPI.createPolicy({ name: newName, event_type: newType, severity: newSev, threshold: 1 });
      setNewName(''); onAdd();
    } catch { setError('Could not create policy.'); } finally { setAdding(false); }
  };

  return (
    <div className="p-4 space-y-4">
      {error && <p role="alert" className="text-xs" style={{ color: 'var(--red)' }}>{error}</p>}
      {canWrite && <div className="flex flex-wrap gap-2">
        <input id="insider-policy-name" name="policyName" value={newName} onChange={e => setNewName(e.target.value)} placeholder="Policy name…"
          className="g-input flex-1 min-w-[200px] text-xs" onKeyDown={e => e.key === 'Enter' && submit()} />
        <select id="insider-policy-type" name="policyType" value={newType} onChange={e => setNewType(e.target.value)} className="g-select text-xs">
          {EVENT_TYPES.map(t => <option key={t} value={t}>{t.replace(/_/g, ' ')}</option>)}
        </select>
        <select id="insider-policy-severity" name="policySeverity" value={newSev} onChange={e => setNewSev(e.target.value)} className="g-select text-xs">
          {['low', 'medium', 'high', 'critical'].map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <button onClick={submit} disabled={!newName.trim() || adding} className="g-btn g-btn-primary text-xs px-3 disabled:opacity-40">
          {adding ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />} Add Policy
        </button>
      </div>}
      <div className="space-y-2">
        {policies.map(p => (
          <div key={p.id} className="flex items-center gap-3 rounded-lg px-3 py-2.5"
            style={{ background: 'var(--glass-bg)', border: `1px solid ${SEV_COLOR[p.severity] ?? 'var(--border)'}33` }}>
            <div className={`h-2 w-2 rounded-full shrink-0 ${p.enabled ? 'animate-pulse' : 'opacity-30'}`}
              style={{ background: SEV_COLOR[p.severity] ?? 'var(--text-3)' }} />
            <span className="text-xs font-medium flex-1" style={{ color: 'var(--text-1)' }}>{p.name}</span>
            <span className="text-[10px] font-mono" style={{ color: 'var(--text-3)' }}>{p.event_type.replace(/_/g, ' ')}</span>
            <span className="text-[10px] px-1.5 py-0.5 rounded capitalize"
              style={{ background: `${SEV_COLOR[p.severity] ?? 'var(--text-3)'}18`, color: SEV_COLOR[p.severity] ?? 'var(--text-3)' }}>
              {p.severity}
            </span>
          </div>
        ))}
        {policies.length === 0 && <p className="text-xs text-center py-4" style={{ color: 'var(--text-3)' }}>No policies configured. Add one above.</p>}
      </div>
    </div>
  );
}

// ── Watchlist Panel ───────────────────────────────────────────────────────────

function WatchlistPanel({ watchlist, onAdd, onRemove, loadingUser, canWrite }: {
  watchlist: WatchEntry[]; onAdd: (u: string, c: string) => void;
  onRemove: (u: string) => void; loadingUser: string | null; canWrite: boolean;
}) {
  const [newUser, setNewUser] = useState('');
  const [newCat, setNewCat] = useState('General');
  const submit = () => {
    const trimmed = newUser.trim();
    if (!canWrite || !trimmed) return;
    onAdd(trimmed, newCat);
    setNewUser('');
  };
  return (
    <div className="p-4 space-y-3">
      {canWrite && <div className="flex items-center gap-2">
        <input id="insider-watchlist-username" name="watchlistUsername" value={newUser} onChange={e => setNewUser(e.target.value)}
          placeholder="Username to monitor…" className="g-input flex-1 text-xs"
          onKeyDown={e => e.key === 'Enter' && submit()} />
        <select id="insider-watchlist-category" name="watchlistCategory" value={newCat} onChange={e => setNewCat(e.target.value)} className="g-select text-xs" style={{ width: 130 }}>
          {WATCH_CATEGORIES.map(c => <option key={c} value={c}>{c}</option>)}
        </select>
        <button onClick={submit} disabled={!newUser.trim()} className="g-btn g-btn-primary text-xs px-3 disabled:opacity-40">
          <Plus className="h-3.5 w-3.5" />
        </button>
      </div>}
      {watchlist.length === 0
        ? <p className="text-xs text-center py-4" style={{ color: 'var(--text-3)' }}>Add users to apply stricter detection thresholds (executives, contractors, finance, HR…).</p>
        : watchlist.map(w => (
          <div key={w.username} className="flex items-center gap-2.5 rounded-lg px-3 py-2.5"
            style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)' }}>
            <div className="h-7 w-7 rounded-full flex items-center justify-center text-xs font-bold shrink-0"
              style={{ background: `${RISK_COLOR(w.score)}18`, color: RISK_COLOR(w.score) }}>
              {w.username.charAt(0).toUpperCase()}
            </div>
            <div className="flex-1 min-w-0">
              <p className="text-xs font-medium" style={{ color: 'var(--text-1)' }}>{w.username}</p>
              <p className="text-[10px]" style={{ color: 'var(--text-3)' }}>{w.category} · Added {timeAgo(w.added_at)}</p>
            </div>
            <RiskBadge score={w.score} />
            {canWrite && <button onClick={() => onRemove(w.username)} className="g-btn g-btn-ghost text-xs px-2">
              {loadingUser === w.username ? <Loader2 className="h-3 w-3 animate-spin" /> : <Trash2 className="h-3 w-3" />}
            </button>}
          </div>
        ))
      }
    </div>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────

export default function InsiderThreatPage() {
  const { profile: currentUser } = useUser();
  const canWrite = currentUser?.role !== 'viewer';
  const [scores,     setScores]     = useState<InsiderScore[]>([]);
  const [analytics,  setAnalytics]  = useState<Analytics | null>(null);
  const [watchlist,  setWatchlist]  = useState<WatchEntry[]>([]);
  const [policies,   setPolicies]   = useState<Policy[]>([]);
  const [violations, setViolations] = useState<PolicyViolation[]>([]);
  const [loading,    setLoading]    = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [selected,   setSelected]   = useState<InsiderScore | null>(null);
  const [view,       setView]       = useState<'users' | 'analytics' | 'policy' | 'watchlist'>('users');
  const [searchQ,    setSearchQ]    = useState('');
  const [riskFilter, setRiskFilter] = useState('all');
  const [days,       setDays]       = useState(7);
  const [watchLoading, setWatchLoading] = useState<string | null>(null);
  const [toast,      setToast]      = useState<string | null>(null);

  const notify = (m: string) => { setToast(m); setTimeout(() => setToast(null), 3000); };

  const load = useCallback(async (spin = false) => {
    if (spin) setRefreshing(true);
    const [sRes, aRes, wRes, pRes, vRes] = await Promise.allSettled([
      insiderThreatAPI.getScores(days, 0),
      insiderThreatAPI.getAnalytics(),
      insiderThreatAPI.getWatchlist(),
      insiderThreatAPI.getPolicies(),
      insiderThreatAPI.getPolicyViolations(),
    ]);
    if (sRes.status === 'fulfilled') setScores(Array.isArray(sRes.value.data) ? sRes.value.data : []);
    if (aRes.status === 'fulfilled' && aRes.value.data) setAnalytics(aRes.value.data as Analytics);
    if (wRes.status === 'fulfilled') setWatchlist(wRes.value.data?.watchlist ?? []);
    if (pRes.status === 'fulfilled') setPolicies(pRes.value.data?.policies ?? []);
    if (vRes.status === 'fulfilled') setViolations(vRes.value.data?.violations ?? []);
    setLoading(false); setRefreshing(false);
  }, [days]);

  useEffect(() => { load(); }, [load]);

  const addToWatchlist = async (username: string, category: string) => {
    try { await insiderThreatAPI.addToWatchlist(username, category); load(); notify(`${username} added`); }
    catch { notify('Failed to add'); }
  };

  const removeFromWatchlist = async (username: string) => {
    setWatchLoading(username);
    try { await insiderThreatAPI.removeFromWatchlist(username); setWatchlist(w => w.filter(e => e.username !== username)); notify(`${username} removed`); }
    catch { notify('Failed to remove'); }
    finally { setWatchLoading(null); }
  };

  const filtered = useMemo(() => {
    let s = [...scores];
    if (riskFilter === 'critical') s = s.filter(u => u.score >= 80);
    else if (riskFilter === 'high')    s = s.filter(u => u.score >= 60 && u.score < 80);
    else if (riskFilter === 'medium')  s = s.filter(u => u.score >= 30 && u.score < 60);
    else if (riskFilter === 'low')     s = s.filter(u => u.score < 30);
    if (searchQ) s = s.filter(u => u.username.toLowerCase().includes(searchQ.toLowerCase()));
    return s;
  }, [scores, riskFilter, searchQ]);

  const critCount = useMemo(() => scores.filter(s => s.score >= 80).length, [scores]);
  const highCount = useMemo(() => scores.filter(s => s.score >= 60).length, [scores]);
  const alertCount = useMemo(() => scores.filter(s => s.alert_fired).length, [scores]);

  if (selected) {
    return (
      <div className="h-screen flex overflow-hidden" style={{ background: 'var(--bg-0)' }}>
        {/* Compact list sidebar */}
        <div className="w-72 shrink-0 flex flex-col border-r" style={{ borderColor: 'var(--border)' }}>
          <div className="px-3 py-3 shrink-0" style={{ borderBottom: '1px solid var(--border)', background: 'var(--bg-1)' }}>
            <div className="relative">
              <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5" style={{ color: 'var(--text-3)' }} />
              <input id="insider-threat-sidebar-search" name="sidebarSearch" value={searchQ} onChange={e => setSearchQ(e.target.value)}
                placeholder="Search…" className="g-input w-full text-xs pl-8" />
            </div>
          </div>
          <div className="flex-1 overflow-y-auto">
            {filtered.map(s => (
              <div key={`${s.username}-${s.score_date}`}
                onClick={() => setSelected(s)}
                className="flex items-center gap-2.5 px-3 py-3 cursor-pointer transition-colors border-b"
                style={{
                  borderColor: 'var(--border)',
                  background: selected?.username === s.username ? 'var(--accent-glow)' : undefined,
                  borderLeft: selected?.username === s.username ? '2px solid var(--accent)' : '2px solid transparent',
                }}>
                <div className="h-7 w-7 rounded-full flex items-center justify-center text-xs font-bold shrink-0"
                  style={{ background: `${RL_COLOR[s.risk_level] ?? 'var(--text-3)'}18`, color: RL_COLOR[s.risk_level] ?? 'var(--text-3)' }}>
                  {s.username.charAt(0).toUpperCase()}
                </div>
                <div className="flex-1 min-w-0">
                  <p className="text-xs font-medium truncate" style={{ color: 'var(--text-1)' }}>{s.username}</p>
                  <div className="h-1.5 rounded-full overflow-hidden mt-1" style={{ background: 'var(--border)' }}>
                    <div className="h-full rounded-full" style={{ width: `${s.score}%`, background: RL_COLOR[s.risk_level] ?? 'var(--text-3)' }} />
                  </div>
                </div>
                <span className="text-[10px] font-bold shrink-0" style={{ color: RL_COLOR[s.risk_level] ?? 'var(--text-3)' }}>{s.score}</span>
                {s.alert_fired && <ShieldAlert className="h-3 w-3 shrink-0" style={{ color: 'var(--red)' }} />}
              </div>
            ))}
          </div>
        </div>
        <div className="flex-1 overflow-hidden">
          <UserDetailPanel score={selected} canWrite={canWrite} onClose={() => setSelected(null)} />
        </div>
      </div>
    );
  }

  return (
    <RootLayout title="Insider Threat" subtitle="User & data risk monitoring"
      onRefresh={() => load(true)} refreshing={refreshing}>

      {toast && (
        <div className="fixed bottom-5 right-5 z-50 px-4 py-2.5 rounded-lg text-sm font-medium shadow-xl"
          style={{ background: 'var(--accent)', color: 'var(--primary-foreground)' }}>{toast}</div>
      )}

      <div className="space-y-4">

        {/* KPI strip */}
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-3">
          {[
            { l: 'Total Users',     v: scores.length,                  icon: Users,      c: 'var(--accent)' },
            { l: 'Critical',        v: critCount,                       icon: UserX,      c: 'var(--red)' },
            { l: 'High Risk',       v: highCount,                       icon: AlertTriangle, c: 'var(--orange)' },
            { l: 'Alerts Fired',    v: alertCount,                      icon: ShieldAlert, c: 'var(--red)' },
            { l: 'Policy Violations',v: violations.length,             icon: Shield,     c: 'var(--yellow)' },
            { l: 'Watchlisted',     v: watchlist.length,               icon: Star,       c: 'var(--accent)' },
          ].map(({ l, v, icon: Icon, c }) => (
            <div key={l} className="g-card p-3 flex items-center gap-2.5">
              <div className="p-1.5 rounded-lg shrink-0" style={{ background: `${c}18` }}>
                <Icon className="h-4 w-4" style={{ color: c }} />
              </div>
              <div>
                <p className="text-base font-bold tabular-nums" style={{ color: c }}>{v}</p>
                <p className="text-[10px]" style={{ color: 'var(--text-3)' }}>{l}</p>
              </div>
            </div>
          ))}
        </div>

        {/* View tabs */}
        <div className="xc-tabs">
          {([['users', 'High-Risk Users'], ['analytics', 'Analytics'], ['policy', 'Policy Engine'], ['watchlist', 'Watchlists']] as const).map(([v, l]) => (
            <button key={v} onClick={() => setView(v)}
              className={`xc-tab ${view === v ? 'xc-tab-active' : ''}`}>{l}
            </button>
          ))}
          <select id="insider-threat-days" name="days" value={days} onChange={e => setDays(+e.target.value)} className="g-select text-xs ml-auto">
            {[1, 7, 14, 30, 90].map(d => <option key={d} value={d}>Last {d}d</option>)}
          </select>
        </div>

        {view === 'analytics' && (
          <div className="g-card overflow-hidden">
            <SectionHeader icon={BarChart2} title="Insider Threat Analytics" />
            <AnalyticsDashboard analytics={analytics} />
          </div>
        )}

        {view === 'policy' && (
          <div className="g-card overflow-hidden">
            <SectionHeader icon={Shield} title="Policy Engine" />
            <PolicyEnginePanel policies={policies} canWrite={canWrite} onAdd={load} />
          </div>
        )}

        {view === 'watchlist' && (
          <div className="g-card overflow-hidden">
            <SectionHeader icon={Star} title="Insider Threat Watchlists" />
            <WatchlistPanel watchlist={watchlist} onAdd={addToWatchlist} onRemove={removeFromWatchlist} loadingUser={watchLoading} canWrite={canWrite} />
          </div>
        )}

        {view === 'users' && (
          <>
            {/* Filters */}
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative flex-1 min-w-[200px]">
                <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5" style={{ color: 'var(--text-3)' }} />
                <input id="insider-threat-search" name="search" value={searchQ} onChange={e => setSearchQ(e.target.value)}
                  placeholder="Search users…" className="g-input w-full text-xs pl-8" />
                {searchQ && <button onClick={() => setSearchQ('')} className="absolute right-2.5 top-1/2 -translate-y-1/2"><X className="h-3 w-3" style={{ color: 'var(--text-3)' }} /></button>}
              </div>
              <div className="flex items-center gap-1">
                <Filter className="h-3.5 w-3.5" style={{ color: 'var(--text-3)' }} />
                {[
                  { val: 'all', label: 'All' },
                  { val: 'critical', label: 'Critical (80+)' },
                  { val: 'high',     label: 'High (60+)' },
                  { val: 'medium',   label: 'Medium (30+)' },
                  { val: 'low',      label: 'Low' },
                ].map(f => (
                  <button key={f.val} onClick={() => setRiskFilter(f.val)}
                    className="px-2.5 py-1 text-[11px] rounded-lg transition-all"
                    style={{
                      background: riskFilter === f.val ? 'var(--accent-glow)' : 'var(--glass-bg)',
                      border: `1px solid ${riskFilter === f.val ? 'var(--accent-border)' : 'var(--border)'}`,
                      color: riskFilter === f.val ? 'var(--accent)' : 'var(--text-2)',
                    }}>
                    {f.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Table */}
            <div className="g-table">
              <div className="g-thead grid gap-3 px-4"
                style={{ gridTemplateColumns: '28px 1fr 100px 120px 80px 80px 80px 28px' }}>
                <span /><span>User</span><span>Risk Level</span><span>Score</span>
                <span>Off-Hrs</span><span>Failed</span><span>Exfil</span><span />
              </div>
              {loading
                ? <div className="py-16 text-center text-sm animate-pulse" style={{ color: 'var(--text-3)' }}>Loading insider threat data…</div>
                : filtered.length === 0
                  ? (
                    <div className="py-16 text-center">
                      <UserX className="mx-auto h-8 w-8 mb-2 opacity-20" style={{ color: 'var(--text-3)' }} />
                      <p className="text-sm" style={{ color: 'var(--text-2)' }}>
                        {scores.length === 0 ? 'No scores yet — scores compute every 6 hours from auth, exfil, and privilege signals.' : 'No users match filter.'}
                      </p>
                    </div>
                  )
                  : filtered.map(s => {
                    const color = RL_COLOR[s.risk_level] ?? 'var(--text-3)';
                    return (
                      <div key={`${s.username}-${s.score_date}`}
                        onClick={() => setSelected(s)}
                        className="g-tr grid gap-3 items-center px-4 cursor-pointer"
                        style={{ gridTemplateColumns: '28px 1fr 100px 120px 80px 80px 80px 28px' }}>
                        <div className="h-7 w-7 rounded-full flex items-center justify-center text-xs font-bold"
                          style={{ background: `${color}18`, color }}>
                          {s.username.charAt(0).toUpperCase()}
                        </div>
                        <div className="min-w-0">
                          <p className="text-xs font-semibold truncate" style={{ color: 'var(--text-1)' }}>{s.username}</p>
                          <p className="text-[10px]" style={{ color: 'var(--text-3)' }}>{s.score_date}</p>
                        </div>
                        <RiskBadge level={s.risk_level} />
                        <div className="flex items-center gap-2">
                          <div className="flex-1 h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--border)' }}>
                            <div className="h-full rounded-full" style={{ width: `${s.score}%`, background: color }} />
                          </div>
                          <span className="text-xs font-bold tabular-nums w-6 text-right" style={{ color }}>{s.score}</span>
                        </div>
                        <span className="text-xs tabular-nums font-mono" style={{ color: (s.contributors?.off_hours_auth ?? 0) > 0 ? 'var(--orange)' : 'var(--text-3)' }}>
                          {s.contributors?.off_hours_auth ?? 0}
                        </span>
                        <span className="text-xs tabular-nums font-mono" style={{ color: (s.contributors?.failed_auth ?? 0) > 0 ? 'var(--red)' : 'var(--text-3)' }}>
                          {s.contributors?.failed_auth ?? 0}
                        </span>
                        <span className="text-xs tabular-nums font-mono" style={{ color: (s.contributors?.data_exfil ?? 0) > 0 ? 'var(--red)' : 'var(--text-3)' }}>
                          {s.contributors?.data_exfil ?? 0}
                        </span>
                        <ChevronRight className="h-3.5 w-3.5" style={{ color: 'var(--text-3)' }} />
                      </div>
                    );
                  })
              }
            </div>

            {!loading && (
              <div className="g-card px-4 py-3">
                <p className="text-[10px] font-semibold uppercase tracking-wider mb-1.5" style={{ color: 'var(--text-3)' }}>Score Components</p>
                <div className="flex gap-6 flex-wrap text-[11px]" style={{ color: 'var(--text-3)' }}>
                  <span><span style={{ color: 'var(--orange)' }} className="font-bold">off_hours_auth</span> max 20</span>
                  <span><span style={{ color: 'var(--red)' }} className="font-bold">failed_auth</span> max 15</span>
                  <span><span style={{ color: 'var(--red)' }} className="font-bold">data_exfil</span> max 25</span>
                  <span><span style={{ color: 'var(--yellow)' }} className="font-bold">sensitive_access</span> max 15</span>
                  <span><span style={{ color: 'var(--orange)' }} className="font-bold">privesc_attempt</span> max 15</span>
                  <span><span style={{ color: 'var(--yellow)' }} className="font-bold">anomalous_location</span> max 10</span>
                  <span className="ml-auto">Scores recomputed every 6h · 7-day rolling window · Alerts fire at 60+</span>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </RootLayout>
  );
}
