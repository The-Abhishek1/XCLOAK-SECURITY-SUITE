'use client';
import { showToast } from '@/lib/toast';
import React, { useState, useEffect, useCallback, useRef } from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import {
  mdmAPI, mdmeAPI,
  type EnrolledDevice, type MDMCommandRecord, type MDMComplianceSummary,
  type MDMEAppInventory, type MDMEComplianceSummary, type MDMEFleetAnalytics,
  type MDMEFleetDashboard, type MDMELegacyAction, type MDMEPolicyRecord,
  type MDMEThreatInventory,
} from '@/lib/api';
import { useUser } from '@/context/UserContext';
import { AndroidAppInventory, EnrollmentInventory } from './EnrollmentInventory';
import { EnrollmentCompliance, EnrollmentPolicies } from './EnrollmentCompliance';
import { MetricCard, DataTable, EmptyState, SectionCard, TabBar, ActionButton, Modal } from '@/components/design-system';
import {
  LayoutDashboard, Smartphone, AppWindow, FileText, ShieldCheck, Radio, ShieldAlert,
  BarChart3, Sparkles, FileBarChart2, ScrollText, X, CheckCircle2, Bell, Search,
  FilePlus2, Eye, Download, Trash2, Battery, HardDrive, Cpu, RefreshCw,
} from 'lucide-react';

type Tab = 'enrollment' | 'dashboard' | 'inventory' | 'apps' | 'policies' | 'compliance' | 'remote' | 'threats' | 'analytics' | 'ai' | 'reports' | 'notifications' | 'audit';

// ── helpers ───────────────────────────────────────────────────────────────────

function pill(label: string, color?: string) {
  const map: Record<string, string> = {
    compliant: '#22c55e', non_compliant: '#ef4444', enrolled: '#22c55e',
    unenrolled: '#6b7280', blocked: '#ef4444', pending: '#eab308', sent: '#3b82f6',
    acknowledged: '#22c55e', cancelled: '#6b7280', timed_out: '#f97316',
    critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#22c55e',
    info: '#3b82f6', open: '#ef4444', investigating: '#f97316', resolved: '#22c55e',
    android: '#3ddc84', ios: '#555', windows: '#0078d4', macos: '#555',
    approved: '#22c55e', risky: '#f97316', blocked_app: '#ef4444',
    completed: '#22c55e', failed: '#ef4444', active: '#22c55e', inactive: '#6b7280',
    lost: '#ef4444', quarantined: '#8b5cf6', rooted: '#ef4444', jailbroken: '#ef4444',
    security: '#ef4444', productivity: '#3b82f6', communication: '#8b5cf6',
    browser: '#14b8a6', other: '#6b7280',
  };
  const key = label?.toLowerCase().replace(/ /g, '_') ?? '';
  const bg = color ?? map[key] ?? '#6b7280';
  return (
    <span style={{
      background: bg + '22', color: bg, border: `1px solid ${bg}44`,
      borderRadius: 4, padding: '2px 8px', fontSize: 11, fontWeight: 600,
      display: 'inline-block', whiteSpace: 'nowrap',
    }}>{label}</span>
  );
}

function ScoreRing({ score, size = 80, label }: { score: number; size?: number; label?: string }) {
  const r = size * 0.38;
  const circ = 2 * Math.PI * r;
  const color = score >= 80 ? '#22c55e' : score >= 60 ? '#eab308' : score >= 40 ? '#f97316' : '#ef4444';
  return (
    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 4 }}>
      <svg width={size} height={size}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--border)" strokeWidth={size * 0.1} />
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke={color} strokeWidth={size * 0.1}
          strokeDasharray={circ} strokeDashoffset={circ * (1 - score / 100)} strokeLinecap="round"
          style={{ transformOrigin: `${size / 2}px ${size / 2}px`, transform: 'rotate(-90deg)' }} />
        <text x={size / 2} y={size / 2 + 5} textAnchor="middle" fill="var(--text-1)"
          fontSize={size * 0.22} fontWeight={700}>{score}</text>
      </svg>
      {label && <div style={{ fontSize: 11, color: 'var(--text-2)' }}>{label}</div>}
    </div>
  );
}

function HorizBar({ label, value, max, color = '#6366f1', sub }: { label: string; value: number; max: number; color?: string; sub?: string }) {
  const pct = max > 0 ? Math.min(100, (value / max) * 100) : 0;
  return (
    <div style={{ marginBottom: 10 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-2)', marginBottom: 4 }}>
        <span>{label}{sub && <span style={{ color: 'var(--text-3)', marginLeft: 6 }}>{sub}</span>}</span>
        <span style={{ fontWeight: 600, color: 'var(--text-1)' }}>{value.toLocaleString()}</span>
      </div>
      <div style={{ background: 'var(--border)', borderRadius: 4, height: 6 }}>
        <div style={{ width: `${pct}%`, height: 6, background: color, borderRadius: 4, transition: 'width .4s' }} />
      </div>
    </div>
  );
}

function ProgressBar({ pct, color }: { pct: number; color?: string }) {
  const c = color ?? (pct >= 80 ? '#22c55e' : pct >= 60 ? '#eab308' : '#ef4444');
  return (
    <div style={{ background: 'var(--border)', borderRadius: 4, height: 6 }}>
      <div style={{ width: `${pct}%`, height: 6, background: c, borderRadius: 4 }} />
    </div>
  );
}

const PLATFORM_COLOR: Record<string, string> = { ios: '#555', android: '#3ddc84', windows: '#0078d4' };

const AI_ACTIONS = [
  { id: 'device_health_summary',       label: 'Fleet Health' },
  { id: 'risk_assessment',             label: 'Risk Assessment' },
  { id: 'compliance_recommendations',  label: 'Compliance Recs' },
  { id: 'security_policy_suggestions', label: 'Policy Suggestions' },
  { id: 'application_risk_analysis',   label: 'App Risk Analysis' },
  { id: 'lost_device_guidance',        label: 'Lost Device Guide' },
];

function downloadReportFile(r: any) {
  const ext = r.format === 'csv' ? 'csv' : 'txt';
  const body = r.format === 'csv'
    ? `title,report_type,generated_by,device_count,created_at,summary\n"${(r.title || '').replace(/"/g, '""')}","${r.report_type || ''}","${r.generated_by || ''}",${r.device_count ?? 0},"${r.created_at || ''}","${(r.summary || '').replace(/"/g, '""')}"\n`
    : `${r.title || 'MDM Report'}\nType: ${r.report_type || ''}\nGenerated By: ${r.generated_by || ''}\nDevices: ${r.device_count ?? 0}\nDate: ${r.created_at ? new Date(r.created_at).toLocaleString() : ''}\n\n${r.summary || 'No summary available.'}\n`;
  const blob = new Blob([body], { type: ext === 'csv' ? 'text/csv;charset=utf-8' : 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${(r.title || 'mdm-report').toLowerCase().replace(/[^a-z0-9]+/g, '-')}.${ext}`;
  a.click();
  URL.revokeObjectURL(url);
}

// ── AI Panel ──────────────────────────────────────────────────────────────────

function AIPanel({ onClose, device }: { onClose: () => void; device: any }) {
  const [action, setAction] = useState('device_health_summary');
  const [loading, setLoading] = useState(false);
  const [response, setResponse] = useState('');

  const run = useCallback(async (a: string) => {
    setAction(a);
    setLoading(true);
    setResponse('');
    try {
      const r = await mdmeAPI.ai({ action: a, device_id: device?.device_id ?? '' });
      setResponse(r.data?.response ?? '');
    } catch { setResponse('AI analysis unavailable.'); }
    finally { setLoading(false); }
  }, [device]);

  return (
    <>
      <div onClick={onClose} style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.35)', zIndex: 199 }} />
      <div style={{ position: 'fixed', inset: '0 0 0 auto', width: 'min(420px, 100vw)', background: 'var(--bg-1)', borderLeft: '1px solid var(--border)', zIndex: 200, display: 'flex', flexDirection: 'column' }}>
        <div style={{ padding: '20px 24px', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div className="flex items-center gap-2">
            <Sparkles className="h-4 w-4" style={{ color: 'var(--accent)' }} />
            <div>
              <div style={{ fontWeight: 700, fontSize: 16 }}>AI MDM Advisor</div>
              {device && <div style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 2 }}>{device.device_name}</div>}
            </div>
          </div>
          <ActionButton variant="ghost" icon={X} onClick={onClose} style={{ padding: '4px 8px' }} />
        </div>
        <div style={{ padding: '14px 24px', borderBottom: '1px solid var(--border)', display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          {AI_ACTIONS.map(a => (
            <ActionButton key={a.id} variant={action === a.id ? 'primary' : 'ghost'}
              onClick={() => run(a.id)} style={{ fontSize: 12, padding: '5px 10px' }}>{a.label}</ActionButton>
          ))}
        </div>
        <div style={{ flex: 1, overflowY: 'auto', padding: '20px 24px' }}>
          {loading && <div style={{ color: 'var(--text-2)', fontStyle: 'italic' }}>Analyzing…</div>}
          {!loading && response && <pre style={{ fontFamily: 'inherit', whiteSpace: 'pre-wrap', fontSize: 13, lineHeight: 1.7, margin: 0 }}>{response}</pre>}
          {!loading && !response && <div style={{ color: 'var(--text-3)', fontSize: 13 }}>Select an analysis type above.</div>}
        </div>
      </div>
    </>
  );
}

// ── Device Detail Panel ───────────────────────────────────────────────────────

function DevicePanel({ deviceId, onClose }: { deviceId: string; onClose: () => void }) {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [retry, setRetry] = useState(0);
  const [tlTab, setTlTab] = useState<'overview' | 'timeline' | 'apps'>('overview');

  useEffect(() => {
    let current = true;
    setData(null);
    setError('');
    setLoading(true);
    mdmeAPI.getDeviceDetail(deviceId).then(({ data }) => {
      if (current) setData(data);
    }).catch(err => {
      if (current) setError(err.response?.data?.error || 'Unable to load device details.');
    }).finally(() => {
      if (current) setLoading(false);
    });
    return () => { current = false; };
  }, [deviceId, retry]);

  return (
    <>
      <div onClick={onClose} style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.35)', zIndex: 149 }} />
      <div style={{ position: 'fixed', inset: '0 0 0 auto', width: 'min(520px, 100vw)', background: 'var(--bg-1)', borderLeft: '1px solid var(--border)', zIndex: 150, display: 'flex', flexDirection: 'column', overflowY: 'auto' }}>
        <div style={{ padding: '20px 24px', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', position: 'sticky', top: 0, background: 'var(--bg-1)', zIndex: 10 }}>
          <div>
            <div style={{ fontWeight: 700, fontSize: 15 }}>{data?.device_name ?? 'Device details'}</div>
            {data && <div style={{ fontSize: 12, color: 'var(--text-2)', marginTop: 2 }}>{[data.manufacturer, data.model && data.manufacturer && data.model.toLowerCase().startsWith(data.manufacturer.toLowerCase()) ? data.model.slice(data.manufacturer.length).trim() : data.model].filter(Boolean).join(' ')} · {data.platform}</div>}
          </div>
          <ActionButton variant="ghost" icon={X} aria-label="Close device details" onClick={onClose} style={{ padding: '4px 8px' }} />
        </div>

        {loading && <div style={{ padding: 32, textAlign: 'center', color: 'var(--text-2)' }}>Loading…</div>}
        {error && <div role="alert" className="p-6">{error}{' '}
          <ActionButton onClick={() => setRetry(value => value + 1)}>Retry details</ActionButton>
        </div>}
        {!loading && data && (
          <div style={{ padding: 24 }}>
            {/* status pills */}
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 16 }}>
              {pill(data.enrollment_status)}
              {pill(data.compliance_status)}
              {pill(data.platform)}
              {data.rooted && pill('Rooted', '#ef4444')}
              {data.jailbroken && pill('Jailbroken', '#ef4444')}
              {data.is_lost && pill('Lost', '#ef4444')}
              {data.is_quarantined && pill('Quarantined', '#8b5cf6')}
            </div>

            {/* resource bars */}
            <div style={{ display: 'grid', gridTemplateColumns: '80px 1fr', gap: 10, alignItems: 'center', marginBottom: 20 }}>
              {data.risk_score == null ? <span className="text-xs text-[var(--text-3)]">Risk unknown</span> : <ScoreRing score={100 - data.risk_score} size={70} label="Safety" />}
              <div>
                <div style={{ marginBottom: 8 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-2)', marginBottom: 3 }}>
                    <span className="inline-flex items-center gap-1.5"><Battery className="h-3.5 w-3.5" /> Battery</span>
                    <span>{data.battery_level == null ? '—' : `${data.battery_level}%`}</span>
                  </div>
                  {data.battery_level != null && <ProgressBar pct={data.battery_level} color={data.battery_level < 20 ? '#ef4444' : '#22c55e'} />}
                </div>
                <div style={{ marginBottom: 8 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-2)', marginBottom: 3 }}>
                    <span className="inline-flex items-center gap-1.5"><HardDrive className="h-3.5 w-3.5" /> Storage</span>
                    <span>{data.storage_pct == null ? '—' : `${data.storage_used_gb.toFixed(1)} / ${data.storage_total_gb.toFixed(0)} GB (${data.storage_pct}%)`}</span>
                  </div>
                  {data.storage_pct != null && <ProgressBar pct={data.storage_pct} color={data.storage_pct > 85 ? '#ef4444' : '#6366f1'} />}
                </div>
                <div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: 'var(--text-2)', marginBottom: 3 }}>
                    <span className="inline-flex items-center gap-1.5"><Cpu className="h-3.5 w-3.5" /> Memory</span>
                    <span>{data.memory_pct == null ? '—' : `${data.memory_used_gb.toFixed(1)} / ${data.memory_total_gb.toFixed(0)} GB (${data.memory_pct}%)`}</span>
                  </div>
                  {data.memory_pct != null && <ProgressBar pct={data.memory_pct} color="#8b5cf6" />}
                </div>
              </div>
            </div>

            {/* sub-tabs */}
            <div style={{ display: 'flex', borderBottom: '1px solid var(--border)', marginBottom: 16, gap: 0 }}>
              {(['overview', 'timeline', 'apps'] as const).map(t => (
                <button key={t} onClick={() => setTlTab(t)} style={{
                  padding: '7px 16px', fontSize: 12, fontWeight: tlTab === t ? 700 : 400,
                  color: tlTab === t ? 'var(--accent)' : 'var(--text-2)',
                  background: 'none', border: 'none', cursor: 'pointer',
                  borderBottom: tlTab === t ? '2px solid var(--accent)' : '2px solid transparent',
                }}>{t.charAt(0).toUpperCase() + t.slice(1)}</button>
              ))}
            </div>

            {tlTab === 'overview' && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <SectionCard title="Device Info">
                  {[
                    ['Device ID', data.device_id],
                    ['Serial', data.serial_number],
                    ['IMEI', data.imei],
                    ['OS Version', data.os_version],
                    ['Security Patch', data.security_patch],
                    ['Owner', data.owner],
                    ['Email', data.owner_email],
                    ['Department', data.department],
                    ['Business Unit', data.business_unit],
                    ['Last Check-in', data.last_checkin_at ? new Date(data.last_checkin_at).toLocaleString() : '—'],
                    ['Enrolled', data.enrolled_at ? new Date(data.enrolled_at).toLocaleDateString() : '—'],
                  ].map(([k, v]) => v ? (
                    <div key={k} style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderBottom: '1px solid var(--border)', fontSize: 12 }}>
                      <span style={{ color: 'var(--text-2)' }}>{k}</span>
                      <span style={{ color: 'var(--text-1)', maxWidth: 220, textAlign: 'right' }}>{v}</span>
                    </div>
                  ) : null)}
                </SectionCard>

                <SectionCard title="Connectivity & Security">
                  {[
                    ['Wi-Fi', data.wifi_ssid ? [data.wifi_ssid, data.wifi_signal_pct == null ? null : `${data.wifi_signal_pct}%`].filter(Boolean).join(' · ') : '—'],
                    ['Cellular', data.cellular_carrier ? [data.cellular_carrier, data.cellular_signal_pct == null ? null : `${data.cellular_signal_pct}%`].filter(Boolean).join(' · ') : '—'],
                    ['Bluetooth', data.bluetooth_enabled == null ? 'Unknown' : data.bluetooth_enabled ? 'Enabled' : 'Disabled'],
                    ['GPS', data.gps_location || 'Not available'],
                    ['Encryption', data.encryption_enabled == null ? 'Unknown' : data.encryption_enabled ? 'Enabled' : 'Disabled'],
                    ['Screen Lock', data.screen_lock_enabled == null ? 'Unknown' : data.screen_lock_enabled
                      ? (data.screen_lock_timeout_min == null ? 'Enabled' : `Enabled (${data.screen_lock_timeout_min} min)`)
                      : 'Disabled'],
                    ['Biometric', data.biometric_enabled == null ? 'Unknown' : data.biometric_enabled ? 'Enabled' : 'Not enrolled'],
                  ].map(([k, v]) => (
                    <div key={k} style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderBottom: '1px solid var(--border)', fontSize: 12 }}>
                      <span style={{ color: 'var(--text-2)' }}>{k}</span>
                      <span style={{ color: 'var(--text-1)' }}>{v}</span>
                    </div>
                  ))}
                </SectionCard>
              </div>
            )}

            {tlTab === 'timeline' && (
              <div>
                {(data.timeline ?? []).length === 0 && <div style={{ color: 'var(--text-3)', fontSize: 13 }}>No timeline events</div>}
                {(data.timeline ?? []).map((t: any, i: number) => (
                  <div key={i} style={{ display: 'flex', gap: 10, padding: '7px 0', borderBottom: '1px solid var(--border)', fontSize: 12 }}>
                    <div style={{ width: 6, height: 6, borderRadius: '50%', background: t.severity === 'critical' ? '#ef4444' : t.severity === 'high' ? '#f97316' : t.severity === 'medium' ? '#eab308' : '#22c55e', marginTop: 4, flexShrink: 0 }} />
                    <div style={{ flex: 1 }}>
                      <div style={{ fontWeight: 500, color: 'var(--text-1)' }}>{t.summary}</div>
                      <div style={{ color: 'var(--text-3)', marginTop: 2 }}>{t.actor} · {t.created_at ? new Date(t.created_at).toLocaleString() : ''}</div>
                      {t.details && <div style={{ color: 'var(--text-2)', marginTop: 2, fontStyle: 'italic' }}>{t.details}</div>}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {tlTab === 'apps' && (
              <div>
                {(data.installed_apps ?? []).length === 0 && <div style={{ color: 'var(--text-3)', fontSize: 13 }}>No app data</div>}
                {(data.installed_apps ?? []).map((a: any, i: number) => (
                  <div key={i} style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid var(--border)', fontSize: 12 }}>
                    <div>
                      <div style={{ fontWeight: 500 }}>{a.app_name} {a.version && <span style={{ color: 'var(--text-3)' }}>v{a.version}</span>}</div>
                      <div style={{ color: 'var(--text-3)', marginTop: 2 }}>{[a.vendor, a.size_mb == null ? null : `${a.size_mb.toFixed(0)} MB`].filter(Boolean).join(' · ')}</div>
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 3 }}>
                      {pill(a.status ?? 'Unknown')}
                      {a.managed && <span style={{ fontSize: 10, color: 'var(--text-3)' }}>managed</span>}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </>
  );
}

// ── Tab: Dashboard / Analytics / Policies / Compliance (Extended) ─────────────

const extendedReportLoaders = {
  dashboard: async () => ({ view: 'dashboard' as const, data: (await mdmeAPI.getDashboard()).data }),
  analytics: async () => ({ view: 'analytics' as const, data: (await mdmeAPI.getAnalytics()).data }),
  policies: async () => ({ view: 'policies' as const, data: (await mdmeAPI.getPolicies()).data }),
  compliance: async () => ({ view: 'compliance' as const, data: (await mdmeAPI.getCompliance()).data }),
};

type ExtendedReport = Awaited<ReturnType<(typeof extendedReportLoaders)[keyof typeof extendedReportLoaders]>>;

function ExtendedReportView({ view, refresh }: { view: ExtendedReport['view']; refresh: number }) {
  const [report, setReport] = useState<ExtendedReport>();
  const [liveDevices, setLiveDevices] = useState<EnrolledDevice[]>([]);
  const [liveCompliance, setLiveCompliance] = useState<MDMComplianceSummary | null>(null);
  const [error, setError] = useState('');
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    let current = true;
    setReport(undefined);
    setError('');
    Promise.all([
      extendedReportLoaders[view](),
      view === 'dashboard' || view === 'analytics'
        ? mdmAPI.getDevices().then(r => r.data.devices ?? []).catch(() => [])
        : Promise.resolve([]),
      view === 'dashboard'
        ? mdmAPI.getComplianceSummary().then(r => r.data).catch(() => null)
        : Promise.resolve(null),
    ]).then(([data, enrolled, comp]) => {
      if (current) {
        setReport(data);
        setLiveDevices(enrolled);
        setLiveCompliance(comp);
      }
    }).catch(err => {
      if (current) setError(err.response?.data?.error || `Unable to load the extended MDM ${view}.`);
    });
    return () => { current = false; };
  }, [view, refresh, retry]);

  if (error) return <div role="alert">{error}{' '}
    <ActionButton onClick={() => setRetry(value => value + 1)}>Retry {view}</ActionButton>
  </div>;
  if (!report || report.view !== view) return <p role="status">Loading extended MDM {view}…</p>;
  switch (report.view) {
    case 'dashboard': return <DashboardTab d={report.data} liveDevices={liveDevices} liveCompliance={liveCompliance} />;
    case 'analytics': return <AnalyticsTab d={report.data} liveDevices={liveDevices} />;
    case 'policies': return <PoliciesTab policies={report.data} />;
    case 'compliance': return <ComplianceTab d={report.data} />;
  }
}

function DashboardTab({ d, liveDevices, liveCompliance }: {
  d: MDMEFleetDashboard;
  liveDevices: EnrolledDevice[];
  liveCompliance: MDMComplianceSummary | null;
}) {
  const liveEnrolled = liveDevices.filter(dev => dev.status === 'enrolled').length;
  const liveBlocked = liveDevices.filter(dev => dev.status === 'blocked').length;
  const liveRooted = liveDevices.filter(dev => dev.is_jailbroken === true).length;

  return (
    <div className="space-y-4">
      <SectionCard title="Enrolled Android & Mobile Fleet" subtitle="Live telemetry from mobile agents enrolled directly with this Xcloak server.">
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 mb-4">
          <MetricCard label="Registered" value={liveDevices.length} color="var(--accent)" />
          <MetricCard label="Active Enrolled" value={liveEnrolled} color="#22c55e" />
          <MetricCard label="Compliant" value={liveCompliance?.compliant ?? 0} color="#22c55e" />
          <MetricCard label="Non-Compliant" value={liveCompliance?.non_compliant ?? 0} color="#ef4444" />
          <MetricCard label="Rooted" value={liveRooted} color={liveRooted > 0 ? '#ef4444' : 'var(--text-3)'} />
          <MetricCard label="Blocked" value={liveBlocked} color={liveBlocked > 0 ? '#ef4444' : 'var(--text-3)'} />
        </div>
        {liveDevices.length > 0 && (
          <div className="grid gap-3 md:grid-cols-2">
            {liveDevices.slice(0, 6).map(dev => (
              <div key={dev.id} className="flex items-center justify-between p-3 rounded-lg" style={{ background: 'var(--bg-2)', border: '1px solid var(--border)' }}>
                <div>
                  <div className="font-medium text-sm">{dev.device_name || dev.model || `Device #${dev.id}`}</div>
                  <div className="text-xs text-[var(--text-3)]">
                    {dev.platform} {dev.os_version || ''}
                    {dev.battery_level != null ? ` · Battery ${dev.battery_level}%` : ''}
                    {dev.storage_free_gb != null && dev.storage_total_gb != null ? ` · ${dev.storage_free_gb.toFixed(1)}/${dev.storage_total_gb.toFixed(0)} GB free` : ''}
                  </div>
                </div>
                <div className="flex flex-col items-end gap-1">
                  {pill(dev.status)}
                  <span className="text-xs text-[var(--text-3)]">
                    {dev.last_check_in ? new Date(dev.last_check_in).toLocaleString() : 'Never'}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </SectionCard>

      <SectionCard title="Extended device fleet">
        <div className="flex flex-wrap gap-3">
          <MetricCard label="Total Devices" value={d.total} />
          <MetricCard label="Enrolled" value={d.enrolled} color="#22c55e" />
          <MetricCard label="Unenrolled" value={d.unmanaged} />
          <MetricCard label="Recorded compliant" value={d.compliant} color="#22c55e" />
          <MetricCard label="Recorded non-compliant" value={d.non_compliant} color="#ef4444" />
          <MetricCard label="Unknown compliance" value={d.unknown_compliance} />
          <MetricCard label="Rooted/Jailbroken" value={d.rooted_jailbroken} color="#ef4444" />
          <MetricCard label="Lost" value={d.lost} color="#ef4444" />
          <MetricCard label="Quarantined" value={d.quarantined} color="#8b5cf6" />
        </div>
      </SectionCard>
      <div className="flex flex-wrap gap-3">
        <MetricCard label="Enrollment rate" value={d.enrollment_rate == null ? '—' : `${d.enrollment_rate}%`} />
        <MetricCard label="Recorded compliance rate" value={d.compliance_rate == null ? '—' : `${d.compliance_rate}%`} />
        <MetricCard label="Average recorded risk" value={d.avg_risk_score == null ? '—' : Math.round(d.avg_risk_score)}
          sub={d.risk_observations ? `${d.risk_observations} of ${d.total} devices` : 'No scores recorded'} />
        <MetricCard label="Open threats" value={d.open_threats} />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <SectionCard title="By Platform">
          {d.by_platform.length === 0 && <EmptyState title="No extended devices" />}
          {d.by_platform.map(platform => (
            <HorizBar key={platform.platform} label={platform.platform} value={platform.count} max={d.total}
              color={PLATFORM_COLOR[platform.platform] ?? '#6b7280'} />
          ))}
        </SectionCard>
        <SectionCard title="Recent Check-ins">
          {d.recent_checkins.length === 0 && <EmptyState title="No check-ins recorded" />}
          {d.recent_checkins.map(checkin => (
            <div key={checkin.device_id} className="flex justify-between border-b border-[var(--border)] py-2 text-sm">
              <div>
                <div className="font-medium">{checkin.device_name}</div>
                <div className="text-xs text-[var(--text-3)]">{checkin.platform}</div>
              </div>
              <div className="flex flex-col items-end gap-1">
                {pill(checkin.compliance_status)}
                <time dateTime={checkin.last_checkin_at} className="text-xs text-[var(--text-3)]">{new Date(checkin.last_checkin_at).toLocaleString()}</time>
              </div>
            </div>
          ))}
        </SectionCard>
      </div>
    </div>
  );
}

// ── Tab: Inventory ────────────────────────────────────────────────────────────

function InventoryTab({ devices, loading, error, onRetry, onSelect }: {
  devices: any[];
  loading: boolean;
  error: string;
  onRetry: () => void;
  onSelect: (d: any) => void;
}) {
  const [search, setSearch] = useState('');
  const [platformF, setPlatformF] = useState('');
  const [complianceF, setComplianceF] = useState('');
  const [enrollF, setEnrollF] = useState('');

  const query = search.trim().toLowerCase();
  const hasFilters = !!(search || platformF || complianceF || enrollF);
  const filtered = devices.filter(d => {
    if (query && ![d.device_name, d.owner, d.imei, d.serial_number].some(field => field?.toLowerCase().includes(query))) return false;
    if (platformF && d.platform !== platformF) return false;
    if (complianceF && d.compliance_status !== complianceF) return false;
    if (enrollF && d.enrollment_status !== enrollF) return false;
    return true;
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
        <input className="g-input" value={search} onChange={e => setSearch(e.target.value)}
          aria-label="Search extended devices"
          placeholder="Search name, user, IMEI, serial…" style={{ minWidth: 240 }} />
        <select className="g-input" aria-label="Filter extended devices by platform" value={platformF} onChange={e => setPlatformF(e.target.value)}>
          <option value="">All Platforms</option>
          {Array.from(new Set(devices.map(device => device.platform))).sort().map(platform => <option key={platform} value={platform}>{platform}</option>)}
        </select>
        <select className="g-input" aria-label="Filter extended devices by compliance" value={complianceF} onChange={e => setComplianceF(e.target.value)}>
          <option value="">All Compliance</option>
          <option value="compliant">Compliant</option>
          <option value="non_compliant">Non-Compliant</option>
        </select>
        <select className="g-input" aria-label="Filter extended devices by enrollment" value={enrollF} onChange={e => setEnrollF(e.target.value)}>
          <option value="">All Enrollment</option>
          <option value="enrolled">Enrolled</option>
          <option value="unenrolled">Unenrolled</option>
          <option value="blocked">Blocked</option>
        </select>
        {hasFilters && (
          <ActionButton variant="ghost" onClick={() => { setSearch(''); setPlatformF(''); setComplianceF(''); setEnrollF(''); }}>
            Clear filters
          </ActionButton>
        )}
        {!loading && !error && <span style={{ fontSize: 12, color: 'var(--text-3)', marginLeft: 'auto' }}>{filtered.length} devices</span>}
      </div>

      {error ? <div role="alert">{error}{' '}<ActionButton onClick={onRetry}>Retry inventory</ActionButton></div> : <DataTable<any>
        rows={filtered}
        loading={loading}
        rowKey={(d: any) => d.device_id}
        onRowClick={onSelect}
        emptyState={<EmptyState title={devices.length ? 'No devices match filters' : 'No extended devices'} />}
        columns={[
          { key: 'device_name', header: 'Device', render: (d: any) => (
            <div>
              <ActionButton onClick={event => { event.stopPropagation(); onSelect(d); }}>{d.device_name}</ActionButton>
              <div style={{ fontSize: 11, color: 'var(--text-3)' }}>{[d.manufacturer, d.model && d.manufacturer && d.model.toLowerCase().startsWith(d.manufacturer.toLowerCase()) ? d.model.slice(d.manufacturer.length).trim() : d.model].filter(Boolean).join(' ')}</div>
              <div style={{ display: 'flex', gap: 4, marginTop: 2 }}>
                {d.rooted && pill('Rooted', '#ef4444')}
                {d.jailbroken && pill('Jailbroken', '#ef4444')}
                {d.is_lost && pill('Lost', '#ef4444')}
                {d.is_quarantined && pill('Quarantined', '#8b5cf6')}
              </div>
            </div>
          ) },
          { key: 'platform', header: 'Platform', render: (d: any) => pill(d.platform) },
          { key: 'os_version', header: 'OS', render: (d: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{d.os_version}</span> },
          { key: 'owner', header: 'Owner', render: (d: any) => (
            <div>
              <div style={{ fontSize: 13 }}>{d.owner}</div>
              <div style={{ fontSize: 11, color: 'var(--text-3)' }}>{d.owner_email}</div>
            </div>
          ) },
          { key: 'department', header: 'Dept', render: (d: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{d.department}</span> },
          { key: 'enrollment_status', header: 'Enrollment', render: (d: any) => pill(d.enrollment_status) },
          { key: 'compliance_status', header: 'Compliance', render: (d: any) => pill(d.compliance_status) },
          { key: 'risk_score', header: 'Risk', render: (d: any) => d.risk_score == null ? '—' : (
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <div style={{ width: 36, height: 6, background: 'var(--border)', borderRadius: 3 }}>
                <div style={{ width: `${d.risk_score}%`, height: '100%', borderRadius: 3, background: d.risk_score >= 70 ? '#ef4444' : d.risk_score >= 40 ? '#f97316' : '#22c55e' }} />
              </div>
              <span style={{ fontSize: 12 }}>{d.risk_score}</span>
            </div>
          ) },
          { key: 'battery_level', header: 'Battery', render: (d: any) => d.battery_level == null ? '—' : (
            <div style={{ display: 'flex', alignItems: 'center', gap: 4, fontSize: 12 }}>
              <span>{d.battery_level}%</span>
              <div style={{ width: 20, height: 8, border: '1px solid var(--border)', borderRadius: 2, position: 'relative' }}>
                <div style={{ position: 'absolute', inset: 1, right: 'auto', width: `${d.battery_level * 18 / 100}px`, background: d.battery_level < 20 ? '#ef4444' : '#22c55e', borderRadius: 1 }} />
              </div>
            </div>
          ) },
          { key: 'last_checkin_at', header: 'Last Check-in', render: (d: any) => (
            <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>
              {d.last_checkin_at ? new Date(d.last_checkin_at).toLocaleString() : '—'}
            </span>
          ) },
        ]}
      />}
    </div>
  );
}

// ── Tab: Apps ─────────────────────────────────────────────────────────────────

const appStatusFilters = [
  { value: '', label: 'All' },
  { value: 'approved', label: 'Approved' },
  { value: 'risky', label: 'Risky' },
  { value: 'blocked', label: 'Blocked' },
];

function AppsTab({ refresh }: { refresh: number }) {
  const [liveDevices, setLiveDevices] = useState<EnrolledDevice[]>([]);
  const [selectedAndroidId, setSelectedAndroidId] = useState<number | undefined>();

  const [filter, setFilter] = useState('');
  const [query, setQuery] = useState('');
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [retry, setRetry] = useState(0);
  const [data, setData] = useState<MDMEAppInventory>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const pageSize = 25;

  useEffect(() => {
    let active = true;
    mdmAPI.getDevices({ platform: 'android' }).then(({ data }) => {
      if (!active) return;
      const list = data.devices ?? [];
      setLiveDevices(list);
      if (list.length > 0) {
        setSelectedAndroidId(prev => prev ?? list[0].id);
      }
    }).catch(() => {});
    return () => { active = false; };
  }, [refresh]);

  useEffect(() => {
    let current = true;
    setLoading(true);
    setError('');
    mdmeAPI.getApps({ status: filter, search, page, limit: pageSize }).then(({ data }) => {
      if (current) setData(data);
    }).catch(err => {
      if (current) setError(err.response?.data?.error || 'Unable to load extended applications.');
    }).finally(() => {
      if (current) setLoading(false);
    });
    return () => { current = false; };
  }, [filter, search, page, retry, refresh]);

  return (
    <div className="space-y-5">
      {liveDevices.length > 0 && (
        <SectionCard
          title="Enrolled Android App Inventory"
          subtitle="Installed packages reported directly by your enrolled Android agents."
          actions={
            <select className="g-input" aria-label="Select enrolled Android device"
              value={selectedAndroidId ?? ''} onChange={e => setSelectedAndroidId(Number(e.target.value))}>
              {liveDevices.map(dev => (
                <option key={dev.id} value={dev.id}>
                  {dev.device_name || dev.model || `Device #${dev.id}`} ({dev.total_app_count} apps)
                </option>
              ))}
            </select>
          }
        >
          {selectedAndroidId && (
            <AndroidAppInventory key={selectedAndroidId} deviceId={selectedAndroidId} refreshKey={`apps-tab:${refresh}`} />
          )}
        </SectionCard>
      )}

      <SectionCard title="Extended applications" subtitle="Inventory recorded against extended MDM devices. Summary counts use distinct known package IDs per status.">
        {data && !error && <div className="mb-4 flex flex-wrap gap-3">
          <MetricCard label="Approved packages" value={data.summary.approved} color="#22c55e" />
          <MetricCard label="Risky packages" value={data.summary.risky} color="#f97316" />
          <MetricCard label="Blocked packages" value={data.summary.blocked} color="#ef4444" />
        </div>}
        <div className="mb-4 flex flex-wrap gap-2">
          {appStatusFilters.map(({ value, label }) => (
            <ActionButton key={value} aria-pressed={filter === value} variant={filter === value ? 'primary' : 'ghost'}
              onClick={() => { setFilter(value); setPage(1); }}>{label}</ActionButton>
          ))}
          <form className="flex gap-2" onSubmit={event => {
            event.preventDefault();
            setSearch(query.trim());
            setPage(1);
          }}>
            <input aria-label="Search extended applications" className="g-input" placeholder="App name or package ID"
              value={query} onChange={event => setQuery(event.target.value)} />
            <ActionButton type="submit">Search apps</ActionButton>
          </form>
        </div>

        {error ? <div role="alert">{error}{' '}
          <ActionButton onClick={() => setRetry(value => value + 1)}>Retry applications</ActionButton>
        </div> : <DataTable
          rows={data?.apps ?? []}
          rowKey={app => JSON.stringify([app.app_name, app.bundle_id, app.version, app.vendor, app.category, app.status])}
          loading={loading}
          emptyState={<EmptyState title={filter || search ? 'No applications match' : 'No extended applications'} />}
          columns={[
            { key: 'app_name', header: 'App', render: app => app.app_name },
            { key: 'bundle_id', header: 'Package ID', render: app => app.bundle_id || 'Unknown' },
            { key: 'version', header: 'Version', render: app => app.version || '—' },
            { key: 'vendor', header: 'Vendor', render: app => app.vendor || '—' },
            { key: 'category', header: 'Category', render: app => pill(app.category || 'Unknown') },
            { key: 'status', header: 'Status', render: app => pill(app.status || 'Unknown') },
            { key: 'device_count', header: 'Devices', render: app => app.device_count },
            { key: 'last_installed_at', header: 'Latest recorded install', render: app => app.last_installed_at ? new Date(app.last_installed_at).toLocaleDateString() : '—' },
          ]}
        />}
        {!loading && !error && data && (data.total > pageSize || page > 1) && (
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <ActionButton disabled={page === 1} onClick={() => setPage(value => value - 1)}>Previous applications</ActionButton>
            <span>Page {page} · {data.total} matching groups</span>
            <ActionButton disabled={page * pageSize >= data.total} onClick={() => setPage(value => value + 1)}>Next applications</ActionButton>
          </div>
        )}
      </SectionCard>
    </div>
  );
}

// ── Tab: Policies (Extended) ──────────────────────────────────────────────────

function PoliciesTab({ policies }: { policies: MDMEPolicyRecord[] }) {
  return (
    <SectionCard title="Configured extended policies" subtitle="Stored requirements for extended inventory records. Live Android policies are managed under Policies.">
      <div className="mb-4 flex flex-wrap gap-3">
        <MetricCard label="Total Policies" value={policies.length} />
        <MetricCard label="Enabled" value={policies.filter(p => p.enabled === true).length} />
        <MetricCard label="Disabled" value={policies.filter(p => p.enabled === false).length} />
      </div>
      <div className="space-y-3">
        {policies.map(p => (
          <SectionCard key={p.policy_id} title={p.name}
            subtitle={`${p.policy_type} · ${p.platform} · Priority ${p.priority ?? 'Unknown'}`}
            actions={pill(p.enabled == null ? 'Unknown' : p.enabled ? 'active' : 'inactive')}>
            <div className="flex flex-wrap gap-2">
              {p.require_encryption && pill('Encryption required')}
              {p.require_screen_lock && pill(p.screen_lock_timeout == null ? 'Screen lock required' : `Screen lock required · ${p.screen_lock_timeout} min`)}
              {p.require_biometric && pill('Biometric required')}
              {p.block_camera && pill('Camera restriction configured')}
              {p.block_usb && pill('USB restriction configured')}
              {p.block_bluetooth && pill('Bluetooth restriction configured')}
              {p.require_vpn && pill('VPN required')}
              {p.require_complex_password && pill('Complex password required')}
              {p.min_password_length != null && pill(`Minimum password length: ${p.min_password_length}`)}
              {p.min_os_version && pill(`Minimum OS: ${p.min_os_version}`)}
            </div>
          </SectionCard>
        ))}
        {policies.length === 0 && <EmptyState title="No extended policies configured" />}
      </div>
    </SectionCard>
  );
}

// ── Tab: Compliance (Extended) ────────────────────────────────────────────────

function ComplianceTab({ d }: { d: MDMEComplianceSummary }) {
  return (
    <div className="space-y-4">
      <SectionCard title="Recorded compliance status" subtitle="Status stored in extended inventory. Control coverage below summarizes available evidence.">
        {d.total === 0 ? <EmptyState title="No extended devices" /> : (
          <div className="flex flex-wrap items-center gap-4">
            <ScoreRing score={d.compliance_rate} size={80} label="Compliant" />
            <MetricCard label="Recorded compliant" value={d.compliant} />
            <MetricCard label="Recorded non-compliant" value={d.non_compliant} color="#ef4444" />
            <MetricCard label="Unknown status" value={d.unknown} />
          </div>
        )}
      </SectionCard>

      <div className="grid gap-4 lg:grid-cols-2">
        <SectionCard title="Control coverage">
          {d.controls.map(control => (
            <div key={control.control} className="mb-3">
              <div className="mb-1 flex justify-between text-sm">
                <span>{control.control}</span>
                <span>{d.total === control.not_applicable ? '—' : `${control.pct}% passed`}</span>
              </div>
              {d.total > control.not_applicable && <ProgressBar pct={control.pct} color="#22c55e" />}
              <div className="mt-1 text-xs text-[var(--text-3)]">
                {control.passed} passed · {control.failed} failed · {control.unknown} unknown
                {control.not_applicable > 0 && ` · ${control.not_applicable} not applicable`}
              </div>
            </div>
          ))}
        </SectionCard>

        <div className="space-y-4">
          <SectionCard title="Observed violations">
            {d.violations.length === 0 && <EmptyState title="No confirmed violations in the available evidence" />}
            {d.violations.map(v => (
              <div key={v.violation} className="flex justify-between border-b border-[var(--border)] py-2 text-sm">
                <span>{v.violation}</span>
                <span className="flex items-center gap-2">{v.count}{pill(v.severity)}</span>
              </div>
            ))}
          </SectionCard>
          <SectionCard title="Devices recorded as non-compliant">
            {d.non_compliant_devices.length === 0 && <EmptyState title="No devices recorded as non-compliant" />}
            {d.non_compliant_devices.map(device => (
              <div key={device.device_id} className="flex justify-between border-b border-[var(--border)] py-2 text-sm">
                <div>
                  <div>{device.device_name}</div>
                  <div className="text-xs text-[var(--text-3)]">{[device.owner, device.department].filter(Boolean).join(' · ')}</div>
                </div>
                <span>{device.risk_score ?? '—'}</span>
              </div>
            ))}
          </SectionCard>
        </div>
      </div>
    </div>
  );
}

// ── Tab: Remote Actions ────────────────────────────────────────────────────────

function RemoteActionsTab({ refresh }: { refresh: number }) {
  const { profile } = useUser();
  const canManage = profile?.can_manage_agents === true;
  const [liveDevices, setLiveDevices] = useState<EnrolledDevice[]>([]);
  const [liveDevicesLoading, setLiveDevicesLoading] = useState(true);
  const [selectedDeviceId, setSelectedDeviceId] = useState<number | undefined>();
  const [liveCmds, setLiveCmds] = useState<MDMCommandRecord[]>([]);
  const [liveCmdLoading, setLiveCmdLoading] = useState(false);
  const [queueBusy, setQueueBusy] = useState(false);

  const [actions, setActions] = useState<MDMELegacyAction[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [retry, setRetry] = useState(0);

  const loadLiveCommands = useCallback(async (devId: number) => {
    setLiveCmdLoading(true);
    try {
      const { data } = await mdmAPI.getCommands(devId);
      setLiveCmds(data.commands ?? []);
    } catch {
      setLiveCmds([]);
    } finally {
      setLiveCmdLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    setLiveDevicesLoading(true);
    mdmAPI.getDevices({ platform: 'android', status: 'enrolled' }).then(({ data }) => {
      if (!active) return;
      const list = data.devices ?? [];
      setLiveDevices(list);
      if (list.length > 0) {
        setSelectedDeviceId(prev => prev ?? list[0].id);
      }
    }).catch(() => {}).finally(() => {
      if (active) setLiveDevicesLoading(false);
    });
    return () => { active = false; };
  }, [refresh, retry]);

  useEffect(() => {
    if (selectedDeviceId) {
      void loadLiveCommands(selectedDeviceId);
    }
  }, [selectedDeviceId, refresh, loadLiveCommands]);

  useEffect(() => {
    let current = true;
    setLoading(true);
    setError('');
    mdmeAPI.getRemoteActions().then(({ data }) => {
      if (current) setActions(data);
    }).catch(err => {
      if (current) setError(err.response?.data?.error || 'Unable to load extended MDM action history.');
    }).finally(() => {
      if (current) setLoading(false);
    });
    return () => { current = false; };
  }, [refresh, retry]);

  async function queueLiveCommand(cmdType: 'collect_posture' | 'collect_apps', label: string) {
    if (!selectedDeviceId || queueBusy || !canManage) return;
    setQueueBusy(true);
    try {
      const { data } = await mdmAPI.queueCommand(selectedDeviceId, cmdType);
      showToast(`${label} queued (#${data.command_id})`, 'success');
      await loadLiveCommands(selectedDeviceId);
    } catch (err: any) {
      showToast(err?.response?.data?.error || `Failed to queue ${label.toLowerCase()}`, 'error');
    } finally {
      setQueueBusy(false);
    }
  }

  return (
    <div className="space-y-5">
      <SectionCard
        title="Live Android Remote Commands"
        subtitle="Queue on-demand posture or app inventory collection for enrolled Android agents."
        actions={liveDevices.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <select className="g-input" aria-label="Target enrolled Android device"
              value={selectedDeviceId ?? ''} onChange={e => setSelectedDeviceId(Number(e.target.value))}>
              {liveDevices.map(dev => (
                <option key={dev.id} value={dev.id}>{dev.device_name || dev.model || `Device #${dev.id}`}</option>
              ))}
            </select>
            {canManage && (
              <>
                <ActionButton variant="primary" disabled={queueBusy || !selectedDeviceId}
                  onClick={() => void queueLiveCommand('collect_posture', 'Posture refresh')}>
                  Refresh Posture
                </ActionButton>
                <ActionButton variant="ghost" disabled={queueBusy || !selectedDeviceId}
                  onClick={() => void queueLiveCommand('collect_apps', 'App inventory refresh')}>
                  Refresh Apps
                </ActionButton>
              </>
            )}
          </div>
        )}
      >
        {liveDevicesLoading ? (
          <div className="py-6 text-center text-xs" style={{ color: 'var(--text-3)' }}>Loading enrolled Android devices…</div>
        ) : liveDevices.length === 0 ? (
          <EmptyState title="No active enrolled Android devices" message="Enroll an Android device to dispatch remote posture and app inventory commands." />
        ) : (
          <DataTable
            rows={liveCmds}
            rowKey={c => c.id}
            loading={liveCmdLoading}
            emptyState={<EmptyState title="No commands dispatched to this device yet" />}
            columns={[
              { key: 'id', header: 'ID', render: c => `#${c.id}` },
              { key: 'command_type', header: 'Command', render: c => <span className="font-mono text-xs">{c.command_type}</span> },
              { key: 'status', header: 'Status', render: c => pill(c.status) },
              { key: 'queued_at', header: 'Queued', render: c => new Date(c.queued_at).toLocaleString() },
              { key: 'error_msg', header: 'Result / Error', render: c => c.error_msg || '—' },
            ]}
          />
        )}
      </SectionCard>

      <SectionCard title="Extended MDM action history"
        subtitle="Historical records show their original status. For a live Android posture refresh, use the Live Android Remote Commands panel above or Devices.">
        {error ? <div role="alert">{error}{' '}
          <ActionButton onClick={() => setRetry(value => value + 1)}>Retry action history</ActionButton>
        </div> : <DataTable
          rows={actions}
          rowKey={action => action.action_id}
          loading={loading}
          emptyState={<EmptyState title="No historical actions" />}
          columns={[
            { key: 'created_at', header: 'Time', render: action => action.created_at ? new Date(action.created_at).toLocaleString() : '—' },
            { key: 'device_name', header: 'Device', render: action => action.device_name || action.device_id },
            { key: 'action_type', header: 'Action', render: action => action.action_type },
            { key: 'status', header: 'Recorded status', render: action => pill(action.status) },
            { key: 'initiated_by', header: 'By', render: action => action.initiated_by },
            { key: 'result', header: 'Recorded result', render: action => action.result || '—' },
          ]}
        />}
      </SectionCard>
    </div>
  );
}

// ── Tab: Threats ──────────────────────────────────────────────────────────────

function ThreatsTab({ refresh }: { refresh: number }) {
  const { profile } = useUser();
  const canWrite = !!profile?.role && profile.role !== 'viewer';
  const [data, setData] = useState<MDMEThreatInventory>();
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [actionError, setActionError] = useState('');
  const [pendingId, setPendingId] = useState('');
  const [revision, setRevision] = useState(0);
  const [statusFilter, setStatusFilter] = useState<'all' | 'open' | 'investigating' | 'resolved'>('all');

  useEffect(() => {
    let current = true;
    setLoading(true);
    setLoadError('');
    mdmeAPI.getThreats().then(({ data }) => {
      if (current) setData(data);
    }).catch(err => {
      if (current) setLoadError(err.response?.data?.error || 'Unable to load extended threats.');
    }).finally(() => {
      if (current) setLoading(false);
    });
    return () => { current = false; };
  }, [refresh, revision]);

  async function updateFinding(id: string, status: 'investigating' | 'resolved') {
    if (!canWrite || pendingId || loading) return;
    setPendingId(id);
    setActionError('');
    try {
      await mdmeAPI.updateThreat(id, status);
      showToast(`Threat marked ${status}`, 'success');
      setLoading(true);
      setRevision(value => value + 1);
    } catch (err: any) {
      const msg = err.response?.data?.error || 'Unable to update the finding.';
      setActionError(msg);
      showToast(msg, 'error');
      if (err.response?.status === 409) {
        setLoading(true);
        setRevision(value => value + 1);
      }
    } finally {
      setPendingId('');
    }
  }

  const visibleThreats = (data?.threats ?? []).filter(t => statusFilter === 'all' || t.status === statusFilter);

  return (
    <SectionCard title="Extended threat findings"
      subtitle="Review recorded findings, including root indicators from enrolled Android agents. App scan totals are reported separately.">
      {loadError ? <div role="alert">{loadError}{' '}
        <ActionButton onClick={() => setRevision(value => value + 1)}>Retry findings</ActionButton>
      </div> : loading ? <p role="status">Loading extended findings…</p> : data && (
        <div className="space-y-4">
          {actionError && <p role="alert" className="text-sm text-red-500">{actionError}</p>}
          <div className="flex flex-wrap gap-3">
            <MetricCard label="Open" value={data.summary.open} color="#ef4444" />
            <MetricCard label="Investigating" value={data.summary.investigating} color="#f97316" />
            <MetricCard label="Resolved" value={data.summary.resolved} color="#22c55e" />
          </div>
          <div className="flex flex-wrap gap-2">
            {(['all', 'open', 'investigating', 'resolved'] as const).map(st => (
              <ActionButton key={st} variant={statusFilter === st ? 'primary' : 'ghost'} onClick={() => setStatusFilter(st)}>
                {st.charAt(0).toUpperCase() + st.slice(1)}
              </ActionButton>
            ))}
          </div>
          {visibleThreats.length === 0 && (
            <EmptyState title={statusFilter === 'all' ? 'No extended findings recorded' : `No ${statusFilter} findings`} />
          )}
          {visibleThreats.map(threat => (
            <SectionCard key={threat.threat_id} title={threat.title}
              subtitle={`${threat.device_name || threat.device_id} · ${threat.threat_type === 'android_root_indicator' ? 'Android posture' : threat.threat_type}`}
              actions={<div className="flex flex-wrap items-center gap-2">
                {pill(threat.severity)}{pill(threat.status)}
                {canWrite && threat.status === 'open' && (
                  <ActionButton variant="ghost" icon={Search} disabled={!!pendingId}
                    onClick={() => void updateFinding(threat.threat_id, 'investigating')}>Investigate</ActionButton>
                )}
                {canWrite && threat.status !== 'resolved' && (
                  <ActionButton variant="primary" icon={CheckCircle2} disabled={!!pendingId}
                    onClick={() => void updateFinding(threat.threat_id, 'resolved')}>Resolve</ActionButton>
                )}
              </div>}>
              {threat.description && <p className="mb-2 text-sm text-[var(--text-2)]">{threat.description}</p>}
              <p className="text-xs text-[var(--text-3)]">
                {threat.detected_at ? `Recorded detection: ${new Date(threat.detected_at).toLocaleString()}` : 'Detection time unknown'}
                {threat.resolved_by && ` · Resolved by ${threat.resolved_by}`}
                {threat.resolved_at && ` · ${new Date(threat.resolved_at).toLocaleString()}`}
              </p>
            </SectionCard>
          ))}
        </div>
      )}
    </SectionCard>
  );
}

// ── Tab: Analytics ────────────────────────────────────────────────────────────

function AnalyticsTab({ d, liveDevices }: { d: MDMEFleetAnalytics; liveDevices: EnrolledDevice[] }) {
  const total = d.os_distribution.reduce((sum, row) => sum + row.count, 0);
  const maxEnrollments = Math.max(0, ...d.enrollment_trend.map(row => row.enrolled));
  const monthFormat = new Intl.DateTimeFormat(undefined, { month: 'short', year: 'numeric', timeZone: 'UTC' });

  const liveByOS = Object.entries(
    liveDevices.reduce<Record<string, number>>((acc, dev) => {
      const k = `${dev.platform} ${dev.os_version || 'Unknown'}`.trim();
      acc[k] = (acc[k] || 0) + 1;
      return acc;
    }, {})
  );

  return (
    <div className="space-y-4">
      {liveDevices.length > 0 && (
        <SectionCard title="Enrolled Mobile Fleet Breakdown" subtitle="OS distribution across mobile agents currently registered on this server.">
          <div className="grid gap-4 lg:grid-cols-2">
            <div>
              {liveByOS.map(([osLabel, cnt]) => (
                <HorizBar key={osLabel} label={osLabel} value={cnt} max={liveDevices.length} color="#3ddc84" />
              ))}
            </div>
            <div className="grid grid-cols-2 gap-3">
              <MetricCard label="Encrypted" value={liveDevices.filter(dev => dev.is_encrypted === true).length} color="#22c55e" />
              <MetricCard label="Screen Lock On" value={liveDevices.filter(dev => dev.has_passcode === true).length} color="#22c55e" />
              <MetricCard label="Dev Mode On" value={liveDevices.filter(dev => dev.developer_mode_on === true).length} color="#f97316" />
              <MetricCard label="Apps Tracked" value={liveDevices.reduce((s, dev) => s + (dev.total_app_count || 0), 0)} color="var(--accent)" />
            </div>
          </div>
        </SectionCard>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <SectionCard title="OS version distribution">
          {d.os_distribution.length === 0 && <EmptyState title="No extended devices" />}
          {d.os_distribution.map(row => (
            <HorizBar key={JSON.stringify([row.platform, row.os_version])} label={row.platform}
              sub={row.os_version || 'OS version unknown'} value={row.count} max={total}
              color={PLATFORM_COLOR[row.platform] ?? '#6b7280'} />
          ))}
        </SectionCard>

        <SectionCard title="Department distribution">
          {d.dept_distribution.length === 0 && <EmptyState title="No extended devices" />}
          {d.dept_distribution.map(row => (
            <HorizBar key={JSON.stringify(row.department)} label={row.department || 'Department unknown'} value={row.count} max={total} />
          ))}
        </SectionCard>
      </div>

      <SectionCard title="Monthly recorded enrollments" subtitle="Counts enrollment dates on devices currently in the extended inventory.">
        {maxEnrollments === 0 ? <EmptyState title="No enrollments recorded during the last six months" /> : (
          d.enrollment_trend.map(row => (
            <HorizBar key={row.month_start} label={monthFormat.format(new Date(`${row.month_start}T00:00:00Z`))}
              value={row.enrolled} max={maxEnrollments} color="#22c55e" />
          ))
        )}
      </SectionCard>

      <SectionCard title="Top Apps Across Fleet" padded={false}>
        <DataTable
          rows={d.top_apps}
          rowKey={app => JSON.stringify([app.app_name, app.bundle_id, app.category])}
          emptyState={<EmptyState title="No apps recorded on extended devices" />}
          columns={[
            { key: 'app_name', header: 'App', render: app => app.app_name },
            { key: 'bundle_id', header: 'Package ID', render: app => app.bundle_id || 'Unknown' },
            { key: 'category', header: 'Category', render: app => pill(app.category || 'Unknown') },
            { key: 'device_count', header: 'Devices', render: app => app.device_count },
          ]}
        />
      </SectionCard>
    </div>
  );
}

// ── Tab: AI Insights ──────────────────────────────────────────────────────────

function AIInsightsTab({ device, canWrite }: { device: any; canWrite: boolean }) {
  const [action, setAction] = useState('device_health_summary');
  const [loading, setLoading] = useState(false);
  const [response, setResponse] = useState('');

  const run = useCallback(async (a: string) => {
    setAction(a);
    setLoading(true);
    setResponse('');
    try {
      const r = await mdmeAPI.ai({ action: a, device_id: device?.device_id ?? '' });
      setResponse(r.data?.response ?? '');
    } catch { setResponse('AI analysis unavailable.'); }
    finally { setLoading(false); }
  }, [device]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {device && (
        <div className="g-card" style={{ padding: '12px 16px', display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          <span style={{ fontSize: 13, color: 'var(--text-2)' }}>Context device:</span>
          <strong>{device.device_name}</strong>
          {pill(device.platform)}{pill(device.compliance_status)}
        </div>
      )}
      {canWrite ? (
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {AI_ACTIONS.map(a => (
            <ActionButton key={a.id} variant={action === a.id ? 'primary' : 'ghost'}
              onClick={() => run(a.id)} style={{ fontSize: 13 }}>{a.label}</ActionButton>
          ))}
        </div>
      ) : (
        <EmptyState title="Read-only access" message="AI MDM Advisor requires analyst or admin permissions." />
      )}
      {loading && <div className="g-card" style={{ padding: 32, textAlign: 'center', color: 'var(--text-2)', fontStyle: 'italic' }}>Analyzing fleet telemetry…</div>}
      {!loading && response && (
        <div className="g-card" style={{ padding: 24 }}>
          <pre style={{ fontFamily: 'inherit', whiteSpace: 'pre-wrap', fontSize: 13, lineHeight: 1.7, margin: 0 }}>{response}</pre>
        </div>
      )}
      {!loading && !response && (
        <div className="g-card" style={{ padding: 24, color: 'var(--text-3)', fontSize: 13 }}>
          Select an analysis type above to generate fleet health, risk, compliance, or lost-device guidance from your real MDM telemetry.
        </div>
      )}
    </div>
  );
}

// ── Tab: Reports ──────────────────────────────────────────────────────────────

function ReportsTab({ reports, onRefresh, canWrite }: { reports: any[]; onRefresh: () => void; canWrite: boolean }) {
  const [title, setTitle] = useState('');
  const [rtype, setRtype] = useState('device_inventory');
  const [format, setFormat] = useState('pdf');
  const [gen, setGen] = useState(false);
  const [viewing, setViewing] = useState<any>(null);
  const [confirmDelete, setConfirmDelete] = useState<any>(null);
  const [deleting, setDeleting] = useState<string | null>(null);

  const generate = async () => {
    if (!title.trim()) return;
    setGen(true);
    try {
      await mdmeAPI.generateReport({ title: title.trim(), report_type: rtype, format });
      setTitle('');
      showToast('MDM report generated', 'success');
      onRefresh();
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to generate report', 'error');
    } finally {
      setGen(false);
    }
  };

  const removeReport = async (reportId: string) => {
    setDeleting(reportId);
    try {
      await mdmeAPI.deleteReport(reportId);
      if (viewing?.report_id === reportId) setViewing(null);
      setConfirmDelete(null);
      showToast('Report deleted', 'info');
      onRefresh();
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to delete report', 'error');
    } finally {
      setDeleting(null);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {canWrite && (
        <SectionCard title="Generate Report">
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <input id="mdm-report-title" name="mdm_report_title" className="g-input" value={title} onChange={e => setTitle(e.target.value)}
              placeholder="Report title…" style={{ minWidth: 240 }} />
            <select id="mdm-report-type" name="mdm_report_type" className="g-input" value={rtype} onChange={e => setRtype(e.target.value)}>
              <option value="device_inventory">Device Inventory</option>
              <option value="compliance_report">Compliance Report</option>
              <option value="security_policy_report">Security Policy Report</option>
              <option value="application_inventory">Application Inventory</option>
              <option value="lost_device_report">Lost Device Report</option>
              <option value="executive_mdm_summary">Executive MDM Summary</option>
              <option value="audit_report">Audit Report</option>
            </select>
            <select id="mdm-report-format" name="mdm_report_format" className="g-input" value={format} onChange={e => setFormat(e.target.value)}>
              <option value="pdf">PDF</option>
              <option value="csv">CSV</option>
              <option value="xlsx">XLSX</option>
            </select>
            <ActionButton variant="primary" icon={FilePlus2} onClick={generate} disabled={!title.trim() || gen}>
              {gen ? 'Generating…' : 'Generate'}
            </ActionButton>
          </div>
        </SectionCard>
      )}
      <DataTable<any>
        rows={reports ?? []}
        rowKey={(r: any) => r.report_id}
        emptyState={<EmptyState title="No reports yet" message="Enter a title above to generate an MDM posture or inventory report." />}
        columns={[
          { key: 'title', header: 'Title', render: (r: any) => <span style={{ fontWeight: 500 }}>{r.title}</span> },
          { key: 'report_type', header: 'Type', render: (r: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{(r.report_type || '').replace(/_/g, ' ')}</span> },
          { key: 'generated_by', header: 'By', render: (r: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{r.generated_by}</span> },
          { key: 'device_count', header: 'Devices', render: (r: any) => <span style={{ fontWeight: 600 }}>{r.device_count}</span> },
          { key: 'format', header: 'Format', render: (r: any) => pill(r.format, '#3b82f6') },
          { key: 'size_bytes', header: 'Size', render: (r: any) => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{r.size_bytes ? (r.size_bytes < 1024 ? `${r.size_bytes} B` : `${(r.size_bytes / 1024).toFixed(0)} KB`) : '—'}</span> },
          { key: 'created_at', header: 'Date', render: (r: any) => <span style={{ fontSize: 11, color: 'var(--text-3)' }}>{r.created_at ? new Date(r.created_at).toLocaleDateString() : '—'}</span> },
          { key: 'actions', header: '', render: (r: any) => (
            <div className="flex items-center gap-1">
              <ActionButton variant="ghost" icon={Eye} onClick={() => setViewing(r)} style={{ padding: '2px 8px', fontSize: 11 }}>View</ActionButton>
              <ActionButton variant="ghost" icon={Download} onClick={() => downloadReportFile(r)} style={{ padding: '2px 8px', fontSize: 11 }}>Export</ActionButton>
              {canWrite && <ActionButton variant="ghost" icon={Trash2} disabled={deleting === r.report_id} onClick={() => setConfirmDelete(r)} style={{ padding: '2px 6px', fontSize: 11, color: '#ef4444' }}>{''}</ActionButton>}
            </div>
          ) },
        ]}
      />
      <Modal open={!!confirmDelete} onClose={() => { if (!deleting) setConfirmDelete(null); }} title="Delete MDM Report" maxWidth={420}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div style={{ fontSize: 13, color: 'var(--text-2)', lineHeight: 1.5 }}>
            Delete report <strong>{confirmDelete?.title}</strong>? This action cannot be undone.
          </div>
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <ActionButton variant="ghost" disabled={!!deleting} onClick={() => setConfirmDelete(null)} style={{ fontSize: 12 }}>Cancel</ActionButton>
            <ActionButton variant="danger" disabled={deleting === confirmDelete?.report_id} onClick={() => confirmDelete && void removeReport(confirmDelete.report_id)} style={{ fontSize: 12 }}>
              {deleting === confirmDelete?.report_id ? 'Deleting…' : 'Delete Report'}
            </ActionButton>
          </div>
        </div>
      </Modal>
      <Modal open={!!viewing} onClose={() => setViewing(null)} title={viewing?.title} maxWidth={600}>
        {viewing && (
          <div className="space-y-4">
            <div className="flex justify-end">
              <ActionButton variant="ghost" icon={Download} style={{ fontSize: 12 }} onClick={() => downloadReportFile(viewing)}>
                Download
              </ActionButton>
            </div>
            <div style={{ fontSize: 13, lineHeight: 1.65, color: 'var(--text-1)', whiteSpace: 'pre-wrap' }}>
              {viewing.summary || 'No summary available.'}
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}

// ── Tab: Notifications ───────────────────────────────────────────────────────

function NotificationsTab({ notifs, onMarkRead, canWrite }: { notifs: any[]; onMarkRead: () => void; canWrite: boolean }) {
  const sevColor: Record<string, string> = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#22c55e', info: '#3b82f6' };
  const unread = notifs.filter(n => !n.read).length;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
        {canWrite && unread > 0 && (
          <ActionButton variant="ghost" onClick={onMarkRead} style={{ fontSize: 11 }}>
            Mark all read ({unread})
          </ActionButton>
        )}
      </div>
      {!notifs.length && <EmptyState title="No notifications" />}
      {notifs.map((n: any, i: number) => (
        <div key={n.id ?? i} style={{ padding: '12px 16px', borderRadius: 10, background: 'var(--bg-2)', border: `1px solid ${n.read ? 'var(--border)' : (sevColor[n.severity] || 'var(--border)') + '44'}`, opacity: n.read ? 0.7 : 1 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
            {pill(n.severity, sevColor[n.severity])}
            <span style={{ fontSize: 12, fontWeight: n.read ? 400 : 600, color: 'var(--text-1)' }}>{n.title}</span>
          </div>
          <div style={{ fontSize: 11, color: 'var(--text-2)', marginBottom: 4 }}>{n.message}</div>
          <div style={{ fontSize: 10, color: 'var(--text-3)' }}>{n.device_id ? `${n.device_id} · ` : ''}{n.created_at ? new Date(n.created_at).toLocaleString() : ''}</div>
        </div>
      ))}
    </div>
  );
}

// ── Tab: Audit ────────────────────────────────────────────────────────────────

function AuditTab({ entries }: { entries: any[] }) {
  const [search, setSearch] = useState('');
  const [actionFilter, setActionFilter] = useState('all');

  const actions = Array.from(new Set((entries ?? []).map((e: any) => e.action).filter(Boolean))) as string[];
  const filtered = (entries ?? []).filter((e: any) => {
    if (actionFilter !== 'all' && e.action !== actionFilter) return false;
    if (!search.trim()) return true;
    const q = search.toLowerCase();
    return (
      String(e.action ?? '').toLowerCase().includes(q) ||
      String(e.actor ?? '').toLowerCase().includes(q) ||
      String(e.object_name ?? e.object_id ?? '').toLowerCase().includes(q) ||
      String(e.details ?? '').toLowerCase().includes(q)
    );
  });

  return (
    <SectionCard
      title={`Audit Trail (${filtered.length} of ${(entries ?? []).length})`}
      padded={false}
      actions={
        <div className="flex flex-wrap gap-2">
          <input id="mdm-audit-search" name="mdm_audit_search" className="g-input" style={{ fontSize: 12, padding: '5px 10px', width: 200 }}
            placeholder="Filter actor, object, details…" value={search} onChange={e => setSearch(e.target.value)} />
          <select id="mdm-audit-action" name="mdm_audit_action" className="g-input" style={{ fontSize: 12, padding: '5px 10px' }}
            value={actionFilter} onChange={e => setActionFilter(e.target.value)}>
            <option value="all">All Actions</option>
            {actions.map(a => <option key={a} value={a}>{a.replace(/_/g, ' ')}</option>)}
          </select>
        </div>
      }
    >
      <DataTable<any>
        rows={filtered}
        rowKey={(e: any, i: number) => `${e.created_at ?? ''}-${e.object_id ?? i}-${i}`}
        emptyState={<EmptyState title="No audit entries" />}
        columns={[
          { key: 'created_at', header: 'Time', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{e.created_at ? new Date(e.created_at).toLocaleString() : '—'}</span> },
          { key: 'action', header: 'Action', render: (e: any) => pill(e.action?.replace(/_/g, ' '), '#3b82f6') },
          { key: 'object_type', header: 'Object', render: (e: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{e.object_type}</span> },
          { key: 'object_name', header: 'Name', render: (e: any) => <span style={{ fontSize: 12 }}>{e.object_name ?? e.object_id ?? '—'}</span> },
          { key: 'actor', header: 'Actor', render: (e: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{e.actor}</span> },
          { key: 'details', header: 'Details', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'block' }}>{e.details ?? '—'}</span> },
        ]}
      />
    </SectionCard>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────────

const TABS: { key: Tab; label: string; icon: any }[] = [
  { key: 'enrollment', label: 'Devices',          icon: Smartphone },
  { key: 'dashboard',  label: 'Dashboard',        icon: LayoutDashboard },
  { key: 'inventory',  label: 'Extended Devices', icon: Smartphone },
  { key: 'apps',       label: 'Applications',     icon: AppWindow },
  { key: 'policies',   label: 'Policies',         icon: FileText },
  { key: 'compliance', label: 'Compliance',       icon: ShieldCheck },
  { key: 'remote',     label: 'Remote Actions',   icon: Radio },
  { key: 'threats',    label: 'Threats',          icon: ShieldAlert },
  { key: 'analytics',  label: 'Analytics',        icon: BarChart3 },
  { key: 'ai',         label: 'AI Assistant',     icon: Sparkles },
  { key: 'reports',    label: 'Reports',          icon: FileBarChart2 },
  { key: 'notifications', label: 'Notifications', icon: Bell },
  { key: 'audit',      label: 'Audit Trail',      icon: ScrollText },
];

export default function MDMPage() {
  const { profile } = useUser();
  const canWrite = profile?.role !== 'viewer';
  const [tab, setTab]               = useState<Tab>('enrollment');
  const [enrollmentRefresh, setEnrollmentRefresh] = useState(0);
  const [extendedTab, setExtendedTab] = useState<'devices' | 'policies' | 'compliance'>('devices');
  const liveTab = tab === 'enrollment' || tab === 'policies' || tab === 'compliance' || tab === 'remote' || tab === 'apps' || tab === 'dashboard' || tab === 'analytics' || tab === 'threats';
  const extendedLoaded = useRef(false);
  const [showAI, setShowAI]         = useState(false);
  const [selectedDevice, setSelectedDevice] = useState<any>(null);
  const [showDevicePanel, setShowDevicePanel] = useState(false);
  const [unread, setUnread]         = useState(0);

  const [fleetRefresh, setFleetRefresh] = useState(0);
  const [devices, setDevices]       = useState<any[]>([]);
  const [devicesLoading, setDevicesLoading] = useState(true);
  const [devicesError, setDevicesError] = useState('');
  const deviceRequest = useRef(0);
  const [applicationsRefresh, setApplicationsRefresh] = useState(0);
  const [extendedReviewRefresh, setExtendedReviewRefresh] = useState(0);
  const [actionHistoryRefresh, setActionHistoryRefresh] = useState(0);
  const [threatsRefresh, setThreatsRefresh] = useState(0);
  const [reports, setReports]       = useState<any[]>([]);
  const [notifications, setNotifications] = useState<any[]>([]);
  const [audit, setAudit]           = useState<any[]>([]);

  const loadDevices = useCallback(async () => {
    const request = ++deviceRequest.current;
    setDevicesLoading(true);
    setDevicesError('');
    try {
      const { data } = await mdmeAPI.getDevices();
      if (request === deviceRequest.current) setDevices(data);
    } catch (err: any) {
      if (request === deviceRequest.current) setDevicesError(err.response?.data?.error || 'Unable to load extended devices.');
    } finally {
      if (request === deviceRequest.current) setDevicesLoading(false);
    }
  }, []);

  const loadAll = useCallback(async () => {
    extendedLoaded.current = true;
    try {
      const [rpts, notifs, aud] = await Promise.all([
        mdmeAPI.getReports(),
        mdmeAPI.getNotifications(),
        mdmeAPI.getAudit(),
        loadDevices(),
      ]);
      setReports(Array.isArray(rpts.data) ? rpts.data : []);
      const notifArr = Array.isArray(notifs.data) ? notifs.data : [];
      setNotifications(notifArr);
      setUnread(notifArr.filter((n: any) => !n.read).length);
      setAudit(Array.isArray(aud.data) ? aud.data : []);
    } catch {
      showToast('Failed to load MDM data', 'error');
    }
  }, [loadDevices]);

  // Keep header notification badge accurate even before switching to extended tabs
  useEffect(() => {
    mdmeAPI.getNotifications().then(res => {
      const arr = Array.isArray(res.data) ? res.data : [];
      setNotifications(arr);
      setUnread(arr.filter((n: any) => !n.read).length);
    }).catch(() => {});
  }, []);

  useEffect(() => {
    if (!liveTab && !extendedLoaded.current) void loadAll();
  }, [liveTab, loadAll]);

  const handleDeviceSelect = (d: any) => {
    setSelectedDevice(d);
    setShowDevicePanel(true);
  };

  const markRead = async () => {
    try {
      await mdmeAPI.markNotificationsRead();
      setUnread(0);
      setNotifications(ns => ns.map(n => ({ ...n, read: true })));
      showToast('All notifications marked as read', 'success');
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to mark notifications read', 'error');
    }
  };

  return (
    <RootLayout
      title="Mobile Device Management"
      subtitle="Enrolled Android fleet posture, compliance policies, and remote actions"
      onRefresh={async () => {
        if (tab === 'remote') setActionHistoryRefresh(value => value + 1);
        else if (tab === 'threats') setThreatsRefresh(value => value + 1);
        else if (tab === 'apps') setApplicationsRefresh(value => value + 1);
        else if (tab === 'dashboard' || tab === 'analytics') setFleetRefresh(value => value + 1);
        else if (tab === 'inventory' && extendedTab !== 'devices') setExtendedReviewRefresh(value => value + 1);
        else if (liveTab) setEnrollmentRefresh(value => value + 1);
        else await loadAll();
      }}
      actions={
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <div style={{ position: 'relative' }}>
            <ActionButton variant="ghost" icon={Bell} onClick={() => setTab('notifications')} />
            {unread > 0 && (
              <span style={{ position: 'absolute', top: -4, right: -4, background: '#ef4444', color: '#fff', borderRadius: '50%', width: 16, height: 16, fontSize: 10, display: 'flex', alignItems: 'center', justifyContent: 'center', pointerEvents: 'none' }}>
                {unread}
              </span>
            )}
          </div>
          {canWrite && <ActionButton variant="ghost" icon={Sparkles} onClick={() => setShowAI(v => !v)}>AI Assistant</ActionButton>}
        </div>
      }
    >
      {/* tab bar */}
      <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: 2, marginBottom: 24, overflowX: 'auto' }}>
        <TabBar tabs={TABS} active={tab} onChange={k => setTab(k as Tab)} />
      </div>

      {tab === 'enrollment' && <EnrollmentInventory refresh={enrollmentRefresh} />}
      {(tab === 'dashboard' || tab === 'analytics') && <ExtendedReportView key={tab} view={tab} refresh={fleetRefresh} />}
      {tab === 'inventory' && (
        <>
          <div className="mb-4 flex flex-wrap gap-2">
            <ActionButton variant={extendedTab === 'devices' ? 'primary' : 'ghost'} aria-pressed={extendedTab === 'devices'} onClick={() => setExtendedTab('devices')}>Inventory</ActionButton>
            <ActionButton variant={extendedTab === 'policies' ? 'primary' : 'ghost'} aria-pressed={extendedTab === 'policies'} onClick={() => setExtendedTab('policies')}>Extended policies</ActionButton>
            <ActionButton variant={extendedTab === 'compliance' ? 'primary' : 'ghost'} aria-pressed={extendedTab === 'compliance'} onClick={() => setExtendedTab('compliance')}>Extended compliance</ActionButton>
          </div>
          {extendedTab === 'devices' && <InventoryTab devices={devices} loading={devicesLoading} error={devicesError} onRetry={loadDevices} onSelect={handleDeviceSelect} />}
          {extendedTab !== 'devices' && <ExtendedReportView key={extendedTab} view={extendedTab} refresh={extendedReviewRefresh} />}
        </>
      )}
      {tab === 'apps'       && <AppsTab refresh={applicationsRefresh} />}
      {tab === 'policies'   && <EnrollmentPolicies refresh={enrollmentRefresh} />}
      {tab === 'compliance' && <EnrollmentCompliance refresh={enrollmentRefresh} />}
      {tab === 'remote'     && <RemoteActionsTab refresh={actionHistoryRefresh} />}
      {tab === 'threats'    && <ThreatsTab refresh={threatsRefresh} />}
      {tab === 'ai'         && <AIInsightsTab device={selectedDevice} canWrite={canWrite} />}
      {tab === 'reports'    && <ReportsTab reports={reports} onRefresh={() => mdmeAPI.getReports().then(r => setReports(r.data ?? []))} canWrite={canWrite} />}
      {tab === 'notifications' && <NotificationsTab notifs={notifications} onMarkRead={markRead} canWrite={canWrite} />}
      {tab === 'audit'      && <AuditTab entries={audit} />}

      {showDevicePanel && selectedDevice && (
        <DevicePanel key={selectedDevice.device_id} deviceId={selectedDevice.device_id} onClose={() => setShowDevicePanel(false)} />
      )}
      {showAI && <AIPanel onClose={() => setShowAI(false)} device={selectedDevice} />}
    </RootLayout>
  );
}
