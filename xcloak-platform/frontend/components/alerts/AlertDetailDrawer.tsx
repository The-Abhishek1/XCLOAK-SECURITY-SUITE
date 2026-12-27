'use client';

import { useState, useMemo, useCallback, useEffect, useRef } from 'react';
import { Alert } from '@/types';
import { alertsAPI, aiAPI, investigateAPI, alertDetailAPI } from '@/lib/api';
import { sevClass, timeAgo, formatDate } from '@/lib/utils';
import { AlertEvidencePanel } from './AlertEvidencePanel';
import { alertCsvCell, alertStatus, downloadAlertFile } from './alertPresentation';
import { AlertCaseLink } from '@/components/cases/AlertCaseLink';
import { Modal } from '@/components/design-system';
import { useUser } from '@/context/UserContext';
import {
  X, Shield, Bot, Loader2, Check, Clock, VolumeX, BellOff, Zap, Search,
  ChevronRight, ChevronDown, Download,
  Monitor, HardDrive,
  Brain, ShieldAlert, ShieldCheck, WifiOff, Ban,
  Target, Crosshair,
  Cpu, ScrollText, Pencil, Workflow, Swords,
  Trash2, PlayCircle,
} from 'lucide-react';

// ── Types ─────────────────────────────────────────────────────────────────────

interface Props {
  alert: Alert;
  onClose: () => void;
  onToast: (msg: string) => void;
  onReload: () => void;
}

type Tab = 'overview'|'detection'|'ai'|'actions'|'history';

interface HistoryEntry { ts: string; actor: string; action: string; detail: string; }

// ── MITRE ATT&CK technique descriptions (subset) ─────────────────────────────

const MITRE_DESC: Record<string, { name: string; desc: string; url: string; similar: string[] }> = {
  'T1059.001': { name:'PowerShell', desc:'Adversaries abuse PowerShell commands and scripts for execution. PowerShell is a powerful interactive command-line interface and scripting environment included in the Windows operating system.', url:'https://attack.mitre.org/techniques/T1059/001/', similar:['T1059.003','T1086','T1203'] },
  'T1059':     { name:'Command and Scripting Interpreter', desc:'Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries.', url:'https://attack.mitre.org/techniques/T1059/', similar:['T1059.001','T1059.003','T1059.007'] },
  'T1055':     { name:'Process Injection', desc:'Adversaries may inject code into processes in order to evade process-based defenses as well as possibly elevate privileges.', url:'https://attack.mitre.org/techniques/T1055/', similar:['T1055.001','T1055.012','T1003'] },
  'T1003':     { name:'OS Credential Dumping', desc:'Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password.', url:'https://attack.mitre.org/techniques/T1003/', similar:['T1003.001','T1558','T1110'] },
  'T1110':     { name:'Brute Force', desc:'Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained.', url:'https://attack.mitre.org/techniques/T1110/', similar:['T1078','T1021','T1110.001'] },
  'T1190':     { name:'Exploit Public-Facing Application', desc:'Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network.', url:'https://attack.mitre.org/techniques/T1190/', similar:['T1203','T1133','T1566'] },
  'T1071':     { name:'Application Layer Protocol', desc:'Adversaries may communicate using application layer protocols to avoid detection/network filtering by blending in with existing traffic.', url:'https://attack.mitre.org/techniques/T1071/', similar:['T1095','T1572','T1008'] },
  'T1021':     { name:'Remote Services', desc:'Adversaries may use Valid Accounts to log into a service that accepts remote connections, such as telnet, SSH, and VNC.', url:'https://attack.mitre.org/techniques/T1021/', similar:['T1078','T1021.001','T1021.004'] },
};

function getMitreInfo(technique?: string) {
  if (!technique) return null;
  const base = technique.split('.')[0];
  return MITRE_DESC[technique] ?? MITRE_DESC[base] ?? null;
}

// ── History derivation ─────────────────────────────────────────────────────────
function genHistory(a: Alert): HistoryEntry[] {
  const entries: HistoryEntry[] = [
    { ts: a.created_at, actor: 'System', action: 'Alert Created', detail: `Rule "${a.rule_name}" triggered on ${a.hostname ?? `agent-${a.agent_id}`}` },
  ];
  if (a.ai_triaged_at) {
    entries.push({ ts: a.ai_triaged_at, actor: 'System', action: 'AI triage completed', detail: 'Analysis was saved to the alert' });
  }
  if (a.acknowledged_at) {
    entries.push({ ts: a.acknowledged_at, actor: a.acknowledged_by || 'Analyst', action: 'Acknowledged', detail: 'Alert acknowledgment was recorded' });
  }
  if (a.resolved_at) {
    entries.push({ ts: a.resolved_at, actor: a.resolved_by || 'Analyst', action: 'Resolved', detail: 'Alert resolution was recorded' });
  }
  return entries.sort((first, second) => Date.parse(first.ts) - Date.parse(second.ts));
}

// ── Section wrapper ───────────────────────────────────────────────────────────

function Section({ title, icon, children, defaultOpen = true }: {
  title: string; icon?: React.ReactNode; children: React.ReactNode; defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div className="rounded-xl overflow-hidden" style={{ border:'1px solid var(--border)' }}>
      <button className="w-full flex items-center gap-2 px-4 py-3 hover:bg-[var(--glass-hover)] transition-colors"
        aria-expanded={open} onClick={() => setOpen(v=>!v)}
        style={{ background:'var(--glass-bg)', borderBottom: open?'1px solid var(--border)':'none' }}>
        {icon && <span style={{ color:'var(--accent)' }}>{icon}</span>}
        <span className="text-xs font-semibold flex-1 text-left" style={{ color:'var(--text-1)' }}>{title}</span>
        {open ? <ChevronDown className="h-3.5 w-3.5 shrink-0" style={{ color:'var(--text-3)' }} />
               : <ChevronRight className="h-3.5 w-3.5 shrink-0" style={{ color:'var(--text-3)' }} />}
      </button>
      {open && <div className="p-4">{children}</div>}
    </div>
  );
}

// ── Label/value row ───────────────────────────────────────────────────────────

function MetaRow({ label, val, mono = false, color }: { label: string; val: React.ReactNode; mono?: boolean; color?: string }) {
  return (
    <div className="flex items-start justify-between gap-2 py-1.5 text-xs"
      style={{ borderBottom:'1px solid var(--border)' }}>
      <span className="shrink-0" style={{ color:'var(--text-3)' }}>{label}</span>
      <span className={`text-right break-all ${mono?'font-mono':''}`} style={{ color:color??'var(--text-1)' }}>{val}</span>
    </div>
  );
}

// ── Response action button ────────────────────────────────────────────────────

function ActionBtn({ label, icon, color = 'var(--text-2)', danger = false, onClick, disabled }: {
  label: string; icon: React.ReactNode; color?: string; danger?: boolean; onClick?: () => void; disabled?: boolean;
}) {
  return (
    <button type="button" onClick={onClick} disabled={disabled}
      className="disabled:opacity-50 flex items-center gap-2 px-3 py-2 rounded-lg text-xs w-full text-left hover:opacity-80 transition-opacity"
      style={{ background:danger?'rgba(248,81,73,0.08)':'var(--glass-bg)', color:danger?'var(--red)':color, border:`1px solid ${danger?'rgba(248,81,73,0.25)':'var(--border)'}` }}>
      <span className="shrink-0">{icon}</span>
      {label}
    </button>
  );
}

// ── KILL CHAIN ────────────────────────────────────────────────────────────────

const KILL_CHAIN = [
  'Reconnaissance','Resource Development','Initial Access','Execution','Persistence',
  'Privilege Escalation','Defense Evasion','Credential Access','Discovery',
  'Lateral Movement','Collection','Command and Control','Exfiltration','Impact',
];
const KC_SHORT: Record<string,string> = {
  'Reconnaissance':'Recon','Resource Development':'ResDev','Initial Access':'Init','Execution':'Exec',
  'Persistence':'Persist','Privilege Escalation':'PrivEsc','Defense Evasion':'DefEva',
  'Credential Access':'CredAcc','Discovery':'Discov','Lateral Movement':'LatMov',
  'Collection':'Collect','Command and Control':'C2','Exfiltration':'Exfil','Impact':'Impact',
};

// ── Main component ────────────────────────────────────────────────────────────

export function AlertDetailDrawer({ alert, onClose, onToast, onReload }: Props) {
  const { profile } = useUser();
  const canWrite = profile ? profile.role !== 'viewer' : false;
  const canManageAgents = profile?.can_manage_agents === true;
  const canManagePlaybooks = canManageAgents || profile?.role === 'admin';
  const [a, setAlert] = useState(alert);
  const [tab, setTab]               = useState<Tab>('overview');
  const [confirmResp, setConfirmResp] = useState<{ title: string; body: string; cta: string; actionType: string; payload: Record<string, unknown> } | null>(null);

  // Existing API state
  const [acking, setAcking]         = useState(false);
  const [triaging, setTriaging]     = useState(false);
  const [investigating, setInvestigating] = useState(false);
  const [investigation, setInvestigation] = useState<any>(null);
  const [pbRecs, setPbRecs]         = useState<any[] | null>(null);
  const [recommendationError, setRecommendationError] = useState(false);
  const [investigationError, setInvestigationError] = useState(false);
  const [loadingRecs, setLoadingRecs] = useState(false);
  const [executingRec, setExecutingRec] = useState<number|null>(null);
  const [responding, setResponding] = useState(false);
  const [suppressing, setSuppressing] = useState(false);
  const [snoozing, setSnoozing]     = useState(false);

  // Analyst workspace
  const [noteText, setNoteText]     = useState(a.note || '');
  const [savingNote, setSavingNote] = useState(false);
  const [suppressHours, setSuppressHours] = useState('4');
  const [snoozeMin, setSnoozeMin]   = useState('240');
  const [responsePID, setResponsePID] = useState('');
  const [responseFile, setResponseFile] = useState('');

  const status = alertStatus(a);
  const closeButton = useRef<HTMLButtonElement>(null);
  const validPID = /^\d+$/.test(responsePID) && Number.isSafeInteger(Number(responsePID)) && Number(responsePID) > 0;

  useEffect(() => {
    const previous = document.activeElement;
    closeButton.current?.focus();
    return () => { if (previous instanceof HTMLElement) previous.focus(); };
  }, []);

  // Alert timeline and technique labels
  const history  = useMemo(() => genHistory(a), [a]);
  // "T0000" / "Unknown" are the backend's internal placeholder for alerts it
  // couldn't classify — not real MITRE identifiers, so treat them as absent
  // rather than rendering them like a real technique/tactic.
  const mitreTechnique = a.mitre_technique && a.mitre_technique !== 'T0000' ? a.mitre_technique : undefined;
  const mitreTactic    = a.mitre_tactic    && a.mitre_tactic    !== 'Unknown' ? a.mitre_tactic    : undefined;
  const mitreName      = a.mitre_name      && a.mitre_name      !== 'Uncategorized' ? a.mitre_name : undefined;
  const mitreInfo = useMemo(() => getMitreInfo(mitreTechnique), [mitreTechnique]);

  const kcIdx = mitreTactic ? KILL_CHAIN.findIndex(k => k.toLowerCase() === mitreTactic.toLowerCase()) : -1;

  const aiSummary = a.ai_summary;
  const aiAction = a.ai_action;

  // ── Actions ───────────────────────────────────────────────────────────────

  const ackAlert = async (action: 'acknowledge'|'resolve') => {
    setAcking(true);
    try {
      if (action === 'acknowledge') await alertsAPI.acknowledge(a.id);
      else await alertsAPI.resolve(a.id);
      onToast(action === 'acknowledge' ? 'Alert acknowledged' : 'Alert resolved');
      onReload(); onClose();
    } catch { onToast('Action failed'); } finally { setAcking(false); }
  };

  const saveNote = async () => {
    setSavingNote(true);
    try {
      await alertDetailAPI.updateNote(a.id, noteText);
      setAlert(previous => ({ ...previous, note: noteText }));
      onReload();
      onToast('Note saved');
    }
    catch { onToast('Failed to save note'); } finally { setSavingNote(false); }
  };

  const runTriage = useCallback(async () => {
    setTriaging(true);
    try {
      const { data } = await aiAPI.triageAlert(a.id);
      setAlert(previous => ({ ...previous, ai_summary: data.ai_summary, ai_action: data.ai_action, ai_triaged_at: data.ai_triaged_at }));
      onToast('AI triage complete');
      onReload();
    }
    catch { onToast('AI triage could not produce a saved result'); } finally { setTriaging(false); }
  }, [a.id, onToast, onReload]);

  const runInvestigation = useCallback(async () => {
    setInvestigating(true);
    setInvestigationError(false);
    try { const r = await investigateAPI.getContext(a.id); setInvestigation(r.data); }
    catch { setInvestigationError(true); } finally { setInvestigating(false); }
  }, [a.id]);

  const loadPlaybookRecs = useCallback(async () => {
    setLoadingRecs(true); setPbRecs(null); setRecommendationError(false);
    try { const r = await alertDetailAPI.getPlaybookRecs(a.id); setPbRecs(r.data ?? []); }
    catch { setRecommendationError(true); } finally { setLoadingRecs(false); }
  }, [a.id]);

  const executeRec = async (id: number) => {
    setExecutingRec(id);
    try { await alertDetailAPI.executeRec(a.id, id); onToast('Playbook dispatched'); setPbRecs(p => p?.map(r => r.id===id?{...r,executed:true}:r) ?? null); }
    catch { onToast('Playbook execution failed'); } finally { setExecutingRec(null); }
  };

  const suppressRule = async () => {
    setSuppressing(true);
    try {
      await alertDetailAPI.suppressSigmaRule({ rule_name:a.rule_name, agent_id:a.agent_id, hours:parseInt(suppressHours) });
      onToast(`Rule muted for ${suppressHours}h`);
    } catch { onToast('Suppression failed'); } finally { setSuppressing(false); }
  };

  const snoozeAlert = async () => {
    setSnoozing(true);
    try {
      if (status === 'snoozed') await alertsAPI.resume(a.id);
      else await alertsAPI.snooze(a.id, Number(snoozeMin));
      onToast(status === 'snoozed' ? 'Alert returned to the open queue' : 'Alert snoozed');
      onReload(); onClose();
    }
    catch { onToast('Snooze failed'); } finally { setSnoozing(false); }
  };

  // Takes the action type directly (not from state) — dispatching off a
  // setResponseAction() call made in the same click handler read the PREVIOUS
  // render's state (setState hasn't committed yet), so every button dispatched
  // whatever action had been selected one click earlier instead of its own.
  const dispatchResponse = async (actionType: string, payload: Record<string,unknown> = {}) => {
    setResponding(true);
    try {
      const { data } = await alertDetailAPI.respond(a.id, { action_type: actionType, payload });
      onToast(data.message === 'task pending approval' ? `${actionType} queued for approval` : `Dispatched: ${actionType}`);
    } catch { onToast('Dispatch failed'); } finally { setResponding(false); }
  };

  const exportAlert = (fmt: 'json'|'csv') => {
    if (fmt === 'json') {
      downloadAlertFile(JSON.stringify(a, null, 2), 'application/json', `alert-${a.id}.json`);
    } else {
      const rows = Object.entries(a).map(entry => entry.map(alertCsvCell).join(',')).join('\n');
      downloadAlertFile(rows, 'text/csv', `alert-${a.id}.csv`);
    }
  };

  // ── Tab definitions ───────────────────────────────────────────────────────

  const TABS: { id: Tab; label: string; icon: React.ReactNode }[] = [
    { id:'overview',      label:'Overview',      icon:<Shield className="h-3.5 w-3.5" /> },
    { id:'detection',     label:'Detection',     icon:<Crosshair className="h-3.5 w-3.5" /> },
    { id:'ai',            label:'AI',            icon:<Brain className="h-3.5 w-3.5" /> },
    { id:'actions',       label:'Actions',       icon:<Zap className="h-3.5 w-3.5" /> },
    { id:'history',       label:'History',       icon:<ScrollText className="h-3.5 w-3.5" /> },
  ];

  return (
    <div className="fixed inset-0 z-50 flex">
      <div className="flex-1" onClick={onClose} />

      <div role="dialog" aria-label={`Alert ${a.id} details`}
        onKeyDown={event => { if (event.key === 'Escape') onClose(); }}
        className="w-full sm:w-[85vw] max-w-5xl h-full flex flex-col shadow-2xl"
        style={{ background:'var(--bg-1)', borderLeft:'1px solid var(--border)' }}>

        {/* ── Fixed header ─────────────────────────────────────────────── */}
        <div className="shrink-0" style={{ borderBottom:'1px solid var(--border)' }}>
          {/* Alert title row */}
          <div className="flex items-center gap-3 px-5 py-3">
            <span className={sevClass(a.severity)}>{a.severity}</span>
            <span className="text-[10px] font-mono px-1.5 py-0.5 rounded"
              style={{ background:'var(--glass-bg)', color:'var(--text-3)', border:'1px solid var(--border)' }}>
              #{a.id}
            </span>
            {status !== 'open' && (
              <span className="text-[10px] px-2 py-0.5 rounded font-semibold capitalize"
                style={{ background:a.status==='resolved'?'rgba(52,211,153,0.1)':'var(--glass-bg)', color:a.status==='resolved'?'var(--green)':'var(--text-3)', border:`1px solid ${a.status==='resolved'?'rgba(52,211,153,0.3)':'var(--border)'}` }}>
                {status}
              </span>
            )}
            <p className="flex-1 text-sm font-semibold truncate" style={{ color:'var(--text-1)' }}>{a.rule_name}</p>
            <button ref={closeButton} aria-label="Close alert details" onClick={onClose} className="shrink-0 hover:opacity-70" style={{ color:'var(--text-3)' }}>
              <X className="h-5 w-5" />
            </button>
          </div>

          {/* Info strip */}
          <div className="flex items-center gap-6 px-5 pb-2.5">
            {mitreTechnique && (
              <div className="flex items-center gap-1.5 text-[11px]">
                <Shield className="h-3 w-3" style={{ color:'var(--accent)' }} />
                <span className="font-mono" style={{ color:'var(--accent)' }}>{mitreTechnique}</span>
                <span style={{ color:'var(--text-3)' }}>{mitreName || mitreTactic || ''}</span>
              </div>
            )}
            <div className="flex-1" />
            <span className="text-[10px]" style={{ color:'var(--text-3)' }}>{formatDate(a.created_at)}</span>
          </div>

          {/* Quick actions */}
          <div className="flex flex-wrap items-center gap-2 px-5 pb-3">
            {canWrite && ['open', 'snoozed'].includes(status) && (
              <button onClick={() => ackAlert('acknowledge')} disabled={acking}
                className="g-btn text-xs px-3 py-1"
                style={{ background:'var(--accent-glow)', color:'var(--accent)', border:'1px solid var(--accent-border)' }}>
                {acking ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <><Check className="h-3.5 w-3.5" /> Acknowledge</>}
              </button>
            )}
            {canWrite && ['open', 'snoozed', 'acknowledged'].includes(status) && (
              <button onClick={() => ackAlert('resolve')} disabled={acking}
                className="g-btn text-xs px-3 py-1"
                style={{ background:'rgba(52,211,153,0.1)', color:'var(--green)', border:'1px solid rgba(52,211,153,0.3)' }}>
                <ShieldCheck className="h-3.5 w-3.5" /> Resolve
              </button>
            )}
            <button onClick={() => setTab('actions')} className="g-btn g-btn-ghost text-xs px-3 py-1">
              <Zap className="h-3.5 w-3.5" /> Respond
            </button>
            <button onClick={() => setTab('ai')} className="g-btn g-btn-ghost text-xs px-3 py-1">
              <Brain className="h-3.5 w-3.5" /> AI Analysis
            </button>
            <div className="flex-1" />
            <button onClick={() => exportAlert('json')} className="g-btn g-btn-ghost text-[10px] px-2 py-1">
              <Download className="h-3 w-3" /> JSON
            </button>
            <button onClick={() => exportAlert('csv')} className="g-btn g-btn-ghost text-[10px] px-2 py-1">
              <Download className="h-3 w-3" /> CSV
            </button>
          </div>

          {/* Tab strip */}
          <div className="flex overflow-x-auto" style={{ borderTop:'1px solid var(--border)' }}>
            {TABS.map(t => (
              <button key={t.id} aria-pressed={tab === t.id} onClick={() => setTab(t.id)}
                className="flex items-center gap-1.5 px-4 py-2.5 text-[11px] font-medium shrink-0 border-b-2 transition-colors"
                style={{ borderColor:tab===t.id?'var(--accent)':'transparent', color:tab===t.id?'var(--accent)':'var(--text-3)', background:'transparent' }}>
                {t.icon}
                {t.label}
              </button>
            ))}
          </div>
        </div>

        {/* ── Scrollable content ────────────────────────────────────────── */}
        <div className="flex-1 overflow-y-auto">
          <div className="p-5 space-y-4">

            {/* ── OVERVIEW ───────────────────────────────────────────────── */}
            {tab === 'overview' && (
              <>
                {/* Basic info grid */}
                <Section title="Alert Information" icon={<Shield className="h-3.5 w-3.5" />}>
                  <div className="space-y-0">
                    <MetaRow label="Alert ID"      val={`#${a.id}`} mono />
                    <MetaRow label="Rule"          val={a.rule_name} />
                    <MetaRow label="Status"        val={<span className="capitalize">{status}</span>} />
                    {status === 'snoozed' && a.suppressed_until && <MetaRow label="Snoozed through" val={formatDate(a.suppressed_until)} />}
                    <MetaRow label="Severity"      val={<span className={sevClass(a.severity)}>{a.severity}</span>} />
                    <MetaRow label="Agent"         val={a.hostname || `#${a.agent_id}`} mono />
                    <MetaRow label="Created"      val={formatDate(a.created_at)} />
                    <MetaRow label="Fingerprint"   val={a.fingerprint ? a.fingerprint.slice(0,32)+'…' : '—'} mono />
                  </div>
                </Section>

                <Section title="Case" icon={<Shield className="h-3.5 w-3.5" />}>
                  <AlertCaseLink key={a.id} alertId={a.id} />
                </Section>

                {a.agent_id > 0 && (
                  <Section title="Nearby logs" icon={<ScrollText className="h-3.5 w-3.5" />}>
                    <AlertEvidencePanel key={a.id} alertId={a.id} />
                  </Section>
                )}

                {/* MITRE full mapping */}
                {(mitreTechnique || mitreTactic) && (
                  <Section title="MITRE ATT&CK Mapping" icon={<Swords className="h-3.5 w-3.5" />}>
                    <div className="space-y-3">
                      <div className="grid grid-cols-3 gap-3">
                        {[
                          { label:'Tactic',     val:mitreTactic     || '—' },
                          { label:'Technique',  val:mitreTechnique  || '—' },
                          { label:'Name',       val:mitreName       || mitreInfo?.name || '—' },
                        ].map(({label,val}) => (
                          <div key={label} className="rounded-xl p-3" style={{ background:'var(--accent-glow)', border:'1px solid var(--accent-border)' }}>
                            <p className="text-[10px] mb-1" style={{ color:'var(--text-3)' }}>{label}</p>
                            <p className="text-xs font-semibold font-mono" style={{ color:'var(--accent)' }}>{val}</p>
                          </div>
                        ))}
                      </div>
                      {mitreInfo?.desc && (
                        <p className="text-xs leading-relaxed" style={{ color:'var(--text-2)' }}>{mitreInfo.desc}</p>
                      )}
                      {mitreInfo?.similar && mitreInfo.similar.length > 0 && (
                        <div>
                          <p className="text-[10px] uppercase tracking-wider mb-1.5" style={{ color:'var(--text-3)' }}>Similar Techniques</p>
                          <div className="flex flex-wrap gap-1.5">
                            {mitreInfo.similar.map(t => (
                              <span key={t} className="text-[10px] px-2 py-0.5 rounded-full font-mono"
                                style={{ background:'var(--glass-bg)', color:'var(--text-2)', border:'1px solid var(--border)' }}>
                                {t}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                      {/* Kill chain strip */}
                      {mitreTactic && (
                        <div>
                          <p className="text-[10px] uppercase tracking-wider mb-2" style={{ color:'var(--text-3)' }}>Kill Chain Position</p>
                          <div className="flex gap-0.5 overflow-x-auto pb-1">
                            {KILL_CHAIN.map((stage,i) => {
                              const active = i === kcIdx;
                              const before = kcIdx >= 0 && i < kcIdx;
                              return (
                                <div key={stage} title={stage} className="shrink-0" style={{ minWidth:36 }}>
                                  <div className="h-5 rounded text-[8px] font-bold flex items-center justify-center"
                                    style={{ background:active?'var(--red)':before?'rgba(248,81,73,0.2)':'var(--glass-bg)', border:`1px solid ${active?'var(--red)':'var(--border)'}`, color:active?'#fff':'var(--text-3)' }}>
                                    {KC_SHORT[stage] ?? stage.slice(0,4)}
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      )}
                    </div>
                  </Section>
                )}
              </>
            )}

            {/* ── DETECTION ──────────────────────────────────────────────── */}
            {tab === 'detection' && (
              <>
                <Section title="Detection Rule" icon={<Target className="h-3.5 w-3.5" />}>
                  <div className="space-y-0">
                    <MetaRow label="Rule Name"     val={a.rule_name} />
                  </div>
                </Section>

                <Section title="Raw Event" icon={<ScrollText className="h-3.5 w-3.5" />}>
                  <div className="rounded-xl p-3 font-mono text-xs break-all"
                    style={{ background:'var(--bg-0)', border:'1px solid var(--border)', color:'var(--text-2)', maxHeight:180, overflowY:'auto' }}>
                    {a.log_message}
                  </div>
                </Section>
              </>
            )}

            {/* ── AI ─────────────────────────────────────────────────────── */}
            {tab === 'ai' && (
              <>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Brain className="h-4 w-4" style={{ color:'var(--accent)' }} />
                    <p className="text-xs font-semibold" style={{ color:'var(--text-1)' }}>AI Investigation</p>
                  </div>
                  {canWrite && <button onClick={runTriage} disabled={triaging}
                    className="g-btn g-btn-ghost text-xs px-3 py-1">
                    {triaging ? <><Loader2 className="h-3.5 w-3.5 animate-spin" /> Analyzing…</> : 'Re-run AI Triage'}
                  </button>}
                </div>

                {/* AI Summary */}
                <Section title="AI Summary" icon={<Bot className="h-3.5 w-3.5" />}>
                  {aiSummary ? (
                    <p className="text-sm leading-relaxed" style={{ color:'var(--text-1)' }}>{aiSummary}</p>
                  ) : (
                    <div className="rounded-xl p-4 text-center" style={{ background:'var(--glass-bg)', border:'1px solid var(--border)' }}>
                      <Bot className="h-6 w-6 mx-auto mb-2 opacity-30" style={{ color:'var(--text-3)' }} />
                      <p className="text-xs mb-2" style={{ color:'var(--text-3)' }}>No AI analysis yet</p>
                      {canWrite && <button onClick={runTriage} disabled={triaging} className="g-btn g-btn-primary text-xs">
                        {triaging ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <><Brain className="h-3.5 w-3.5" /> Run AI Triage</>}
                      </button>}
                    </div>
                  )}
                </Section>

                {aiAction && (
                  <Section title="Recommended Action" icon={<Target className="h-3.5 w-3.5" />}>
                    <div className="rounded-xl px-4 py-3" style={{ background:'var(--accent-glow)', border:'1px solid var(--accent-border)' }}>
                      <p className="text-sm font-medium" style={{ color:'var(--accent)' }}>{aiAction}</p>
                    </div>
                  </Section>
                )}

                {/* Playbook recommendations */}
                <Section title="Recommended Playbooks" icon={<Workflow className="h-3.5 w-3.5" />} defaultOpen={false}>
                  {recommendationError && <p role="alert" className="mb-2 text-xs">Playbook recommendations could not be loaded.</p>}
                  {loadingRecs ? (
                    <div className="py-4 text-center"><Loader2 className="h-4 w-4 animate-spin mx-auto" style={{ color:'var(--text-3)' }} /></div>
                  ) : pbRecs === null ? (
                    <button onClick={loadPlaybookRecs} className="g-btn g-btn-ghost text-xs w-full justify-center">
                      <PlayCircle className="h-3.5 w-3.5" /> Load Playbook Recommendations
                    </button>
                  ) : pbRecs.length === 0 ? <p className="text-xs">No playbook recommendations were found.</p> : pbRecs.map(rec => (
                    <div key={rec.id} className="flex items-center gap-2 rounded-lg px-3 py-2 mb-1.5"
                      style={{ background:'var(--glass-bg)', border:'1px solid var(--border)', opacity:rec.executed?0.6:1 }}>
                      <div className="flex-1 min-w-0">
                        <p className="text-xs font-medium truncate" style={{ color:'var(--text-1)' }}>{rec.playbook_name}</p>
                        <p className="text-[10px] truncate" style={{ color:'var(--text-3)' }}>{rec.reason}</p>
                      </div>
                      <span className="text-xs font-bold shrink-0" style={{ color:rec.score>=70?'var(--green)':'var(--yellow)' }}>{rec.score}%</span>
                      {rec.executed ? (
                        <span className="text-[10px] shrink-0" style={{ color:'var(--text-3)' }}><Check className="h-3 w-3 inline" /> done</span>
                      ) : canManagePlaybooks ? (
                        <button onClick={() => executeRec(rec.id)} disabled={executingRec===rec.id}
                          className="g-btn g-btn-ghost text-[10px] shrink-0">
                          {executingRec===rec.id ? <Loader2 className="h-3 w-3 animate-spin" /> : <><Zap className="h-3 w-3" /> Run</>}
                        </button>
                      ) : null}
                    </div>
                  ))}
                </Section>

                {/* Investigation context */}
                <Section title="Investigation Context" icon={<Search className="h-3.5 w-3.5" />} defaultOpen={false}>
                  {investigationError && <p role="alert" className="mb-2 text-xs">Investigation context could not be loaded.</p>}
                  {investigating ? (
                    <div className="py-4 text-center"><Loader2 className="h-4 w-4 animate-spin mx-auto" style={{ color:'var(--accent)' }} /></div>
                  ) : !investigation ? (
                    <button onClick={runInvestigation} className="g-btn g-btn-ghost text-xs w-full justify-center">
                      <Search className="h-3.5 w-3.5" /> Run Investigation
                    </button>
                  ) : (
                    <div className="space-y-3">
                      {!investigation.ioc_hits?.length && !investigation.correlated_rules?.length && !investigation.similar_alerts?.length && !investigation.suggested_cases?.length && (
                        <p className="text-xs">No matching investigation context was found.</p>
                      )}
                      {investigation.ioc_hits?.length > 0 && (
                        <div>
                          <p className="text-[10px] font-bold uppercase tracking-wider mb-1.5" style={{ color:'var(--red)' }}>
                            IOC Matches ({investigation.ioc_hits.length})
                          </p>
                          {investigation.ioc_hits.map((h: any, i: number) => (
                            <div key={i} className="flex items-center justify-between rounded-lg px-3 py-1.5 text-[11px] mb-1"
                              style={{ background:'rgba(248,81,73,0.08)', border:'1px solid rgba(248,81,73,0.2)' }}>
                              <span className="font-mono" style={{ color:'var(--text-1)' }}>{h.indicator}</span>
                              <span style={{ color:'var(--red)' }}>{h.type} · {h.severity}</span>
                            </div>
                          ))}
                        </div>
                      )}
                      {investigation.correlated_rules?.length > 0 && (
                        <div>
                          <p className="text-[10px] font-bold uppercase tracking-wider mb-1.5" style={{ color:'var(--text-3)' }}>Correlated Rules</p>
                          <div className="flex flex-wrap gap-1">
                            {investigation.correlated_rules.map((r: string, i: number) => (
                              <span key={i} className="text-[10px] px-2 py-0.5 rounded-full"
                                style={{ background:'var(--accent-glow)', color:'var(--accent)', border:'1px solid var(--accent-border)' }}>
                                {r}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                      {investigation.similar_alerts?.length > 0 && (
                        <div>
                          <p className="text-xs font-medium">Recent alerts with the same rule</p>
                          <ul className="space-y-1 text-xs">
                            {investigation.similar_alerts.map((item: { id: number; hostname: string; severity: string; status: string }) => (
                              <li key={item.id}>#{item.id} · {item.hostname || 'No endpoint'} · {item.severity} · {item.status}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {investigation.suggested_cases?.length > 0 && (
                        <div>
                          <p className="text-xs font-medium">Suggested cases</p>
                          <ul className="space-y-1 text-xs">
                            {investigation.suggested_cases.map((item: { id: number; title: string; status: string }) => (
                              <li key={item.id}>{item.title} · {item.status}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  )}
                </Section>
              </>
            )}

            {/* ── ACTIONS ────────────────────────────────────────────────── */}
            {tab === 'actions' && (
              <>
                {/* Notes */}
                <Section title="Notes" icon={<Pencil className="h-3.5 w-3.5" />}>
                  <div className="space-y-2">
                    <textarea id="alert-note" name="note" aria-label="Investigation note" disabled={!canWrite || savingNote} value={noteText} onChange={e => setNoteText(e.target.value)}
                      placeholder="Add investigation notes, timeline, or remediation steps…"
                      rows={4} className="g-input w-full text-xs resize-none" style={{ fontFamily:'var(--font-mono)' }} />
                    {canWrite && <button onClick={saveNote} disabled={savingNote} className="g-btn g-btn-ghost text-xs">
                      {savingNote ? <Loader2 className="h-3 w-3 animate-spin" /> : <><Check className="h-3 w-3" /> Save Note</>}
                    </button>}
                  </div>
                </Section>

                {/* Suppress / Snooze */}
                {canWrite && <Section title="Suppress / Snooze" icon={<VolumeX className="h-3.5 w-3.5" />} defaultOpen={false}>
                  <div className="space-y-3">
                    <div className="flex items-end gap-2">
                      <div className="flex-1">
                        <label htmlFor="alert-mute-hours" className="text-[10px] mb-1 block" style={{ color:'var(--text-3)' }}>Mute rule for</label>
                        <select id="alert-mute-hours" value={suppressHours} onChange={e => setSuppressHours(e.target.value)} className="g-select w-full text-xs">
                          <option value="1">1 hour</option><option value="4">4 hours</option>
                          <option value="24">24 hours</option><option value="72">72 hours</option>
                        </select>
                      </div>
                      <button onClick={suppressRule} disabled={suppressing || a.agent_id < 1 || !a.rule_name.trim()}
                        className="g-btn text-xs shrink-0"
                        style={{ background:'rgba(251,146,60,0.1)', color:'var(--orange)', border:'1px solid rgba(251,146,60,0.3)' }}>
                        {suppressing ? <Loader2 className="h-3 w-3 animate-spin" /> : <><VolumeX className="h-3 w-3" /> Suppress</>}
                      </button>
                    </div>
                    {status === 'snoozed' && (
                      <button onClick={snoozeAlert} disabled={snoozing} className="g-btn g-btn-ghost text-xs">Resume alert</button>
                    )}
                    {status === 'open' && (
                      <div className="flex items-end gap-2">
                        <div className="flex-1">
                          <label htmlFor="alert-snooze-minutes" className="text-[10px] mb-1 block" style={{ color:'var(--text-3)' }}>Snooze alert for</label>
                          <select id="alert-snooze-minutes" value={snoozeMin} onChange={e => setSnoozeMin(e.target.value)} className="g-select w-full text-xs">
                            <option value="60">1 hour</option><option value="240">4 hours</option>
                            <option value="1440">24 hours</option><option value="10080">7 days</option>
                          </select>
                        </div>
                        <button onClick={snoozeAlert} disabled={snoozing}
                          className="g-btn text-xs shrink-0"
                          style={{ background:'var(--accent-glow)', color:'var(--accent)', border:'1px solid var(--accent-border)' }}>
                          {snoozing ? <Loader2 className="h-3 w-3 animate-spin" /> : <><BellOff className="h-3 w-3" /> Snooze</>}
                        </button>
                      </div>
                    )}
                  </div>
                </Section>}

                {/* Response Actions — action_type strings here must match the
                    backend's allowlist in api/alert_response.go exactly, or
                    the dispatch 400s. */}
                {canManageAgents && (
                  <>
                    <Section title="Endpoint Actions" icon={<Monitor className="h-3.5 w-3.5" />}>
                      <div className="grid grid-cols-2 gap-2">
                        <ActionBtn disabled={responding || a.agent_id < 1} label="Isolate Host"   icon={<WifiOff className="h-3.5 w-3.5" />} danger color="var(--red)"
                          onClick={() => setConfirmResp({
                            title: `Isolate ${a.hostname || `Agent #${a.agent_id}`}?`,
                            body: 'This will block all network traffic on the endpoint except communication with the Xcloak server.',
                            cta: 'Isolate Host',
                            actionType: 'isolate_host',
                            payload: {},
                          })} />
                        <ActionBtn disabled={responding || a.agent_id < 1} label="Collect Memory" icon={<HardDrive className="h-3.5 w-3.5" />}
                          onClick={() => dispatchResponse('memory_dump')} />
                      </div>
                    </Section>

                    <Section title="Process Actions" icon={<Cpu className="h-3.5 w-3.5" />} defaultOpen={false}>
                      <div className="space-y-2">
                        <div className="flex gap-2">
                          <input id="alert-response-pid" name="pid" aria-label="Process ID" inputMode="numeric" value={responsePID} onChange={e => setResponsePID(e.target.value)}
                            placeholder="PID (e.g. 4512)" className="g-input flex-1 text-xs" />
                        </div>
                        <div className="grid grid-cols-2 gap-2">
                          <ActionBtn disabled={responding || a.agent_id < 1 || !validPID} label="Kill Process"    icon={<Ban className="h-3.5 w-3.5" />} danger
                            onClick={() => setConfirmResp({
                              title: `Kill PID ${responsePID}?`,
                              body: `This will terminate process ${responsePID} on ${a.hostname || `Agent #${a.agent_id}`}.`,
                              cta: 'Kill Process',
                              actionType: 'kill_process',
                              payload: { pid: Number(responsePID) },
                            })} />
                        </div>
                      </div>
                    </Section>

                    <Section title="File Actions" icon={<HardDrive className="h-3.5 w-3.5" />} defaultOpen={false}>
                      <div className="space-y-2">
                        <input id="alert-response-file" name="file_path" aria-label="File path" value={responseFile} onChange={e => setResponseFile(e.target.value)}
                          placeholder="File path, e.g. C:\Users\jdoe\malware.exe" className="g-input w-full text-xs" />
                        <div className="grid grid-cols-2 gap-2">
                          <ActionBtn disabled={responding || a.agent_id < 1 || !responseFile.trim()} label="Delete File"     icon={<Trash2 className="h-3.5 w-3.5" />} danger
                            onClick={() => setConfirmResp({
                              title: 'Delete file on endpoint?',
                              body: `This will permanently delete "${responseFile.trim()}" on ${a.hostname || `Agent #${a.agent_id}`}.`,
                              cta: 'Delete File',
                              actionType: 'delete_dropped_file',
                              payload: { file_path: responseFile.trim() },
                            })} />
                          <ActionBtn disabled={responding || a.agent_id < 1 || !responseFile.trim()} label="Quarantine File" icon={<ShieldAlert className="h-3.5 w-3.5" />} color="var(--orange)"
                            onClick={() => setConfirmResp({
                              title: 'Quarantine file on endpoint?',
                              body: `This will move "${responseFile.trim()}" into quarantine on ${a.hostname || `Agent #${a.agent_id}`}.`,
                              cta: 'Quarantine File',
                              actionType: 'quarantine_file',
                              payload: { file_path: responseFile.trim() },
                            })} />
                        </div>
                      </div>
                    </Section>
                  </>
                )}

                <Section title="Automation" icon={<Workflow className="h-3.5 w-3.5" />} defaultOpen={false}>
                  <div className="grid grid-cols-2 gap-2">
                    <ActionBtn label="Review playbook recommendations"     icon={<PlayCircle className="h-3.5 w-3.5" />} color="var(--accent)"
                      onClick={() => { loadPlaybookRecs(); setTab('ai'); }} />
                  </div>
                </Section>
              </>
            )}

            {/* ── HISTORY ────────────────────────────────────────────────── */}
            {tab === 'history' && (
              <>
                <Section title="Alert History" icon={<ScrollText className="h-3.5 w-3.5" />}>
                  <div className="space-y-0 relative">
                    <div className="absolute left-[19px] top-3 bottom-3 w-px" style={{ background:'var(--border)' }} />
                    {history.map((h, i) => (
                      <div key={i} className="flex gap-3 pb-4">
                        <div className="h-10 w-10 rounded-full shrink-0 flex items-center justify-center z-10"
                          style={{ background:'var(--glass-bg)', border:'1px solid var(--border)', color:'var(--accent)' }}>
                          <Clock className="h-3.5 w-3.5" />
                        </div>
                        <div className="flex-1 min-w-0 pt-1.5">
                          <div className="flex items-center gap-2 mb-0.5">
                            <p className="text-xs font-semibold" style={{ color:'var(--text-1)' }}>{h.action}</p>
                            <span className="text-[10px]" style={{ color:'var(--accent)' }}>{h.actor}</span>
                          </div>
                          <p className="text-[11px]" style={{ color:'var(--text-2)' }}>{h.detail}</p>
                          <p className="text-[10px] mt-0.5" style={{ color:'var(--text-3)' }}>
                            {new Date(h.ts).toLocaleString()} · {timeAgo(h.ts)}
                          </p>
                        </div>
                      </div>
                    ))}
                  </div>
                </Section>

                <Section title="Export" icon={<Download className="h-3.5 w-3.5" />} defaultOpen={false}>
                  <div className="grid grid-cols-2 gap-2">
                    {[
                      { label:'JSON', fmt:'json' as const, desc:'Full alert object' },
                      { label:'CSV',  fmt:'csv'  as const, desc:'Flat key-value format' },
                    ].map(e => (
                      <button key={e.label} onClick={() => exportAlert(e.fmt)}
                        className="flex flex-col items-start px-3 py-2.5 rounded-xl hover:opacity-80 transition-opacity"
                        style={{ background:'var(--glass-bg)', border:'1px solid var(--border)' }}>
                        <div className="flex items-center gap-1.5 mb-0.5">
                          <Download className="h-3.5 w-3.5" style={{ color:'var(--accent)' }} />
                          <span className="text-xs font-semibold" style={{ color:'var(--text-1)' }}>{e.label}</span>
                        </div>
                        <p className="text-[10px]" style={{ color:'var(--text-3)' }}>{e.desc}</p>
                      </button>
                    ))}
                  </div>
                </Section>
              </>
            )}

          </div>
        </div>
      </div>
      {confirmResp && (
        <Modal
          open={Boolean(confirmResp)}
          title={confirmResp.title}
          onClose={() => setConfirmResp(null)}>
          <div className="space-y-4">
            <p className="text-xs" style={{ color: 'var(--text-2)' }}>{confirmResp.body}</p>
            <div className="flex justify-end gap-2">
              <button type="button" className="g-btn g-btn-ghost text-xs" onClick={() => setConfirmResp(null)}>Cancel</button>
              <button
                type="button"
                className="g-btn text-xs"
                style={{ background: 'rgba(248,81,73,0.14)', color: 'var(--red)', border: '1px solid rgba(248,81,73,0.35)' }}
                onClick={() => {
                  const { actionType, payload } = confirmResp;
                  setConfirmResp(null);
                  void dispatchResponse(actionType, payload);
                }}>
                {confirmResp.cta}
              </button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}
