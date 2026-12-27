'use client';
import { showToast } from '@/lib/toast';
import { useState, useEffect, useRef, Fragment } from 'react';
import Link from 'next/link';
import { RootLayout } from '@/components/layout/RootLayout';
import { aiaAPI, dashboardAPI, incidentsAPI, logSourcesAPI } from '@/lib/api';
import { useUser } from '@/context/UserContext';
import { MetricCard, SectionCard, TabBar, ActionButton, DataTable, EmptyState, Modal } from '@/components/design-system';
import {
  LayoutDashboard, MessageSquare, MessageSquarePlus, Search, Bot, Lightbulb,
  Wand2, Sparkles, ListChecks, BookMarked, BarChart3, FileBarChart2, ScrollText,
  Check, X, ArrowRight, Plus, Save, RefreshCw, Send, Trash2, Star, Download,
  Copy, AlertTriangle, Settings,
} from 'lucide-react';

/* ── colour helpers ───────────────────────────────────────────────────────── */
const PILL_COLORS: Record<string, string> = {
  critical: '#dc2626', high: '#ea580c', medium: '#d97706', low: '#65a30d',
  info: '#2563eb', open: '#dc2626', accepted: '#16a34a', dismissed: '#6b7280',
  pending_approval: '#d97706', approved: '#16a34a', rejected: '#dc2626',
  executed: '#16a34a', active: '#16a34a', completed: '#6b7280',
  chat: '#2563eb', investigate: '#7c3aed', investigation: '#7c3aed', copilot: '#0891b2',
  automation: '#ea580c', executive: '#be185d', general: '#6b7280',
  detection: '#dc2626', threat_intel: '#7c3aed', compliance: '#0891b2',
  connected: '#16a34a', partial: '#d97706', pending: '#6b7280',
};
function pill(label: string, color?: string) {
  const safe = label || 'info';
  const bg = color ?? PILL_COLORS[safe.toLowerCase()] ?? '#6b7280';
  return (
    <span style={{
      background: bg + '22', color: bg, border: `1px solid ${bg}55`,
      borderRadius: 4, padding: '2px 8px', fontSize: 11, fontWeight: 600,
      textTransform: 'uppercase', letterSpacing: 0.5, whiteSpace: 'nowrap',
    }}>{safe.replace(/_/g, ' ')}</span>
  );
}

/* ── inline markdown helper (bold, inline code, italics) ──────────────────── */
function renderInline(text: string) {
  const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g);
  return tokens.map((tok, i) => {
    if (tok.startsWith('**') && tok.endsWith('**') && tok.length > 4) {
      return <strong key={i} style={{ color: 'var(--text-1)', fontWeight: 600 }}>{tok.slice(2, -2)}</strong>;
    }
    if (tok.startsWith('`') && tok.endsWith('`') && tok.length > 2) {
      return (
        <code key={i} style={{
          background: 'var(--bg-1)', border: '1px solid var(--border)',
          borderRadius: 4, padding: '1px 5px', fontSize: 12, color: 'var(--accent)',
        }}>{tok.slice(1, -1)}</code>
      );
    }
    if (tok.startsWith('*') && tok.endsWith('*') && tok.length > 2) {
      return <em key={i}>{tok.slice(1, -1)}</em>;
    }
    return <Fragment key={i}>{tok}</Fragment>;
  });
}

/* ── markdown block renderer with fenced code blocks + copy button ────────── */
function MarkdownBlock({ content }: { content: string }) {
  const lines = (content || '').split('\n');
  const blocks: React.ReactNode[] = [];
  let inCode = false;
  let codeLang = '';
  let codeLines: string[] = [];

  const flushCode = (idx: number) => {
    const codeText = codeLines.join('\n');
    blocks.push(
      <div key={`code-${idx}`} style={{
        background: 'var(--bg-1)', border: '1px solid var(--border)',
        borderRadius: 8, margin: '8px 0', overflow: 'hidden',
      }}>
        <div style={{
          display: 'flex', justifyContent: 'space-between', alignItems: 'center',
          padding: '4px 10px', borderBottom: '1px solid var(--border)',
          fontSize: 11, color: 'var(--text-3)',
        }}>
          <span>{codeLang || 'code'}</span>
          <button
            type="button"
            onClick={() => { navigator.clipboard?.writeText(codeText); showToast('Copied to clipboard', 'success'); }}
            style={{
              display: 'inline-flex', alignItems: 'center', gap: 4, background: 'none',
              border: 'none', color: 'var(--accent)', cursor: 'pointer', fontSize: 11,
            }}
          >
            <Copy className="h-3 w-3" /> Copy
          </button>
        </div>
        <pre style={{ margin: 0, padding: '10px 12px', fontSize: 12, overflowX: 'auto', color: 'var(--text-1)' }}>
          <code>{codeText}</code>
        </pre>
      </div>
    );
    codeLines = [];
    codeLang = '';
  };

  lines.forEach((line, i) => {
    if (line.trim().startsWith('```')) {
      if (!inCode) {
        inCode = true;
        codeLang = line.trim().slice(3).trim();
      } else {
        inCode = false;
        flushCode(i);
      }
      return;
    }
    if (inCode) {
      codeLines.push(line);
      return;
    }
    if (line.startsWith('### ')) {
      blocks.push(<h3 key={i} style={{ color: 'var(--accent)', margin: '12px 0 6px', fontSize: 14, fontWeight: 600 }}>{renderInline(line.slice(4))}</h3>);
    } else if (line.startsWith('## ')) {
      blocks.push(<h2 key={i} style={{ color: 'var(--text-1)', margin: '14px 0 8px', fontSize: 15, fontWeight: 700 }}>{renderInline(line.slice(3))}</h2>);
    } else if (line.startsWith('# ')) {
      blocks.push(<h2 key={i} style={{ color: 'var(--text-1)', margin: '14px 0 8px', fontSize: 17, fontWeight: 700 }}>{renderInline(line.slice(2))}</h2>);
    } else if (line.trim() === '---') {
      blocks.push(<hr key={i} style={{ border: 'none', borderTop: '1px solid var(--border)', margin: '8px 0' }} />);
    } else if (line.startsWith('- ') || line.startsWith('* ') || line.startsWith('→ ') || line.match(/^\d+\.\s/)) {
      blocks.push(<p key={i} style={{ margin: '3px 0', paddingLeft: 14, color: 'var(--text-2)', lineHeight: 1.55 }}>{renderInline(line)}</p>);
    } else if (line.startsWith('| ')) {
      blocks.push(<p key={i} style={{ margin: '2px 0', fontFamily: 'monospace', fontSize: 12, color: 'var(--text-2)', overflowX: 'auto' }}>{line}</p>);
    } else if (line.trim() === '') {
      blocks.push(<div key={i} style={{ height: 6 }} />);
    } else {
      blocks.push(<p key={i} style={{ margin: '4px 0', color: 'var(--text-2)', lineHeight: 1.6 }}>{renderInline(line)}</p>);
    }
  });
  if (inCode && codeLines.length > 0) flushCode(lines.length);

  return <div style={{ fontSize: 13 }}>{blocks}</div>;
}

/* ── constants ────────────────────────────────────────────────────────────── */
const TABS = [
  { key: 'dashboard',       label: 'Dashboard',       icon: LayoutDashboard },
  { key: 'chat',            label: 'AI Chat',         icon: MessageSquare },
  { key: 'investigate',     label: 'Investigate',     icon: Search },
  { key: 'copilot',         label: 'Copilot',         icon: Bot },
  { key: 'recommendations', label: 'Recommendations', icon: Lightbulb },
  { key: 'automation',      label: 'Automation',      icon: Wand2 },
  { key: 'insights',        label: 'Insights',        icon: Sparkles },
  { key: 'actions',         label: 'Actions',         icon: ListChecks },
  { key: 'prompts',         label: 'Prompt Library',  icon: BookMarked },
  { key: 'analytics',       label: 'Analytics',       icon: BarChart3 },
  { key: 'reports',         label: 'Reports',         icon: FileBarChart2 },
  { key: 'audit',           label: 'Audit Trail',     icon: ScrollText },
];

const MODE_OPTIONS = [
  { id: 'chat',         label: 'General Chat',          desc: 'Ask anything about your security environment' },
  { id: 'investigate',  label: 'Investigation',         desc: 'Deep-dive incident and threat analysis' },
  { id: 'copilot',      label: 'Security Copilot',      desc: 'Explain alerts, rules, logs, playbooks' },
  { id: 'automation',   label: 'Automation Assistant',  desc: 'Generate Sigma, YARA, SOAR, scripts' },
  { id: 'executive',    label: 'Executive Assistant',   desc: 'Board-ready reports and risk summaries' },
  { id: 'threat_intel', label: 'Threat Intelligence',   desc: 'IOC lookups, actor profiles, MITRE mapping' },
];

const TEMPLATE_PROMPTS: Record<string, string[]> = {
  chat:         ['Show current workspace threat summary', 'What alerts and incidents are currently open?', 'Summarize our enrolled endpoint coverage'],
  investigate:  ['Summarize the highest-severity open alerts from the last 24 hours', 'Correlate recent authentication failures across enrolled endpoints', 'Suggest immediate containment steps for our open incidents'],
  copilot:      ['Explain how Sigma detection rules work in Xcloak', 'Describe the MITRE T1566.001 spearphishing technique', 'Walk through PICERL incident containment best practices'],
  automation:   ['Generate a Sigma rule for suspicious PowerShell encoded commands', 'Write a YARA rule to detect reverse shell ELF binaries', 'Create a SOAR playbook for ransomware endpoint containment'],
  executive:    ['Write a board-ready executive security summary from current workspace metrics', 'What is our current security risk exposure?', 'Prioritize our top 3 security improvements this quarter'],
  threat_intel: ['Map our recent open alerts to MITRE ATT&CK tactics', 'Outline hunting hypotheses for credential access (TA0006)', 'Summarize common indicators of lateral movement over SSH and SMB'],
};

const COPILOT_TEMPLATES = [
  { label: 'Explain Alert',    prompt: 'Explain this security alert: ' },
  { label: 'Decode Log',       prompt: 'Decode and explain this log entry: ' },
  { label: 'MITRE Technique',  prompt: 'Explain MITRE ATT&CK technique T1' },
  { label: 'Rule Explanation', prompt: 'Explain this detection rule: ' },
  { label: 'Script Analysis',  prompt: 'Analyze this script for malicious behavior: ' },
  { label: 'Playbook Summary', prompt: 'Summarize this playbook: ' },
];

const AUTOMATION_TEMPLATES = [
  { label: 'Sigma Rule',    prompt: 'Generate a Sigma rule for: ' },
  { label: 'YARA Rule',     prompt: 'Generate a YARA rule to detect: ' },
  { label: 'SOAR Playbook', prompt: 'Generate a SOAR playbook for: ' },
  { label: 'Firewall Rule', prompt: 'Generate firewall rules to block: ' },
  { label: 'KQL Query',     prompt: 'Generate a KQL query to find: ' },
  { label: 'Python Script', prompt: 'Write a Python security script to: ' },
];

const ACTION_TYPES = [
  { type: 'create_incident',       label: 'Create Incident',       hint: 'Creates a real high-severity incident upon approval' },
  { type: 'create_case',           label: 'Create Case',           hint: 'Creates a real investigation case upon approval' },
  { type: 'generate_report',       label: 'Generate Report',       hint: 'Generates a markdown executive report upon approval' },
  { type: 'create_playbook',       label: 'Generate Playbook',     hint: 'Queues a SOAR playbook creation request' },
  { type: 'create_detection_rule', label: 'Create Detection Rule', hint: 'Queues a Sigma/YARA detection rule change' },
  { type: 'block_ip',              label: 'Block IP Address',      hint: 'Requests firewall block approval for an IP/CIDR' },
  { type: 'isolate_endpoint',      label: 'Isolate Endpoint',      hint: 'Requests host containment approval' },
  { type: 'notify_team',           label: 'Notify SOC Team',       hint: 'Queues an escalation notification' },
];

function downloadMarkdown(filename: string, content: string) {
  const blob = new Blob([content || ''], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${(filename || 'report').toLowerCase().replace(/[^a-z0-9]+/g, '-')}.md`;
  a.click();
  URL.revokeObjectURL(url);
}

/* ── component ────────────────────────────────────────────────────────────── */
export default function AIAssistantEnterprise() {
  const { profile } = useUser();
  const canWrite = profile?.role !== 'viewer';
  const [tab, setTab]         = useState('dashboard');
  const [data, setData]       = useState<any>({});
  const [loading, setLoading] = useState(true);
  const [confirmDelete, setConfirmDelete] = useState<{ kind: 'session' | 'prompt' | 'report'; id: string; label: string } | null>(null);
  const [deleting, setDeleting] = useState(false);

  const [chatMode, setChatMode]         = useState('chat');
  const [chatInput, setChatInput]       = useState('');
  const [chatSession, setChatSession]   = useState('');
  const [messages, setMessages]         = useState<any[]>([]);
  const [sending, setSending]           = useState(false);
  const [sessions, setSessions]         = useState<any[]>([]);
  const chatEndRef = useRef<HTMLDivElement>(null);

  const [generatingRecs, setGeneratingRecs] = useState(false);

  const [actionModalOpen, setActionModalOpen] = useState(false);
  const [actionType, setActionType]           = useState('create_incident');
  const [actionDesc, setActionDesc]           = useState('');
  const [submittingAction, setSubmittingAction] = useState(false);

  const [promptTitle, setPromptTitle]     = useState('');
  const [promptContent, setPromptContent] = useState('');
  const [promptCat, setPromptCat]         = useState('general');
  const [savingPrompt, setSavingPrompt]   = useState(false);

  const [reportTitle, setReportTitle] = useState('');
  const [reportType, setReportType]   = useState('executive_summary');
  const [genReport, setGenReport]     = useState(false);
  const [viewingReport, setViewingReport] = useState<any>(null);

  const [auditSearch, setAuditSearch] = useState('');
  const [auditFilter, setAuditFilter] = useState('all');

  async function loadAll() {
    setLoading(true);
    try {
      const [dash, recs, actions, prompts, analytics, reports, audit, sess, snapRes, logSrcRes, incRes] = await Promise.all([
        aiaAPI.getDashboard().catch(() => ({ data: null })),
        aiaAPI.getRecommendations().catch(() => ({ data: [] })),
        aiaAPI.getActions().catch(() => ({ data: [] })),
        aiaAPI.getPrompts().catch(() => ({ data: [] })),
        aiaAPI.getAnalytics().catch(() => ({ data: null })),
        aiaAPI.getReports().catch(() => ({ data: [] })),
        aiaAPI.getAudit().catch(() => ({ data: [] })),
        aiaAPI.getSessions().catch(() => ({ data: [] })),
        dashboardAPI.getSnapshot('7d', { severity: '', status: '', q: '' }, new AbortController().signal).catch(() => ({ data: null })),
        logSourcesAPI.getAll().catch(() => ({ data: [] })),
        incidentsAPI.getAll().catch(() => ({ data: [] })),
      ]);
      const incList = Array.isArray(incRes?.data)
        ? incRes.data
        : (Array.isArray(incRes?.data?.incidents) ? incRes.data.incidents : []);
      setData({
        dashboard:       dash?.data ?? null,
        recommendations: Array.isArray(recs?.data)     ? recs.data     : [],
        actions:         Array.isArray(actions?.data)   ? actions.data  : [],
        prompts:         Array.isArray(prompts?.data)   ? prompts.data  : [],
        analytics:       analytics?.data ?? null,
        reports:         Array.isArray(reports?.data)   ? reports.data  : [],
        audit:           Array.isArray(audit?.data)     ? audit.data    : [],
        snapshot:        snapRes?.data ?? null,
        logSources:      Array.isArray(logSrcRes?.data) ? logSrcRes.data : (Array.isArray(logSrcRes?.data?.sources) ? logSrcRes.data.sources : []),
        incidents:       incList,
      });
      setSessions(Array.isArray(sess?.data) ? sess.data : []);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => { loadAll(); }, []);
  useEffect(() => { chatEndRef.current?.scrollIntoView({ behavior: 'smooth' }); }, [messages]);

  async function sendMessage(text?: string, modeOverride?: string) {
    const msg = (text ?? chatInput).trim();
    if (!msg || sending) return;
    const effectiveMode = modeOverride ?? chatMode;
    if (modeOverride) setChatMode(modeOverride);
    setChatInput('');
    setSending(true);
    setMessages(prev => [...prev, { role: 'user', content: msg, created_at: new Date().toISOString() }]);
    try {
      const res = await aiaAPI.chat({ session_id: chatSession, message: msg, mode: effectiveMode });
      const newSessionId = res?.data?.session_id;
      if (newSessionId) setChatSession(newSessionId);
      setMessages(prev => [...prev, { role: 'assistant', content: res?.data?.response ?? 'No response.', created_at: new Date().toISOString() }]);
      // Refresh session sidebar + dashboard stats silently
      aiaAPI.getSessions().then(s => { if (Array.isArray(s?.data)) setSessions(s.data); }).catch(() => {});
    } catch (err: any) {
      setMessages(prev => [...prev, {
        role: 'assistant',
        content: err?.response?.data?.error || 'Error contacting AI Assistant backend.',
        created_at: new Date().toISOString(),
      }]);
    } finally {
      setSending(false);
    }
  }

  async function loadSession(s: any) {
    setChatSession(s.session_id);
    setChatMode(s.mode ?? 'chat');
    try {
      const res = await aiaAPI.getMessages(s.session_id);
      setMessages(Array.isArray(res?.data) ? res.data : []);
    } catch { setMessages([]); }
    setTab('chat');
  }

  async function toggleBookmark(s: any, e: React.MouseEvent) {
    e.stopPropagation();
    try {
      await aiaAPI.updateSession(s.session_id, { bookmarked: !s.bookmarked });
      setSessions(prev => prev.map(item => item.session_id === s.session_id ? { ...item, bookmarked: !item.bookmarked } : item));
    } catch {
      showToast('Failed to update bookmark', 'error');
    }
  }

  async function executeConfirmedDelete() {
    if (!confirmDelete) return;
    setDeleting(true);
    try {
      if (confirmDelete.kind === 'session') {
        await aiaAPI.deleteSession(confirmDelete.id);
        if (chatSession === confirmDelete.id) {
          setChatSession('');
          setMessages([]);
        }
        setSessions(prev => prev.filter(item => item.session_id !== confirmDelete.id));
        showToast('Session deleted', 'success');
      } else if (confirmDelete.kind === 'prompt') {
        await aiaAPI.deletePrompt(confirmDelete.id);
        showToast('Prompt removed', 'success');
        await loadAll();
      } else if (confirmDelete.kind === 'report') {
        await aiaAPI.deleteReport(confirmDelete.id);
        if (viewingReport?.report_id === confirmDelete.id) setViewingReport(null);
        showToast('Report deleted', 'success');
        await loadAll();
      }
      setConfirmDelete(null);
    } catch {
      showToast(`Failed to delete ${confirmDelete.kind}`, 'error');
    } finally {
      setDeleting(false);
    }
  }

  function startNewChat(mode?: string) {
    setChatSession('');
    setMessages([]);
    if (mode) setChatMode(mode);
    setTab('chat');
  }

  function openInChat(promptText: string, mode: string, autoSend = false) {
    setChatMode(mode);
    setTab('chat');
    if (autoSend) {
      sendMessage(promptText, mode);
    } else {
      setChatInput(promptText);
    }
  }

  async function generateRecommendationsNow() {
    setGeneratingRecs(true);
    try {
      const res = await aiaAPI.generateRecommendations();
      const created = res?.data?.created ?? 0;
      showToast(
        created > 0
          ? `Generated ${created} workspace recommendation(s)`
          : 'Workspace analyzed — all active recommendations are already up to date',
        'success'
      );
      await loadAll();
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to generate recommendations', 'error');
    } finally {
      setGeneratingRecs(false);
    }
  }

  async function submitActionRequest() {
    if (!actionDesc.trim()) return;
    setSubmittingAction(true);
    try {
      await aiaAPI.createAction({ action_type: actionType, description: actionDesc.trim(), session_id: chatSession });
      setActionDesc('');
      setActionModalOpen(false);
      showToast('Action submitted for approval', 'success');
      await loadAll();
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to submit action', 'error');
    } finally {
      setSubmittingAction(false);
    }
  }

  async function savePrompt() {
    if (!promptTitle.trim() || !promptContent.trim()) return;
    setSavingPrompt(true);
    try {
      await aiaAPI.createPrompt({ title: promptTitle.trim(), content: promptContent.trim(), category: promptCat, is_template: true });
      setPromptTitle(''); setPromptContent(''); setPromptCat('general');
      showToast('Prompt saved to library', 'success');
      await loadAll();
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to save prompt', 'error');
    } finally { setSavingPrompt(false); }
  }

  async function handleUsePrompt(p: any) {
    if (p.prompt_id) {
      aiaAPI.usePrompt(p.prompt_id);
    }
    const modeMap: Record<string, string> = {
      investigation: 'investigate',
      automation: 'automation',
      executive: 'executive',
      threat_intel: 'threat_intel',
    };
    const nextMode = modeMap[p.category] ?? 'chat';
    openInChat(p.content || p.title, nextMode, false);
  }

  async function genReportFn(titleOverride?: string, typeOverride?: string) {
    const title = (titleOverride ?? reportTitle).trim();
    const rType = typeOverride ?? reportType;
    if (!title) return;
    setGenReport(true);
    try {
      await aiaAPI.generateReport({ title, report_type: rType });
      if (!titleOverride) setReportTitle('');
      showToast(`Generated "${title}"`, 'success');
      await loadAll();
    } catch (err: any) {
      showToast(err?.response?.data?.error || 'Failed to generate report', 'error');
    } finally { setGenReport(false); }
  }

  const d = data.dashboard;
  const enrolledAgents = d?.enrolled_agents ?? 0;
  const sigmaRules = data.snapshot?.rule_inventory?.sigma_total ?? d?.sigma_rules ?? 0;
  const openAlerts = data.snapshot?.queue?.open_alerts ?? 0;
  const openIncidents = data.snapshot?.queue?.active_incidents ?? (data.incidents ?? []).length;

  const auditActions = Array.from(new Set((data.audit ?? []).map((e: any) => e.action).filter(Boolean))) as string[];
  const filteredAudit = (data.audit ?? []).filter((e: any) => {
    if (auditFilter !== 'all' && e.action !== auditFilter) return false;
    if (!auditSearch.trim()) return true;
    const q = auditSearch.toLowerCase();
    return (
      String(e.action ?? '').toLowerCase().includes(q) ||
      String(e.actor ?? '').toLowerCase().includes(q) ||
      String(e.object_type ?? '').toLowerCase().includes(q) ||
      String(e.object_id ?? '').toLowerCase().includes(q) ||
      String(e.details ?? '').toLowerCase().includes(q)
    );
  });

  const modelLabel = d?.llm_configured
    ? `${d.provider}${d.model ? ` · ${d.model}` : ''}`
    : 'No LLM configured';

  return (
    <RootLayout title="AI Security Assistant" subtitle="Security copilot — investigation · detection · automation · executive intelligence"
      onRefresh={loadAll}
      actions={
        <div className="flex items-center gap-2">
          <ActionButton variant="ghost" icon={MessageSquarePlus} onClick={() => startNewChat('chat')}>New Chat</ActionButton>
          <ActionButton variant="ghost" icon={Search} onClick={() => startNewChat('investigate')}>Investigate</ActionButton>
        </div>
      }>
      <div className="space-y-4">
        <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: 2, overflowX: 'auto' }}>
          <TabBar tabs={TABS} active={tab} onChange={setTab} />
        </div>

        {!loading && d && !d.llm_configured && (
          <div className="g-card flex flex-wrap items-center justify-between gap-3" style={{
            padding: '12px 16px',
            borderColor: '#d9770666',
            background: '#d9770612',
          }}>
            <div className="flex items-center gap-3">
              <AlertTriangle className="h-4 w-4 shrink-0" style={{ color: '#d97706' }} />
              <div style={{ fontSize: 13, color: 'var(--text-1)' }}>
                <strong>No LLM provider connected yet.</strong>{' '}
                <span style={{ color: 'var(--text-2)' }}>
                  Telemetry reports and posture recommendations still work offline; connect Claude, OpenAI, Gemini, or local Ollama for live conversational analysis.
                </span>
              </div>
            </div>
            <Link href="/settings?tab=ai" style={{
              display: 'inline-flex', alignItems: 'center', gap: 6,
              padding: '6px 12px', borderRadius: 6, fontSize: 12, fontWeight: 600,
              background: 'var(--accent)', color: '#fff', textDecoration: 'none', whiteSpace: 'nowrap',
            }}>
              <Settings className="h-3.5 w-3.5" /> Configure AI Provider
            </Link>
          </div>
        )}

        {loading ? (
          <div style={{ color: 'var(--text-3)', padding: 40, textAlign: 'center' }}>Loading…</div>
        ) : (
          <>
            {/* ── DASHBOARD ───────────────────────────────────────────────── */}
            {tab === 'dashboard' && (
              <div className="space-y-5">
                <div className="grid grid-cols-2 sm:grid-cols-4 xl:grid-cols-7 gap-3">
                  <MetricCard label="Total Sessions"       value={d?.total_sessions ?? 0} color="var(--accent)" />
                  <MetricCard label="Messages Sent"        value={d?.total_messages ?? 0} color="var(--accent)" />
                  <MetricCard label="Saved Prompts"        value={d?.saved_prompts ?? 0} color="var(--accent)" />
                  <MetricCard label="Open Recommendations" value={d?.open_recommendations ?? 0} color="#ea580c" />
                  <MetricCard label="Pending Actions"      value={d?.pending_actions ?? 0}       color="#d97706" />
                  <MetricCard label="Connected Sources"    value={d?.connected_sources ?? 0}     color="#16a34a" />
                  <MetricCard label="Provider Health"      value={`${d?.health_score ?? 0}%`}    color={d?.llm_configured ? '#16a34a' : '#d97706'} />
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                  <SectionCard title="Recent Sessions" padded={false}>
                    <DataTable<any>
                      rows={d?.recent_sessions ?? []}
                      rowKey={(s: any, i: number) => s.session_id ?? i}
                      onRowClick={s => loadSession(s)}
                      emptyState={<EmptyState title="No sessions yet" message="Start a new chat or investigation to see history here." />}
                      columns={[
                        { key: 'title', header: 'Title', render: (s: any) => <span style={{ color: 'var(--accent)', maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'block' }}>{s.title}</span> },
                        { key: 'mode', header: 'Mode', render: (s: any) => pill(s.mode) },
                        { key: 'message_count', header: 'Msgs', render: (s: any) => <span>{s.message_count}</span> },
                        { key: 'status', header: 'Status', render: (s: any) => pill(s.status) },
                      ]}
                    />
                  </SectionCard>

                  <div className="flex flex-col gap-4">
                    <SectionCard title="Quick Start">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        {MODE_OPTIONS.map(m => (
                          <ActionButton key={m.id} variant="ghost" onClick={() => startNewChat(m.id)}
                            style={{ textAlign: 'left', padding: '10px 12px', height: 'auto', display: 'flex', flexDirection: 'column', alignItems: 'flex-start' }}>
                            <div style={{ fontWeight: 600, fontSize: 12 }}>{m.label}</div>
                            <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 2, fontWeight: 400 }}>{m.desc}</div>
                          </ActionButton>
                        ))}
                      </div>
                    </SectionCard>

                    <SectionCard title="Activity & Execution Stats">
                      <div className="grid grid-cols-2 gap-2.5">
                        {[
                          ['Queries Today', d?.stats?.queries_today ?? 0],
                          ['Actions Executed', d?.stats?.actions_executed ?? 0],
                          ['Approval Rate', `${d?.stats?.success_rate ?? 0}%`],
                          ['Avg Latency', `${d?.stats?.avg_response_ms ?? 0}ms`],
                        ].map(([l, v]) => (
                          <div key={String(l)} style={{ background: 'var(--bg-2)', borderRadius: 'var(--radius-md)', padding: '10px 14px' }}>
                            <div style={{ fontSize: 20, fontWeight: 700, color: 'var(--accent)' }}>{v}</div>
                            <div style={{ fontSize: 11, color: 'var(--text-3)' }}>{l}</div>
                          </div>
                        ))}
                      </div>
                    </SectionCard>
                  </div>
                </div>

                <SectionCard title="Top Saved Prompts">
                  <div className="flex flex-wrap gap-2">
                    {(d?.top_prompts ?? []).map((p: any, i: number) => (
                      <ActionButton key={p.prompt_id ?? i} variant="ghost" onClick={() => handleUsePrompt(p)}
                        style={{ fontSize: 12, padding: '6px 12px' }}>
                        {p.title} <span style={{ color: 'var(--text-3)', marginLeft: 6 }}>{p.usage_count}×</span>
                      </ActionButton>
                    ))}
                    {!d?.top_prompts?.length && (
                      <span style={{ color: 'var(--text-3)', fontSize: 13 }}>
                        No prompts saved yet — open the Prompt Library tab to save reusable analyst prompts.
                      </span>
                    )}
                  </div>
                </SectionCard>
              </div>
            )}

            {/* ── CHAT ──────────────────────────────────────────────────────── */}
            {tab === 'chat' && (
              <div className="grid grid-cols-1 lg:grid-cols-[260px_1fr] gap-5" style={{ minHeight: 'calc(100vh - 220px)' }}>
                {/* sidebar */}
                <div className="flex flex-col gap-3 min-h-0">
                  <div className="g-card" style={{ padding: 12 }}>
                    <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-3)', marginBottom: 8, letterSpacing: 0.5 }}>MODE</div>
                    {MODE_OPTIONS.map(m => (
                      <button key={m.id} onClick={() => setChatMode(m.id)} style={{
                        display: 'block', width: '100%', textAlign: 'left', padding: '8px 10px',
                        background: chatMode === m.id ? 'var(--accent-glow)' : 'none',
                        border: chatMode === m.id ? '1px solid var(--accent-border)' : '1px solid transparent',
                        borderRadius: 'var(--radius-md)', cursor: 'pointer', marginBottom: 4,
                        color: 'var(--text-1)', fontSize: 12, fontWeight: 600,
                      }}>{m.label}</button>
                    ))}
                  </div>

                  <div className="g-card" style={{ padding: 12, overflow: 'auto', flex: 1, minHeight: 180, maxHeight: 420 }}>
                    <div className="flex items-center justify-between mb-2">
                      <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-3)', letterSpacing: 0.5 }}>HISTORY</div>
                      <ActionButton variant="ghost" icon={Plus} onClick={() => { setChatSession(''); setMessages([]); }}
                        style={{ fontSize: 11, padding: '2px 8px' }}>New</ActionButton>
                    </div>
                    {sessions.slice(0, 25).map((s: any, i: number) => (
                      <div key={s.session_id ?? i} onClick={() => loadSession(s)} style={{
                        padding: '8px 10px', borderRadius: 'var(--radius-md)', cursor: 'pointer', marginBottom: 4,
                        background: chatSession === s.session_id ? 'var(--accent-glow)' : 'transparent',
                        border: `1px solid ${chatSession === s.session_id ? 'var(--accent-border)' : 'transparent'}`,
                        display: 'flex', alignItems: 'center', gap: 6,
                      }}>
                        <div style={{ flex: 1, minWidth: 0 }}>
                          <div style={{ fontSize: 12, color: 'var(--text-1)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{s.title}</div>
                          <div style={{ fontSize: 11, color: 'var(--text-3)' }}>{s.mode} · {s.message_count} msgs</div>
                        </div>
                        {canWrite && (
                          <>
                            <button type="button" title={s.bookmarked ? 'Remove bookmark' : 'Bookmark session'}
                              onClick={(e) => toggleBookmark(s, e)}
                              style={{ background: 'none', border: 'none', cursor: 'pointer', padding: 2, color: s.bookmarked ? '#eab308' : 'var(--text-3)' }}>
                              <Star className="h-3.5 w-3.5" fill={s.bookmarked ? '#eab308' : 'none'} />
                            </button>
                            <button type="button" title="Delete session"
                              onClick={(e) => { e.stopPropagation(); setConfirmDelete({ kind: 'session', id: s.session_id, label: s.title || s.session_id }); }}
                              style={{ background: 'none', border: 'none', cursor: 'pointer', padding: 2, color: 'var(--text-3)' }}>
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </>
                        )}
                      </div>
                    ))}
                    {!sessions.length && <div style={{ color: 'var(--text-3)', fontSize: 12, textAlign: 'center', padding: 16 }}>No sessions yet</div>}
                  </div>
                </div>

                {/* main chat */}
                <div className="g-card flex flex-col p-0 overflow-hidden" style={{ minHeight: 520, maxHeight: 'calc(100vh - 210px)' }}>
                  <div style={{ padding: '14px 18px', borderBottom: '1px solid var(--border)', display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                    <div style={{ flex: 1 }}>
                      <span style={{ fontWeight: 600, fontSize: 14, color: 'var(--text-1)' }}>
                        {MODE_OPTIONS.find(m => m.id === chatMode)?.label ?? 'AI Chat'}
                      </span>
                      <span style={{ fontSize: 12, color: 'var(--text-3)', marginLeft: 12 }}>
                        {modelLabel} · {messages.length} messages
                      </span>
                    </div>
                    {chatSession && (
                      <ActionButton variant="ghost" icon={X} style={{ fontSize: 11 }}
                        onClick={() => { setChatSession(''); setMessages([]); }}>New Thread</ActionButton>
                    )}
                  </div>

                  {/* messages */}
                  <div style={{ flex: 1, overflow: 'auto', padding: 18 }}>
                    {!messages.length && (
                      <div style={{ color: 'var(--text-3)', textAlign: 'center', marginTop: 48 }}>
                        <Bot className="h-9 w-9 mx-auto mb-3" style={{ color: 'var(--accent)' }} />
                        <div style={{ fontSize: 16, fontWeight: 600, color: 'var(--text-2)', marginBottom: 6 }}>
                          {MODE_OPTIONS.find(m => m.id === chatMode)?.label}
                        </div>
                        <div style={{ fontSize: 13, marginBottom: 24 }}>
                          {MODE_OPTIONS.find(m => m.id === chatMode)?.desc}
                        </div>
                        <div className="flex gap-2 flex-wrap justify-center">
                          {(TEMPLATE_PROMPTS[chatMode] ?? []).map((p, i) => (
                            <ActionButton key={i} variant="ghost" onClick={() => sendMessage(p, chatMode)}
                              style={{ fontSize: 12 }}>{p}</ActionButton>
                          ))}
                        </div>
                      </div>
                    )}
                    {messages.map((m: any, i: number) => (
                      <div key={i} style={{ marginBottom: 18, display: 'flex', flexDirection: m.role === 'user' ? 'row-reverse' : 'row', gap: 12 }}>
                        <div style={{
                          width: 32, height: 32, borderRadius: '50%', flexShrink: 0,
                          background: m.role === 'user' ? 'var(--accent)' : '#7c3aed',
                          display: 'flex', alignItems: 'center', justifyContent: 'center',
                          fontSize: 12, fontWeight: 700, color: '#fff',
                        }}>{m.role === 'user' ? 'U' : 'AI'}</div>
                        <div style={{ maxWidth: '80%' }}>
                          <div style={{
                            background: m.role === 'user' ? 'var(--accent)' : 'var(--bg-2)',
                            color: m.role === 'user' ? '#fff' : 'var(--text-1)',
                            borderRadius: m.role === 'user' ? '16px 16px 4px 16px' : '16px 16px 16px 4px',
                            padding: '12px 16px',
                          }}>
                            {m.role === 'user'
                              ? <p style={{ margin: 0, fontSize: 13, whiteSpace: 'pre-wrap' }}>{m.content}</p>
                              : <MarkdownBlock content={m.content} />
                            }
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 4, textAlign: m.role === 'user' ? 'right' : 'left' }}>
                            {m.created_at ? new Date(m.created_at).toLocaleTimeString() : ''}
                          </div>
                        </div>
                      </div>
                    ))}
                    {sending && (
                      <div style={{ display: 'flex', gap: 12, marginBottom: 12 }}>
                        <div style={{ width: 32, height: 32, borderRadius: '50%', background: '#7c3aed', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 12, fontWeight: 700, color: '#fff' }}>AI</div>
                        <div style={{ background: 'var(--bg-2)', borderRadius: '16px 16px 16px 4px', padding: '14px 18px', color: 'var(--text-3)', fontSize: 13 }}>
                          Analyzing workspace context…
                        </div>
                      </div>
                    )}
                    <div ref={chatEndRef} />
                  </div>

                  {/* template shortcuts (shown above input once chat has messages) */}
                  {messages.length > 0 && (
                    <div style={{ padding: '8px 18px', borderTop: '1px solid var(--border)', display: 'flex', gap: 6, overflowX: 'auto' }}>
                      {(TEMPLATE_PROMPTS[chatMode] ?? []).map((p, i) => (
                        <ActionButton key={i} variant="ghost" onClick={() => sendMessage(p, chatMode)}
                          style={{ fontSize: 11, padding: '4px 10px', whiteSpace: 'nowrap', flexShrink: 0 }}>{p}</ActionButton>
                      ))}
                    </div>
                  )}

                  {/* input */}
                  {canWrite && (
                    <div style={{ padding: '12px 18px', borderTop: '1px solid var(--border)', display: 'flex', gap: 10 }}>
                      <input id="aia-chat-input" name="aia_chat_input" className="g-input" value={chatInput} onChange={e => setChatInput(e.target.value)}
                        onKeyDown={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMessage(); } }}
                        placeholder={`Ask the ${MODE_OPTIONS.find(m => m.id === chatMode)?.label ?? 'AI'}…`}
                        style={{ flex: 1, padding: '10px 14px' }} disabled={sending} />
                      <ActionButton variant="primary" icon={Send} onClick={() => sendMessage()} disabled={sending || !chatInput.trim()}
                        style={{ padding: '10px 20px', flexShrink: 0 }}>Send</ActionButton>
                    </div>
                  )}
                </div>
              </div>
            )}

            {/* ── INVESTIGATE ─────────────────────────────────────────────── */}
            {tab === 'investigate' && (
              <div className="space-y-5">
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                  <SectionCard title="Investigation Assistant">
                    <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 14 }}>
                      Deep-dive analysis of incidents, alerts, and threat activity grounded in your workspace&apos;s live SIEM, EDR, and incident data.
                    </p>
                    <div className="flex flex-col gap-2">
                      {[
                        'Summarize the highest-severity open alerts from the last 24 hours',
                        'Correlate recent failed authentication spikes across enrolled hosts',
                        'Review open incidents and suggest immediate containment actions',
                        'Identify endpoints with overdue critical vulnerabilities',
                        'Explain recent MITRE ATT&CK techniques triggered in this workspace',
                      ].map((q, i) => (
                        <ActionButton key={i} variant="ghost"
                          onClick={() => openInChat(q, 'investigate', true)}
                          style={{ textAlign: 'left', fontSize: 12, justifyContent: 'space-between' }}>
                          <span>{q}</span>
                        </ActionButton>
                      ))}
                    </div>
                  </SectionCard>

                  <SectionCard title={`Active Incidents (${(data.incidents ?? []).length})`}>
                    {(data.incidents ?? []).length === 0 ? (
                      <EmptyState title="No active incidents" message="Open incidents in your workspace will appear here for one-click AI investigation." />
                    ) : (data.incidents ?? []).slice(0, 6).map((inv: any, i: number) => (
                      <div key={inv.id ?? i} className="g-card" style={{ marginBottom: 10, padding: 12, background: 'var(--bg-2)' }}>
                        <div className="flex items-center justify-between mb-1.5">
                          <span style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-1)' }}>INC-{inv.id}</span>
                          <div className="flex gap-1.5">{pill(inv.severity || 'medium')} {pill(inv.status || 'open')}</div>
                        </div>
                        <div style={{ fontSize: 13, color: 'var(--text-2)', marginBottom: 8 }}>{inv.title || 'Untitled Incident'}</div>
                        <div className="flex justify-end">
                          <ActionButton variant="ghost" icon={ArrowRight} style={{ fontSize: 11, padding: '2px 8px' }}
                            onClick={() => openInChat(`Investigate INC-${inv.id}: ${inv.title}`, 'investigate', true)}>Investigate</ActionButton>
                        </div>
                      </div>
                    ))}
                  </SectionCard>
                </div>

                <SectionCard title="Investigation Templates">
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                    {[
                      { title: 'Malware Analysis',       prompt: 'Perform full malware analysis for alert ID: ' },
                      { title: 'Phishing Investigation', prompt: 'Investigate phishing email received by user: ' },
                      { title: 'Insider Threat Review',  prompt: 'Analyze potential insider threat activity for user: ' },
                      { title: 'Data Exfil Hunt',        prompt: 'Hunt for data exfiltration indicators in: ' },
                      { title: 'C2 Beacon Analysis',     prompt: 'Analyze potential C2 beaconing to IP: ' },
                      { title: 'Vulnerability Exploit',  prompt: 'Investigate exploitation of CVE-' },
                    ].map((t, i) => (
                      <ActionButton key={i} variant="ghost"
                        onClick={() => openInChat(t.prompt, 'investigate', false)}
                        style={{ textAlign: 'left', padding: '12px 14px', height: 'auto', display: 'flex', flexDirection: 'column', alignItems: 'flex-start' }}>
                        <div style={{ fontWeight: 600, fontSize: 13 }}>{t.title}</div>
                        <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 4, fontWeight: 400 }}>{t.prompt}</div>
                      </ActionButton>
                    ))}
                  </div>
                </SectionCard>
              </div>
            )}

            {/* ── COPILOT ──────────────────────────────────────────────────── */}
            {tab === 'copilot' && (
              <div className="space-y-5">
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                  <SectionCard title="Security Copilot">
                    <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 14 }}>
                      Explain security concepts, alerts, logs, detection rules, MITRE techniques, and playbooks in plain English.
                    </p>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      {COPILOT_TEMPLATES.map((t, i) => (
                        <ActionButton key={i} variant="ghost"
                          onClick={() => openInChat(t.prompt, 'copilot', false)}
                          style={{ textAlign: 'left', padding: '10px 12px', height: 'auto', display: 'flex', flexDirection: 'column', alignItems: 'flex-start' }}>
                          <div style={{ fontWeight: 600, fontSize: 12 }}>{t.label}</div>
                          <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 2, fontWeight: 400 }}>{t.prompt}</div>
                        </ActionButton>
                      ))}
                    </div>
                  </SectionCard>

                  <SectionCard title="Knowledge Base Topics">
                    {[
                      { topic: 'MITRE ATT&CK Framework', desc: '14 tactics, 200+ techniques explained' },
                      { topic: 'Detection Engineering',   desc: 'Sigma, YARA, Snort, KQL, SPL syntax' },
                      { topic: 'Incident Response',       desc: 'PICERL process and playbook library' },
                      { topic: 'Malware Analysis',        desc: 'Static/dynamic analysis techniques' },
                      { topic: 'Network Security',        desc: 'Firewall rules, NSM, protocol analysis' },
                      { topic: 'Cloud Security',          desc: 'AWS, Azure, GCP security best practices' },
                      { topic: 'Identity & Access',       desc: 'Zero Trust, PAM, MFA, RBAC' },
                      { topic: 'Vulnerability Mgmt',      desc: 'CVSS, EPSS, KEV prioritization' },
                    ].map((k, i) => (
                      <div key={i} onClick={() => openInChat(`Explain ${k.topic} in the context of SOC operations`, 'copilot', true)}
                        style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 0', borderBottom: '1px solid var(--border)', cursor: 'pointer' }}>
                        <div>
                          <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--accent)' }}>{k.topic}</div>
                          <div style={{ fontSize: 12, color: 'var(--text-3)' }}>{k.desc}</div>
                        </div>
                        <ArrowRight className="h-3.5 w-3.5" style={{ color: 'var(--text-3)', alignSelf: 'center' }} />
                      </div>
                    ))}
                  </SectionCard>
                </div>

                <SectionCard title="Quick Explain">
                  <div className="flex gap-2 flex-wrap">
                    {['T1566 Phishing', 'T1059 PowerShell', 'T1486 Ransomware', 'T1021 Lateral Movement',
                      'Cobalt Strike', 'LSASS Dumping', 'Kerberoasting', 'DCSync', 'Pass-the-Hash',
                      'AMSI Bypass', 'LOLBins', 'Sigma Rules', 'YARA Hunting', 'EPSS Score'].map((t, i) => (
                      <ActionButton key={i} variant="ghost"
                        onClick={() => openInChat(`Explain ${t}`, 'copilot', true)}
                        style={{ fontSize: 12, padding: '6px 12px' }}>{t}</ActionButton>
                    ))}
                  </div>
                </SectionCard>
              </div>
            )}

            {/* ── RECOMMENDATIONS ─────────────────────────────────────────── */}
            {tab === 'recommendations' && (
              <div className="space-y-5">
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                  {(['critical', 'high', 'medium', 'low'] as const).map(p => {
                    const cnt = (data.recommendations ?? []).filter((r: any) => r.priority === p).length;
                    return <MetricCard key={p} label={p.charAt(0).toUpperCase() + p.slice(1)} value={cnt} color={PILL_COLORS[p]} />;
                  })}
                  <MetricCard label="Total" value={(data.recommendations ?? []).length} color="var(--accent)" />
                </div>

                <SectionCard
                  title={`AI Recommendations (${(data.recommendations ?? []).length})`}
                  padded={false}
                  actions={
                    canWrite ? (
                      <ActionButton variant="primary" icon={Sparkles} disabled={generatingRecs} onClick={generateRecommendationsNow}>
                        {generatingRecs ? 'Analyzing…' : 'Analyze Workspace'}
                      </ActionButton>
                    ) : undefined
                  }>
                  <DataTable<any>
                    rows={data.recommendations ?? []}
                    rowKey={(r: any, i: number) => r.rec_id ?? i}
                    emptyState={
                      <EmptyState
                        title="No recommendations yet"
                        message="Click Analyze Workspace to generate prioritized security recommendations from your live alerts, incidents, endpoints, and log sources."
                      />
                    }
                    columns={[
                      { key: 'title', header: 'Title', render: (r: any) => (
                        <div>
                          <div style={{ fontWeight: 600, color: 'var(--text-1)', marginBottom: 2 }}>{r.title}</div>
                          <div style={{ fontSize: 12, color: 'var(--text-3)' }}>{(r.description ?? '').slice(0, 100)}{r.description?.length > 100 ? '…' : ''}</div>
                        </div>
                      ) },
                      { key: 'category', header: 'Category', render: (r: any) => pill(r.category) },
                      { key: 'priority', header: 'Priority', render: (r: any) => pill(r.priority) },
                      { key: 'impact', header: 'Impact', render: (r: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{r.impact || '—'}</span> },
                      { key: 'effort', header: 'Effort', render: (r: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{r.effort || '—'}</span> },
                      { key: 'status', header: 'Status', render: (r: any) => pill(r.status) },
                      { key: 'actions', header: 'Actions', render: (r: any) => canWrite && r.status === 'open' ? (
                        <div className="flex gap-1.5">
                          <ActionButton variant="primary" icon={Check} style={{ fontSize: 11, padding: '4px 10px' }}
                            onClick={() => aiaAPI.updateRecommendation(r.rec_id, { status: 'accepted' })
                              .then(() => { showToast('Recommendation accepted', 'success'); loadAll(); })
                              .catch((err: any) => showToast(err?.response?.data?.error || 'Failed to update', 'error'))}>Accept</ActionButton>
                          <ActionButton variant="ghost" icon={X} style={{ fontSize: 11, padding: '4px 10px' }}
                            onClick={() => aiaAPI.updateRecommendation(r.rec_id, { status: 'dismissed' })
                              .then(() => { showToast('Recommendation dismissed', 'info'); loadAll(); })
                              .catch((err: any) => showToast(err?.response?.data?.error || 'Failed to update', 'error'))}>Dismiss</ActionButton>
                        </div>
                      ) : null },
                    ]}
                  />
                </SectionCard>
              </div>
            )}

            {/* ── AUTOMATION ──────────────────────────────────────────────── */}
            {tab === 'automation' && (
              <div className="space-y-5">
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                  <SectionCard title="Detection Engineering">
                    <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 14 }}>
                      Generate Sigma rules, YARA signatures, KQL/SPL queries, and Python scripts from natural language.
                    </p>
                    <div className="flex flex-col gap-2">
                      {AUTOMATION_TEMPLATES.map((t, i) => (
                        <ActionButton key={i} variant="ghost"
                          onClick={() => openInChat(t.prompt, 'automation', false)}
                          style={{ textAlign: 'left', padding: '10px 14px', height: 'auto', display: 'flex', flexDirection: 'column', alignItems: 'stretch' }}>
                          <div className="flex justify-between items-center w-full">
                            <span style={{ fontWeight: 600, fontSize: 13 }}>{t.label}</span>
                            {pill('automation')}
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 4, fontWeight: 400 }}>{t.prompt}</div>
                        </ActionButton>
                      ))}
                    </div>
                  </SectionCard>

                  <SectionCard title="SOAR & Playbook Builder">
                    {[
                      { title: 'Ransomware Response',  prompt: 'Generate a complete SOAR playbook for ransomware containment and recovery' },
                      { title: 'Phishing Triage',      prompt: 'Generate an automated phishing investigation and response playbook' },
                      { title: 'Privilege Escalation', prompt: 'Generate a playbook for privilege escalation detection and response' },
                      { title: 'Insider Threat',       prompt: 'Generate an insider threat investigation workflow' },
                      { title: 'DDoS Response',        prompt: 'Generate a DDoS mitigation and response playbook' },
                      { title: 'Supply Chain Attack',  prompt: 'Generate a supply chain compromise investigation playbook' },
                    ].map((t, i) => (
                      <div key={i} onClick={() => openInChat(t.prompt, 'automation', true)}
                        style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 0', borderBottom: '1px solid var(--border)', cursor: 'pointer' }}>
                        <div>
                          <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--accent)' }}>{t.title}</div>
                          <div style={{ fontSize: 12, color: 'var(--text-3)' }}>{t.prompt}</div>
                        </div>
                        <ArrowRight className="h-3.5 w-3.5 shrink-0 ml-2" style={{ color: 'var(--text-3)', alignSelf: 'center' }} />
                      </div>
                    ))}
                  </SectionCard>
                </div>

                <SectionCard title="Workspace Telemetry & AI Activity">
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                    {[
                      { label: 'Sigma Rules',     value: sigmaRules,                   color: '#dc2626' },
                      { label: 'Enrolled Agents', value: enrolledAgents,               color: '#7c3aed' },
                      { label: 'Open Alerts',     value: openAlerts,                   color: '#ea580c' },
                      { label: 'Open Incidents',  value: openIncidents,                color: '#be185d' },
                      { label: 'Log Sources',     value: (data.logSources ?? []).length, color: '#0891b2' },
                      { label: 'AI Sessions',     value: sessions.length,              color: '#16a34a' },
                      { label: 'AI Actions',      value: (data.actions ?? []).length,  color: '#d97706' },
                      { label: 'AI Reports',      value: (data.reports ?? []).length,  color: '#6b7280' },
                    ].map((item, i) => (
                      <div key={i} style={{ background: 'var(--bg-2)', borderRadius: 'var(--radius-lg)', padding: '14px 16px', textAlign: 'center' }}>
                        <div style={{ fontSize: 28, fontWeight: 700, color: item.color }}>{item.value}</div>
                        <div style={{ fontSize: 12, color: 'var(--text-3)' }}>{item.label}</div>
                      </div>
                    ))}
                  </div>
                </SectionCard>
              </div>
            )}

            {/* ── INSIGHTS ─────────────────────────────────────────────────── */}
            {tab === 'insights' && (
              <div className="space-y-5">
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
                  <MetricCard label="Open Recommendations" value={(data.recommendations ?? []).filter((r: any) => r.status === 'open').length} color="#dc2626" />
                  <MetricCard label="Open Alerts"          value={openAlerts}     color="#ea580c" />
                  <MetricCard label="Active Incidents"     value={openIncidents}  color="#7c3aed" />
                  <MetricCard label="Enrolled Agents"      value={enrolledAgents} color="#16a34a" />
                  <MetricCard label="Log Sources"          value={(data.logSources ?? []).length} color="#0891b2" />
                </div>

                <SectionCard
                  title="Prioritized Security Insights"
                  actions={
                    canWrite ? (
                      <ActionButton variant="primary" icon={Sparkles} disabled={generatingRecs} onClick={generateRecommendationsNow}>
                        {generatingRecs ? 'Analyzing…' : 'Refresh Insights'}
                      </ActionButton>
                    ) : undefined
                  }
                >
                  {(data.recommendations ?? []).length === 0 ? (
                    <EmptyState
                      title="No insights generated yet"
                      message="Click Refresh Insights to analyze your live alerts, incidents, endpoints, and log sources."
                    />
                  ) : (
                    <div className="flex flex-col gap-3">
                      {(data.recommendations ?? []).map((insight: any, i: number) => (
                        <div key={insight.rec_id ?? i} className="g-card" style={{ padding: 14, background: 'var(--bg-2)' }}>
                          <div className="flex flex-wrap items-start gap-3">
                            <div style={{ width: 8, height: 8, borderRadius: '50%', background: PILL_COLORS[insight.priority] ?? '#6b7280', marginTop: 6, flexShrink: 0 }} />
                            <div style={{ flex: 1, minWidth: 220 }}>
                              <div className="flex flex-wrap items-center gap-2 mb-1.5">
                                <span style={{ fontWeight: 700, fontSize: 14, color: 'var(--text-1)' }}>{insight.title}</span>
                                {pill(insight.priority ?? 'medium')}
                                {insight.category && pill(insight.category)}
                                {insight.status && pill(insight.status)}
                              </div>
                              <p style={{ fontSize: 13, color: 'var(--text-2)', margin: '0 0 8px' }}>{insight.description}</p>
                              {(insight.impact || insight.effort) && (
                                <div className="flex flex-wrap gap-4" style={{ fontSize: 12, color: 'var(--text-3)' }}>
                                  {insight.impact && <span><strong style={{ color: 'var(--text-2)' }}>Impact:</strong> {insight.impact}</span>}
                                  {insight.effort && <span><strong style={{ color: 'var(--text-2)' }}>Est. Effort:</strong> {insight.effort}</span>}
                                </div>
                              )}
                            </div>
                            <ActionButton variant="ghost" icon={Search} style={{ fontSize: 11, flexShrink: 0 }}
                              onClick={() => openInChat(`Investigate and provide step-by-step remediation for: ${insight.title}. Context: ${insight.description}`, 'investigate', true)}>
                              Investigate
                            </ActionButton>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </SectionCard>

                <SectionCard
                  title="Connected Log & Telemetry Sources"
                  actions={
                    <Link href="/log-sources" style={{ fontSize: 12, color: 'var(--accent)', fontWeight: 600, textDecoration: 'none' }}>
                      Manage Log Sources →
                    </Link>
                  }
                >
                  {(data.logSources ?? []).length === 0 ? (
                    <EmptyState
                      title="No external log sources configured"
                      message="Endpoint agents are feeding telemetry automatically. Add HTTP or Syslog sources on the Log Sources page to expand SIEM context."
                    />
                  ) : (
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                      {(data.logSources ?? []).map((src: any, i: number) => (
                        <div key={src.id ?? i} style={{ display: 'flex', alignItems: 'center', gap: 10, background: 'var(--bg-2)', borderRadius: 'var(--radius-md)', padding: '10px 12px' }}>
                          <div style={{ width: 8, height: 8, borderRadius: '50%', flexShrink: 0, background: src.enabled !== false ? '#16a34a' : '#6b7280' }} />
                          <div style={{ flex: 1, minWidth: 0 }}>
                            <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-1)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{src.name}</div>
                            <div style={{ fontSize: 11, color: 'var(--text-3)' }}>{src.source_type || src.protocol || 'ingest'}</div>
                          </div>
                          {pill(src.enabled !== false ? 'connected' : 'pending')}
                        </div>
                      ))}
                    </div>
                  )}
                </SectionCard>
              </div>
            )}

            {/* ── ACTIONS ──────────────────────────────────────────────────── */}
            {tab === 'actions' && (
              <div className="space-y-5">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <MetricCard label="Pending Approval" value={(data.actions ?? []).filter((a: any) => a.status === 'pending_approval').length} color="#d97706" />
                  <MetricCard label="Approved"         value={(data.actions ?? []).filter((a: any) => a.status === 'approved').length}          color="#16a34a" />
                  <MetricCard label="Rejected"         value={(data.actions ?? []).filter((a: any) => a.status === 'rejected').length}          color="#dc2626" />
                  <MetricCard label="Total Actions"    value={(data.actions ?? []).length} color="var(--accent)" />
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-[300px_1fr] gap-5">
                  {canWrite && (
                    <SectionCard title="Request AI Action">
                      <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 14 }}>
                        All AI-driven actions require human approval before execution, with full audit logging.
                      </p>
                      <div className="flex flex-col gap-1.5">
                        {ACTION_TYPES.map((act) => (
                          <ActionButton key={act.type} variant="ghost" icon={Plus}
                            style={{ width: '100%', textAlign: 'left', fontSize: 12, justifyContent: 'flex-start' }}
                            onClick={() => { setActionType(act.type); setActionDesc(''); setActionModalOpen(true); }}>
                            {act.label}
                          </ActionButton>
                        ))}
                      </div>
                    </SectionCard>
                  )}

                  <SectionCard title={`Action Queue (${(data.actions ?? []).length})`} padded={false}>
                    <DataTable<any>
                      rows={data.actions ?? []}
                      rowKey={(a: any, i: number) => a.action_id ?? i}
                      emptyState={<EmptyState title="No actions queued" message="Select an action on the left to submit a human-in-the-loop request." />}
                      columns={[
                        { key: 'action_type', header: 'Action', render: (a: any) => pill(a.action_type ?? '') },
                        { key: 'description', header: 'Description', render: (a: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{a.description}</span> },
                        { key: 'requested_by', header: 'Requested By', render: (a: any) => <span style={{ fontSize: 12 }}>{a.requested_by}</span> },
                        { key: 'status', header: 'Status', render: (a: any) => pill(a.status) },
                        { key: 'result', header: 'Outcome', render: (a: any) => (
                          <span style={{ fontSize: 12, color: 'var(--text-3)' }}>
                            {a.result ? a.result : (a.approved_by ? `By ${a.approved_by}` : 'Awaiting review')}
                          </span>
                        ) },
                        { key: 'approve', header: 'Decision', render: (a: any) => canWrite && a.status === 'pending_approval' ? (
                          <div className="flex gap-1.5">
                            <ActionButton variant="primary" icon={Check} style={{ fontSize: 11, padding: '4px 10px' }}
                              onClick={() => aiaAPI.approveAction(a.action_id, { approve: true })
                                .then((res) => { showToast(res?.data?.result || 'Action approved', 'success'); loadAll(); })
                                .catch((err: any) => showToast(err?.response?.data?.error || 'Failed to approve action', 'error'))}>Approve</ActionButton>
                            <ActionButton variant="ghost" icon={X} style={{ fontSize: 11, padding: '4px 10px' }}
                              onClick={() => aiaAPI.approveAction(a.action_id, { approve: false })
                                .then(() => { showToast('Action rejected', 'info'); loadAll(); })
                                .catch((err: any) => showToast(err?.response?.data?.error || 'Failed to reject action', 'error'))}>Reject</ActionButton>
                          </div>
                        ) : null },
                      ]}
                    />
                  </SectionCard>
                </div>

                <Modal open={actionModalOpen} onClose={() => setActionModalOpen(false)} title="Request AI Action" maxWidth={480}>
                  <div className="space-y-3">
                    <div>
                      <label htmlFor="aia-action-type" style={{ display: 'block', fontSize: 12, fontWeight: 600, color: 'var(--text-2)', marginBottom: 4 }}>Action Type</label>
                      <select id="aia-action-type" name="aia_action_type" className="g-input w-full" value={actionType} onChange={e => setActionType(e.target.value)}>
                        {ACTION_TYPES.map(a => <option key={a.type} value={a.type}>{a.label}</option>)}
                      </select>
                      <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 4 }}>
                        {ACTION_TYPES.find(a => a.type === actionType)?.hint}
                      </div>
                    </div>
                    <div>
                      <label htmlFor="aia-action-desc" style={{ display: 'block', fontSize: 12, fontWeight: 600, color: 'var(--text-2)', marginBottom: 4 }}>Description / Target</label>
                      <textarea id="aia-action-desc" name="aia_action_desc" className="g-input w-full" rows={4} value={actionDesc} onChange={e => setActionDesc(e.target.value)}
                        placeholder="Describe the incident, target host/IP, or desired change…" />
                    </div>
                    <div className="flex justify-end gap-2 pt-2">
                      <ActionButton variant="ghost" onClick={() => setActionModalOpen(false)}>Cancel</ActionButton>
                      <ActionButton variant="primary" icon={Check} disabled={submittingAction || !actionDesc.trim()} onClick={submitActionRequest}>
                        {submittingAction ? 'Submitting…' : 'Submit for Approval'}
                      </ActionButton>
                    </div>
                  </div>
                </Modal>
              </div>
            )}

            {/* ── PROMPTS ──────────────────────────────────────────────────── */}
            {tab === 'prompts' && (
              <div className="grid grid-cols-1 lg:grid-cols-[340px_1fr] gap-5">
                {canWrite && (
                  <SectionCard title="Save Prompt">
                    <div className="flex flex-col gap-2.5">
                      <input id="aia-prompt-title" name="aia_prompt_title" className="g-input" placeholder="Prompt title" value={promptTitle} onChange={e => setPromptTitle(e.target.value)} />
                      <select id="aia-prompt-cat" name="aia_prompt_cat" className="g-input" value={promptCat} onChange={e => setPromptCat(e.target.value)}>
                        <option value="general">General</option>
                        <option value="detection">Detection</option>
                        <option value="threat_intel">Threat Intel</option>
                        <option value="investigation">Investigation</option>
                        <option value="automation">Automation</option>
                        <option value="compliance">Compliance</option>
                        <option value="executive">Executive</option>
                      </select>
                      <textarea id="aia-prompt-content" name="aia_prompt_content" className="g-input" rows={6} placeholder="Prompt content…" value={promptContent} onChange={e => setPromptContent(e.target.value)} style={{ resize: 'vertical' }} />
                      <ActionButton variant="primary" icon={Save} disabled={savingPrompt || !promptTitle.trim() || !promptContent.trim()} onClick={savePrompt}>
                        {savingPrompt ? 'Saving…' : 'Save Prompt'}
                      </ActionButton>
                    </div>

                    <div style={{ marginTop: 20, borderTop: '1px solid var(--border)', paddingTop: 16 }}>
                      <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-3)', marginBottom: 8 }}>Quick Templates</div>
                      {Object.entries(TEMPLATE_PROMPTS).flatMap(([mode, ps]) => ps.slice(0, 1).map((p, i) => (
                        <ActionButton key={`${mode}-${i}`} variant="ghost"
                          onClick={() => openInChat(p, mode, false)}
                          style={{ display: 'block', width: '100%', textAlign: 'left', fontSize: 12, marginBottom: 4, padding: '6px 10px' }}>
                          {p}
                        </ActionButton>
                      )))}
                    </div>
                  </SectionCard>
                )}

                <SectionCard title={`Prompt Library (${(data.prompts ?? []).length})`} padded={false}>
                  <DataTable<any>
                    rows={data.prompts ?? []}
                    rowKey={(p: any, i: number) => p.prompt_id ?? i}
                    emptyState={<EmptyState title="No saved prompts" message="Save your frequently used analyst prompts here for one-click reuse." />}
                    columns={[
                      { key: 'title', header: 'Title', render: (p: any) => (
                        <div>
                          <div style={{ fontWeight: 600, color: 'var(--text-1)' }}>{p.title}</div>
                          <div style={{ fontSize: 11, color: 'var(--text-3)' }}>{(p.content ?? '').slice(0, 90)}{p.content?.length > 90 ? '…' : ''}</div>
                        </div>
                      ) },
                      { key: 'category', header: 'Category', render: (p: any) => pill(p.category) },
                      { key: 'usage_count', header: 'Used', render: (p: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{p.usage_count ?? 0}×</span> },
                      { key: 'actions', header: 'Actions', render: (p: any) => (
                        <div className="flex gap-1.5">
                          <ActionButton variant="ghost" icon={ArrowRight} style={{ fontSize: 11 }}
                            onClick={() => handleUsePrompt(p)}>Use</ActionButton>
                          {canWrite && (
                            <ActionButton variant="ghost" icon={Trash2} style={{ fontSize: 11, color: '#dc2626' }}
                              onClick={() => setConfirmDelete({ kind: 'prompt', id: p.prompt_id, label: p.title || p.prompt_id })}>Delete</ActionButton>
                          )}
                        </div>
                      ) },
                    ]}
                  />
                </SectionCard>
              </div>
            )}

            {/* ── ANALYTICS ───────────────────────────────────────────────── */}
            {tab === 'analytics' && (
              <div className="space-y-5">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  <MetricCard label="Total Sessions"  value={data.analytics?.total_sessions ?? 0} color="var(--accent)" />
                  <MetricCard label="Total Messages"  value={data.analytics?.total_messages ?? 0} color="var(--accent)" />
                  <MetricCard label="Avg Response"    value={`${data.analytics?.response_quality?.avg_latency_ms ?? 0}ms`} color="var(--accent)" />
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                  <SectionCard title="Usage Trend (Last 7 Days)">
                    <div style={{ display: 'flex', alignItems: 'flex-end', gap: 10, height: 140, paddingTop: 16 }}>
                      {(data.analytics?.usage_trend ?? []).map((d2: any, i: number) => {
                        const maxSessions = Math.max(...(data.analytics?.usage_trend ?? [{ sessions: 1 }]).map((x: any) => x.sessions), 1);
                        const barH = d2.sessions > 0 ? Math.max(12, Math.round((d2.sessions / maxSessions) * 96)) : 4;
                        return (
                          <div key={i} style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 4 }}>
                            <div style={{ fontSize: 11, fontWeight: 600, color: d2.sessions > 0 ? 'var(--text-1)' : 'var(--text-3)' }}>{d2.sessions}</div>
                            <div title={`${d2.date}: ${d2.sessions} sessions, ${d2.messages} messages, ${d2.actions} actions`}
                              style={{ width: '100%', height: barH, background: d2.sessions > 0 ? 'var(--accent)' : 'var(--border)', borderRadius: '4px 4px 0 0' }} />
                            <div style={{ fontSize: 10, color: 'var(--text-3)' }}>{d2.date}</div>
                          </div>
                        );
                      })}
                    </div>
                  </SectionCard>

                  <SectionCard title="Sessions by Mode">
                    {(data.analytics?.by_mode ?? []).length === 0 ? (
                      <EmptyState title="No session activity yet" message="Mode distribution will populate once analysts start AI conversations." />
                    ) : (
                      <div className="space-y-2.5">
                        {(data.analytics?.by_mode ?? []).map((m: any, i: number) => {
                          const total = Math.max(data.analytics?.total_sessions ?? 1, 1);
                          const pct = Math.round((m.count / total) * 100);
                          return (
                            <div key={i}>
                              <div className="flex justify-between text-xs mb-1">
                                <span>{pill(m.mode)}</span>
                                <span style={{ color: 'var(--text-2)', fontWeight: 600 }}>{m.count} ({pct}%)</span>
                              </div>
                              <div style={{ height: 6, background: 'var(--bg-2)', borderRadius: 4, overflow: 'hidden' }}>
                                <div style={{ width: `${pct}%`, height: '100%', background: PILL_COLORS[m.mode] ?? 'var(--accent)' }} />
                              </div>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </SectionCard>
                </div>

                <SectionCard title="Top Analysts" padded={false}>
                  <DataTable<any>
                    rows={data.analytics?.top_analysts ?? []}
                    rowKey={(a: any, i: number) => a.analyst ?? i}
                    emptyState={<EmptyState title="No analyst usage yet" message="Analysts who run AI sessions will appear here." />}
                    columns={[
                      { key: 'analyst', header: 'Analyst', render: (a: any) => <span style={{ fontWeight: 600 }}>{a.analyst}</span> },
                      { key: 'sessions', header: 'Sessions', render: (a: any) => <span>{a.sessions}</span> },
                      { key: 'messages', header: 'Messages', render: (a: any) => <span>{a.messages}</span> },
                      { key: 'actions_executed', header: 'Actions Executed', render: (a: any) => <span>{a.actions_executed}</span> },
                    ]}
                  />
                </SectionCard>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                  {[
                    { label: 'Detection Rules Requested', value: data.analytics?.automation_stats?.detection_rules_generated ?? 0 },
                    { label: 'Playbooks Requested',       value: data.analytics?.automation_stats?.playbooks_generated ?? 0 },
                    { label: 'Reports Generated',         value: data.analytics?.automation_stats?.reports_generated ?? 0 },
                  ].map((item, i) => (
                    <div key={i} className="g-card" style={{ textAlign: 'center', padding: 16 }}>
                      <div style={{ fontSize: 26, fontWeight: 700, color: 'var(--accent)' }}>{item.value}</div>
                      <div style={{ fontSize: 12, color: 'var(--text-3)' }}>{item.label}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* ── REPORTS ──────────────────────────────────────────────────── */}
            {tab === 'reports' && (
              <div className="grid grid-cols-1 lg:grid-cols-[320px_1fr] gap-5">
                {canWrite && (
                  <SectionCard title="Generate AI Report">
                    <div className="flex flex-col gap-2.5">
                      <input id="aia-report-title" name="aia_report_title" className="g-input" placeholder="Report title" value={reportTitle} onChange={e => setReportTitle(e.target.value)} />
                      <select id="aia-report-type" name="aia_report_type" className="g-input" value={reportType} onChange={e => setReportType(e.target.value)}>
                        <option value="executive_summary">Executive Summary</option>
                        <option value="incident_report">Incident Report</option>
                        <option value="threat_brief">Threat Intelligence Brief</option>
                        <option value="compliance_report">Compliance Report</option>
                        <option value="vulnerability_report">Vulnerability Report</option>
                        <option value="risk_assessment">Risk Assessment</option>
                        <option value="investigation_report">Investigation Report</option>
                        <option value="weekly_digest">Weekly Digest</option>
                      </select>
                      <ActionButton variant="primary" icon={Wand2} disabled={genReport || !reportTitle.trim()} onClick={() => genReportFn()}>
                        {genReport ? 'Generating…' : 'Generate Report'}
                      </ActionButton>
                    </div>

                    <div style={{ marginTop: 20, borderTop: '1px solid var(--border)', paddingTop: 16 }}>
                      <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-3)', marginBottom: 8 }}>Quick Reports</div>
                      {[
                        { title: 'Monthly Executive Summary',  type: 'executive_summary' },
                        { title: 'Weekly Threat Brief',        type: 'threat_brief' },
                        { title: 'Quarterly Risk Assessment',  type: 'risk_assessment' },
                        { title: 'SOC 2 Compliance Status',    type: 'compliance_report' },
                      ].map((r, i) => (
                        <ActionButton key={i} variant="ghost"
                          style={{ display: 'block', width: '100%', textAlign: 'left', fontSize: 12, marginBottom: 4 }}
                          onClick={() => { setReportTitle(r.title); setReportType(r.type); }}>
                          {r.title}
                        </ActionButton>
                      ))}
                    </div>
                  </SectionCard>
                )}

                <SectionCard title={`Generated Reports (${(data.reports ?? []).length})`} padded={false}>
                  <DataTable<any>
                    rows={data.reports ?? []}
                    rowKey={(r: any, i: number) => r.report_id ?? i}
                    emptyState={<EmptyState title="No reports generated yet" message="Pick a quick template or enter a custom title to generate a report grounded in live telemetry." />}
                    columns={[
                      { key: 'title', header: 'Title', render: (r: any) => <span style={{ fontWeight: 600, color: 'var(--text-1)' }}>{r.title}</span> },
                      { key: 'report_type', header: 'Type', render: (r: any) => pill(r.report_type ?? '') },
                      { key: 'format', header: 'Format', render: (r: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{(r.format ?? 'md').toUpperCase()}</span> },
                      { key: 'generated_by', header: 'Generated By', render: (r: any) => <span style={{ fontSize: 12 }}>{r.generated_by}</span> },
                      { key: 'created_at', header: 'Date', render: (r: any) => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{r.created_at ? new Date(r.created_at).toLocaleDateString() : ''}</span> },
                      { key: 'actions', header: 'Actions', render: (r: any) => (
                        <div className="flex items-center gap-1">
                          <ActionButton variant="ghost" style={{ fontSize: 11 }} onClick={() => setViewingReport(r)}>View</ActionButton>
                          <ActionButton variant="ghost" icon={Download} style={{ fontSize: 11 }}
                            onClick={() => downloadMarkdown(r.title, r.content)}>MD</ActionButton>
                          {canWrite && (
                            <>
                              <ActionButton variant="ghost" icon={RefreshCw} style={{ fontSize: 11 }} disabled={genReport}
                                onClick={() => genReportFn(r.title, r.report_type)}>Regenerate</ActionButton>
                              <ActionButton variant="ghost" icon={Trash2} style={{ fontSize: 11, color: '#dc2626' }}
                                onClick={() => setConfirmDelete({ kind: 'report', id: r.report_id, label: r.title || r.report_id })}>{''}</ActionButton>
                            </>
                          )}
                        </div>
                      ) },
                    ]}
                  />
                </SectionCard>

                <Modal open={!!viewingReport} onClose={() => setViewingReport(null)} title={viewingReport?.title} maxWidth={700}>
                  {viewingReport && (
                    <div className="space-y-4">
                      <div className="flex justify-end gap-2">
                        <ActionButton variant="ghost" icon={Download} style={{ fontSize: 12 }}
                          onClick={() => downloadMarkdown(viewingReport.title, viewingReport.content)}>
                          Download Markdown
                        </ActionButton>
                      </div>
                      <MarkdownBlock content={viewingReport.content || 'No content available.'} />
                    </div>
                  )}
                </Modal>
              </div>
            )}

            {/* ── AUDIT ────────────────────────────────────────────────────── */}
            {tab === 'audit' && (
              <SectionCard
                title={`Audit Trail (${filteredAudit.length} of ${(data.audit ?? []).length} entries)`}
                padded={false}
                actions={
                  <div className="flex flex-wrap items-center gap-2">
                    <input id="aia-audit-search" name="aia_audit_search" className="g-input" style={{ fontSize: 12, padding: '5px 10px', width: 200 }}
                      placeholder="Filter actor, ID, details…" value={auditSearch} onChange={e => setAuditSearch(e.target.value)} />
                    <select id="aia-audit-filter" name="aia_audit_filter" className="g-input" style={{ fontSize: 12, padding: '5px 10px' }}
                      value={auditFilter} onChange={e => setAuditFilter(e.target.value)}>
                      <option value="all">All Actions</option>
                      {auditActions.map(act => (
                        <option key={act} value={act}>{act.replace(/_/g, ' ')}</option>
                      ))}
                    </select>
                  </div>
                }
              >
                <DataTable<any>
                  rows={filteredAudit}
                  rowKey={(e: any, i: number) => `${e.created_at ?? ''}-${e.object_id ?? i}-${i}`}
                  emptyState={<EmptyState title="No audit entries" message="AI sessions, reports, prompts, recommendations, and approved actions are logged here." />}
                  columns={[
                    { key: 'created_at', header: 'Time', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{e.created_at ? new Date(e.created_at).toLocaleString() : ''}</span> },
                    { key: 'action', header: 'Action', render: (e: any) => pill(e.action ?? '') },
                    { key: 'object_type', header: 'Object Type', render: (e: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{e.object_type}</span> },
                    { key: 'object_id', header: 'Object ID', render: (e: any) => <span style={{ fontSize: 12, color: 'var(--text-3)', maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'block' }}>{e.object_id ?? '—'}</span> },
                    { key: 'actor', header: 'Actor', render: (e: any) => <span style={{ fontSize: 12, fontWeight: 600 }}>{e.actor}</span> },
                    { key: 'details', header: 'Details', render: (e: any) => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{e.details ?? '—'}</span> },
                  ]}
                />
              </SectionCard>
            )}
          </>
        )}
      </div>
      <Modal open={!!confirmDelete} onClose={() => { if (!deleting) setConfirmDelete(null); }} title={`Delete ${confirmDelete?.kind ?? 'Item'}`} maxWidth={420}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div style={{ fontSize: 13, color: 'var(--text-2)', lineHeight: 1.5 }}>
            Delete {confirmDelete?.kind} <strong>{confirmDelete?.label}</strong>? This action cannot be undone.
          </div>
          <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
            <ActionButton variant="ghost" disabled={deleting} onClick={() => setConfirmDelete(null)} style={{ fontSize: 12 }}>Cancel</ActionButton>
            <ActionButton variant="danger" disabled={deleting} onClick={executeConfirmedDelete} style={{ fontSize: 12 }}>
              {deleting ? 'Deleting…' : 'Delete'}
            </ActionButton>
          </div>
        </div>
      </Modal>
    </RootLayout>
  );
}
