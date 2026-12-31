'use client';

import { useState, useEffect, useRef, useMemo } from 'react';
import { RootLayout } from '@/components/layout/RootLayout';
import { cloudSecurityAPI } from '@/lib/api';
import { timeAgo } from '@/lib/utils';
import { MetricCard, SectionCard, DataTable, TabBar, ActionButton, Modal } from '@/components/design-system';
import { useUser } from '@/context/UserContext';
import { Activity, AlertCircle, AlertTriangle, BarChart2, Brain, CheckCircle, ChevronRight, Cloud, Copy, Database, Eye, FileText, GitBranch, Globe, Key, Plus, RefreshCw, Server, Shield, Terminal, Trash2, XCircle, Zap, Lock } from 'lucide-react';

const TABS = [
  { id: 'overview',     label: 'Overview',     icon: Activity },
  { id: 'inventory',    label: 'Inventory',    icon: Cloud },
  { id: 'posture',      label: 'CSPM',         icon: Shield },
  { id: 'identity',     label: 'CIEM',         icon: Key },
  { id: 'detection',    label: 'Detection',    icon: AlertCircle },
  { id: 'compliance',   label: 'Compliance',   icon: CheckCircle },
  { id: 'attackpaths',  label: 'Attack Paths', icon: GitBranch },
  { id: 'intelligence', label: 'Intelligence', icon: Brain },
  { id: 'analytics',    label: 'Analytics',    icon: BarChart2 },
];

const SEV_STYLE: Record<string, React.CSSProperties> = {
  critical: { background: 'var(--red-bg)',    color: 'var(--red)',    border: '1px solid var(--red-border)' },
  high:     { background: 'var(--orange-bg)', color: 'var(--orange)', border: '1px solid var(--orange-border)' },
  medium:   { background: 'var(--yellow-bg)', color: 'var(--yellow)', border: '1px solid var(--yellow-border)' },
  low:      { background: 'var(--blue-bg)',   color: 'var(--blue)',   border: '1px solid var(--blue-border)' },
};
const PROV_STYLE: Record<string, React.CSSProperties> = {
  aws:   { color: 'var(--orange)' },
  azure: { color: 'var(--blue)' },
  gcp:   { color: 'var(--green)' },
};
const PROV_BG_STYLE: Record<string, React.CSSProperties> = {
  aws:   { background: 'var(--orange-bg)', border: '1px solid var(--orange-border)', color: 'var(--orange)' },
  azure: { background: 'var(--blue-bg)',   border: '1px solid var(--blue-border)',   color: 'var(--blue)' },
  gcp:   { background: 'var(--green-bg)',  border: '1px solid var(--green-border)',  color: 'var(--green)' },
};

const SELECTED_ROW_STYLE: React.CSSProperties = { background: 'var(--accent-glow)' };

function ProviderBadge({ provider }: { provider: string }) {
  const baseStyle: React.CSSProperties = PROV_BG_STYLE[provider] ?? { background: 'var(--glass-bg)', border: '1px solid var(--border)', color: 'var(--text-3)' };
  return (
    <span className="text-[10px] px-1.5 py-0.5 rounded uppercase font-bold" style={baseStyle}>
      {provider}
    </span>
  );
}

// ── Overview Tab ──────────────────────────────────────────────────────────────

function OverviewTab() {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    cloudSecurityAPI.getDashboard().then(r => { setData(r.data); setLoading(false); });
  }, []);

  if (loading) return <div className="text-[var(--text-3)] text-sm p-4">Loading...</div>;
  if (!data) return <div className="text-[var(--text-3)] p-4">No data</div>;

  const riskColor = data.multi_cloud_risk > 75 ? 'var(--red)' : data.multi_cloud_risk > 50 ? 'var(--orange)' : 'var(--yellow)';
  const hasComp = data.compliance_score !== null && data.compliance_score !== undefined;
  const compColor = !hasComp ? 'var(--text-3)' : data.compliance_score > 85 ? 'var(--green)' : data.compliance_score > 70 ? 'var(--yellow)' : 'var(--red)';

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <MetricCard label="AWS Accounts"     value={data.aws_accounts}     color="var(--orange)" />
        <MetricCard label="Azure Subs"       value={data.azure_subs}       color="var(--blue)" />
        <MetricCard label="GCP Projects"     value={data.gcp_projects}     color="var(--green)" />
        <MetricCard label="Multi-Cloud Risk" value={`${data.multi_cloud_risk}%`} color={riskColor} />
        <MetricCard label="Compliance Score" value={hasComp ? `${data.compliance_score}%` : '—'} color={compColor} />
      </div>
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <MetricCard label="Total Assets"    value={data.total_assets} />
        <MetricCard label="Public Assets"  value={data.public_assets}   color={data.public_assets > 0 ? 'var(--red)' : 'var(--green)'} />
        <MetricCard label="Critical Findings" value={data.critical_findings} color="var(--red)" />
        <MetricCard label="IAM Risks"      value={data.iam_risks}       color="var(--orange)" />
        <MetricCard label="Active Threats" value={data.active_threats}  color={data.active_threats > 0 ? 'var(--red)' : 'var(--green)'} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <SectionCard title="Asset Inventory by Provider">
          <div className="space-y-2">
            {(data.inventory ?? []).map((inv: any) => {
              const total = data.total_assets || 1;
              return (
                <div key={inv.provider} className="space-y-1">
                  <div className="flex justify-between text-xs">
                    <span className="uppercase font-bold" style={PROV_STYLE[inv.provider] ?? { color: 'var(--text-2)' }}>{inv.provider}</span>
                    <span className="text-[var(--text-2)]">{inv.count} assets</span>
                  </div>
                  <div className="h-2 rounded-full bg-[var(--border)]">
                    <div className="h-full rounded-full"
                      style={{ width: `${Math.round(inv.count / total * 100)}%`, background: (PROV_STYLE[inv.provider] ?? { color: 'var(--accent)' }).color }} />
                  </div>
                </div>
              );
            })}
          </div>
        </SectionCard>

        <SectionCard title="Recent Cloud Threats">
          <div className="space-y-2 max-h-52 overflow-y-auto">
            {(data.recent_threats ?? []).map((t: any) => (
              <div key={t.id} className="flex items-start justify-between gap-3 py-1.5 border-b border-[var(--border)] last:border-0">
                <div className="space-y-0.5 min-w-0">
                  <div className="text-xs font-medium text-[var(--text-1)] capitalize">{t.threat_type.replace(/_/g, ' ')}</div>
                  <div className="text-[10px] text-[var(--text-3)] font-mono truncate">{t.resource_id}</div>
                </div>
                <div className="flex flex-col items-end gap-0.5 shrink-0">
                  <div className="flex items-center gap-1">
                    <ProviderBadge provider={t.provider} />
                    <span className="text-[10px] px-1.5 py-0.5 rounded" style={SEV_STYLE[t.severity] ?? SEV_STYLE.medium}>{t.severity}</span>
                  </div>
                  <span className="text-[10px] text-[var(--text-3)]">{timeAgo(t.created_at)}</span>
                </div>
              </div>
            ))}
          </div>
        </SectionCard>
      </div>
    </div>
  );
}

// ── Inventory Tab ─────────────────────────────────────────────────────────────

function InventoryTab() {
  const { profile } = useUser();
  const canManageIntegrations = Boolean(profile && (profile.can_manage_integrations || profile.role === 'admin'));
  const [assets, setAssets] = useState<any[]>([]);
  const [accounts, setAccounts] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [filterProvider, setFilterProvider] = useState('');
  const [filterType, setFilterType] = useState('');
  const [showAddAccount, setShowAddAccount] = useState(false);
  const [connMode, setConnMode] = useState<'api' | 'push'>('api');
  const [verifyOnSave, setVerifyOnSave] = useState(true);
  const [form, setForm] = useState({ name: '', provider: 'aws', account_id: '', region: 'us-east-1' });
  const [creds, setCreds] = useState({
    aws_access_key_id: '', aws_secret_access_key: '', aws_session_token: '', aws_role_arn: '', aws_external_id: '',
    azure_tenant_id: '', azure_client_id: '', azure_client_secret: '', azure_subscription_id: '',
    gcp_project_id: '', gcp_service_account_json: '',
  });
  const [formErr, setFormErr] = useState<string | null>(null);
  const [savingAccount, setSavingAccount] = useState(false);
  const [busyAcct, setBusyAcct] = useState<Record<string, boolean>>({});
  const [acctNotice, setAcctNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<any>(null);
  const [setupModal, setSetupModal] = useState<{ account: any; token?: string } | null>(null);
  const [copiedText, setCopiedText] = useState(false);

  const reload = () => {
    setLoading(true);
    const params: any = {};
    if (filterProvider) params.provider = filterProvider;
    if (filterType) params.resource_type = filterType;
    Promise.all([cloudSecurityAPI.getInventory(params), cloudSecurityAPI.getAccounts()])
      .then(([ar, acr]) => { setAssets(ar.data ?? []); setAccounts(acr.data ?? []); setLoading(false); });
  };
  useEffect(() => { reload(); }, [filterProvider, filterType]);

  const createAccount = async () => {
    if (!form.name.trim() || !form.account_id.trim()) {
      setFormErr('Name and Account/Subscription/Project ID are required.');
      return;
    }
    if (connMode === 'api') {
      if (form.provider === 'aws' && (!creds.aws_access_key_id.trim() || !creds.aws_secret_access_key.trim())) {
        setFormErr('AWS Access Key ID and Secret Access Key are required for API mode.');
        return;
      }
      if (form.provider === 'azure' && (!creds.azure_tenant_id.trim() || !creds.azure_client_id.trim() || !creds.azure_client_secret.trim())) {
        setFormErr('Azure Tenant ID, Client ID, and Client Secret are required for API mode.');
        return;
      }
      if (form.provider === 'gcp' && !creds.gcp_service_account_json.trim()) {
        setFormErr('GCP Service Account JSON key is required for API mode.');
        return;
      }
    }
    setFormErr(null);
    setSavingAccount(true);
    try {
      const payload: any = {
        ...form,
        connection_mode: connMode,
        verify: connMode === 'api' && verifyOnSave,
      };
      if (connMode === 'api') {
        payload.credentials = {
          ...creds,
          azure_subscription_id: creds.azure_subscription_id || form.account_id,
          gcp_project_id: creds.gcp_project_id || form.account_id,
        };
      }
      const r = await cloudSecurityAPI.createAccount(payload);
      const createdAccount = {
        id: r.data?.id,
        name: form.name,
        provider: form.provider,
        account_id: form.account_id,
        region: form.region,
        connection_mode: connMode,
        ingest_token_prefix: r.data?.ingest_token_prefix,
      };
      setShowAddAccount(false);
      setForm({ name: '', provider: 'aws', account_id: '', region: 'us-east-1' });
      setCreds({
        aws_access_key_id: '', aws_secret_access_key: '', aws_session_token: '', aws_role_arn: '', aws_external_id: '',
        azure_tenant_id: '', azure_client_id: '', azure_client_secret: '', azure_subscription_id: '',
        gcp_project_id: '', gcp_service_account_json: '',
      });
      if (connMode === 'push' && r.data?.ingest_token) {
        setSetupModal({ account: createdAccount, token: r.data.ingest_token });
      }
      setAcctNotice({
        kind: 'ok',
        text: r.data?.test_result?.message || `Cloud account "${createdAccount.name}" added (${connMode.toUpperCase()} mode).`,
      });
      reload();
    } catch (e: any) {
      setFormErr(e?.response?.data?.error || 'Failed to connect cloud account');
    } finally {
      setSavingAccount(false);
    }
  };

  const handleTest = async (acct: any) => {
    setBusyAcct(b => ({ ...b, [`test-${acct.id}`]: true }));
    setAcctNotice(null);
    try {
      const r = await cloudSecurityAPI.testAccount(acct.id);
      setAcctNotice({ kind: 'ok', text: r.data?.test_result?.message || `Verified ${acct.name}` });
      reload();
    } catch (e: any) {
      setAcctNotice({ kind: 'err', text: e?.response?.data?.error || `Connection test failed for ${acct.name}` });
      reload();
    } finally {
      setBusyAcct(b => ({ ...b, [`test-${acct.id}`]: false }));
    }
  };

  const handleSync = async (acct: any) => {
    setBusyAcct(b => ({ ...b, [`sync-${acct.id}`]: true }));
    setAcctNotice(null);
    try {
      const r = await cloudSecurityAPI.syncAccount(acct.id);
      const s = r.data?.summary || {};
      const warnSuffix = s.warnings?.length ? ` (${s.warnings.length} partial permission warning${s.warnings.length > 1 ? 's' : ''})` : '';
      setAcctNotice({
        kind: 'ok',
        text: `Synced ${acct.name}: ${s.assets_discovered ?? 0} assets, ${s.findings_created ?? 0} new findings, ${s.identities_scanned ?? 0} identities, ${s.drift_detected ?? 0} drift events${warnSuffix}.`,
      });
      reload();
    } catch (e: any) {
      setAcctNotice({ kind: 'err', text: e?.response?.data?.error || `Sync failed for ${acct.name}` });
      reload();
    } finally {
      setBusyAcct(b => ({ ...b, [`sync-${acct.id}`]: false }));
    }
  };

  const handleRotateToken = async (acct: any) => {
    setBusyAcct(b => ({ ...b, [`rot-${acct.id}`]: true }));
    try {
      const r = await cloudSecurityAPI.rotateAccountToken(acct.id);
      setSetupModal({ account: { ...acct, ingest_token_prefix: r.data?.ingest_token_prefix }, token: r.data?.ingest_token });
      reload();
    } catch (e: any) {
      setAcctNotice({ kind: 'err', text: e?.response?.data?.error || 'Failed to rotate ingest token' });
    } finally {
      setBusyAcct(b => ({ ...b, [`rot-${acct.id}`]: false }));
    }
  };

  const handleDelete = async (acct: any) => {
    setBusyAcct(b => ({ ...b, [`del-${acct.id}`]: true }));
    try {
      await cloudSecurityAPI.deleteAccount(acct.id);
      setDeleteTarget(null);
      setAcctNotice({ kind: 'ok', text: `Removed cloud account "${acct.name}".` });
      reload();
    } catch (e: any) {
      setAcctNotice({ kind: 'err', text: e?.response?.data?.error || 'Failed to delete cloud account' });
    } finally {
      setBusyAcct(b => ({ ...b, [`del-${acct.id}`]: false }));
    }
  };

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://your-xcloak-host';
  const pushSnippet = setupModal ? `curl -X POST ${origin}/api/cloud/ingest/push \\
  -H "Content-Type: application/json" \\
  -H "X-Cloud-Token: ${setupModal.token || '<your-xclk_cld-token>'}" \\
  -d '{
    "assets": [{"name":"prod-bucket","resource_type":"s3","provider":"${setupModal.account.provider}","region":"${setupModal.account.region || 'us-east-1'}","risk_score":80,"internet_exposed":true}],
    "findings": [{"category":"public_storage","title":"Public bucket detected","severity":"critical","provider":"${setupModal.account.provider}","resource_type":"s3","resource_id":"prod-bucket","framework":"CIS","control_id":"2.1.5"}],
    "identities": [{"name":"deploy-role","identity_type":"iam_role","provider":"${setupModal.account.provider}","permissions":"AdministratorAccess","mfa_enabled":false,"risk_level":"critical"}]
  }'` : '';

  const RESOURCE_ICONS: Record<string, React.ReactNode> = {
    ec2:             <Server   className="h-4 w-4" style={{ color: 'var(--orange)' }} />,
    vm:              <Server   className="h-4 w-4" style={{ color: 'var(--blue)' }} />,
    s3:              <Database className="h-4 w-4" style={{ color: 'var(--orange)' }} />,
    rds:             <Database className="h-4 w-4" style={{ color: 'var(--blue)' }} />,
    eks:             <Cloud    className="h-4 w-4" style={{ color: 'var(--accent)' }} />,
    lambda:          <Zap      className="h-4 w-4" style={{ color: 'var(--yellow)' }} />,
    storage_account: <Database className="h-4 w-4" style={{ color: 'var(--blue)' }} />,
    bigquery:        <BarChart2 className="h-4 w-4" style={{ color: 'var(--green)' }} />,
    vpc:             <Globe    className="h-4 w-4" style={{ color: 'var(--blue)' }} />,
  };

  return (
    <div className="space-y-4">
      {acctNotice && (
        <div className="g-card p-3 text-xs flex items-center justify-between gap-2" style={{
          borderColor: acctNotice.kind === 'err' ? 'var(--red-border)' : 'var(--green-border, var(--border))',
          color: acctNotice.kind === 'err' ? 'var(--red)' : 'var(--green)',
        }}>
          <span>{acctNotice.text}</span>
          <button className="text-[10px] underline" onClick={() => setAcctNotice(null)}>Dismiss</button>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
        {accounts.map((a: any) => {
          const statusColor = a.status === 'connected' ? 'var(--green)' : a.status === 'error' ? 'var(--red)' : 'var(--yellow)';
          return (
            <div key={a.id} className="g-card p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5">
                  <span className="text-[10px] uppercase font-bold" style={PROV_STYLE[a.provider] ?? { color: 'var(--text-3)' }}>{a.provider}</span>
                  <span className="text-[9px] px-1.5 py-0.5 rounded uppercase" style={{ background: 'var(--glass-bg)', border: '1px solid var(--border)', color: 'var(--text-3)' }}>
                    {a.connection_mode || 'push'}
                  </span>
                </div>
                <div className="flex items-center gap-1.5" title={a.last_error || a.status}>
                  <span className="text-[10px] capitalize" style={{ color: statusColor }}>{(a.status || 'pending_ingest').replace(/_/g, ' ')}</span>
                  <div className="h-1.5 w-1.5 rounded-full" style={{ background: statusColor }} />
                </div>
              </div>
              <div>
                <div className="text-xs font-medium text-[var(--text-1)] truncate">{a.name}</div>
                <div className="text-[10px] text-[var(--text-3)] font-mono truncate">{a.account_id} · {a.region}</div>
              </div>
              <div className="flex items-center justify-between text-[10px]">
                <span className="text-[var(--text-3)]">{a.asset_count} assets · {a.finding_count} findings</span>
                <span className="font-bold" style={{ color: a.risk_score > 70 ? 'var(--red)' : a.risk_score > 50 ? 'var(--orange)' : 'var(--green)' }}>Risk: {a.risk_score}%</span>
              </div>
              {a.last_error && (
                <div className="text-[10px] truncate" style={{ color: 'var(--red)' }} title={a.last_error}>{a.last_error}</div>
              )}
              {canManageIntegrations && (
                <div className="flex items-center gap-1.5 pt-1 border-t border-[var(--border)] flex-wrap">
                  {a.connection_mode === 'api' && (
                    <>
                      <button className="g-btn g-btn-ghost text-[10px] px-2 py-1" disabled={busyAcct[`test-${a.id}`]} onClick={() => handleTest(a)}>
                        {busyAcct[`test-${a.id}`] ? 'Testing...' : 'Test'}
                      </button>
                      <button className="g-btn g-btn-primary text-[10px] px-2 py-1" disabled={busyAcct[`sync-${a.id}`]} onClick={() => handleSync(a)}>
                        {busyAcct[`sync-${a.id}`] ? 'Syncing...' : 'Sync Now'}
                      </button>
                    </>
                  )}
                  <button className="g-btn g-btn-ghost text-[10px] px-2 py-1 flex items-center gap-1" onClick={() => setSetupModal({ account: a })} title="Push ingest token & webhook setup">
                    <Terminal className="h-3 w-3" /> Ingest
                  </button>
                  <button className="g-btn g-btn-ghost text-[10px] px-1.5 py-1 ml-auto" style={{ color: 'var(--red)' }} onClick={() => setDeleteTarget(a)} title="Remove account">
                    <Trash2 className="h-3 w-3" />
                  </button>
                </div>
              )}
            </div>
          );
        })}
        {canManageIntegrations && (
          <button className="g-card p-3 flex flex-col items-center justify-center gap-1 text-[var(--text-3)] hover:text-[var(--accent)] hover:border-[var(--accent-border)] transition-colors cursor-pointer min-h-[120px]" onClick={() => setShowAddAccount(true)}>
            <Plus className="h-5 w-5" />
            <span className="text-xs font-medium">Connect Cloud Account</span>
            <span className="text-[10px]">Read-Only API or Push Ingest</span>
          </button>
        )}
      </div>

      {canManageIntegrations && showAddAccount && (
        <SectionCard title="Connect Cloud Account" className="border border-[var(--accent-border)]">
          <div className="space-y-4">
            <div className="flex gap-2 flex-wrap">
              <ActionButton variant={connMode === 'api' ? 'primary' : 'ghost'} className="text-xs" onClick={() => setConnMode('api')}>
                Read-Only Cloud API (AWS / Azure / GCP)
              </ActionButton>
              <ActionButton variant={connMode === 'push' ? 'primary' : 'ghost'} className="text-xs" onClick={() => setConnMode('push')}>
                Push Ingest / Webhook (No Credentials Stored)
              </ActionButton>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
              {[
                { label: 'Account Name', key: 'name', placeholder: 'AWS Production' },
                { label: 'Provider', key: 'provider', options: connMode === 'api' ? ['aws', 'azure', 'gcp'] : ['aws', 'azure', 'gcp', 'digitalocean', 'oracle'] },
                { label: form.provider === 'gcp' ? 'GCP Project ID' : form.provider === 'azure' ? 'Subscription ID' : 'Account ID', key: 'account_id', placeholder: form.provider === 'gcp' ? 'my-gcp-project' : form.provider === 'azure' ? '00000000-0000-0000-0000-000000000000' : '123456789012' },
                { label: 'Primary Region', key: 'region', placeholder: form.provider === 'azure' ? 'eastus' : form.provider === 'gcp' ? 'us-central1' : 'us-east-1' },
              ].map(({ label, key, placeholder, options }) => (
                <div key={key}>
                  <label className="text-xs text-[var(--text-3)] mb-1 block">{label}</label>
                  {options ? (
                    <select className="g-select text-xs w-full" value={(form as any)[key]} onChange={e => setForm(f => ({ ...f, [key]: e.target.value }))}>
                      {options.map(o => <option key={o} value={o}>{o.toUpperCase()}</option>)}
                    </select>
                  ) : (
                    <input className="g-input text-xs w-full" placeholder={placeholder} value={(form as any)[key]} onChange={e => setForm(f => ({ ...f, [key]: e.target.value }))} />
                  )}
                </div>
              ))}
            </div>

            {connMode === 'api' && form.provider === 'aws' && (
              <div className="space-y-2 p-3 rounded-lg bg-[var(--glass-bg)] border border-[var(--border)]">
                <div className="text-xs font-medium text-[var(--text-1)]">AWS Read-Only Credentials (AES-256-GCM encrypted at rest)</div>
                <div className="text-[11px] text-[var(--text-3)]">Attach AWS managed read-only policy <code className="font-mono">SecurityAudit</code> or <code className="font-mono">ReadOnlyAccess</code>. Optionally provide an IAM Role ARN for cross-account STS AssumeRole.</div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                  <input className="g-input text-xs" placeholder="AWS Access Key ID (AKIA...)" value={creds.aws_access_key_id} onChange={e => setCreds(c => ({ ...c, aws_access_key_id: e.target.value }))} />
                  <input className="g-input text-xs" type="password" placeholder="AWS Secret Access Key" value={creds.aws_secret_access_key} onChange={e => setCreds(c => ({ ...c, aws_secret_access_key: e.target.value }))} />
                  <input className="g-input text-xs" placeholder="Optional: AssumeRole ARN (arn:aws:iam::...:role/...)" value={creds.aws_role_arn} onChange={e => setCreds(c => ({ ...c, aws_role_arn: e.target.value }))} />
                  <input className="g-input text-xs" placeholder="Optional: External ID" value={creds.aws_external_id} onChange={e => setCreds(c => ({ ...c, aws_external_id: e.target.value }))} />
                </div>
              </div>
            )}

            {connMode === 'api' && form.provider === 'azure' && (
              <div className="space-y-2 p-3 rounded-lg bg-[var(--glass-bg)] border border-[var(--border)]">
                <div className="text-xs font-medium text-[var(--text-1)]">Azure Service Principal Credentials (AES-256-GCM encrypted at rest)</div>
                <div className="text-[11px] text-[var(--text-3)]">Assign built-in <code className="font-mono">Reader</code> and <code className="font-mono">Security Reader</code> roles on the target subscription.</div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-1">
                  <input className="g-input text-xs" placeholder="Azure Tenant ID" value={creds.azure_tenant_id} onChange={e => setCreds(c => ({ ...c, azure_tenant_id: e.target.value }))} />
                  <input className="g-input text-xs" placeholder="Application (Client) ID" value={creds.azure_client_id} onChange={e => setCreds(c => ({ ...c, azure_client_id: e.target.value }))} />
                  <input className="g-input text-xs" type="password" placeholder="Client Secret" value={creds.azure_client_secret} onChange={e => setCreds(c => ({ ...c, azure_client_secret: e.target.value }))} />
                </div>
              </div>
            )}

            {connMode === 'api' && form.provider === 'gcp' && (
              <div className="space-y-2 p-3 rounded-lg bg-[var(--glass-bg)] border border-[var(--border)]">
                <div className="text-xs font-medium text-[var(--text-1)]">GCP Service Account Key JSON (AES-256-GCM encrypted at rest)</div>
                <div className="text-[11px] text-[var(--text-3)]">Grant <code className="font-mono">roles/viewer</code> and <code className="font-mono">roles/iam.securityReviewer</code> on the GCP project.</div>
                <textarea className="g-input text-xs w-full font-mono" rows={4} placeholder='{"type":"service_account","project_id":"...","private_key":"-----BEGIN PRIVATE KEY-----...","client_email":"..."}' value={creds.gcp_service_account_json} onChange={e => setCreds(c => ({ ...c, gcp_service_account_json: e.target.value }))} />
              </div>
            )}

            {connMode === 'api' && (
              <label className="flex items-center gap-2 text-xs text-[var(--text-2)]">
                <input type="checkbox" checked={verifyOnSave} onChange={e => setVerifyOnSave(e.target.checked)} />
                Verify live read-only cloud API credentials before saving
              </label>
            )}

            {connMode === 'push' && (
              <div className="text-xs text-[var(--text-2)] p-3 rounded-lg bg-[var(--glass-bg)] border border-[var(--border)]">
                No cloud credentials are stored. XCloak generates a unique per-account <code className="font-mono">X-Cloud-Token</code> so your external scanner (Prowler, ScoutSuite, Steampipe, CI/CD) can push assets, findings, and IAM snapshots to <code className="font-mono">POST /api/cloud/ingest/push</code>. For real-time CloudTrail / Azure Monitor / GCP Audit Logs, configure an HTTP source under <a href="/log-sources" className="underline text-[var(--accent)]">Log Sources</a>.
              </div>
            )}

            {formErr && <div className="text-xs" style={{ color: 'var(--red)' }}>{formErr}</div>}
            <div className="flex gap-2">
              <ActionButton variant="primary" className="text-xs" onClick={createAccount} loading={savingAccount}>
                {connMode === 'api' && verifyOnSave ? 'Verify & Connect' : 'Save Account'}
              </ActionButton>
              <ActionButton variant="ghost" className="text-xs" onClick={() => { setShowAddAccount(false); setFormErr(null); }}>Cancel</ActionButton>
            </div>
          </div>
        </SectionCard>
      )}

      <Modal
        open={Boolean(setupModal)}
        onClose={() => { setSetupModal(null); setCopiedText(false); }}
        title="Push-Ingest & Audit Log Setup"
        subtitle={setupModal ? `${setupModal.account.name} (${setupModal.account.provider?.toUpperCase()})` : undefined}
        footer={
          <>
            {canManageIntegrations && setupModal && (
              <ActionButton variant="ghost" className="text-xs" loading={busyAcct[`rot-${setupModal.account.id}`]} onClick={() => handleRotateToken(setupModal.account)}>
                Rotate Push Token
              </ActionButton>
            )}
            <ActionButton variant="primary" className="text-xs" onClick={() => { setSetupModal(null); setCopiedText(false); }}>Done</ActionButton>
          </>
        }
      >
        {setupModal && (
          <div className="space-y-3 text-xs text-[var(--text-2)]">
            {setupModal.token ? (
              <div className="p-2.5 rounded border" style={{ background: 'var(--yellow-bg)', borderColor: 'var(--yellow-border)', color: 'var(--yellow)' }}>
                Copy this push token now — it is stored as a SHA-256 hash and will not be shown again unless rotated.
                <div className="mt-1 font-mono text-[11px] break-all text-[var(--text-1)]">{setupModal.token}</div>
              </div>
            ) : (
              <div>
                Active token prefix: <code className="font-mono text-[var(--text-1)]">{setupModal.account.ingest_token_prefix || 'Not generated'}...</code>. Click <strong>Rotate Push Token</strong> to generate a new secret token.
              </div>
            )}
            <div>
              <div className="text-[11px] font-medium text-[var(--text-1)] mb-1">Push CSPM / Asset / CIEM Telemetry</div>
              <pre className="p-2.5 rounded bg-[var(--bg-0,rgba(0,0,0,0.35))] text-[10px] font-mono overflow-x-auto whitespace-pre-wrap break-all">{pushSnippet}</pre>
              <button
                className="g-btn g-btn-ghost text-[10px] mt-1.5 flex items-center gap-1"
                onClick={() => { navigator.clipboard?.writeText(pushSnippet); setCopiedText(true); }}
              >
                <Copy className="h-3 w-3" /> {copiedText ? 'Copied!' : 'Copy curl command'}
              </button>
            </div>
            <div className="pt-2 border-t border-[var(--border)]">
              <strong className="text-[var(--text-1)]">Live Cloud Audit Logs:</strong> Ship AWS CloudTrail, Azure Activity Logs, or GCP Audit Logs via <a href="/log-sources" className="underline text-[var(--accent)]">Log Sources → Marketplace → Cloud Platforms</a> so XCloak&apos;s Cloud Threat Detector automatically generates threats in real time.
            </div>
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title="Remove Cloud Account"
        subtitle={deleteTarget ? `${deleteTarget.name} (${deleteTarget.provider?.toUpperCase()})` : undefined}
        footer={
          <>
            <ActionButton variant="ghost" className="text-xs" onClick={() => setDeleteTarget(null)}>Cancel</ActionButton>
            <ActionButton variant="danger" className="text-xs" loading={deleteTarget ? busyAcct[`del-${deleteTarget.id}`] : false} onClick={() => deleteTarget && handleDelete(deleteTarget)}>
              Remove Account
            </ActionButton>
          </>
        }
      >
        <p className="text-xs text-[var(--text-2)]">
          Remove <strong className="text-[var(--text-1)]">{deleteTarget?.name}</strong> and revoke its stored credentials and push-ingest token? Existing historical findings and threats remain preserved.
        </p>
      </Modal>

      <div className="flex items-center gap-2 flex-wrap">
        <select className="g-select text-xs" value={filterProvider} onChange={e => setFilterProvider(e.target.value)}>
          <option value="">All Providers</option>
          <option value="aws">AWS</option>
          <option value="azure">Azure</option>
          <option value="gcp">GCP</option>
          <option value="digitalocean">DigitalOcean</option>
          <option value="oracle">Oracle</option>
        </select>
        <select className="g-select text-xs" value={filterType} onChange={e => setFilterType(e.target.value)}>
          <option value="">All Resource Types</option>
          {['ec2','vm','s3','rds','eks','lambda','vpc','storage_account','bigquery','cloud_function'].map(t => (
            <option key={t} value={t}>{t}</option>
          ))}
        </select>
        <ActionButton variant="ghost" icon={RefreshCw} onClick={reload} className="text-xs" title="Refresh" />
      </div>

      <DataTable<any>
        loading={loading}
        rows={assets}
        rowKey={(a: any) => a.id}
        columns={[
          { key: 'name', header: 'Resource', render: (a: any) => (
            <div className="flex items-center gap-2">
              {RESOURCE_ICONS[a.resource_type] ?? <Cloud className="h-4 w-4 text-[var(--text-3)]" />}
              <span className="font-medium text-[var(--text-1)]">{a.name}</span>
            </div>
          ) },
          { key: 'type', header: 'Type', render: (a: any) => <span className="text-xs font-mono text-[var(--accent)]">{a.resource_type}</span> },
          { key: 'provider', header: 'Provider', render: (a: any) => <ProviderBadge provider={a.provider} /> },
          { key: 'region', header: 'Region', render: (a: any) => <span className="text-xs text-[var(--text-2)]">{a.region}</span> },
          { key: 'owner', header: 'Owner', render: (a: any) => <span className="text-xs text-[var(--text-3)]">{a.owner || '—'}</span> },
          { key: 'risk', header: 'Risk', render: (a: any) => (
            <div className="flex items-center gap-1">
              <div className="w-12 h-1.5 rounded-full bg-[var(--border)]">
                <div className="h-full rounded-full"
                  style={{ width: `${a.risk_score}%`, background: a.risk_score > 75 ? 'var(--red)' : a.risk_score > 50 ? 'var(--orange)' : 'var(--yellow)' }} />
              </div>
              <span className="text-xs font-bold" style={{ color: a.risk_score > 75 ? 'var(--red)' : a.risk_score > 50 ? 'var(--orange)' : 'var(--text-2)' }}>{a.risk_score}</span>
            </div>
          ) },
          { key: 'exposed', header: 'Exposed', render: (a: any) => a.internet_exposed ? <Eye className="h-3.5 w-3.5" style={{ color: 'var(--red)' }} /> : <Lock className="h-3.5 w-3.5" style={{ color: 'var(--green)' }} /> },
          { key: 'last_activity', header: 'Last Activity', render: (a: any) => <span className="text-xs text-[var(--text-3)]">{a.last_activity ? timeAgo(a.last_activity) : '—'}</span> },
        ]}
      />
    </div>
  );
}

// ── Posture (CSPM) Tab ────────────────────────────────────────────────────────

function PostureTab() {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const [findings, setFindings] = useState<any[]>([]);
  const [summary, setSummary] = useState<any[]>([]);
  const [exposure, setExposure] = useState<any>(null);
  const [drift, setDrift] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [filterSev, setFilterSev] = useState('');
  const [filterCat, setFilterCat] = useState('');
  const [selected, setSelected] = useState<any>(null);
  const [responding, setResponding] = useState(false);
  const [postureErr, setPostureErr] = useState<string | null>(null);

  const reload = () => {
    setLoading(true);
    const params: any = {};
    if (filterSev) params.severity = filterSev;
    if (filterCat) params.category = filterCat;
    Promise.all([cloudSecurityAPI.getCSPMFindings(params), cloudSecurityAPI.getCSPMSummary(), cloudSecurityAPI.getExposure(), cloudSecurityAPI.getDrift()])
      .then(([fr, sr, er, dr]) => { setFindings(fr.data ?? []); setSummary(sr.data ?? []); setExposure(er.data); setDrift(dr.data ?? []); setLoading(false); });
  };
  useEffect(() => { reload(); }, [filterSev, filterCat]);

  const doResolve = async (id: number) => {
    setResponding(true);
    setPostureErr(null);
    try {
      await cloudSecurityAPI.patchFinding(id, { status: 'resolved' });
      reload();
    } catch (e: any) {
      setPostureErr(e?.response?.data?.error || 'Failed to resolve finding');
    } finally {
      setResponding(false);
    }
  };

  const doAckDrift = async (id: number) => {
    setPostureErr(null);
    try {
      await cloudSecurityAPI.patchDrift(id);
      reload();
    } catch (e: any) {
      setPostureErr(e?.response?.data?.error || 'Failed to acknowledge drift');
    }
  };

  return (
    <div className="space-y-4">
      {exposure && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <MetricCard label="Public Buckets"  value={exposure.public_buckets}  color={exposure.public_buckets > 0 ? 'var(--red)' : 'var(--green)'} />
          <MetricCard label="Open Databases"  value={exposure.open_databases}  color={exposure.open_databases > 0 ? 'var(--red)' : 'var(--green)'} />
          <MetricCard label="Public APIs"     value={exposure.public_apis}     color={exposure.public_apis > 0 ? 'var(--orange)' : 'var(--green)'} />
          <MetricCard label="Weak Sec Groups" value={exposure.weak_security_groups} color="var(--orange)" />
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <SectionCard title="Finding Categories">
          <div className="space-y-3">
            {summary.map((s: any) => (
              <div key={s.category} className="space-y-1 cursor-pointer" onClick={() => setFilterCat(filterCat === s.category ? '' : s.category)}>
                <div className="flex justify-between text-xs">
                  <span className={`capitalize ${filterCat === s.category ? 'text-[var(--accent)]' : 'text-[var(--text-2)]'}`}>{s.category.replace(/_/g, ' ')}</span>
                  <div className="flex gap-1">
                    {s.critical > 0 && <span className="font-bold" style={{ color: 'var(--red)' }}>{s.critical}C</span>}
                    {s.high > 0 && <span className="font-bold" style={{ color: 'var(--orange)' }}>{s.high}H</span>}
                    <span className="text-[var(--text-3)]">{s.total}</span>
                  </div>
                </div>
                <div className="h-1 rounded-full bg-[var(--border)]">
                  <div className="h-full rounded-full bg-[var(--accent)]" style={{ width: `${Math.min(100, Math.round(s.critical / (s.total || 1) * 100) + 10)}%` }} />
                </div>
              </div>
            ))}
          </div>
        </SectionCard>

        <div className="lg:col-span-2 space-y-3">
          <div className="flex items-center gap-2">
            <select className="g-select text-xs" value={filterSev} onChange={e => setFilterSev(e.target.value)}>
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
            </select>
            <ActionButton variant="ghost" icon={RefreshCw} onClick={reload} className="text-xs" title="Refresh" />
          </div>

          {loading ? <div className="text-[var(--text-3)] text-sm">Loading...</div> : (
            <div className="space-y-2 max-h-96 overflow-y-auto">
              {findings.map((f: any) => (
                <div
                  key={f.id}
                  className={`g-card p-3 space-y-2 cursor-pointer hover:border-[var(--accent-border)] transition-colors ${selected?.id === f.id ? 'border-[var(--accent-border)]' : ''}`}
                  onClick={() => setSelected(selected?.id === f.id ? null : f)}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="text-xs font-medium text-[var(--text-1)]">{f.title}</div>
                    <div className="flex items-center gap-1 shrink-0">
                      <ProviderBadge provider={f.provider} />
                      <span className="text-[10px] px-1.5 py-0.5 rounded" style={SEV_STYLE[f.severity] ?? SEV_STYLE.medium}>{f.severity}</span>
                    </div>
                  </div>
                  {selected?.id === f.id && (
                    <div className="space-y-2 pt-1">
                      <div className="text-xs text-[var(--text-2)]">{f.description}</div>
                      <div className="g-card p-2 text-xs text-[var(--text-2)]">
                        <span className="text-[var(--text-3)]">Remediation: </span>{f.remediation}
                      </div>
                      <div className="flex items-center gap-2 flex-wrap text-[10px] text-[var(--text-3)]">
                        <span>{f.resource_type} · {f.resource_id}</span>
                        <span>{f.region}</span>
                        {f.framework && <span className="px-1.5 py-0.5 rounded bg-[var(--glass-bg)] border border-[var(--border)]">{f.framework} {f.control_id}</span>}
                      </div>
                      <div className="flex gap-2">
                        {canWrite && (
                          <ActionButton variant="primary" className="text-xs" onClick={e => { e.stopPropagation(); doResolve(f.id); }} loading={responding}>Mark Resolved</ActionButton>
                        )}
                        <ActionButton variant="ghost" className="text-xs" onClick={e => { e.stopPropagation(); setSelected(null); }}>Close</ActionButton>
                      </div>
                      {postureErr && <div className="text-xs" style={{ color: 'var(--red)' }}>{postureErr}</div>}
                    </div>
                  )}
                </div>
              ))}
              {findings.length === 0 && <div className="text-xs text-[var(--text-3)] text-center py-8">No open findings</div>}
            </div>
          )}
        </div>
      </div>

      <SectionCard title="Infrastructure Drift">
        <DataTable<any>
          rows={drift}
          rowKey={(d: any) => d.id}
          rowStyle={(d: any) => d.acknowledged ? { opacity: 0.5 } : undefined}
          columns={[
            { key: 'resource', header: 'Resource', render: (d: any) => <span className="text-xs font-mono text-[var(--text-1)]">{d.resource_id}</span> },
            { key: 'change', header: 'Change', render: (d: any) => <span className="text-xs text-[var(--text-2)] capitalize">{d.change_type.replace(/_/g, ' ')}</span> },
            { key: 'previous', header: 'Previous', render: (d: any) => <span className="text-xs font-mono" style={{ color: 'var(--green)' }}>{d.previous_state || '—'}</span> },
            { key: 'new_state', header: 'New State', render: (d: any) => <span className="text-xs font-mono" style={{ color: 'var(--red)' }}>{d.new_state || '—'}</span> },
            { key: 'changed_by', header: 'Changed By', render: (d: any) => <span className="text-xs text-[var(--text-3)]">{d.changed_by || '—'}</span> },
            { key: 'provider', header: 'Provider', render: (d: any) => <ProviderBadge provider={d.provider} /> },
            { key: 'severity', header: 'Severity', render: (d: any) => <span className="text-[10px] px-1.5 py-0.5 rounded" style={SEV_STYLE[d.severity] ?? SEV_STYLE.medium}>{d.severity}</span> },
            { key: 'time', header: 'Time', render: (d: any) => <span className="text-xs text-[var(--text-3)]">{timeAgo(d.created_at)}</span> },
            { key: 'ack', header: '', render: (d: any) => canWrite && !d.acknowledged && <button className="text-xs text-[var(--text-3)] hover:text-[var(--green)]" onClick={() => doAckDrift(d.id)}>Ack</button> },
          ]}
        />
      </SectionCard>
    </div>
  );
}

// ── Identity (CIEM) Tab ───────────────────────────────────────────────────────

function IdentityTab() {
  const { profile } = useUser();
  const canManageAgents = Boolean(profile && (profile.can_manage_agents || profile.role === 'admin'));
  const [identities, setIdentities] = useState<any[]>([]);
  const [risks, setRisks] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [filterRisk, setFilterRisk] = useState('');
  const [filterType, setFilterType] = useState('');
  const [ciemMsg, setCiemMsg] = useState<string | null>(null);

  const reload = () => {
    setLoading(true);
    const params: any = {};
    if (filterRisk) params.risk_level = filterRisk;
    if (filterType) params.type = filterType;
    Promise.all([cloudSecurityAPI.getCIEMIdentities(params), cloudSecurityAPI.getCIEMRisks()])
      .then(([ir, rr]) => { setIdentities(ir.data ?? []); setRisks(rr.data); setLoading(false); });
  };
  useEffect(() => { reload(); }, [filterRisk, filterType]);

  const escalateIdentity = async (id: any) => {
    try {
      const r = await cloudSecurityAPI.respond({
        action: 'create_incident',
        resource_id: `${id.identity_type}:${id.name}`,
        provider: id.provider,
        source_user: id.name,
      });
      setCiemMsg(r.data?.message || `Incident created for ${id.name}`);
      setTimeout(() => setCiemMsg(null), 4000);
    } catch (e: any) {
      setCiemMsg(e?.response?.data?.error || 'Failed to escalate identity');
    }
  };

  return (
    <div className="space-y-4">
      {risks && (
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          <MetricCard label="Dormant Accounts"      value={risks.dormant_accounts}      color="var(--orange)" />
          <MetricCard label="No MFA"                value={risks.no_mfa}                color="var(--red)" />
          <MetricCard label="Old Access Keys (90d)" value={risks.old_access_keys}       color="var(--orange)" />
          <MetricCard label="Excessive Permissions" value={risks.excessive_permissions} color="var(--red)" />
          <MetricCard label="Privilege Escalation"  value={risks.privilege_escalation}  color="var(--red)" />
        </div>
      )}

      <div className="flex items-center gap-2 flex-wrap">
        <select className="g-select text-xs" value={filterRisk} onChange={e => setFilterRisk(e.target.value)}>
          <option value="">All Risk Levels</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select className="g-select text-xs" value={filterType} onChange={e => setFilterType(e.target.value)}>
          <option value="">All Types</option>
          <option value="iam_user">IAM User</option>
          <option value="iam_role">IAM Role</option>
          <option value="service_account">Service Account</option>
          <option value="service_principal">Service Principal</option>
          <option value="oauth_app">OAuth App</option>
        </select>
        <ActionButton variant="ghost" icon={RefreshCw} onClick={reload} className="text-xs" title="Refresh" />
      </div>

      <DataTable<any>
        loading={loading}
        rows={identities}
        rowKey={(id: any) => id.id}
        columns={[
          { key: 'name', header: 'Identity', render: (id: any) => <span className="font-medium text-[var(--text-1)]">{id.name}</span> },
          { key: 'type', header: 'Type', render: (id: any) => <span className="text-xs text-[var(--text-2)] capitalize">{id.identity_type.replace(/_/g, ' ')}</span> },
          { key: 'provider', header: 'Provider', render: (id: any) => <ProviderBadge provider={id.provider} /> },
          { key: 'permissions', header: 'Permissions', render: (id: any) => <span className="text-xs font-mono text-[var(--text-3)] truncate max-w-[160px] block">{id.permissions || '—'}</span> },
          { key: 'mfa', header: 'MFA', render: (id: any) => id.mfa_enabled ? <CheckCircle className="h-3.5 w-3.5" style={{ color: 'var(--green)' }} /> : id.identity_type === 'iam_user' ? <XCircle className="h-3.5 w-3.5" style={{ color: 'var(--red)' }} /> : <span className="text-[10px] text-[var(--text-3)]">N/A</span> },
          { key: 'key_age', header: 'Key Age', render: (id: any) => <span className="text-xs" style={{ color: id.access_key_age_days > 90 ? 'var(--red)' : 'var(--text-2)', fontWeight: id.access_key_age_days > 90 ? 700 : undefined }}>{id.access_key_age_days > 0 ? `${id.access_key_age_days}d` : '—'}</span> },
          { key: 'dormant', header: 'Dormant', render: (id: any) => id.is_dormant ? <AlertTriangle className="h-3.5 w-3.5" style={{ color: 'var(--orange)' }} /> : <CheckCircle className="h-3.5 w-3.5" style={{ color: 'var(--green)' }} /> },
          { key: 'last_used', header: 'Last Used', render: (id: any) => <span className="text-xs text-[var(--text-3)]">{id.last_used ? timeAgo(id.last_used) : 'Never'}</span> },
          { key: 'risk', header: 'Risk', render: (id: any) => <span className="text-[10px] px-1.5 py-0.5 rounded" style={SEV_STYLE[id.risk_level] ?? SEV_STYLE.low}>{id.risk_level}</span> },
          { key: 'actions', header: '', render: (id: any) => canManageAgents && (id.risk_level === 'critical' || id.risk_level === 'high') ? (
            <button className="g-btn g-btn-ghost text-[10px] px-2 py-0.5" onClick={() => escalateIdentity(id)}>Escalate</button>
          ) : null },
        ]}
      />
      {ciemMsg && <div className="g-card p-2.5 text-xs" style={{ color: 'var(--accent)' }}>{ciemMsg}</div>}
    </div>
  );
}

// ── Detection Tab ─────────────────────────────────────────────────────────────

function DetectionTab() {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const canManageAgents = Boolean(profile && (profile.can_manage_agents || profile.role === 'admin'));
  const [threats, setThreats] = useState<any[]>([]);
  const [vulns, setVulns] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [filterType, setFilterType] = useState('');
  const [filterProvider, setFilterProvider] = useState('');
  const [selected, setSelected] = useState<any>(null);
  const [subTab, setSubTab] = useState<'threats' | 'vulns'>('threats');
  const [responding, setResponding] = useState(false);
  const [confirmAction, setConfirmAction] = useState<{ action: string; threat: any } | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const notify = (msg: string) => { setToast(msg); setTimeout(() => setToast(null), 4000); };

  const reload = () => {
    setLoading(true);
    const params: any = {};
    if (filterType) params.threat_type = filterType;
    if (filterProvider) params.provider = filterProvider;
    Promise.all([cloudSecurityAPI.getThreats(params), cloudSecurityAPI.getVulnerabilities()])
      .then(([tr, vr]) => { setThreats(tr.data ?? []); setVulns(vr.data ?? []); setLoading(false); });
  };
  useEffect(() => { reload(); }, [filterType, filterProvider]);

  const doRespond = async (action: string, t: any) => {
    setResponding(true);
    try {
      const r = await cloudSecurityAPI.respond({
        action, resource_id: t.resource_id, provider: t.provider,
        source_ip: t.source_ip, source_user: t.source_user,
      });
      notify(r.data?.message || `${action} done`);
    } catch (e: any) {
      notify(e?.response?.data?.error || 'Response action failed');
    }
    setResponding(false);
  };

  const THREAT_TYPES = useMemo(() => {
    const base = new Set(['crypto_mining', 'suspicious_api_calls', 'impossible_travel', 'new_iam_user', 'access_key_abuse', 'bucket_enumeration', 'data_exfiltration', 'malicious_lambda']);
    for (const t of threats) {
      if (t.threat_type) base.add(t.threat_type);
    }
    return Array.from(base).sort();
  }, [threats]);

  return (
    <div className="space-y-4">
      {toast && <div className="fixed bottom-5 right-5 z-50 g-panel px-4 py-3 text-sm" style={{ color: 'var(--text-1)' }}>{toast}</div>}
      <div className="flex gap-2">
        {(['threats', 'vulns'] as const).map(s => (
          <ActionButton key={s} variant={subTab === s ? 'primary' : 'ghost'} onClick={() => setSubTab(s)} className="text-xs">
            {s === 'threats' ? `Cloud Threats (${threats.length})` : `Vulnerabilities (${vulns.length})`}
          </ActionButton>
        ))}
      </div>

      {subTab === 'threats' && (
        <>
          <div className="flex items-center gap-2 flex-wrap">
            <select className="g-select text-xs" value={filterType} onChange={e => setFilterType(e.target.value)}>
              <option value="">All Threat Types</option>
              {THREAT_TYPES.map(t => <option key={t} value={t}>{t.replace(/_/g, ' ')}</option>)}
            </select>
            <select className="g-select text-xs" value={filterProvider} onChange={e => setFilterProvider(e.target.value)}>
              <option value="">All Providers</option>
              <option value="aws">AWS</option>
              <option value="azure">Azure</option>
              <option value="gcp">GCP</option>
            </select>
            <ActionButton variant="ghost" icon={RefreshCw} onClick={reload} className="text-xs" title="Refresh" />
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="lg:col-span-2">
              <DataTable<any>
                loading={loading}
                rows={threats}
                rowKey={(t: any) => t.id}
                onRowClick={t => setSelected(selected?.id === t.id ? null : t)}
                rowStyle={(t: any) => selected?.id === t.id ? SELECTED_ROW_STYLE : undefined}
                columns={[
                  { key: 'type', header: 'Threat Type', render: (t: any) => <span className="text-xs text-[var(--text-1)] capitalize">{t.threat_type.replace(/_/g, ' ')}</span> },
                  { key: 'resource', header: 'Resource', render: (t: any) => <span className="text-xs font-mono text-[var(--text-2)] truncate max-w-[140px] block">{t.resource_id}</span> },
                  { key: 'source_ip', header: 'Source IP', render: (t: any) => <span className="text-xs font-mono" style={{ color: 'var(--red)' }}>{t.source_ip || '—'}</span> },
                  { key: 'user', header: 'User', render: (t: any) => <span className="text-xs text-[var(--text-3)]">{t.source_user || '—'}</span> },
                  { key: 'provider', header: 'Provider', render: (t: any) => <ProviderBadge provider={t.provider} /> },
                  { key: 'mitre', header: 'MITRE', render: (t: any) => <span className="text-[10px] px-1 py-0.5 rounded" style={{ background: 'var(--accent-bg, var(--blue-bg))', border: '1px solid var(--accent-border)', color: 'var(--accent)' }}>{t.mitre_technique || '—'}</span> },
                  { key: 'severity', header: 'Severity', render: (t: any) => <span className="text-[10px] px-1.5 py-0.5 rounded" style={SEV_STYLE[t.severity] ?? SEV_STYLE.medium}>{t.severity}</span> },
                  { key: 'time', header: 'Time', render: (t: any) => <span className="text-xs text-[var(--text-3)]">{timeAgo(t.created_at)}</span> },
                ]}
              />
            </div>

            <div>
              {selected ? (
                <div className="g-card p-4 space-y-3">
                  <div className="text-sm font-semibold text-[var(--text-1)]">Threat Detail</div>
                  <dl className="space-y-1.5 text-xs">
                    {([
                      ['Type', selected.threat_type?.replace(/_/g, ' ')],
                      ['Resource', selected.resource_id],
                      ['Resource Type', selected.resource_type],
                      ['Provider', selected.provider?.toUpperCase()],
                      ['Region', selected.region],
                      ['Source IP', selected.source_ip || '—'],
                      ['Source User', selected.source_user || '—'],
                      ['MITRE', selected.mitre_technique || '—'],
                      ['Status', selected.status],
                      ['Detected', new Date(selected.created_at).toLocaleString()],
                    ] as [string, string][]).map(([k, v]) => (
                      <div key={k} className="flex justify-between gap-2">
                        <dt className="text-[var(--text-3)]">{k}</dt>
                        <dd className="text-[var(--text-1)] text-right capitalize">{v}</dd>
                      </div>
                    ))}
                  </dl>
                  <div className="space-y-1.5">
                    <div className="text-xs text-[var(--text-3)] font-medium">Response Actions</div>
                    {canManageAgents ? (
                      (['block_ip', 'create_incident'] as string[]).map(action => {
                        const disabledNoIP = action === 'block_ip' && !selected.source_ip;
                        return (
                          <ActionButton
                            key={action}
                            variant="ghost"
                            icon={Zap}
                            className="text-xs w-full justify-start"
                            onClick={() => setConfirmAction({ action, threat: selected })}
                            disabled={responding || disabledNoIP}
                            title={disabledNoIP ? 'This threat has no source IP to block' : undefined}
                          >
                            {action === 'block_ip' ? (disabledNoIP ? 'Block Source IP (No IP)' : 'Block Source IP (IOC + Firewall)') : 'Create Incident'}
                          </ActionButton>
                        );
                      })
                    ) : (
                      <div className="text-[11px] text-[var(--text-3)]">Requires agent management permission to execute response actions.</div>
                    )}
                    {canWrite && selected.status !== 'resolved' && selected.status !== 'false_positive' && (
                      <div className="flex gap-1.5 pt-1 border-t border-[var(--border)]">
                        <ActionButton
                          variant="primary"
                          className="text-xs flex-1 justify-center"
                          disabled={responding}
                          onClick={async () => {
                            setResponding(true);
                            try {
                              await cloudSecurityAPI.patchThreat(selected.id, { status: 'resolved' });
                              setSelected({ ...selected, status: 'resolved' });
                              notify('Threat marked resolved');
                              reload();
                            } catch (e: any) { notify(e?.response?.data?.error || 'Failed to update threat'); }
                            finally { setResponding(false); }
                          }}
                        >
                          Mark Resolved
                        </ActionButton>
                        <ActionButton
                          variant="ghost"
                          className="text-xs flex-1 justify-center"
                          disabled={responding}
                          onClick={async () => {
                            setResponding(true);
                            try {
                              await cloudSecurityAPI.patchThreat(selected.id, { status: 'false_positive' });
                              setSelected({ ...selected, status: 'false_positive' });
                              notify('Threat marked false positive');
                              reload();
                            } catch (e: any) { notify(e?.response?.data?.error || 'Failed to update threat'); }
                            finally { setResponding(false); }
                          }}
                        >
                          False Positive
                        </ActionButton>
                      </div>
                    )}
                  </div>
                </div>
              ) : (
                <div className="g-card p-4 text-xs text-[var(--text-3)] text-center">Select a threat to respond</div>
              )}
            </div>
          </div>
          <Modal
            open={Boolean(confirmAction)}
            onClose={() => setConfirmAction(null)}
            title="Confirm Cloud Response Action"
            subtitle={confirmAction ? `${confirmAction.action.replace(/_/g, ' ')} on ${confirmAction.threat.resource_id}` : undefined}
            footer={
              <>
                <ActionButton variant="ghost" className="text-xs" onClick={() => setConfirmAction(null)}>Cancel</ActionButton>
                <ActionButton
                  variant="danger"
                  className="text-xs"
                  loading={responding}
                  onClick={async () => {
                    if (!confirmAction) return;
                    const { action, threat } = confirmAction;
                    setConfirmAction(null);
                    await doRespond(action, threat);
                  }}
                >
                  Confirm Execute
                </ActionButton>
              </>
            }
          >
            <p className="text-xs text-[var(--text-2)] leading-relaxed">
              This will execute <strong className="text-[var(--text-1)]">{confirmAction?.action.replace(/_/g, ' ')}</strong> against{' '}
              <code className="font-mono text-[var(--text-1)]">{confirmAction?.threat?.resource_id}</code> ({confirmAction?.threat?.provider?.toUpperCase()}). Proceed only if you intend to disrupt or quarantine this cloud resource.
            </p>
          </Modal>
        </>
      )}

      {subTab === 'vulns' && (
        <DataTable<any>
          rows={vulns}
          rowKey={(v: any) => v.id}
          columns={[
            { key: 'title', header: 'CVE / Finding', render: (v: any) => (
              <div>
                <div className="text-xs font-medium text-[var(--text-1)]">{v.title}</div>
                <div className="text-[10px] text-[var(--text-3)] line-clamp-1">{v.description}</div>
              </div>
            ) },
            { key: 'category', header: 'Category', render: (v: any) => <span className="text-xs text-[var(--text-2)] capitalize">{v.category.replace(/_/g, ' ')}</span> },
            { key: 'resource', header: 'Resource', render: (v: any) => <span className="text-xs font-mono text-[var(--text-3)]">{v.resource_id}</span> },
            { key: 'provider', header: 'Provider', render: (v: any) => <ProviderBadge provider={v.provider} /> },
            { key: 'severity', header: 'Severity', render: (v: any) => <span className="text-[10px] px-1.5 py-0.5 rounded" style={SEV_STYLE[v.severity] ?? SEV_STYLE.medium}>{v.severity}</span> },
            { key: 'scanner', header: 'Scanner', render: (v: any) => <span className="text-[10px] text-[var(--text-3)]">{v.framework}</span> },
            { key: 'time', header: 'Time', render: (v: any) => <span className="text-xs text-[var(--text-3)]">{timeAgo(v.created_at)}</span> },
          ]}
        />
      )}
    </div>
  );
}

// ── Compliance Tab ────────────────────────────────────────────────────────────

function ComplianceTab() {
  const [compliance, setCompliance] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    cloudSecurityAPI.getCompliance().then(r => { setCompliance(r.data ?? []); setLoading(false); });
  }, []);

  const FRAMEWORKS = ['CIS', 'NIST', 'ISO 27001', 'PCI DSS', 'SOC 2', 'HIPAA', 'GDPR'];

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-center text-xs text-[var(--text-3)]">
        {FRAMEWORKS.map(fw => {
          const comp = compliance.find(c => c.framework === fw);
          const score = comp ? Math.round(comp.score) : 0;
          const scoreColor = !comp ? 'var(--text-3)' : score > 85 ? 'var(--green)' : score > 70 ? 'var(--yellow)' : 'var(--red)';
          return (
            <div key={fw} className="g-card p-3 space-y-2">
              <div className="text-xs font-medium text-[var(--text-1)]">{fw}</div>
              <div className="text-2xl font-bold" style={{ color: scoreColor }}>{comp ? `${score}%` : '—'}</div>
              {comp && (
                <div className="space-y-1">
                  <div className="h-1.5 rounded-full bg-[var(--border)]">
                    <div className="h-full rounded-full" style={{ width: `${score}%`, background: score > 85 ? 'var(--green)' : score > 70 ? 'var(--yellow)' : 'var(--red)' }} />
                  </div>
                  <div className="text-[10px] text-[var(--text-3)]">{comp.passed}/{comp.total} controls passed</div>
                </div>
              )}
              {!comp && <div className="text-[10px] text-[var(--text-3)]">Not evaluated</div>}
            </div>
          );
        })}
      </div>

      <DataTable<any>
        loading={loading}
        rows={compliance}
        rowKey={(c: any) => c.framework}
        columns={[
          { key: 'framework', header: 'Framework', render: (c: any) => <span className="font-medium text-[var(--text-1)]">{c.framework}</span> },
          { key: 'score', header: 'Score', render: (c: any) => <span className="text-sm font-bold" style={{ color: c.score > 85 ? 'var(--green)' : c.score > 70 ? 'var(--yellow)' : 'var(--red)' }}>{Math.round(c.score)}%</span> },
          { key: 'passed', header: 'Passed', render: (c: any) => <span className="text-xs" style={{ color: 'var(--green)' }}>{c.passed}</span> },
          { key: 'failed', header: 'Failed', render: (c: any) => <span className="text-xs" style={{ color: 'var(--red)' }}>{c.failed}</span> },
          { key: 'total', header: 'Total', render: (c: any) => <span className="text-xs text-[var(--text-2)]">{c.total}</span> },
          { key: 'progress', header: 'Progress', render: (c: any) => (
            <div className="w-24 h-1.5 rounded-full bg-[var(--border)]">
              <div className="h-full rounded-full" style={{ width: `${c.score}%`, background: c.score > 85 ? 'var(--green)' : c.score > 70 ? 'var(--yellow)' : 'var(--red)' }} />
            </div>
          ) },
        ]}
      />
    </div>
  );
}

// ── Attack Paths Tab ──────────────────────────────────────────────────────────

function AttackPathsTab() {
  const [graph, setGraph] = useState<{ nodes: any[]; edges: any[] }>({ nodes: [], edges: [] });
  const [loading, setLoading] = useState(true);
  const [timeline, setTimeline] = useState<any[]>([]);

  useEffect(() => {
    Promise.all([cloudSecurityAPI.getAttackPaths(), cloudSecurityAPI.getTimeline()])
      .then(([gr, tr]) => { setGraph(gr.data ?? { nodes: [], edges: [] }); setTimeline(tr.data ?? []); setLoading(false); });
  }, []);

  const nodesByType = useMemo(() => {
    const groups: Record<string, any[]> = {};
    for (const n of graph.nodes) {
      const g = n.type === 'source'
        ? 'Source'
        : n.sensitive
          ? 'Data / Targets'
          : ['iam_role', 'iam_user', 'service_account'].includes(n.type)
            ? 'Identity'
            : ['ec2', 'vm', 'lambda', 'eks', 'cloud_function'].includes(n.type)
              ? 'Public Assets'
              : 'Data / Targets';
      if (!groups[g]) groups[g] = [];
      groups[g].push(n);
    }
    return groups;
  }, [graph]);

  const NODE_STYLE: Record<string, React.CSSProperties> = {
    'Source':        { background: 'var(--red-bg)',    border: '1px solid var(--red-border)',    color: 'var(--red)' },
    'Public Assets': { background: 'var(--orange-bg)', border: '1px solid var(--orange-border)', color: 'var(--orange)' },
    'Identity':      { background: 'var(--accent-bg, var(--blue-bg))', border: '1px solid var(--accent-border)', color: 'var(--accent)' },
    'Data / Targets':{ background: 'var(--blue-bg)',   border: '1px solid var(--blue-border)',   color: 'var(--blue)' },
  };

  return (
    <div className="space-y-4">
      {loading ? <div className="text-[var(--text-3)] text-sm">Loading...</div> : (
        <>
          <SectionCard title="Attack Path Visualization">
            <div className="space-y-4">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
                {Object.entries(nodesByType).map(([groupName, nodes]) => (
                  <div key={groupName} className="space-y-2">
                    <div className="text-[10px] text-[var(--text-3)] font-medium uppercase tracking-wider">{groupName}</div>
                    {nodes.map(n => (
                      <div key={n.id} className="rounded-lg px-3 py-2 text-xs" style={NODE_STYLE[groupName] ?? { background: 'var(--glass-bg)', border: '1px solid var(--border)', color: 'var(--text-2)' }}>
                        <div className="font-medium">{n.label}</div>
                        {n.permissions && <div className="text-[10px] opacity-70 truncate">{n.permissions}</div>}
                        {n.risk && <div className="text-[10px] opacity-70">Risk: {n.risk}%</div>}
                        {n.sensitive && <div className="text-[10px]" style={{ color: 'var(--yellow)' }}>Sensitive Data</div>}
                      </div>
                    ))}
                  </div>
                ))}
              </div>
              {graph.edges.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs text-[var(--text-3)] font-medium">Attack Edges ({graph.edges.length})</div>
                  <div className="space-y-1 max-h-40 overflow-y-auto">
                    {graph.edges.map((e: any, i: number) => (
                      <div key={i} className="flex items-center gap-2 text-xs text-[var(--text-2)]">
                        <span className="font-mono text-[10px]" style={{ color: 'var(--red)' }}>{e.source}</span>
                        <span className="text-[var(--text-3)]">→ {e.label} →</span>
                        <span className="text-[var(--accent)] font-mono text-[10px]">{e.target}</span>
                        <span className="ml-auto text-[10px] px-1 py-0.5 rounded" style={SEV_STYLE[e.risk] ?? SEV_STYLE.medium}>{e.risk}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </SectionCard>

          <SectionCard title="Cloud Security Timeline">
            <div className="space-y-2 max-h-64 overflow-y-auto">
              {timeline.map((t: any, i: number) => (
                <div key={i} className="flex gap-3">
                  <div className="flex flex-col items-center">
                    <div className="h-2.5 w-2.5 rounded-full mt-0.5 shrink-0" style={{ background: t.severity === 'critical' ? 'var(--red)' : t.severity === 'high' ? 'var(--orange)' : 'var(--yellow)' }} />
                    {i < timeline.length - 1 && <div className="w-px flex-1 bg-[var(--border)] mt-1" />}
                  </div>
                  <div className="pb-2 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-[10px] px-1 py-0.5 rounded" style={t.event_type === 'threat' ? SEV_STYLE.critical : t.event_type === 'drift' ? SEV_STYLE.high : SEV_STYLE.low}>{t.event_type}</span>
                      <ProviderBadge provider={t.provider} />
                    </div>
                    <div className="text-xs text-[var(--text-1)] mt-0.5 capitalize">{t.title.replace(/_/g, ' ')}</div>
                    <div className="text-[10px] text-[var(--text-3)]">{t.region} · {timeAgo(t.created_at)}</div>
                  </div>
                </div>
              ))}
            </div>
          </SectionCard>
        </>
      )}
    </div>
  );
}

// ── Intelligence Tab ──────────────────────────────────────────────────────────

function IntelligenceTab() {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const [intel, setIntel] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [aiResult, setAiResult] = useState<any>(null);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiMode, setAiMode] = useState('answer');
  const [question, setQuestion] = useState('');

  useEffect(() => {
    cloudSecurityAPI.getThreatIntel().then(r => { setIntel(r.data); setLoading(false); });
  }, []);

  const runAI = async () => {
    if (!question.trim() && aiMode === 'answer') return;
    setAiLoading(true); setAiResult(null);
    try {
      const r = await cloudSecurityAPI.analyzeAI({ mode: aiMode, question });
      setAiResult(r.data);
    } catch (e: any) {
      setAiResult({ error: e?.response?.data?.error || 'AI analysis failed — verify LLM provider in Settings.' });
    } finally {
      setAiLoading(false);
    }
  };

  const EXAMPLES = [
    'This S3 bucket became public three hours ago and contains sensitive documents.',
    'The IAM role has AdministratorAccess but has not been used in six months.',
    'This EC2 instance is communicating with infrastructure associated with known malicious activity.',
  ];

  const barMax = useMemo(() => Math.max(...(intel?.by_threat_type ?? []).map((t: any) => t.count), 1), [intel]);

  return (
    <div className="space-y-4">
      {loading ? <div className="text-[var(--text-3)] text-sm">Loading...</div> : intel && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <SectionCard title="Top Attack Sources">
            <div className="space-y-3">
              {(intel.top_source_ips ?? []).map((ip: any, i: number) => (
                <div key={i} className="space-y-1">
                  <div className="flex justify-between text-xs"><span className="font-mono" style={{ color: 'var(--red)' }}>{ip.ip}</span><span className="text-[var(--text-2)] font-bold">{ip.hits}</span></div>
                  <div className="text-[10px] text-[var(--text-3)] capitalize">{ip.threat_types}</div>
                </div>
              ))}
            </div>
          </SectionCard>

          <SectionCard title="Threat Type Distribution">
            <div className="space-y-3">
              {(intel.by_threat_type ?? []).map((t: any) => (
                <div key={t.threat_type} className="space-y-1">
                  <div className="flex justify-between text-xs"><span className="capitalize text-[var(--text-2)]">{t.threat_type.replace(/_/g, ' ')}</span><span className="text-[var(--accent)] font-bold">{t.count}</span></div>
                  <div className="h-1 rounded-full bg-[var(--border)]"><div className="h-full rounded-full bg-[var(--accent)]" style={{ width: `${Math.round(t.count / barMax * 100)}%` }} /></div>
                </div>
              ))}
            </div>
          </SectionCard>

          <SectionCard title="Threats by Cloud Provider">
            <div className="space-y-2">
              {(intel.by_provider ?? []).map((p: any) => (
                <div key={p.provider} className="flex items-center justify-between text-xs">
                  <ProviderBadge provider={p.provider} />
                  <span className="text-[var(--text-2)] font-bold">{p.count} threats</span>
                </div>
              ))}
            </div>
          </SectionCard>
        </div>
      )}

      <SectionCard title="AI Cloud Security Assistant">
        <div className="space-y-3">
          <div className="flex gap-2 flex-wrap">
            <select className="g-select text-xs" value={aiMode} onChange={e => setAiMode(e.target.value)}>
              <option value="answer">Ask a Question</option>
              <option value="explain">Explain Finding</option>
              <option value="remediate">Remediation Plan</option>
              <option value="prioritize">Prioritize Risks</option>
            </select>
          </div>
          <div className="space-y-2">
            <textarea
              className="g-input text-xs w-full resize-none"
              rows={3}
              placeholder={aiMode === 'answer' ? 'Ask anything about your cloud security posture...' : aiMode === 'explain' ? 'Describe the finding or paste the finding title...' : aiMode === 'remediate' ? 'Describe the misconfiguration to remediate...' : 'Describe your current environment context...'}
              value={question}
              onChange={e => setQuestion(e.target.value)}
            />
            <div className="flex flex-wrap gap-1.5">
              {EXAMPLES.map((ex, i) => (
                <button key={i} className="text-[10px] px-2 py-1 rounded bg-[var(--glass-bg)] border border-[var(--border)] text-[var(--text-3)] hover:text-[var(--text-1)] hover:border-[var(--accent-border)] transition-colors" onClick={() => setQuestion(ex)}>
                  {ex.slice(0, 50)}...
                </button>
              ))}
            </div>
            {canWrite ? (
              <ActionButton variant="primary" icon={Brain} onClick={runAI} loading={aiLoading} className="text-xs">
                Analyze
              </ActionButton>
            ) : (
              <div className="text-xs text-[var(--text-3)]">Read-only role: AI analysis requires analyst or admin permissions.</div>
            )}
          </div>

          {aiResult && (
            <div className="space-y-3 border-t border-[var(--border)] pt-3">
              {aiResult.error && (
                <div className="g-card p-3 text-xs" style={{ color: 'var(--red)', borderColor: 'var(--red-border)' }}>{aiResult.error}</div>
              )}
              {(aiResult.answer || aiResult.explanation || aiResult.summary) && (
                <div className="g-card p-3 text-sm text-[var(--text-2)] leading-relaxed">{aiResult.answer || aiResult.explanation || aiResult.summary}</div>
              )}
              {aiResult.confidence !== undefined && <div className="text-xs text-[var(--text-3)]">Confidence: <span className="text-[var(--accent)]">{aiResult.confidence}%</span></div>}
              {aiResult.cli_commands?.length > 0 && (
                <div>
                  <div className="text-xs text-[var(--text-3)] mb-1">CLI Commands</div>
                  {aiResult.cli_commands.map((cmd: any, i: number) => (
                    <div key={i} className="g-card p-2 mb-1 space-y-0.5">
                      <div className="text-[10px] text-[var(--accent)]">{cmd.provider?.toUpperCase()} · {cmd.description}</div>
                      <div className="text-xs font-mono text-[var(--text-1)] bg-[var(--bg-3)] px-2 py-1 rounded">{cmd.command}</div>
                    </div>
                  ))}
                </div>
              )}
              {aiResult.recommended_actions?.length > 0 && (
                <div>
                  <div className="text-xs text-[var(--text-3)] mb-1">Recommended Actions</div>
                  <ul className="space-y-1">{aiResult.recommended_actions.map((a: string, i: number) => (
                    <li key={i} className="text-xs text-[var(--text-2)] flex gap-1.5 items-start"><ChevronRight className="h-3 w-3 shrink-0 mt-0.5" style={{ color: 'var(--accent)' }} />{a}</li>
                  ))}</ul>
                </div>
              )}
              {aiResult.prioritized_actions?.length > 0 && (
                <DataTable<any>
                  rows={aiResult.prioritized_actions}
                  rowKey={(a: any, i: number) => i}
                  columns={[
                    { key: 'action', header: 'Action', render: (a: any) => <span className="text-xs text-[var(--text-1)]">{a.action}</span> },
                    { key: 'severity', header: 'Severity', render: (a: any) => <span className="text-[10px] px-1.5 py-0.5 rounded" style={SEV_STYLE[a.severity] ?? SEV_STYLE.medium}>{a.severity}</span> },
                    { key: 'effort', header: 'Effort', render: (a: any) => <span className="text-xs text-[var(--text-2)]">{a.effort}</span> },
                    { key: 'impact', header: 'Impact', render: (a: any) => <span className="text-xs text-[var(--text-2)]">{a.impact}</span> },
                  ]}
                />
              )}
            </div>
          )}
        </div>
      </SectionCard>
    </div>
  );
}

// ── Analytics Tab ─────────────────────────────────────────────────────────────

function AnalyticsTab() {
  const { profile } = useUser();
  const canWrite = Boolean(profile && profile.role !== 'viewer');
  const [analytics, setAnalytics] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [reportResult, setReportResult] = useState<any>(null);
  const [generating, setGenerating] = useState(false);
  const [reportType, setReportType] = useState('executive');

  useEffect(() => { cloudSecurityAPI.getAnalytics().then(r => { setAnalytics(r.data); setLoading(false); }); }, []);

  const generateReport = async () => {
    setGenerating(true);
    try {
      const r = await cloudSecurityAPI.generateReport({ report_type: reportType });
      setReportResult(r.data);
    } catch (e: any) {
      setReportResult({ error: e?.response?.data?.error || 'Report generation failed — verify LLM provider in Settings.' });
    } finally {
      setGenerating(false);
    }
  };

  const threatBarMax = useMemo(() => Math.max(...(analytics?.threat_trend ?? []).map((d: any) => d.count), 1), [analytics]);
  const compTrendMax = useMemo(() => Math.max(...(analytics?.compliance_trend ?? []).map((d: any) => d.count), 1), [analytics]);

  if (loading) return <div className="text-[var(--text-3)] text-sm p-4">Loading...</div>;

  return (
    <div className="space-y-6">
      {analytics && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <SectionCard title="Most Exposed Resources">
              <div className="space-y-3">
                {(analytics.top_exposed ?? []).map((r: any, i: number) => (
                  <div key={i} className="flex items-center justify-between text-xs">
                    <div><div className="text-[var(--text-1)]">{r.name}</div><div className="text-[10px] text-[var(--text-3)]">{r.resource_type} · {r.provider}</div></div>
                    <span className="font-bold" style={{ color: r.risk_score > 75 ? 'var(--red)' : 'var(--orange)' }}>{r.risk_score}</span>
                  </div>
                ))}
              </div>
            </SectionCard>

            <SectionCard title="Top Misconfigurations">
              <div className="space-y-3">
                {(analytics.top_misconfigs ?? []).map((m: any, i: number) => (
                  <div key={i} className="flex items-center justify-between text-xs">
                    <span className="text-[var(--text-2)] capitalize">{m.category.replace(/_/g, ' ')}</span>
                    <div className="flex gap-1.5">
                      {m.critical > 0 && <span className="font-bold" style={{ color: 'var(--red)' }}>{m.critical}C</span>}
                      <span className="text-[var(--text-3)]">{m.total}</span>
                    </div>
                  </div>
                ))}
              </div>
            </SectionCard>

            <SectionCard title="Regions with Highest Risk">
              <div className="space-y-3">
                {(analytics.by_region ?? []).map((r: any, i: number) => (
                  <div key={i} className="space-y-1">
                    <div className="flex justify-between text-xs">
                      <span className="text-[var(--text-2)]">{r.region}</span>
                      <span className="font-bold" style={{ color: r.avg_risk > 60 ? 'var(--orange)' : 'var(--text-2)' }}>{r.avg_risk}% risk</span>
                    </div>
                    <div className="h-1 rounded-full bg-[var(--border)]"><div className="h-full rounded-full" style={{ width: `${r.avg_risk}%`, background: r.avg_risk > 60 ? 'var(--orange)' : 'var(--accent)' }} /></div>
                  </div>
                ))}
              </div>
            </SectionCard>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <SectionCard title="14-Day Threat Trend">
              {(analytics.threat_trend ?? []).length === 0 ? (
                <div className="text-xs text-[var(--text-3)] py-4">No threats recorded in the last 14 days.</div>
              ) : (
                <div className="flex items-end gap-1 h-20">
                  {(analytics.threat_trend ?? []).map((d: any, i: number) => (
                    <div key={i} className="flex-1 flex flex-col items-center gap-0.5">
                      <div className="w-full rounded-sm opacity-70 hover:opacity-100" style={{ height: `${Math.round(d.count / threatBarMax * 64) + 4}px`, background: 'var(--red)' }} title={`${String(d.date || '').slice(0, 10)}: ${d.count}`} />
                      {i % 3 === 0 && <div className="text-[9px] text-[var(--text-3)]">{String(d.date || '').slice(5, 10)}</div>}
                    </div>
                  ))}
                </div>
              )}
            </SectionCard>

            <SectionCard title="30-Day CSPM Findings Trend">
              {(analytics.compliance_trend ?? []).length === 0 ? (
                <div className="text-xs text-[var(--text-3)] py-4">No findings recorded in the last 30 days.</div>
              ) : (
                <div className="flex items-end gap-1 h-20">
                  {(analytics.compliance_trend ?? []).map((d: any, i: number) => (
                    <div key={i} className="flex-1 flex flex-col items-center gap-0.5">
                      <div className="w-full rounded-sm opacity-70 hover:opacity-100" style={{ height: `${Math.round(d.count / compTrendMax * 64) + 4}px`, background: 'var(--orange)' }} title={`${String(d.date || '').slice(0, 10)}: ${d.count}`} />
                      {i % 3 === 0 && <div className="text-[9px] text-[var(--text-3)]">{String(d.date || '').slice(5, 10)}</div>}
                    </div>
                  ))}
                </div>
              )}
            </SectionCard>
          </div>
        </>
      )}

      <SectionCard
        title="Security Reports"
        actions={
          <div className="flex items-center gap-2">
            <select className="g-select text-xs" value={reportType} onChange={e => setReportType(e.target.value)}>
              <option value="executive">Executive Summary</option>
              <option value="cspm">CSPM Report</option>
              <option value="iam">IAM Risk Report</option>
              <option value="compliance">Compliance Report</option>
              <option value="exposure">Exposure Report</option>
            </select>
            {canWrite && (
              <ActionButton variant="primary" icon={FileText} onClick={generateReport} loading={generating} className="text-xs">Generate</ActionButton>
            )}
          </div>
        }
      >
        {reportResult && (
          <div className="space-y-4">
            {reportResult.error && (
              <div className="g-card p-3 text-xs" style={{ color: 'var(--red)', borderColor: 'var(--red-border)' }}>{reportResult.error}</div>
            )}
            <div className="text-base font-semibold text-[var(--text-1)]">{reportResult.title}</div>
            <div className="g-card p-3 text-sm text-[var(--text-2)] leading-relaxed">{reportResult.executive_summary}</div>
            {reportResult.risk_breakdown && (
              <div className="grid grid-cols-4 gap-3">
                <MetricCard label="Critical" value={reportResult.risk_breakdown.critical} color="var(--red)" />
                <MetricCard label="High"     value={reportResult.risk_breakdown.high}     color="var(--orange)" />
                <MetricCard label="Medium"   value={reportResult.risk_breakdown.medium}   color="var(--yellow)" />
                <MetricCard label="Low"      value={reportResult.risk_breakdown.low}      color="var(--blue)" />
              </div>
            )}
            {reportResult.key_findings?.length > 0 && (
              <div><div className="text-xs text-[var(--text-3)] mb-1">Key Findings</div>
                <ul className="space-y-1">{reportResult.key_findings.map((f: string, i: number) => <li key={i} className="text-xs text-[var(--text-2)] flex gap-1.5 items-start"><AlertTriangle className="h-3 w-3 shrink-0 mt-0.5" style={{ color: 'var(--red)' }} />{f}</li>)}</ul>
              </div>
            )}
            {reportResult.top_recommendations?.length > 0 && (
              <div><div className="text-xs text-[var(--text-3)] mb-1">Top Recommendations</div>
                <div className="space-y-1">{reportResult.top_recommendations.map((r: any, i: number) => (
                  <div key={i} className="flex items-start gap-2 text-xs"><span className="text-[var(--accent)] font-bold shrink-0">#{r.priority}</span><div><div className="text-[var(--text-1)]">{r.action}</div><div className="text-[10px] text-[var(--text-3)]">Effort: {r.estimated_effort}</div></div></div>
                ))}</div>
              </div>
            )}
            {reportResult.compliance_summary && (
              <div className="g-card p-3 text-xs text-[var(--text-2)]">{reportResult.compliance_summary}</div>
            )}
          </div>
        )}
      </SectionCard>
    </div>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────

export default function CloudSecurityPage() {
  const [tab, setTab] = useState('overview');
  const loaded = useRef<Record<string, boolean>>({});

  if (!loaded.current[tab]) loaded.current[tab] = true;

  const TAB_CONTENT: Record<string, React.ReactNode> = {
    overview:     <OverviewTab />,
    inventory:    <InventoryTab />,
    posture:      <PostureTab />,
    identity:     <IdentityTab />,
    detection:    <DetectionTab />,
    compliance:   <ComplianceTab />,
    attackpaths:  <AttackPathsTab />,
    intelligence: <IntelligenceTab />,
    analytics:    <AnalyticsTab />,
  };

  return (
    <RootLayout title="Cloud Security" subtitle="CSPM · CIEM · CWPP · Multi-Cloud Asset Security">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
        <div style={{ borderBottom: '1px solid var(--border)', paddingBottom: 4 }}>
          <TabBar
            tabs={TABS.map(t => ({ key: t.id, label: t.label, icon: t.icon }))}
            active={tab}
            onChange={setTab}
          />
        </div>

        <div>
          {TABS.map(({ id }) => loaded.current[id] && (
            <div key={id} style={{ display: tab === id ? 'block' : 'none' }}>
              {TAB_CONTENT[id]}
            </div>
          ))}
        </div>
      </div>
    </RootLayout>
  );
}
