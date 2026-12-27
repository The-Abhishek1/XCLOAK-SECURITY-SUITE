'use client';
import { useState, useEffect, useCallback, Suspense } from 'react';
import { useRouter, useSearchParams } from 'next/navigation';
import { RootLayout } from '@/components/layout/RootLayout';
import { SplunkIntegration } from '@/components/settings/SplunkIntegration';
import { APIKeyManagement } from '@/components/settings/APIKeyManagement';
import { RecoveryCodes } from '@/components/auth/RecoveryCodes';
import {
  stteAPI, usersAPI, auditAPI, customRolesAPI, type SplunkSettings,
  sessionsAPI, securityPolicyAPI, integrationsAPI, notificationsAPI, authAPI, billingAPI,
  onboardingAPI, type OnboardingChecklistStatus,
} from '@/lib/api';
import { MFAEnrollment } from '@/components/auth/MFAEnrollment';
import { safeExternalUrl } from '@/lib/safe-url';
import { useUser } from '@/context/UserContext';
import type { UserSession } from '@/types';
import {
  DataTable, EmptyState, SectionCard, TabBar, ActionButton, MetricCard, LoadingSkeleton, Modal,
} from '@/components/design-system';
import {
  Building2, ShieldCheck, Plug, Sparkles, Server,
  Send, Plus, UserCheck, UserX, Trash2, Copy, Save,
  RefreshCw, Download, CheckCircle2, Zap, RotateCcw, Power, CheckCheck,
} from 'lucide-react';

/* ── helpers ─────────────────────────────────────────────────────────────── */
const PILL: Record<string, string> = {
  active: '#16a34a', inactive: '#6b7280', admin: '#7c3aed', analyst: '#2563eb',
  viewer: '#0891b2', manager: '#ea580c', completed: '#16a34a', failed: '#dc2626',
  running: '#d97706', enterprise: '#7c3aed', professional: '#2563eb',
  community: '#6b7280', trial: '#d97706', stable: '#16a34a', beta: '#d97706',
  enabled: '#16a34a', disabled: '#6b7280', connected: '#16a34a', error: '#dc2626', 'invitation pending': '#b45309',
};
const BUILTIN_USER_ROLES = ['viewer', 'analyst', 'admin'];
function pill(label: string, color?: string) {
  const bg = color ?? PILL[label?.toLowerCase()] ?? '#6b7280';
  return (
    <span style={{
      background: bg + '22', color: bg, border: `1px solid ${bg}55`,
      borderRadius: 4, padding: '2px 8px', fontSize: 11, fontWeight: 600,
      textTransform: 'uppercase', letterSpacing: 0.5, whiteSpace: 'nowrap',
    }}>{label}</span>
  );
}

function Toggle({ value, onChange, label }: { value: boolean; onChange: (v: boolean) => void; label?: string }) {
  return (
    <button type="button" role="switch" aria-checked={value} aria-label={label} onClick={() => onChange(!value)} style={{
      width: 44, height: 24, border: 0, borderRadius: 12, cursor: 'pointer',
      background: value ? 'var(--accent)' : 'var(--border)',
      position: 'relative', transition: 'background 0.2s', flexShrink: 0,
    }}>
      <span style={{
        position: 'absolute', top: 2, width: 20, height: 20, borderRadius: '50%',
        background: '#fff', transition: 'left 0.2s',
        left: value ? 22 : 2,
        boxShadow: '0 1px 3px rgba(0,0,0,0.3)',
      }} />
    </button>
  );
}

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', padding: 'var(--space-3) 0', borderBottom: '1px solid var(--border)' }}>
      <div style={{ flex: 1, paddingRight: 24 }}>
        <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-1)' }}>{label}</div>
        {hint && <div style={{ fontSize: 12, color: 'var(--text-3)', marginTop: 2 }}>{hint}</div>}
      </div>
      <div style={{ flexShrink: 0 }}>{children}</div>
    </div>
  );
}

function SaveBar({ onSave, saving, label = 'Save Changes' }: { onSave: () => void; saving: boolean; label?: string }) {
  return (
    <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 'var(--space-5)' }}>
      <ActionButton variant="primary" icon={Save} onClick={onSave} disabled={saving} style={{ minWidth: 130 }}>
        {saving ? 'Saving…' : label}
      </ActionButton>
    </div>
  );
}

/* ── navigation structure ────────────────────────────────────────────────── */
const TOP_TABS = [
  { key: 'general',      label: 'General',      icon: Building2 },
  { key: 'security',     label: 'Security',     icon: ShieldCheck },
  { key: 'integrations', label: 'Integrations', icon: Plug },
  { key: 'ai',           label: 'AI',           icon: Sparkles },
  { key: 'system',       label: 'System',       icon: Server },
];

const SIDEBAR: Record<string, { key: string; label: string }[]> = {
  general: [
    { key: 'organization', label: 'Organization' }, { key: 'profile', label: 'My Profile' }, { key: 'users', label: 'Users & RBAC' },
  ],
  security: [
    { key: 'authentication', label: 'Authentication' }, { key: 'agents', label: 'Agents' },
  ],
  integrations: [
    { key: 'integrations', label: 'Integrations' }, { key: 'notifications', label: 'Notifications' },
  ],
  ai: [
    { key: 'ai-models', label: 'Models' }, { key: 'ai-guardrails', label: 'Guardrails' }, { key: 'ai-usage', label: 'Usage Limits' },
  ],
  system: [
    { key: 'billing', label: 'Billing & Plan' }, { key: 'licensing', label: 'Licensing' },
    { key: 'backup', label: 'Backup & Recovery' }, { key: 'api-management', label: 'API Management' },
    { key: 'updates', label: 'Updates' }, { key: 'audit', label: 'Audit Trail' },
  ],
};

const DEFAULT_SECTION: Record<string, string> = {
  general: 'organization', security: 'authentication',
  integrations: 'integrations', ai: 'ai-models', system: 'billing',
};

/* ── main component ───────────────────────────────────────────────────────── */
export default function SettingsEnterprise() {
  return (
    <Suspense>
      <SettingsEnterpriseInner />
    </Suspense>
  );
}

function SettingsEnterpriseInner() {
  const { profile: user } = useUser();
  const router = useRouter();
  const searchParams = useSearchParams();
  const resolveRouteTab = (sp: ReturnType<typeof useSearchParams>): [string, string] => {
    if (sp.get('mfa_setup') === '1') return ['security', 'authentication'];
    const tab = (sp.get('tab') || '').toLowerCase();
    if (tab === 'profile') return ['general', 'profile'];
    if (tab === 'users') return ['general', 'users'];
    if (tab === 'security' || tab === 'authentication') return ['security', 'authentication'];
    if (tab === 'agents') return ['security', 'agents'];
    if (tab === 'integrations') return ['integrations', 'integrations'];
    if (tab === 'notifications') return ['integrations', 'notifications'];
    if (tab === 'ai' || tab === 'ai-models') return ['ai', 'ai-models'];
    if (tab === 'ai-guardrails') return ['ai', 'ai-guardrails'];
    if (tab === 'ai-usage') return ['ai', 'ai-usage'];
    if (tab === 'billing') return ['system', 'billing'];
    if (tab === 'licensing' || tab === 'license') return ['system', 'licensing'];
    if (tab === 'backup') return ['system', 'backup'];
    if (tab === 'api-management') return ['system', 'api-management'];
    if (tab === 'updates') return ['system', 'updates'];
    if (tab === 'audit') return ['system', 'audit'];
    return ['general', 'organization'];
  };
  const [initTop, initSection] = resolveRouteTab(searchParams);
  const [topTab, setTopTab]   = useState(initTop);
  const [section, setSection] = useState(initSection);
  useEffect(() => {
    const [t, s] = resolveRouteTab(searchParams);
    if (searchParams.get('tab') || searchParams.get('mfa_setup')) {
      setTopTab(t);
      setSection(s);
    }
  }, [searchParams]);
  const [data, setData]       = useState<any>({});
  const [loading, setLoading] = useState(true);
  const [saving, setSaving]   = useState(false);
  const [notice, setNotice] = useState<{ message: string; error: boolean } | null>(null);
  const [confirmAction, setConfirmAction] = useState<{ title: string; body: string; cta: string; run: () => void } | null>(null);

  // form state
  const [org, setOrg]                 = useState<any>({});
  const [secPolicy, setSecPolicy]     = useState<any>({});
  const [agentCfg, setAgentCfg]       = useState<any>({});
  const [aiGuard, setAiGuard]         = useState<any>({});
  const [backupCfg, setBackupCfg]     = useState<any>({});

  // invite form
  const [inviteUser, setInviteUser]   = useState('');
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole]   = useState('analyst');
  const [inviting, setInviting]       = useState(false);
  const [invitation, setInvitation] = useState<{ link: string; expiresAt: string } | null>(null);

  // custom role form
  const [roleName, setRoleName] = useState('');
  const [rolePerms, setRolePerms] = useState<string[]>([]);

  // email rule & SMTP form
  const [ruleName, setRuleName] = useState('');
  const [ruleSeverity, setRuleSeverity] = useState('high');
  const [ruleRecipient, setRuleRecipient] = useState('');
  const [smtpCfg, setSmtpCfg] = useState<{ host: string; port: string; username: string; password: string; from_addr: string; tls: boolean }>({
    host: '', port: '587', username: '', password: '', from_addr: '', tls: true,
  });

  // integration & AI provider draft inputs
  const [intgDrafts, setIntgDrafts] = useState<Record<string, { url: string; enabled: boolean }>>({});
  const [aiDrafts, setAiDrafts] = useState<Record<string, { apiKey: string; model: string }>>({});

  // license key
  const [licKey, setLicKey] = useState('');
  const [activating, setActivating] = useState(false);

  // profile & password forms
  const [profileEmail, setProfileEmail] = useState('');
  const [curPassword, setCurPassword]   = useState('');
  const [newPassword, setNewPassword]   = useState('');
  const [confirmPass, setConfirmPass]   = useState('');
  const [billingBusy, setBillingBusy]   = useState('');

  useEffect(() => {
    if (user?.email) setProfileEmail(user.email);
  }, [user?.email]);

  // integration test
  const [testingIntg, setTestingIntg] = useState('');

  const [myMfaEnabled, setMyMfaEnabled] = useState<boolean | null>(null);
  const [myMfaRequired, setMyMfaRequired] = useState(false);
  const [mfaCurrentCode, setMfaCurrentCode] = useState('');
  const [recoveryRemaining, setRecoveryRemaining] = useState<number | null>(null);
  const [issuedRecovery, setIssuedRecovery] = useState<{ codes: string[]; signInAgain: boolean } | null>(null);
  const [mfaBusy, setMfaBusy] = useState(false);

  function flash(message: string, error = false) {
    const currentNotice = { message, error };
    setNotice(currentNotice);
    setTimeout(() => setNotice(current => current === currentNotice ? null : current), error ? 7000 : 3000);
  }

  const canManageBackups = user?.is_platform_admin === true;
  const isAdmin = user?.role === 'admin';

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [orgRes, spRes, agCfgRes, liRes, intgRes, usersRes, rolesRes, permsRes,
        sessRes, auditRes, backupRes, updRes, aiRes, notifRes, smtpRes, stteAuditRes, mfaStatusRes, billingSubRes, billingPlansRes] = await Promise.all([
        stteAPI.getOrg().catch(() => ({ data: {} })),
        securityPolicyAPI.get().catch(() => ({ data: null })),
        stteAPI.getAgentsConfig().catch(() => ({ data: {} })),
        stteAPI.getLicense().catch(() => ({ data: null })),
        integrationsAPI.getAll().catch(() => ({ data: null })),
        usersAPI.getAll().catch(() => ({ data: [] })),
        customRolesAPI.getAll().catch(() => ({ data: [] })),
        customRolesAPI.getPermissions().catch(() => ({ data: [] })),
        sessionsAPI.getAll().catch(() => ({ data: null })),
        auditAPI.getPaginated(1, 50).catch(() => ({ data: { logs: [] } })),
        canManageBackups ? stteAPI.getBackups().catch(() => ({ data: {} })) : Promise.resolve({ data: {} }),
        stteAPI.getUpdates().catch(() => ({ data: null })),
        stteAPI.getAIConfig().catch(() => ({ data: {} })),
        notificationsAPI.getEmailRules().catch(() => ({ data: [] })),
        notificationsAPI.getSMTPConfig().catch(() => ({ data: null })),
        stteAPI.getAudit().catch(() => ({ data: [] })),
        authAPI.get2FAStatus().catch(() => ({ data: null })),
        billingAPI.getSubscription().catch(() => ({ data: null })),
        billingAPI.getPlans().catch(() => ({ data: [] })),
      ]);
      setMyMfaEnabled(mfaStatusRes?.data?.enabled ?? null);
      setMyMfaRequired(mfaStatusRes?.data?.mfa_required === true);
      setRecoveryRemaining(mfaStatusRes?.data?.recovery_codes_remaining ?? null);
      const orgData = orgRes?.data ?? {};
      const spData  = spRes?.data ?? {};
      const agData  = agCfgRes?.data ?? {};
      const aiData  = aiRes?.data ?? {};
      setOrg(orgData);
      setSecPolicy(spData);
      setAgentCfg(agData);
      setAiGuard(aiData?.guardrails ?? {});
      setBackupCfg(backupRes?.data?.config ?? {});
      if (smtpRes?.data) {
        setSmtpCfg({
          host: smtpRes.data.host ?? '',
          port: smtpRes.data.port || '587',
          username: smtpRes.data.username ?? '',
          password: '',
          from_addr: smtpRes.data.from_addr ?? '',
          tls: smtpRes.data.tls ?? true,
        });
      }
      const rawPerms = permsRes?.data?.permissions ?? permsRes?.data ?? [];
      const permList: string[] = Array.isArray(rawPerms)
        ? rawPerms.map((p: any) => typeof p === 'string' ? p : (p?.name ?? p?.key ?? '')).filter(Boolean)
        : [];
      const intgList = Array.isArray(intgRes?.data) ? intgRes.data : null;
      if (intgList) {
        const nextDrafts: Record<string, { url: string; enabled: boolean }> = {};
        for (const item of intgList) {
          if (item?.name) {
            nextDrafts[item.name] = {
              url: item.url ?? item.config?.webhook_url ?? item.config?.url ?? '',
              enabled: Boolean(item.enabled),
            };
          }
        }
        setIntgDrafts(nextDrafts);
      }
      setData({
        license:    liRes?.data ?? null,
        integrations: intgList,
        users:      Array.isArray(usersRes?.data) ? usersRes.data : [],
        roles:      Array.isArray(rolesRes?.data) ? rolesRes.data : [],
        permissions: permList,
        sessions:   Array.isArray(sessRes?.data?.sessions) ? sessRes.data.sessions : null,
        auditLogs:  Array.isArray(auditRes?.data?.logs) ? auditRes.data.logs : (Array.isArray(auditRes?.data) ? auditRes.data : []),
        backups:    backupRes?.data?.jobs ?? [],
        updates:    updRes?.data ?? null,
        aiProviders:aiData?.providers ?? [],
        notifRules: Array.isArray(notifRes?.data) ? notifRes.data : [],
        stteAudit:  Array.isArray(stteAuditRes?.data) ? stteAuditRes.data : [],
        billing:    billingSubRes?.data ?? null,
        plans:      Array.isArray(billingPlansRes?.data) ? billingPlansRes.data : [],
      });
    } finally {
      setLoading(false);
    }
  }, [canManageBackups]);

  useEffect(() => { loadAll(); }, [loadAll]);

  function switchTop(t: string) {
    const nextSection = DEFAULT_SECTION[t] ?? t;
    setTopTab(t);
    setSection(nextSection);
    router.replace(nextSection === 'organization' ? '/settings' : `/settings?tab=${nextSection}`, { scroll: false });
  }

  function switchSection(s: string) {
    setSection(s);
    router.replace(s === 'organization' ? '/settings' : `/settings?tab=${s}`, { scroll: false });
  }

  // ── savers ─────────────────────────────────────────────────────────────────
  function fail(err: any, fallback: string) {
    flash(err?.response?.data?.error || fallback, true);
  }

  async function disableMyMfa() {
    if (mfaCurrentCode.trim().length !== 6) { flash('Enter your current 6-digit code to disable MFA.', true); return; }
    setMfaBusy(true);
    try {
      const { data } = await authAPI.disable2FA(mfaCurrentCode.trim());
      if (data?.enabled !== false) throw new Error('MFA is still enabled.');
      setMyMfaEnabled(false);
      setMfaCurrentCode('');
      setRecoveryRemaining(0);
      if (data.reauthentication_required) {
        window.location.replace('/login');
        return;
      }
      flash('MFA disabled. Your other sign-ins have ended.');
    } catch (err: any) { fail(err, 'Invalid code — could not disable MFA.'); }
    finally { setMfaBusy(false); }
  }

  async function rotateMyRecoveryCodes() {
    if (mfaCurrentCode.length !== 6) {
      flash('Enter a fresh authenticator code to replace your recovery codes.', true);
      return;
    }
    setMfaBusy(true);
    try {
      const { data } = await authAPI.rotateRecoveryCodes(mfaCurrentCode);
      if (!data?.recovery_codes?.length) throw new Error('Recovery codes were not returned.');
      setMfaCurrentCode('');
      setRecoveryRemaining(data.recovery_codes.length);
      setIssuedRecovery({ codes: data.recovery_codes, signInAgain: data.reauthentication_required });
    } catch (err: any) {
      fail(err, 'Could not replace recovery codes.');
    } finally {
      setMfaBusy(false);
    }
  }

  async function saveOrg() {
    setSaving(true);
    try { await stteAPI.updateOrg(org); flash('Organization settings saved.'); }
    catch (err: any) { fail(err, 'Failed to save organization settings.'); }
    finally { setSaving(false); }
  }

  async function saveProfile() {
    setSaving(true);
    try {
      await authAPI.updateProfile({ email: profileEmail.trim() });
      flash('Profile updated.');
    } catch (err: any) { fail(err, 'Failed to update profile.'); }
    finally { setSaving(false); }
  }

  async function savePassword() {
    if (!curPassword || !newPassword) { flash('Enter your current and new password.', true); return; }
    if (newPassword !== confirmPass) { flash('New passwords do not match.', true); return; }
    setSaving(true);
    try {
      await authAPI.changePassword({ current_password: curPassword, new_password: newPassword });
      setCurPassword(''); setNewPassword(''); setConfirmPass('');
      flash('Password changed successfully.');
    } catch (err: any) { fail(err, 'Failed to change password.'); }
    finally { setSaving(false); }
  }

  async function startCheckout(planName: string) {
    // On self-hosted installations without an embedded payment gateway, direct
    // customers cleanly to xcloak.tech pricing or sales rather than throwing a 501.
    if (d.billing?.mode !== 'saas' && !d.billing?.checkout_enabled) {
      if (planName === 'enterprise') {
        window.open('mailto:sales@xcloak.tech?subject=Xcloak%20Enterprise%20Self-Hosted%20License', '_blank', 'noopener');
      } else {
        window.open('https://xcloak.tech/security-suite/#pricing', '_blank', 'noopener');
      }
      flash(`Opened Xcloak licensing for ${planName}. Once you receive your xlk_v1.* key, paste it under the Licensing tab.`);
      return;
    }
    setBillingBusy(planName);
    try {
      const mode = d.billing?.mode === 'saas' ? 'saas' : 'self_hosted';
      const { data: res } = await billingAPI.createCheckout(planName, mode);
      if (res?.checkout_url) {
        window.location.assign(res.checkout_url);
        return;
      }
      flash('Checkout session created.');
    } catch (err: any) {
      if (err?.response?.status === 501) {
        try {
          const { data: reqRes } = await billingAPI.requestUpgrade(planName, `Requested ${planName} from console`);
          flash(reqRes?.message || 'Upgrade request submitted.');
        } catch (reqErr: any) { fail(reqErr, 'Failed to submit upgrade request.'); }
      } else {
        fail(err, 'Failed to start checkout.');
      }
    } finally { setBillingBusy(''); }
  }

  async function openBillingPortal() {
    setBillingBusy('portal');
    try {
      const { data: res } = await billingAPI.createPortal();
      if (res?.portal_url) { window.location.assign(res.portal_url); return; }
      flash('Billing portal is not configured yet.', true);
    } catch (err: any) { fail(err, 'Could not open billing portal.'); }
    finally { setBillingBusy(''); }
  }

  async function saveSecPolicy() {
    setSaving(true);
    try {
      const { data: saved } = await securityPolicyAPI.update(secPolicy);
      if (saved?.mfa_required === true || saved?.mfa_required === false) {
        setMyMfaRequired(saved.mfa_required);
        if (saved.mfa_required) await authAPI.get2FAStatus().catch(() => undefined);
      }
      flash('Security policy saved.');
    }
    catch (err: any) { fail(err, 'Failed to save security policy.'); }
    finally { setSaving(false); }
  }

  async function saveAgentCfg() {
    setSaving(true);
    try { await stteAPI.updateAgentsConfig(agentCfg); flash('Agent configuration saved.'); }
    catch (err: any) { fail(err, 'Failed to save agent configuration.'); }
    finally { setSaving(false); }
  }

  async function saveAIGuardrails() {
    setSaving(true);
    try { await stteAPI.updateAIConfig(aiGuard); flash('AI guardrails saved.'); }
    catch (err: any) { fail(err, 'Failed to save AI guardrails.'); }
    finally { setSaving(false); }
  }

  async function saveBackupCfg() {
    setSaving(true);
    try {
      await stteAPI.updateBackupConfig(backupCfg);
      flash('Backup configuration saved.');
      loadAll();
    }
    catch (err: any) { fail(err, 'Failed to save backup configuration.'); }
    finally { setSaving(false); }
  }

  async function doInvite() {
    if (!inviteUser.trim() || !inviteEmail.trim()) return;
    setInviting(true);
    setInvitation(null);
    try {
      const { data } = await usersAPI.invite(inviteUser.trim(), inviteEmail.trim(), inviteRole);
      setInviteUser(''); setInviteEmail('');
      if (data.invite_link) {
        setInvitation({ link: data.invite_link, expiresAt: data.expires_at });
      } else {
        flash(data.message);
      }
      loadAll();
    } catch (err: any) { fail(err, 'Failed to create invitation.'); }
    finally { setInviting(false); }
  }

  async function activateLicense() {
    if (!licKey) return;
    setActivating(true);
    try {
      const res = await stteAPI.activateLicense({ license_key: licKey });
      flash(`License activated — tier: ${res?.data?.tier ?? 'enterprise'}`);
      setLicKey(''); loadAll();
    } catch (err: any) { fail(err, 'License activation failed.'); }
    finally { setActivating(false); }
  }

  async function triggerBackup() {
    try {
      const res = await stteAPI.triggerBackup();
      const loc = res?.data?.storage_path ? ` → ${res.data.storage_path}` : '';
      flash(`Backup completed${loc}`); loadAll();
    } catch (err: any) { fail(err, 'Backup failed.'); }
  }

  async function testBackupStorage() {
    try {
      const res = await stteAPI.testBackupStorage(backupCfg);
      flash(res?.data?.message ?? 'Cloud storage connection verified.');
    } catch (err: any) { fail(err, 'Cloud storage connection test failed.'); }
  }

  async function checkUpdates() {
    try {
      const res = await stteAPI.checkUpdates();
      if (res?.data) {
        setData((prev: any) => ({ ...prev, updates: { ...(prev?.updates ?? {}), ...res.data } }));
      }
      flash(res?.data?.message ?? 'Update check complete.');
    } catch (err: any) { fail(err, 'Failed to check for updates.'); }
  }

  async function testIntegration(name: string) {
    setTestingIntg(name);
    try {
      const { data } = await integrationsAPI.test(name);
      if (!data?.message) throw new Error('Test could not be queued');
      flash(data.message);
    }
    catch { flash(`${name}: connection test failed.`); }
    finally { setTestingIntg(''); }
  }

  const d = data;
  const splunk = (d.integrations ?? []).find((integration: { name: string }) => integration.name === 'splunk') as SplunkSettings | undefined;
  const userRoles = [...BUILTIN_USER_ROLES, ...(d.roles ?? []).map((role: { name: string }) => role.name)];
  const sidebarItems = SIDEBAR[topTab] ?? [];

  return (
    <RootLayout title="Settings" subtitle="Platform configuration and administration" onRefresh={loadAll}>
      <div className="space-y-4">
        {notice && (
          <div role={notice.error ? 'alert' : 'status'} className="flex items-center gap-2" style={{ background: notice.error ? 'var(--red-bg)' : 'var(--green-bg)', color: notice.error ? 'var(--red)' : 'var(--green)', border: '1px solid var(--border)', borderRadius: 'var(--radius-md)', padding: '8px 16px', fontSize: 13 }}>
            {!notice.error && <CheckCheck className="h-3.5 w-3.5" />}
            {notice.message}
          </div>
        )}

        {/* Top-level tabs */}
        <TabBar tabs={TOP_TABS} active={topTab} onChange={switchTop} />

        {/* Sub-section tabs */}
        {sidebarItems.length > 1 && (
          <TabBar tabs={sidebarItems} active={section} onChange={switchSection} variant="pills" />
        )}

        {/* ── content ─────────────────────────────────────────────────── */}
        <div>
          {loading ? (
            <LoadingSkeleton variant="card" count={4} />
          ) : (
            <>
              {/* ════════════════════════ ORGANIZATION ══════════════════ */}
              {section === 'organization' && (
                <div style={{ maxWidth: 700 }}>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>Organization</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Configure your organization profile and platform-wide defaults.</p>
                  <SectionCard padded={false}>
                    <div className="px-4">
                      <Field label="Organization Name" hint="Displayed in the top navigation and reports">
                        <input className="g-input" value={org.org_name ?? ''} onChange={e => setOrg({ ...org, org_name: e.target.value })} style={{ width: 220 }} />
                      </Field>
                      <Field label="Display Name" hint="Short name shown in notifications and emails">
                        <input className="g-input" value={org.display_name ?? ''} onChange={e => setOrg({ ...org, display_name: e.target.value })} style={{ width: 220 }} />
                      </Field>
                      <Field label="Primary Domain" hint="Your organization's email domain (e.g. corp.example.com)">
                        <input className="g-input" value={org.domain ?? ''} onChange={e => setOrg({ ...org, domain: e.target.value })} style={{ width: 220 }} />
                      </Field>
                      <Field label="Contact Email" hint="Security operations contact email">
                        <input className="g-input" type="email" value={org.contact_email ?? ''} onChange={e => setOrg({ ...org, contact_email: e.target.value })} style={{ width: 220 }} />
                      </Field>
                      <Field label="Support Email" hint="Escalation contact for platform issues">
                        <input className="g-input" type="email" value={org.support_email ?? ''} onChange={e => setOrg({ ...org, support_email: e.target.value })} style={{ width: 220 }} />
                      </Field>
                      <Field label="Timezone" hint="Default timezone for reports and alerts">
                        <select className="g-select" value={org.timezone ?? 'UTC'} onChange={e => setOrg({ ...org, timezone: e.target.value })} style={{ width: 200 }}>
                          {['UTC','Asia/Kolkata','Asia/Dubai','Asia/Singapore','Asia/Tokyo','Australia/Sydney',
                            'Europe/London','Europe/Paris','Europe/Berlin',
                            'America/New_York','America/Chicago','America/Denver','America/Los_Angeles'].map(tz => (
                            <option key={tz} value={tz}>{tz}</option>
                          ))}
                        </select>
                      </Field>
                      <Field label="Locale" hint="Date/number formatting locale">
                        <select className="g-select" value={org.locale ?? 'en-US'} onChange={e => setOrg({ ...org, locale: e.target.value })} style={{ width: 200 }}>
                          {['en-US','en-GB','de-DE','fr-FR','ja-JP','zh-CN'].map(l => <option key={l} value={l}>{l}</option>)}
                        </select>
                      </Field>
                      <Field
                        label="Data Retention"
                        hint={org.plan_max_retention_days > 0
                          ? `How long raw event data is stored (days · plan max ${org.plan_max_retention_days}d)`
                          : 'How long raw event data is stored (days)'}>
                        <input
                          className="g-input"
                          type="number"
                          min={7}
                          max={org.plan_max_retention_days > 0 ? org.plan_max_retention_days : 3650}
                          value={org.data_retention_days ?? (org.plan_max_retention_days || 365)}
                          onChange={e => setOrg({ ...org, data_retention_days: parseInt(e.target.value) || 30 })}
                          style={{ width: 100 }}
                        />
                      </Field>
                      <Field
                        label="Max Agents"
                        hint={org.plan_max_agents > 0
                          ? `Tenant cap — limited to ${org.plan_max_agents} by your active license`
                          : 'Maximum enrolled agents for this tenant (Unlimited license)'}>
                        <div className="flex items-center gap-2">
                          <input
                            className="g-input"
                            type="number"
                            min={1}
                            max={org.plan_max_agents > 0 ? org.plan_max_agents : undefined}
                            value={org.max_agents ?? (org.plan_max_agents > 0 ? org.plan_max_agents : 1000)}
                            onChange={e => {
                              const raw = parseInt(e.target.value) || 1;
                              const capped = org.plan_max_agents > 0 ? Math.min(raw, org.plan_max_agents) : raw;
                              setOrg({ ...org, max_agents: capped });
                            }}
                            style={{ width: 96 }}
                          />
                          {org.plan_max_agents > 0 && (
                            <button
                              type="button"
                              onClick={() => switchSection('licensing')}
                              className="text-xs font-medium hover:underline whitespace-nowrap"
                              style={{ color: 'var(--accent)' }}>
                              / {org.plan_max_agents} max · Upgrade
                            </button>
                          )}
                        </div>
                      </Field>
                      <div style={{ padding: 'var(--space-3) 0' }}>
                        <Field label="Maintenance Mode" hint="Show maintenance banner to all users">
                          <Toggle value={org.maintenance_mode ?? false} onChange={v => setOrg({ ...org, maintenance_mode: v })} />
                        </Field>
                      </div>
                    </div>
                  </SectionCard>
                  {isAdmin && <SaveBar onSave={saveOrg} saving={saving} />}

                  <StarterPackCard flash={flash} fail={fail} canManage={isAdmin} />
                </div>
              )}

              {/* ════════════════════════ MY PROFILE ════════════════════ */}
              {section === 'profile' && (
                <div style={{ maxWidth: 640 }}>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>My Profile</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Manage your account details and password.</p>
                  <SectionCard title="Account Details" className="mb-5">
                    <Field label="Username">
                      <span style={{ fontSize: 13, fontFamily: 'monospace', color: 'var(--text-1)' }}>{user?.username ?? '—'}</span>
                    </Field>
                    <Field label="Role">
                      {pill(user?.role ?? 'viewer')}
                    </Field>
                    <Field label="Email Address" hint="Used for alerts, reports, and password recovery">
                      <input id="settings-profile-email" name="profile_email" className="g-input" type="email" value={profileEmail} onChange={e => setProfileEmail(e.target.value)} style={{ width: 260 }} />
                    </Field>
                    <SaveBar onSave={saveProfile} saving={saving} label="Update Profile" />
                  </SectionCard>
                  <SectionCard title="Change Password">
                    <Field label="Current Password">
                      <input id="settings-cur-password" name="current_password" className="g-input" type="password" value={curPassword} onChange={e => setCurPassword(e.target.value)} style={{ width: 260 }} />
                    </Field>
                    <Field label="New Password" hint="Must satisfy organization password policy">
                      <input id="settings-new-password" name="new_password" className="g-input" type="password" value={newPassword} onChange={e => setNewPassword(e.target.value)} style={{ width: 260 }} />
                    </Field>
                    <Field label="Confirm New Password">
                      <input id="settings-confirm-password" name="confirm_password" className="g-input" type="password" value={confirmPass} onChange={e => setConfirmPass(e.target.value)} style={{ width: 260 }} />
                    </Field>
                    <SaveBar onSave={savePassword} saving={saving} label="Change Password" />
                  </SectionCard>
                </div>
              )}

              {/* ════════════════════════ USERS & RBAC ══════════════════ */}
              {section === 'users' && (
                <div>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>Users & RBAC</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Manage users, roles, and access control.</p>

                  {isAdmin && (
                    <SectionCard title="Invite User" className="mb-5">
                      <div className="flex gap-2.5 flex-wrap">
                        <input id="settings-invite-username" name="invite_username" className="g-input" placeholder="Username" value={inviteUser} onChange={e => setInviteUser(e.target.value)} style={{ flex: 1, minWidth: 140 }} />
                        <input id="settings-invite-email" name="invite_email" className="g-input" type="email" placeholder="Email" value={inviteEmail} onChange={e => setInviteEmail(e.target.value)} style={{ flex: 1, minWidth: 180 }} />
                        <select id="settings-invite-role" name="invite_role" className="g-select" aria-label="Invitation role" value={inviteRole} onChange={e => setInviteRole(e.target.value)} style={{ minWidth: 120 }}>
                          {userRoles.map(role => <option key={role} value={role}>{role}</option>)}
                        </select>
                        <ActionButton variant="primary" icon={Send} disabled={inviting || !inviteUser.trim() || !inviteEmail.trim()} onClick={doInvite}>
                          {inviting ? 'Inviting…' : 'Create Invitation'}
                        </ActionButton>
                      </div>
                      {invitation && (
                        <div className="mt-4">
                          <p role="status" className="mb-2 text-sm">
                            Share this one-time link privately with the invited user.
                            {invitation.expiresAt && <> It expires {new Date(invitation.expiresAt).toLocaleString()}.</>}
                          </p>
                          <div className="flex flex-wrap gap-2">
                            <input className="g-input flex-1" aria-label="Invitation link" readOnly value={invitation.link} onFocus={e => e.currentTarget.select()} />
                            <ActionButton variant="ghost" icon={Copy} onClick={async () => {
                              try {
                                await navigator.clipboard.writeText(invitation.link);
                                flash('Invitation link copied.');
                              } catch {
                                flash('Select the invitation link and copy it manually.');
                              }
                            }}>Copy Link</ActionButton>
                            <ActionButton variant="ghost" onClick={() => setInvitation(null)}>Dismiss</ActionButton>
                          </div>
                        </div>
                      )}
                    </SectionCard>
                  )}

                  <SectionCard title={`Users (${(d.users ?? []).length})`} className="mb-5" padded={false}>
                    <DataTable<any>
                      rows={d.users ?? []}
                      rowKey={(u: any, i: number) => u.id ?? i}
                      emptyState={<EmptyState title="No users" />}
                      columns={[
                        { key: 'username', header: 'Username', render: (u: any) => <span style={{ fontWeight: 600 }}>{u.username}</span> },
                        { key: 'email', header: 'Email', render: (u: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{u.email}</span> },
                        { key: 'role', header: 'Role', render: (u: any) => isAdmin ? (
                          <select className="g-select" aria-label={`Role for ${u.username}`} value={u.role} style={{ fontSize: 12, padding: '2px 6px' }}
                            onChange={e => usersAPI.updateRole(u.id, e.target.value).then(loadAll).catch((err: any) => fail(err, 'Failed to update role.'))}>
                            {!userRoles.includes(u.role) && <option value={u.role}>{u.role}</option>}
                            {userRoles.map(role => <option key={role} value={role}>{role}</option>)}
                          </select>
                        ) : pill(u.role) },
                        { key: 'is_active', header: 'Status', render: (u: any) => {
                          const status = u.invitation_pending ? 'invitation pending' : 'active';
                          return pill(u.is_active ? status : 'inactive');
                        } },
                        { key: 'actions', header: 'Actions', render: (u: any) => isAdmin ? (
                          <div style={{ display: 'flex', gap: 6 }}>
                            <ActionButton variant="ghost" icon={u.is_active ? UserX : UserCheck} style={{ fontSize: 11, padding: '4px 10px' }}
                              onClick={() => usersAPI.toggle(u.id, !u.is_active).then(loadAll).catch((err: any) => fail(err, 'Failed to update user status.'))}>
                              {u.is_active ? 'Deactivate' : 'Activate'}
                            </ActionButton>
                            {u.username !== user?.username && (
                              <ActionButton variant="danger" icon={Trash2} style={{ fontSize: 11, padding: '4px 10px' }}
                                onClick={() => setConfirmAction({
                                  title: `Delete user "${u.username}"?`,
                                  body: 'This permanently removes the account and revokes all active sessions.',
                                  cta: 'Delete User',
                                  run: () => { usersAPI.delete(u.id).then(loadAll).catch((err: any) => fail(err, 'Failed to delete user.')); },
                                })}>
                                Delete
                              </ActionButton>
                            )}
                          </div>
                        ) : <span style={{ fontSize: 12, color: 'var(--text-3)' }}>—</span> },
                      ]}
                    />
                  </SectionCard>

                  <SectionCard title="Custom Roles">
                    {isAdmin && (
                      <>
                        <div className="flex gap-2.5 mb-3 flex-wrap">
                          <input id="settings-custom-role-name" name="custom_role_name" className="g-input" placeholder="Role name (e.g. soc_l2)" value={roleName} onChange={e => setRoleName(e.target.value)} style={{ flex: 1, minWidth: 180 }} />
                          <ActionButton variant="primary" icon={Plus} disabled={!roleName.trim()}
                            onClick={() => customRolesAPI.create(roleName.trim(), rolePerms)
                              .then(() => { setRoleName(''); setRolePerms([]); flash('Custom role created.'); loadAll(); })
                              .catch((err: any) => fail(err, 'Failed to create custom role.'))}>
                            Create Role
                          </ActionButton>
                        </div>
                        {((d.permissions ?? []).length > 0) && (
                          <div className="mb-4">
                            <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-3)', marginBottom: 6 }}>
                              Select permissions ({rolePerms.length} selected):
                            </div>
                            <div className="flex flex-wrap gap-1.5">
                              {(d.permissions as string[]).map((perm: string) => {
                                const active = rolePerms.includes(perm);
                                return (
                                  <button
                                    key={perm}
                                    type="button"
                                    onClick={() => setRolePerms(prev => active ? prev.filter(p => p !== perm) : [...prev, perm])}
                                    style={{
                                      fontSize: 11,
                                      padding: '3px 9px',
                                      borderRadius: 6,
                                      cursor: 'pointer',
                                      border: `1px solid ${active ? 'var(--accent)' : 'var(--border)'}`,
                                      background: active ? 'var(--accent-glow)' : 'transparent',
                                      color: active ? 'var(--accent)' : 'var(--text-2)',
                                      fontFamily: 'monospace',
                                    }}
                                  >
                                    {active ? '✓ ' : '+ '}{perm}
                                  </button>
                                );
                              })}
                            </div>
                          </div>
                        )}
                      </>
                    )}
                    <DataTable<any>
                      rows={d.roles ?? []}
                      rowKey={(r: any, i: number) => r.id ?? i}
                      emptyState={<EmptyState title="No custom roles" />}
                      columns={[
                        { key: 'name', header: 'Role', render: (r: any) => <span style={{ fontWeight: 600 }}>{r.name}</span> },
                        { key: 'permissions', header: 'Permissions', render: (r: any) => (
                          <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{(r.permissions ?? []).slice(0, 3).join(', ')}{r.permissions?.length > 3 ? ` +${r.permissions.length - 3} more` : ''}</span>
                        ) },
                        { key: 'actions', header: 'Actions', render: (r: any) => isAdmin ? (
                          <ActionButton variant="danger" icon={Trash2} style={{ fontSize: 11, padding: '4px 10px' }}
                            onClick={() => setConfirmAction({
                              title: `Delete role "${r.name}"?`,
                              body: 'API keys and users assigned to this custom role will lose access to its permissions.',
                              cta: 'Delete Role',
                              run: () => { customRolesAPI.delete(r.id).then(loadAll).catch((err: any) => fail(err, 'Failed to delete role.')); },
                            })}>
                            Delete
                          </ActionButton>
                        ) : <span style={{ fontSize: 12, color: 'var(--text-3)' }}>—</span> },
                      ]}
                    />
                  </SectionCard>
                </div>
              )}

              {/* ════════════════════════ AUTHENTICATION ════════════════ */}
              {section === 'authentication' && (
                <div style={{ maxWidth: 700 }}>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>Authentication</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Configure MFA, sessions, password policy, and SSO.</p>

                  <SectionCard title="MFA & Session" padded={false} className="mb-5">
                    <div className="px-4">
                      <Field label="Require MFA for interactive sign-ins" hint="Applies to password and SSO sign-ins. Users must enroll an authenticator to use the console.">
                        <Toggle label="Require MFA for interactive sign-ins" value={secPolicy.mfa_required ?? false} onChange={v => setSecPolicy({ ...secPolicy, mfa_required: v })} />
                      </Field>
                      <Field label="Session Timeout (minutes)" hint="Idle sessions are terminated after this duration">
                        <input className="g-input" type="number" min={5} max={1440} value={secPolicy.session_timeout_mins ?? 480} onChange={e => setSecPolicy({ ...secPolicy, session_timeout_mins: parseInt(e.target.value) })} style={{ width: 100 }} />
                      </Field>
                      <div style={{ borderBottom: 'none' }}>
                        <Field label="Max Concurrent Sessions" hint="Maximum active sessions per user account">
                          <input className="g-input" type="number" min={1} max={20} value={secPolicy.max_concurrent_sessions ?? 10} onChange={e => setSecPolicy({ ...secPolicy, max_concurrent_sessions: parseInt(e.target.value) })} style={{ width: 100 }} />
                        </Field>
                      </div>
                    </div>
                  </SectionCard>

                  <SectionCard title="Your Account MFA" subtitle="Manage the authenticator used to verify your sign-ins." padded={false} className="mb-5">
                    <div className="px-4" style={{ paddingBottom: 16 }}>
                      {issuedRecovery ? (
                        <RecoveryCodes codes={issuedRecovery.codes} doneLabel={issuedRecovery.signInAgain ? 'Return to sign in' : 'Done'}
                          onDone={() => {
                            setIssuedRecovery(null);
                            if (issuedRecovery.signInAgain) window.location.replace('/login');
                          }} />
                      ) : myMfaEnabled === null ? (
                        <div role="status" style={{ color: 'var(--text-3)', fontSize: 13, padding: '8px 0' }}>MFA status is unavailable.</div>
                      ) : myMfaEnabled ? (
                        <div>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12 }}>
                            {pill('enabled', '#16a34a')}
                            <span style={{ fontSize: 13, color: 'var(--text-2)' }}>MFA is active on your account.</span>
                          </div>
                          {recoveryRemaining !== null && (
                            <p className="mb-2 text-sm" style={{ color: 'var(--text-2)' }}>Recovery codes remaining: {recoveryRemaining}</p>
                          )}
                          <Field label="Current authenticator code" hint={myMfaRequired ? "Enter a fresh code to replace recovery codes." : "Enter a fresh code to replace recovery codes or disable MFA."}>
                            <input id="settings-mfa-code" name="mfa_code" aria-label="Current authenticator code" className="g-input" placeholder="123456" inputMode="numeric" autoComplete="one-time-code" maxLength={6} style={{ width: 100 }}
                              value={mfaCurrentCode} onChange={e => setMfaCurrentCode(e.target.value.replace(/\D/g, ''))} />
                          </Field>
                          <div className="mt-2 flex flex-wrap gap-2">
                            <ActionButton variant="ghost" icon={RotateCcw} disabled={mfaBusy} onClick={rotateMyRecoveryCodes}>Replace recovery codes</ActionButton>
                            {!myMfaRequired && <ActionButton variant="danger" icon={Power} disabled={mfaBusy} onClick={disableMyMfa}>Disable MFA</ActionButton>}
                          </div>
                        </div>
                      ) : (
                        <MFAEnrollment onEnabled={data => {
                          setMyMfaEnabled(true);
                          if (data.recovery_codes?.length) {
                            setIssuedRecovery({ codes: data.recovery_codes, signInAgain: data.reauthentication_required });
                            setRecoveryRemaining(data.recovery_codes.length);
                          } else if (data.reauthentication_required) {
                            window.location.replace('/login');
                          } else {
                            flash('MFA enabled. Your other sign-ins have ended.');
                          }
                        }} />
                      )}
                    </div>
                  </SectionCard>

                  <SectionCard title="Password Policy" padded={false} className="mb-5">
                    <div className="px-4">
                      <Field label="Minimum Password Length">
                        <input className="g-input" type="number" min={8} max={128} value={secPolicy.min_password_length ?? 12} onChange={e => setSecPolicy({ ...secPolicy, min_password_length: parseInt(e.target.value) })} style={{ width: 100 }} />
                      </Field>
                      <Field label="Require Special Characters">
                        <Toggle value={secPolicy.require_special_chars ?? true} onChange={v => setSecPolicy({ ...secPolicy, require_special_chars: v })} />
                      </Field>
                      <Field label="Require Numbers">
                        <Toggle value={secPolicy.require_numbers ?? true} onChange={v => setSecPolicy({ ...secPolicy, require_numbers: v })} />
                      </Field>
                      <Field label="Password Expiry (days, 0 = never)" hint="Force password reset after this many days">
                        <input className="g-input" type="number" min={0} max={365} value={secPolicy.password_expiry_days ?? 90} onChange={e => setSecPolicy({ ...secPolicy, password_expiry_days: parseInt(e.target.value) })} style={{ width: 100 }} />
                      </Field>
                    </div>
                  </SectionCard>

                  <SectionCard title="Login Protection" padded={false} className="mb-5">
                    <div className="px-4">
                      <Field label="Max Failed Login Attempts" hint="Account locked after this many consecutive failures">
                        <input className="g-input" type="number" min={3} max={20} value={secPolicy.max_failed_logins ?? 5} onChange={e => setSecPolicy({ ...secPolicy, max_failed_logins: parseInt(e.target.value) })} style={{ width: 100 }} />
                      </Field>
                      <Field label="Lockout Duration (minutes)">
                        <input className="g-input" type="number" min={5} max={1440} value={secPolicy.lockout_duration_mins ?? 30} onChange={e => setSecPolicy({ ...secPolicy, lockout_duration_mins: parseInt(e.target.value) })} style={{ width: 100 }} />
                      </Field>
                      <Field label="IP Allowlist" hint="Comma-separated CIDR blocks (empty = allow all)">
                        <input className="g-input" placeholder="10.0.0.0/8, 192.168.0.0/16" value={secPolicy.ip_allowlist ?? ''} onChange={e => setSecPolicy({ ...secPolicy, ip_allowlist: e.target.value })} style={{ width: 280 }} />
                      </Field>
                    </div>
                  </SectionCard>

                  <SectionCard title={d.sessions ? `Active Sessions (${d.sessions.length})` : 'Active Sessions'} padded={false} className="mb-5">
                    <DataTable<UserSession>
                      rows={d.sessions ?? []}
                      rowKey={s => s.id}
                      emptyState={<EmptyState title={d.sessions ? 'No active sessions' : 'Unable to load active sessions'} />}
                      columns={[
                        { key: 'username', header: 'User', render: s => <span style={{ fontWeight: 600 }}>{s.username ?? s.user_id}</span> },
                        { key: 'ip_address', header: 'IP', render: s => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{s.ip_address}</span> },
                        { key: 'user_agent', header: 'User Agent', render: s => <span style={{ fontSize: 11, color: 'var(--text-3)', maxWidth: 180, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'block' }}>{s.user_agent}</span> },
                        { key: 'created_at', header: 'Created', render: s => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{s.created_at ? new Date(s.created_at).toLocaleString() : ''}</span> },
                        { key: 'actions', header: 'Actions', render: s => isAdmin ? (
                          <ActionButton variant="danger" icon={Trash2} style={{ fontSize: 11, padding: '4px 10px' }}
                            onClick={() => setConfirmAction({
                              title: `Revoke session for "${s.username ?? s.user_id}"?`,
                              body: 'The user will be immediately signed out of this session.',
                              cta: 'Revoke Session',
                              run: () => { sessionsAPI.revoke(s.id).then(loadAll).catch((err: any) => fail(err, 'Failed to revoke session.')); },
                            })}>Revoke</ActionButton>
                        ) : <span style={{ fontSize: 12, color: 'var(--text-3)' }}>—</span> },
                      ]}
                    />
                  </SectionCard>

                  {isAdmin && (
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 'var(--space-5)' }}>
                      <ActionButton variant="primary" icon={Save} onClick={saveSecPolicy} disabled={saving}>{saving ? 'Saving…' : 'Save Security Policy'}</ActionButton>
                    </div>
                  )}
                </div>
              )}

              {/* ════════════════════════ AGENTS ════════════════════════ */}
              {section === 'agents' && (
                <div style={{ maxWidth: 700 }}>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>Agents</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Configure global agent behavior and enrollment settings.</p>

                  <SectionCard title="Monitoring" padded={false} className="mb-5">
                    <div className="px-4">
                      <Field label="Offline Threshold (minutes)" hint="Agent marked offline after this many minutes without heartbeat">
                        <input className="g-input" type="number" min={5} max={120} value={agentCfg.offline_threshold_mins ?? 15} onChange={e => setAgentCfg({ ...agentCfg, offline_threshold_mins: parseInt(e.target.value) })} style={{ width: 100 }} />
                      </Field>
                      <Field label="Heartbeat Interval (seconds)">
                        <input className="g-input" type="number" min={10} max={300} value={agentCfg.heartbeat_interval_secs ?? 60} onChange={e => setAgentCfg({ ...agentCfg, heartbeat_interval_secs: parseInt(e.target.value) })} style={{ width: 100 }} />
                      </Field>
                      <Field label="Auto-deregister Offline Agents (days)" hint="Automatically remove agents offline for this many days (0 = disabled)">
                        <input className="g-input" type="number" min={0} max={365} value={agentCfg.auto_deregister_days ?? 90} onChange={e => setAgentCfg({ ...agentCfg, auto_deregister_days: parseInt(e.target.value) })} style={{ width: 100 }} />
                      </Field>
                      <Field label="Max Log Batch Size" hint="Maximum number of log lines per agent upload">
                        <input className="g-input" type="number" min={100} max={10000} value={agentCfg.max_log_batch ?? 1000} onChange={e => setAgentCfg({ ...agentCfg, max_log_batch: parseInt(e.target.value) })} style={{ width: 100 }} />
                      </Field>
                    </div>
                  </SectionCard>

                  <SectionCard title="Collection" padded={false} className="mb-5">
                    <div className="px-4">
                      <Field label="File Integrity Monitoring (FIM)">
                        <Toggle value={agentCfg.enable_fim ?? true} onChange={v => setAgentCfg({ ...agentCfg, enable_fim: v })} />
                      </Field>
                      <Field label="Process Monitoring">
                        <Toggle value={agentCfg.enable_process_monitoring ?? true} onChange={v => setAgentCfg({ ...agentCfg, enable_process_monitoring: v })} />
                      </Field>
                      <Field label="Network Connection Monitoring">
                        <Toggle value={agentCfg.enable_network_monitoring ?? true} onChange={v => setAgentCfg({ ...agentCfg, enable_network_monitoring: v })} />
                      </Field>
                      <Field label="Require Signed Agent Binaries" hint="Only accept agents with valid code signatures">
                        <Toggle value={agentCfg.require_signed_binaries ?? false} onChange={v => setAgentCfg({ ...agentCfg, require_signed_binaries: v })} />
                      </Field>
                    </div>
                  </SectionCard>

                  <SectionCard title="Enrollment" padded={false} className="mb-5">
                    <div className="px-4">
                      <div style={{ borderBottom: 'none' }}>
                        <Field label="Enrollment Token TTL (hours)" hint="How long enrollment tokens remain valid after generation">
                          <input className="g-input" type="number" min={1} max={720} value={agentCfg.enrollment_token_ttl_hours ?? 48} onChange={e => setAgentCfg({ ...agentCfg, enrollment_token_ttl_hours: parseInt(e.target.value) })} style={{ width: 100 }} />
                        </Field>
                      </div>
                    </div>
                  </SectionCard>

                  {isAdmin && <SaveBar onSave={saveAgentCfg} saving={saving} />}
                </div>
              )}

              {/* ════════════════════════ INTEGRATIONS ══════════════════ */}
              {section === 'integrations' && (
                <div>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>Integrations</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Connect external security tools and data sources.</p>
                  {d.integrations === null && <p role="alert" className="text-sm">Could not load integration settings.</p>}
                  {splunk && (
                    <div className="mb-5">
                      <SplunkIntegration settings={splunk} canManage={user?.can_manage_integrations === true} onSave={settings => {
                        setData((previous: any) => ({
                          ...previous,
                          integrations: previous.integrations.map((item: { name: string }) => item.name === 'splunk' ? settings : item),
                        }));
                      }} />
                    </div>
                  )}
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    {(d.integrations ?? []).filter((intg: any) => intg.name !== 'splunk').map((intg: any, i: number) => {
                      const draft = intgDrafts[intg.name] ?? { url: intg.url ?? '', enabled: Boolean(intg.enabled) };
                      const isWebhookChannel = ['slack', 'webhook', 'pagerduty', 'teams', 'jira', 'servicenow', 'opsgenie', 'datadog'].includes(intg.name);
                      return (
                        <SectionCard key={intg.name ?? i} title={intg.name ?? intg.integration_name} subtitle={intg.description ?? intg.integration_type}
                          actions={pill(intg.enabled ? 'enabled' : 'disabled')}>
                          {intg.last_tested_at && (
                            <div style={{ fontSize: 11, color: 'var(--text-3)', marginBottom: 10 }}>
                              Last tested: {new Date(intg.last_tested_at).toLocaleString()}
                              {intg.last_test_success !== undefined && (
                                <span style={{ marginLeft: 8 }}>{intg.last_test_success ? '✓ Passed' : '✗ Failed'}</span>
                              )}
                            </div>
                          )}
                          {user?.can_manage_integrations && isWebhookChannel && (
                            <div className="space-y-2.5 mt-2">
                              <input
                                className="g-input w-full"
                                placeholder="Webhook / Endpoint URL (https://...)"
                                value={draft.url}
                                onChange={e => setIntgDrafts(prev => ({ ...prev, [intg.name]: { ...draft, url: e.target.value } }))}
                                style={{ fontSize: 12 }}
                              />
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <label className="flex items-center gap-2 text-xs" style={{ color: 'var(--text-2)' }}>
                                  <Toggle
                                    label={`Enable ${intg.name}`}
                                    value={draft.enabled}
                                    onChange={v => setIntgDrafts(prev => ({ ...prev, [intg.name]: { ...draft, enabled: v } }))}
                                  />
                                  <span>{draft.enabled ? 'Enabled' : 'Disabled'}</span>
                                </label>
                                <div className="flex gap-2">
                                  <ActionButton variant="primary" icon={Save} style={{ fontSize: 11, padding: '4px 10px' }}
                                    onClick={() => integrationsAPI.save(intg.name, { enabled: draft.enabled, config: { url: draft.url.trim(), webhook_url: draft.url.trim() } })
                                      .then(() => { flash(`${intg.name} integration saved.`); loadAll(); })
                                      .catch((err: any) => fail(err, `Failed to save ${intg.name}.`))}>
                                    Save
                                  </ActionButton>
                                  {intg.enabled && (
                                    <ActionButton variant="ghost" icon={Zap} style={{ fontSize: 11, padding: '4px 10px' }}
                                      disabled={testingIntg === intg.name} onClick={() => testIntegration(intg.name)}>
                                      {testingIntg === intg.name ? 'Queuing…' : 'Test'}
                                    </ActionButton>
                                  )}
                                </div>
                              </div>
                            </div>
                          )}
                        </SectionCard>
                      );
                    })}
                    {Array.isArray(d.integrations) && d.integrations.length === 0 && (
                      <div className="sm:col-span-2">
                        <EmptyState title="No integrations configured yet" />
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* ════════════════════════ NOTIFICATIONS ═════════════════ */}
              {section === 'notifications' && (
                <div className="space-y-5">
                  <div>
                    <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>Notifications</h2>
                    <p style={{ color: 'var(--text-3)', fontSize: 13 }}>Configure your SMTP relay and automated email alert rules.</p>
                  </div>

                  <SectionCard title="SMTP Email Relay" subtitle="Used for alert notifications, scheduled compliance reports, and password resets." padded={false}>
                    <div className="px-4">
                      <Field label="SMTP Host" hint="e.g. smtp.resend.com, smtp.gmail.com, or mail.company.com">
                        <input id="settings-smtp-host" name="smtp_host" className="g-input" placeholder="smtp.company.com" value={smtpCfg.host} onChange={e => setSmtpCfg({ ...smtpCfg, host: e.target.value })} style={{ width: 240 }} />
                      </Field>
                      <Field label="SMTP Port">
                        <input id="settings-smtp-port" name="smtp_port" className="g-input" placeholder="587" value={smtpCfg.port} onChange={e => setSmtpCfg({ ...smtpCfg, port: e.target.value })} style={{ width: 100 }} />
                      </Field>
                      <Field label="Username">
                        <input id="settings-smtp-username" name="smtp_username" className="g-input" placeholder="alerts@company.com" value={smtpCfg.username} onChange={e => setSmtpCfg({ ...smtpCfg, username: e.target.value })} style={{ width: 240 }} />
                      </Field>
                      <Field label="Password" hint="Leave blank to keep existing saved password">
                        <input id="settings-smtp-password" name="smtp_password" className="g-input" type="password" placeholder="••••••••" value={smtpCfg.password} onChange={e => setSmtpCfg({ ...smtpCfg, password: e.target.value })} style={{ width: 240 }} />
                      </Field>
                      <Field label="From Address">
                        <input id="settings-smtp-from" name="smtp_from_addr" className="g-input" type="email" placeholder="security@company.com" value={smtpCfg.from_addr} onChange={e => setSmtpCfg({ ...smtpCfg, from_addr: e.target.value })} style={{ width: 240 }} />
                      </Field>
                      <div style={{ borderBottom: 'none' }}>
                        <Field label="Use TLS / STARTTLS">
                          <Toggle label="Use TLS" value={smtpCfg.tls} onChange={v => setSmtpCfg({ ...smtpCfg, tls: v })} />
                        </Field>
                      </div>
                      {isAdmin && (
                        <div className="flex justify-end py-3">
                          <ActionButton variant="primary" icon={Save} disabled={saving}
                            onClick={() => {
                              setSaving(true);
                              notificationsAPI.saveSMTPConfig(smtpCfg)
                                .then(() => { flash('SMTP relay configuration saved.'); setSmtpCfg(prev => ({ ...prev, password: '' })); })
                                .catch((err: any) => fail(err, 'Failed to save SMTP configuration.'))
                                .finally(() => setSaving(false));
                            }}>
                            Save SMTP Settings
                          </ActionButton>
                        </div>
                      )}
                    </div>
                  </SectionCard>

                  {isAdmin && (
                    <SectionCard title="Create Email Alert Rule">
                      <div className="flex gap-2.5 flex-wrap">
                        <input id="settings-rule-name" name="rule_name" className="g-input" placeholder="Rule name (e.g. Critical SOC Alerts)" value={ruleName} onChange={e => setRuleName(e.target.value)} style={{ flex: 1, minWidth: 180 }} />
                        <select id="settings-rule-severity" name="rule_severity" className="g-select" aria-label="Minimum severity" value={ruleSeverity} onChange={e => setRuleSeverity(e.target.value)} style={{ minWidth: 120 }}>
                          {['critical', 'high', 'medium', 'low', 'info', 'any'].map(s => <option key={s} value={s}>{s}</option>)}
                        </select>
                        <input id="settings-rule-recipient" name="rule_recipient" className="g-input" type="email" placeholder="Recipient email (soc@company.com)" value={ruleRecipient} onChange={e => setRuleRecipient(e.target.value)} style={{ flex: 1, minWidth: 200 }} />
                        <ActionButton variant="primary" icon={Plus} disabled={!ruleName.trim() || !ruleRecipient.trim()}
                          onClick={() => notificationsAPI.createEmailRule({ name: ruleName.trim(), severity: ruleSeverity, recipient: ruleRecipient.trim() })
                            .then(() => { setRuleName(''); setRuleRecipient(''); flash('Email alert rule created.'); loadAll(); })
                            .catch((err: any) => fail(err, 'Failed to create email rule.'))}>
                          Add Rule
                        </ActionButton>
                      </div>
                    </SectionCard>
                  )}

                  <SectionCard title={`Email Alert Rules (${(d.notifRules ?? []).length})`} padded={false}>
                    <DataTable<any>
                      rows={d.notifRules ?? []}
                      rowKey={(r: any, i: number) => r.id ?? i}
                      emptyState={<EmptyState title="No email rules configured" message="Add a rule above to email alerts matching a severity threshold." />}
                      columns={[
                        { key: 'name', header: 'Rule Name', render: (r: any) => <span style={{ fontWeight: 600, color: 'var(--text-1)' }}>{r.name}</span> },
                        { key: 'recipient', header: 'Recipient', render: (r: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{r.recipient ?? (Array.isArray(r.recipients) ? r.recipients.join(', ') : '—')}</span> },
                        { key: 'severity', header: 'Severity', render: (r: any) => (r.severity ?? r.min_severity) ? pill(r.severity ?? r.min_severity) : null },
                        { key: 'enabled', header: 'Status', render: (r: any) => isAdmin ? (
                          <Toggle value={r.enabled ?? false}
                            onChange={(v) => notificationsAPI.toggleEmailRule(r.id, v).then(loadAll).catch((err: any) => fail(err, 'Failed to update rule.'))} />
                        ) : pill(r.enabled ? 'enabled' : 'disabled') },
                        { key: 'actions', header: 'Actions', render: (r: any) => isAdmin ? (
                          <ActionButton variant="danger" icon={Trash2} style={{ fontSize: 11, padding: '4px 10px' }}
                            onClick={() => setConfirmAction({
                              title: `Delete email rule "${r.name}"?`,
                              body: 'Alerts matching this rule will no longer trigger email notifications.',
                              cta: 'Delete Rule',
                              run: () => { notificationsAPI.deleteEmailRule(r.id).then(loadAll).catch((err: any) => fail(err, 'Failed to delete rule.')); },
                            })}>
                            Delete
                          </ActionButton>
                        ) : <span style={{ fontSize: 12, color: 'var(--text-3)' }}>—</span> },
                      ]}
                    />
                  </SectionCard>
                </div>
              )}

              {/* ════════════════════════ AI MODELS ════════════════════ */}
              {section === 'ai-models' && (
                <div>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>AI Models</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Configure LLM providers, models, and API credentials.</p>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    {[
                      { provider: 'anthropic',  label: 'Anthropic Claude',   model: 'claude-sonnet-4-6',    badge: 'Default' },
                      { provider: 'openai',      label: 'OpenAI GPT-4o',      model: 'gpt-4o-mini',          badge: '' },
                      { provider: 'gemini',      label: 'Google Gemini',      model: 'gemini-1.5-pro',       badge: '' },
                      { provider: 'azure_openai',label: 'Azure OpenAI',       model: 'gpt-4-turbo',          badge: '' },
                      { provider: 'ollama',      label: 'Ollama (Local)',      model: 'llama3.1:70b',         badge: 'On-Premise' },
                      { provider: 'mcp',         label: 'MCP Server',          model: 'custom',               badge: 'Ext.' },
                    ].map((p) => {
                      const existing = (d.aiProviders ?? []).find((a: any) => a.provider === p.provider);
                      const draft = aiDrafts[p.provider] ?? { apiKey: '', model: existing?.model ?? p.model };
                      const isLocal = p.provider === 'ollama' || p.provider === 'mcp';
                      return (
                        <SectionCard key={p.provider} title={p.label} subtitle={existing?.model ?? p.model}
                          actions={<div className="flex items-center gap-1.5">{p.badge && pill(p.badge, '#7c3aed')}{pill(existing?.enabled ? 'enabled' : 'disabled')}</div>}>
                          {(isLocal ? existing?.endpoint : existing?.api_key_masked) && (
                            <div style={{ fontSize: 12, color: 'var(--text-3)', marginBottom: 8, fontFamily: 'monospace' }}>
                              Saved: {isLocal ? existing.endpoint : existing.api_key_masked}
                            </div>
                          )}
                          <div className="space-y-2 mt-2">
                            <input
                              className="g-input w-full"
                              placeholder="Model name"
                              value={draft.model}
                              onChange={e => setAiDrafts(prev => ({ ...prev, [p.provider]: { ...draft, model: e.target.value } }))}
                              style={{ fontSize: 12, fontFamily: 'monospace' }}
                            />
                            <div className="flex gap-2">
                              <input
                                className="g-input"
                                placeholder={isLocal ? 'Endpoint URL (e.g. http://host.docker.internal:11434)' : 'API Key'}
                                type={isLocal ? 'text' : 'password'}
                                value={draft.apiKey}
                                onChange={e => setAiDrafts(prev => ({ ...prev, [p.provider]: { ...draft, apiKey: e.target.value } }))}
                                style={{ flex: 1, fontSize: 12 }}
                              />
                              {isAdmin && (
                                <>
                                  <ActionButton variant="primary" icon={Save} style={{ fontSize: 11 }}
                                    onClick={() => stteAPI.updateAIConfig({
                                      provider: p.provider,
                                      model: draft.model.trim() || p.model,
                                      ...(draft.apiKey.trim() ? (isLocal ? { endpoint: draft.apiKey.trim() } : { api_key: draft.apiKey.trim() }) : {}),
                                      enabled: true,
                                    })
                                      .then(() => { flash(`${p.label} configuration saved.`); setAiDrafts(prev => ({ ...prev, [p.provider]: { ...draft, apiKey: '' } })); loadAll(); })
                                      .catch((err: any) => fail(err, `Failed to save ${p.label}.`))}>
                                    Save
                                  </ActionButton>
                                  <ActionButton variant="ghost" icon={Power} style={{ fontSize: 11 }}
                                    onClick={() => stteAPI.updateAIConfig({ provider: p.provider, model: draft.model.trim() || p.model, enabled: !(existing?.enabled) }).then(loadAll).catch((err: any) => fail(err, 'Failed to update provider.'))}>
                                    {existing?.enabled ? 'Disable' : 'Enable'}
                                  </ActionButton>
                                </>
                              )}
                            </div>
                          </div>
                          {existing?.rate_limit_rpm && (
                            <div style={{ fontSize: 11, color: 'var(--text-3)', marginTop: 8 }}>
                              Rate: {existing.rate_limit_rpm} RPM · Budget: ${existing.monthly_budget_usd ?? 0}/mo
                            </div>
                          )}
                        </SectionCard>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* ════════════════════════ AI GUARDRAILS ════════════════ */}
              {section === 'ai-guardrails' && (
                <div style={{ maxWidth: 700 }}>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>AI Guardrails</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Safety controls, approval workflows, and data protection for AI.</p>
                  <SectionCard title="Safety Controls" padded={false} className="mb-5">
                    <div className="px-4">
                      <Field label="Require Approval for AI Actions" hint="All AI-requested actions must be approved by a human operator">
                        <Toggle value={aiGuard.require_approval_for_actions ?? true} onChange={v => setAiGuard({ ...aiGuard, require_approval_for_actions: v })} />
                      </Field>
                      <Field label="RBAC Enforcement" hint="Restrict AI capabilities based on user role">
                        <Toggle value={aiGuard.rbac_enabled ?? true} onChange={v => setAiGuard({ ...aiGuard, rbac_enabled: v })} />
                      </Field>
                      <Field label="Data Masking" hint="Automatically mask PII in AI context (SSN, credit cards, passwords)">
                        <Toggle value={aiGuard.data_masking_enabled ?? true} onChange={v => setAiGuard({ ...aiGuard, data_masking_enabled: v })} />
                      </Field>
                      <Field label="Hallucination Warnings" hint="Show confidence warnings when AI uncertainty is high">
                        <Toggle value={aiGuard.hallucination_warnings ?? true} onChange={v => setAiGuard({ ...aiGuard, hallucination_warnings: v })} />
                      </Field>
                      <div style={{ borderBottom: 'none' }}>
                        <Field label="Audit All Queries" hint="Log every AI query and response to the audit trail">
                          <Toggle value={aiGuard.audit_all_queries ?? true} onChange={v => setAiGuard({ ...aiGuard, audit_all_queries: v })} />
                        </Field>
                      </div>
                    </div>
                  </SectionCard>
                  <SectionCard title="Context Limits" padded={false} className="mb-5">
                    <div className="px-4">
                      <Field label="Max Context Length (tokens)" hint="Maximum tokens of security data passed to AI per query">
                        <input className="g-input" type="number" min={1024} max={128000} value={aiGuard.max_context_length ?? 8192} onChange={e => setAiGuard({ ...aiGuard, max_context_length: parseInt(e.target.value) })} style={{ width: 120 }} />
                      </Field>
                      <Field label="Monthly AI Budget (USD)" hint="Soft spending limit tracked in Usage Limits (0 = unlimited)">
                        <input className="g-input" type="number" min={0} max={100000} value={aiGuard.monthly_budget_usd ?? 0} onChange={e => setAiGuard({ ...aiGuard, monthly_budget_usd: parseInt(e.target.value) })} style={{ width: 120 }} />
                      </Field>
                      <Field label="Max Tokens / Request" hint="Maximum response tokens per single AI query">
                        <input className="g-input" type="number" min={256} max={32000} value={aiGuard.max_tokens_per_request ?? 2048} onChange={e => setAiGuard({ ...aiGuard, max_tokens_per_request: parseInt(e.target.value) })} style={{ width: 120 }} />
                      </Field>
                      <div style={{ borderBottom: 'none' }}>
                        <Field label="Allowed Roles" hint="Comma-separated roles with AI access">
                          <input className="g-input" value={Array.isArray(aiGuard.allowed_roles) ? aiGuard.allowed_roles.join(',') : (aiGuard.allowed_roles ?? 'admin,analyst,manager')}
                            onChange={e => setAiGuard({ ...aiGuard, allowed_roles: e.target.value.split(',').map((s: string) => s.trim()) })} style={{ width: 220 }} />
                        </Field>
                      </div>
                    </div>
                  </SectionCard>
                  {isAdmin && <SaveBar onSave={saveAIGuardrails} saving={saving} />}
                </div>
              )}

              {/* ════════════════════════ AI USAGE ═════════════════════ */}
              {section === 'ai-usage' && (
                <div style={{ maxWidth: 700 }}>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>Usage Limits</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Live AI budget and token guardrails configured for this workspace.</p>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mb-5">
                    <MetricCard label="Monthly AI Budget" value={aiGuard.monthly_budget_usd ? `$${aiGuard.monthly_budget_usd}` : 'Unset'} />
                    <MetricCard label="Max Tokens / Request" value={aiGuard.max_tokens_per_request ?? 'Default'} />
                    <MetricCard label="Configured Providers" value={(d.aiProviders ?? []).length} />
                  </div>
                  <SectionCard title="Active AI Providers" padded={false}>
                    <DataTable<any>
                      rows={d.aiProviders ?? []}
                      rowKey={(p: any, i: number) => p.id ?? p.provider ?? i}
                      emptyState={<EmptyState title="No AI provider configured" message="Configure Anthropic or Ollama under AI → Models." />}
                      columns={[
                        { key: 'provider', header: 'Provider', render: (p: any) => <span style={{ fontWeight: 600 }}>{p.provider ?? p.name}</span> },
                        { key: 'model', header: 'Model', render: (p: any) => <span style={{ fontFamily: 'monospace', fontSize: 12, color: 'var(--accent)' }}>{p.model ?? '—'}</span> },
                        { key: 'status', header: 'Status', render: (p: any) => pill(p.enabled ? 'enabled' : 'disabled') },
                      ]}
                    />
                  </SectionCard>
                  <div className="mt-4">
                    <ActionButton variant="ghost" onClick={() => setSection('ai-guardrails')}>Edit Budgets & Guardrails</ActionButton>
                  </div>
                </div>
              )}

              {/* ════════════════════════ BILLING & PLAN ════════════════ */}
              {section === 'billing' && (
                <div style={{ maxWidth: 860 }}>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>Billing &amp; Plan</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>
                    {d.billing?.mode === 'saas'
                      ? 'Manage your Cloud SaaS subscription, seat/agent quotas, and invoices.'
                      : 'Self-hosted deployment: view live seat/agent usage and purchase or renew a commercial license key.'}
                  </p>

                  {d.billing?.license?.in_grace_period && (
                    <div className="mb-4 rounded-lg px-4 py-3 text-sm" style={{ background: 'var(--yellow-bg)', border: '1px solid var(--yellow-border)', color: 'var(--yellow)' }}>
                      License grace period active — {d.billing.license.grace_days_left} day(s) remaining. Activate a valid key under Licensing or upgrade below to avoid enrollment limits.
                    </div>
                  )}

                  <SectionCard className="mb-5">
                    <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
                      <div>
                        <div className="flex items-center gap-2">
                          <span style={{ fontSize: 20, fontWeight: 700, color: 'var(--text-1)' }}>
                            {d.billing?.mode === 'saas'
                              ? (d.billing?.subscription?.plan_display_name ?? 'Free Trial')
                              : `${(d.license?.tier ?? 'community').toUpperCase()} Self-Hosted`}
                          </span>
                          {pill(d.billing?.mode === 'saas' ? (d.billing?.subscription?.status ?? 'trial') : (d.license?.tier ?? 'community'))}
                        </div>
                        <div style={{ fontSize: 12, color: 'var(--text-3)', marginTop: 4 }}>
                          Deployment mode: <strong>{d.billing?.mode === 'saas' ? 'Cloud SaaS' : 'Self-Hosted'}</strong> · Provider: <strong>{d.billing?.billing_provider ?? 'manual'}</strong>
                        </div>
                      </div>
                      <div className="flex gap-2">
                        {isAdmin && d.billing?.portal_enabled && (
                          <ActionButton variant="ghost" disabled={billingBusy === 'portal'} onClick={openBillingPortal}>
                            {billingBusy === 'portal' ? 'Opening…' : 'Manage Billing & Invoices'}
                          </ActionButton>
                        )}
                        {isAdmin && d.billing?.mode !== 'saas' && (
                          <ActionButton variant="ghost" onClick={() => switchSection('licensing')}>Activate License Key</ActionButton>
                        )}
                      </div>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                      <MetricCard
                        variant="compact"
                        label="Enrolled Agents"
                        value={`${d.billing?.usage?.agent_count ?? d.license?.agents_used ?? 0} / ${
                          (d.billing?.mode === 'saas' ? d.billing?.subscription?.max_agents : d.license?.agents_total) === -1
                            ? 'Unlimited'
                            : (d.billing?.mode === 'saas' ? (d.billing?.subscription?.max_agents ?? 10) : (d.license?.agents_total ?? 10))
                        }`}
                      />
                      <MetricCard
                        variant="compact"
                        label="Active Users"
                        value={`${d.billing?.usage?.user_count ?? d.license?.seats_used ?? 0} / ${
                          (d.billing?.mode === 'saas' ? d.billing?.subscription?.max_users : d.license?.seats_total) === -1
                            ? 'Unlimited'
                            : (d.billing?.mode === 'saas' ? (d.billing?.subscription?.max_users ?? 3) : (d.license?.seats_total ?? 3))
                        }`}
                      />
                      <MetricCard variant="compact" label="Active IOCs" value={d.billing?.usage?.ioc_count ?? 0} />
                    </div>
                  </SectionCard>

                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
                    {[...(d.plans ?? [])]
                      .filter((p: any) => p.name !== 'trial')
                      .sort((a: any, b: any) => {
                        const order: Record<string, number> = { community: 0, starter: 1, growth: 2, pro: 3, enterprise: 4 };
                        return (order[a.name] ?? 99) - (order[b.name] ?? 99);
                      })
                      .map((p: any) => {
                      const isCurrent = d.billing?.mode === 'saas'
                        ? d.billing?.subscription?.plan_name === p.name
                        : d.license?.tier === p.name;
                      return (
                        <SectionCard key={p.name} className="flex flex-col justify-between">
                          <div>
                            <div className="flex items-center justify-between mb-1">
                              <span style={{ fontWeight: 700, fontSize: 15, color: 'var(--text-1)' }}>{p.display_name}</span>
                              {isCurrent && pill('active')}
                            </div>
                            <div style={{ fontSize: 22, fontWeight: 700, color: 'var(--accent)', margin: '8px 0' }}>
                              {p.name === 'enterprise' ? 'Custom' : `$${p.price_monthly}/mo`}
                            </div>
                            <ul style={{ fontSize: 12, color: 'var(--text-2)', listStyle: 'none', padding: 0, margin: '8px 0 16px', display: 'flex', flexDirection: 'column', gap: 4 }}>
                              <li>• {p.max_agents === -1 ? 'Unlimited agents' : `Up to ${p.max_agents} agents`}</li>
                              <li>• {p.max_users === -1 ? 'Unlimited users' : `Up to ${p.max_users} users`}</li>
                            </ul>
                          </div>
                          {isAdmin && (p.name === 'enterprise' ? (
                            <ActionButton variant="ghost" disabled={billingBusy === 'enterprise'} onClick={() => startCheckout('enterprise')}>
                              Contact Sales
                            </ActionButton>
                          ) : (
                            <ActionButton
                              variant={isCurrent ? 'ghost' : 'primary'}
                              disabled={isCurrent || billingBusy === p.name}
                              onClick={() => startCheckout(p.name)}
                            >
                              {isCurrent ? 'Current Plan' : billingBusy === p.name ? 'Redirecting…' : d.billing?.checkout_enabled ? `Upgrade to ${p.display_name}` : `Request ${p.display_name}`}
                            </ActionButton>
                          ))}
                        </SectionCard>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* ════════════════════════ BACKUP & RECOVERY ════════════ */}
              {section === 'backup' && (
                <div>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>Backup & Recovery</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Configure automated backups and view restore points.</p>
                  {!canManageBackups ? (
                    <SectionCard title="Platform Administrator Required">
                      <p style={{ fontSize: 13, color: 'var(--text-2)', lineHeight: 1.6 }}>
                        Encrypted PostgreSQL backups cover the entire Xcloak instance and require a <strong>Platform Administrator</strong> account. Sign in with the primary instance administrator account created during first-time setup (or run <code className="px-1.5 py-0.5 rounded bg-[var(--bg-subtle)] text-xs">sudo xcloak-setup backup</code> on the server) to manage backups and restore points.
                      </p>
                    </SectionCard>
                  ) : (
                  <>
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 mb-5">
                    <SectionCard title="Backup Configuration" padded={false}>
                      <div className="px-4">
                        <Field label="Automated Backups">
                          <Toggle value={backupCfg.enabled ?? true} onChange={v => setBackupCfg({ ...backupCfg, enabled: v })} />
                        </Field>
                        <Field label="Schedule">
                          <select id="settings-backup-schedule" name="backup_schedule_type" className="g-select" value={backupCfg.schedule_type ?? 'daily'} onChange={e => setBackupCfg({ ...backupCfg, schedule_type: e.target.value })} style={{ width: 140 }}>
                            <option value="hourly">Hourly</option>
                            <option value="daily">Daily</option>
                            <option value="weekly">Weekly</option>
                          </select>
                        </Field>
                        <Field label="Backup Time (UTC)">
                          <input id="settings-backup-time" name="backup_schedule_time" className="g-input" type="time" value={backupCfg.schedule_time ?? '02:00'} onChange={e => setBackupCfg({ ...backupCfg, schedule_time: e.target.value })} style={{ width: 120 }} />
                        </Field>
                        <Field label="Retention (days)">
                          <input id="settings-backup-retention" name="backup_retention_days" className="g-input" type="number" min={1} max={365} value={backupCfg.retention_days ?? 30} onChange={e => setBackupCfg({ ...backupCfg, retention_days: parseInt(e.target.value) })} style={{ width: 100 }} />
                        </Field>
                        <Field label="Encryption">
                          <Toggle value={backupCfg.encrypt ?? true} onChange={v => setBackupCfg({ ...backupCfg, encrypt: v })} />
                        </Field>
                        <div style={{ borderBottom: backupCfg.storage && backupCfg.storage !== 'local' ? '1px solid var(--border)' : 'none' }}>
                          <Field label="Storage">
                            <select id="settings-backup-storage" name="backup_storage" className="g-select" value={backupCfg.storage ?? 'local'} onChange={e => setBackupCfg({ ...backupCfg, storage: e.target.value })} style={{ width: 170 }}>
                              <option value="local">Local Server</option>
                              <option value="s3">AWS S3 / R2 / MinIO</option>
                              <option value="gcs">Google Cloud Storage</option>
                              <option value="azure">Azure Blob Storage</option>
                            </select>
                          </Field>
                        </div>
                        {(backupCfg.storage === 's3' || backupCfg.storage === 'gcs') && (
                          <div className="py-3 space-y-2.5" style={{ borderBottom: '1px solid var(--border)' }}>
                            <p style={{ fontSize: 11, color: 'var(--text-3)' }}>
                              {backupCfg.storage === 's3'
                                ? 'Supports AWS S3 and any S3-compatible object store (Cloudflare R2, MinIO, Wasabi, Spaces). Secrets are encrypted at rest with AES-256-GCM.'
                                : 'Uses Google Cloud Storage S3-compatible Interoperability HMAC keys (Cloud Storage → Settings → Interoperability).'}
                            </p>
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                              <div>
                                <label className="block text-[11px] font-medium mb-1" style={{ color: 'var(--text-3)' }}>Bucket Name *</label>
                                <input className="g-input w-full text-xs" placeholder="my-xcloak-backups"
                                  value={backupCfg.s3_bucket ?? ''} onChange={e => setBackupCfg({ ...backupCfg, s3_bucket: e.target.value })} />
                              </div>
                              <div>
                                <label className="block text-[11px] font-medium mb-1" style={{ color: 'var(--text-3)' }}>
                                  {backupCfg.storage === 's3' ? 'Region' : 'Region (auto)'}
                                </label>
                                <input className="g-input w-full text-xs" placeholder={backupCfg.storage === 's3' ? 'us-east-1' : 'auto'}
                                  value={backupCfg.storage_region ?? (backupCfg.storage === 'gcs' ? 'auto' : 'us-east-1')}
                                  onChange={e => setBackupCfg({ ...backupCfg, storage_region: e.target.value })} />
                              </div>
                              <div>
                                <label className="block text-[11px] font-medium mb-1" style={{ color: 'var(--text-3)' }}>Key Prefix</label>
                                <input className="g-input w-full text-xs" placeholder="xcloak-backups"
                                  value={backupCfg.storage_prefix ?? 'xcloak-backups'} onChange={e => setBackupCfg({ ...backupCfg, storage_prefix: e.target.value })} />
                              </div>
                              <div>
                                <label className="block text-[11px] font-medium mb-1" style={{ color: 'var(--text-3)' }}>
                                  {backupCfg.storage === 's3' ? 'Custom Endpoint (optional, R2/MinIO)' : 'GCS Endpoint (default)'}
                                </label>
                                <input className="g-input w-full text-xs" placeholder={backupCfg.storage === 's3' ? 'https://<account>.r2.cloudflarestorage.com' : 'https://storage.googleapis.com'}
                                  value={backupCfg.storage_endpoint ?? ''} onChange={e => setBackupCfg({ ...backupCfg, storage_endpoint: e.target.value })} />
                              </div>
                              <div>
                                <label className="block text-[11px] font-medium mb-1" style={{ color: 'var(--text-3)' }}>
                                  {backupCfg.storage === 's3' ? 'Access Key ID *' : 'GCS HMAC Access Key *'}
                                </label>
                                <input className="g-input w-full text-xs font-mono" placeholder={backupCfg.storage === 's3' ? 'AKIA...' : 'GOOG1E...'}
                                  value={backupCfg.storage_access_key ?? ''} onChange={e => setBackupCfg({ ...backupCfg, storage_access_key: e.target.value })} />
                              </div>
                              <div>
                                <label className="block text-[11px] font-medium mb-1" style={{ color: 'var(--text-3)' }}>
                                  {backupCfg.storage === 's3' ? 'Secret Access Key' : 'GCS HMAC Secret'}
                                  {backupCfg.storage_secret_masked ? ` (saved: ${backupCfg.storage_secret_masked})` : ' *'}
                                </label>
                                <input className="g-input w-full text-xs font-mono" type="password"
                                  placeholder={backupCfg.storage_secret_masked ? 'Leave blank to keep saved secret' : 'Enter secret key'}
                                  value={backupCfg.storage_secret ?? ''} onChange={e => setBackupCfg({ ...backupCfg, storage_secret: e.target.value })} />
                              </div>
                            </div>
                          </div>
                        )}
                        {backupCfg.storage === 'azure' && (
                          <div className="py-3 space-y-2.5" style={{ borderBottom: '1px solid var(--border)' }}>
                            <p style={{ fontSize: 11, color: 'var(--text-3)' }}>
                              Paste an Azure Storage Container SAS URL with Read &amp; Write permissions. Stored encrypted at rest with AES-256-GCM.
                            </p>
                            <div>
                              <label className="block text-[11px] font-medium mb-1" style={{ color: 'var(--text-3)' }}>
                                Container SAS URL {backupCfg.storage_sas_masked ? `(saved: ${backupCfg.storage_sas_masked})` : '*'}
                              </label>
                              <input className="g-input w-full text-xs font-mono" type="password"
                                placeholder={backupCfg.storage_sas_masked ? 'Leave blank to keep saved SAS URL' : 'https://<account>.blob.core.windows.net/<container>?sv=...'}
                                value={backupCfg.storage_sas_url ?? ''} onChange={e => setBackupCfg({ ...backupCfg, storage_sas_url: e.target.value })} />
                            </div>
                            <div>
                              <label className="block text-[11px] font-medium mb-1" style={{ color: 'var(--text-3)' }}>Blob Prefix</label>
                              <input className="g-input w-full text-xs" placeholder="xcloak-backups"
                                value={backupCfg.storage_prefix ?? 'xcloak-backups'} onChange={e => setBackupCfg({ ...backupCfg, storage_prefix: e.target.value })} />
                            </div>
                          </div>
                        )}
                        <div className="flex flex-wrap gap-2.5 mt-4 pb-4">
                          <ActionButton variant="primary" icon={Save} onClick={saveBackupCfg} disabled={saving}>Save Config</ActionButton>
                          {backupCfg.storage && backupCfg.storage !== 'local' && (
                            <ActionButton variant="ghost" icon={Send} onClick={testBackupStorage}>Test Connection</ActionButton>
                          )}
                          <ActionButton variant="ghost" icon={RefreshCw} onClick={triggerBackup}>Backup Now</ActionButton>
                        </div>
                      </div>
                    </SectionCard>

                    <SectionCard title="Restore Points">
                      {(d.backups ?? []).slice(0, 6).map((b: any, i: number) => (
                        <div key={i} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 0', borderBottom: '1px solid var(--border)' }}>
                          <div>
                            <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--text-1)' }}>
                              {b.created_at ? new Date(b.created_at).toLocaleString() : ''}
                            </div>
                            <div style={{ fontSize: 11, color: 'var(--text-3)' }}>
                              {b.backup_type} · {b.size_human ?? b.size_bytes} · {b.duration_secs}s
                            </div>
                          </div>
                          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                            {pill(b.status)}
                            {b.local_downloadable && (
                              <ActionButton variant="ghost" icon={Download} style={{ fontSize: 11, padding: '4px 10px' }}
                                onClick={() => window.open(stteAPI.downloadBackupUrl(b.backup_id), '_blank', 'noopener,noreferrer')}>
                                Download
                              </ActionButton>
                            )}
                            <ActionButton variant="ghost" icon={RotateCcw} style={{ fontSize: 11, padding: '4px 10px' }}
                              onClick={() => flash('Run `sudo xcloak-setup restore <backup-dir>` on the host server to restore safely into a clean database.')}>
                              CLI Restore Info
                            </ActionButton>
                          </div>
                        </div>
                      ))}
                      {!d.backups?.length && <EmptyState title="No backup history" />}
                    </SectionCard>
                  </div>

                  <SectionCard title="Backup History" padded={false}>
                    <DataTable<any>
                      rows={d.backups ?? []}
                      rowKey={(b: any, i: number) => b.backup_id ?? i}
                      emptyState={<EmptyState title="No backups yet" message={'Click "Backup Now" to create the first one'} />}
                      columns={[
                        { key: 'backup_id', header: 'Backup ID', render: (b: any) => <span style={{ fontFamily: 'monospace', fontSize: 12 }}>{b.backup_id}</span> },
                        { key: 'backup_type', header: 'Type', render: (b: any) => pill(b.backup_type) },
                        { key: 'storage_path', header: 'Destination', render: (b: any) => <span className="font-mono text-[11px]" style={{ color: 'var(--text-2)' }}>{b.storage_path || 'local'}</span> },
                        { key: 'size', header: 'Size', render: (b: any) => <span style={{ fontSize: 12 }}>{b.size_human ?? b.size_bytes}</span> },
                        { key: 'duration_secs', header: 'Duration', render: (b: any) => <span style={{ fontSize: 12 }}>{b.duration_secs}s</span> },
                        { key: 'status', header: 'Status', render: (b: any) => pill(b.status) },
                        { key: 'triggered_by', header: 'Triggered By', render: (b: any) => <span style={{ fontSize: 12 }}>{b.triggered_by}</span> },
                        { key: 'created_at', header: 'Time', render: (b: any) => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{b.created_at ? new Date(b.created_at).toLocaleString() : ''}</span> },
                      ]}
                    />
                  </SectionCard>
                  </>
                  )}
                </div>
              )}

              {/* ════════════════════════ API MANAGEMENT ════════════════ */}
              {section === 'api-management' && (
                <APIKeyManagement canCreate={user?.role === 'admin' && user.id > 0}
                  roles={userRoles} />
              )}

              {/* ════════════════════════ UPDATES ════════════════════════ */}
              {section === 'updates' && (
                <div style={{ maxWidth: 700 }}>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>Updates</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Version management and platform update history.</p>

                  <SectionCard className="mb-5">
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 16, flexWrap: 'wrap', marginBottom: 16 }}>
                      <div>
                        <div style={{ fontWeight: 700, fontSize: 20, color: 'var(--text-1)' }}>v{d.updates?.current_version ?? '1.0.1'}</div>
                        <div style={{ fontSize: 13, color: 'var(--text-3)', marginTop: 2 }}>Current Version — {pill(d.updates?.channel ?? 'stable')}</div>
                      </div>
                      <div style={{ textAlign: 'right' }}>
                        {d.updates?.update_available ? (
                          <ActionButton variant="primary" icon={Download} onClick={() => {
                            const url = safeExternalUrl(d.updates?.release_url, 'https://github.com/The-Abhishek1/XCLOAK-SECURITY-SUITE/releases');
                            if (url) window.open(url, '_blank', 'noopener,noreferrer');
                          }}>
                            Release Notes v{d.updates?.latest_version}
                          </ActionButton>
                        ) : (
                          <div className="flex items-center gap-1.5 justify-end" style={{ fontSize: 13, color: d.updates?.check_status === 'offline' ? 'var(--text-3)' : 'var(--green)', fontWeight: 600 }}>
                            <CheckCircle2 className="h-3.5 w-3.5" />
                            {d.updates?.check_status === 'offline' ? 'Offline / Air-gapped' : d.updates?.check_status === 'disabled' ? 'Checks disabled' : 'Up to date'}
                          </div>
                        )}
                        <ActionButton variant="ghost" icon={RefreshCw} onClick={checkUpdates} style={{ marginTop: 8, display: 'flex', width: '100%', justifyContent: 'center' }}>Check for Updates</ActionButton>
                      </div>
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-3)' }}>
                      Last checked: {d.updates?.last_checked ? new Date(d.updates.last_checked).toLocaleString() : '—'}
                    </div>
                  </SectionCard>

                  <SectionCard title="Upgrade Server (Host CLI)" className="mb-5">
                    <p style={{ fontSize: 12, color: 'var(--text-2)', marginBottom: 12 }}>
                      For security, Xcloak containers never mount the host Docker socket. Upgrades run safely from the host with SHA-256 verification and an automatic pre-upgrade backup.
                    </p>
                    <div className="space-y-3">
                      <div>
                        <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-3)', marginBottom: 4 }}>One-command manual upgrade</div>
                        <div className="flex items-center gap-2 rounded-lg px-3 py-2" style={{ background: 'var(--bg-0)', border: '1px solid var(--border)' }}>
                          <code className="text-xs font-mono flex-1 overflow-x-auto" style={{ color: 'var(--accent)' }}>
                            {d.updates?.upgrade_command ?? 'sudo xcloak-setup upgrade'}
                          </code>
                          <button type="button" className="g-btn g-btn-ghost text-xs py-1 px-2"
                            onClick={() => { navigator.clipboard.writeText(d.updates?.upgrade_command ?? 'sudo xcloak-setup upgrade'); flash('Upgrade command copied.'); }}>
                            <Copy className="h-3 w-3" /> Copy
                          </button>
                        </div>
                      </div>
                      <div>
                        <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--text-3)', marginBottom: 4 }}>Optional automatic weekly upgrades (host systemd timer)</div>
                        <div className="flex items-center gap-2 rounded-lg px-3 py-2" style={{ background: 'var(--bg-0)', border: '1px solid var(--border)' }}>
                          <code className="text-xs font-mono flex-1 overflow-x-auto" style={{ color: 'var(--text-1)' }}>
                            {d.updates?.auto_update_command ?? 'sudo xcloak-setup auto-update enable'}
                          </code>
                          <button type="button" className="g-btn g-btn-ghost text-xs py-1 px-2"
                            onClick={() => { navigator.clipboard.writeText(d.updates?.auto_update_command ?? 'sudo xcloak-setup auto-update enable'); flash('Auto-update command copied.'); }}>
                            <Copy className="h-3 w-3" /> Copy
                          </button>
                        </div>
                      </div>
                    </div>
                  </SectionCard>

                  <SectionCard title="Release History" padded={false}>
                    <DataTable<any>
                      rows={d.updates?.history ?? []}
                      rowKey={(u: any, i: number) => i}
                      emptyState={<EmptyState title="No update history" />}
                      columns={[
                        { key: 'version', header: 'Version', render: (u: any) => <span style={{ fontFamily: 'monospace', fontWeight: 600, color: 'var(--accent)' }}>v{u.version}</span> },
                        { key: 'release_type', header: 'Type', render: (u: any) => pill(u.release_type) },
                        { key: 'title', header: 'Title', render: (u: any) => <span style={{ fontSize: 13 }}>{u.title}</span> },
                        { key: 'applied_by', header: 'Applied By', render: (u: any) => <span style={{ fontSize: 12 }}>{u.applied_by ?? '—'}</span> },
                        { key: 'created_at', header: 'Date', render: (u: any) => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{u.created_at ? new Date(u.created_at).toLocaleDateString() : ''}</span> },
                      ]}
                    />
                  </SectionCard>
                </div>
              )}

              {/* ════════════════════════ LICENSING ═════════════════════ */}
              {section === 'licensing' && (
                <div style={{ maxWidth: 700 }}>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>Licensing</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Manage your Xcloak license, tier, and seat usage.</p>

                  <SectionCard className="mb-5">
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
                      <div>
                        <div style={{ fontSize: 22, fontWeight: 700, color: 'var(--text-1)', textTransform: 'capitalize' }}>
                          {d.license?.tier ?? 'Community'} Edition
                        </div>
                        <div style={{ fontSize: 13, color: 'var(--text-3)', marginTop: 2 }}>
                          {d.license?.is_trial ? 'Trial' : 'Licensed'} · Support: {d.license?.support_tier ?? 'community'}
                        </div>
                      </div>
                      {pill(d.license?.tier ?? 'community')}
                    </div>

                    <div className="grid grid-cols-2 gap-3 mb-4">
                      {[
                        { label: 'Seats Used',     value: `${d.license?.seats_used ?? 0} / ${d.license?.seats_total === -1 ? 'Unlimited' : (d.license?.seats_total ?? 3)}` },
                        { label: 'Agents Used',    value: `${d.license?.agents_used ?? 0} / ${d.license?.agents_total === -1 ? 'Unlimited' : (d.license?.agents_total ?? 10)}` },
                        { label: 'Valid From',     value: d.license?.valid_from ? new Date(d.license.valid_from).toLocaleDateString() : '—' },
                        { label: 'Valid Until',    value: d.license?.valid_until ? new Date(d.license.valid_until).toLocaleDateString() : '—' },
                        { label: 'Issued To',      value: d.license?.issued_to ?? '—' },
                        { label: 'Enforcement',    value: d.license?.enforcement ? (d.license?.valid ? 'Verified' : d.license?.in_grace_period ? `Grace (${d.license.grace_days_left}d)` : 'Community cap') : 'Unrestricted' },
                      ].map((item, i) => (
                        <MetricCard key={i} variant="compact" label={item.label} value={item.value} />
                      ))}
                    </div>

                    {d.license?.features && (
                      <div>
                        <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-2)', marginBottom: 8 }}>Enabled Features</div>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          {(Array.isArray(d.license.features) ? d.license.features :
                            JSON.parse(d.license.features || '[]')).map((f: string, i: number) => (
                            <span key={i} style={{ background: 'var(--accent-glow)', color: 'var(--accent)', border: '1px solid var(--accent-border)', borderRadius: 4, padding: '2px 8px', fontSize: 11 }}>{f}</span>
                          ))}
                        </div>
                      </div>
                    )}
                  </SectionCard>

                  {isAdmin && (
                    <SectionCard title="Activate License Key">
                      <div className="flex gap-2.5">
                        <input id="settings-license-key" name="license_key" className="g-input" placeholder="xlk_v1.<signed-claim>.<signature>" value={licKey} onChange={e => setLicKey(e.target.value)} style={{ flex: 1, fontFamily: 'monospace' }} />
                        <ActionButton variant="primary" icon={CheckCircle2} disabled={activating || !licKey} onClick={activateLicense}>
                          {activating ? 'Activating…' : 'Activate'}
                        </ActionButton>
                      </div>
                      <p style={{ fontSize: 12, color: 'var(--text-3)', marginTop: 10 }}>
                        Paste your signed <code>xlk_v1.*</code> key to activate offline, or email <a href="mailto:sales@xcloak.tech" style={{ color: 'var(--accent)' }}>sales@xcloak.tech</a> to purchase a self-hosted commercial license.
                      </p>
                    </SectionCard>
                  )}
                </div>
              )}

              {/* ════════════════════════ AUDIT TRAIL ════════════════════ */}
              {section === 'audit' && (
                <div>
                  <h2 style={{ fontSize: 16, fontWeight: 700, color: 'var(--text-1)', marginBottom: 4 }}>Audit Trail</h2>
                  <p style={{ color: 'var(--text-3)', fontSize: 13, marginBottom: 'var(--space-6)' }}>Complete history of all platform configuration changes and administrative actions.</p>

                  <SectionCard title="Settings Changes" padded={false} className="mb-5">
                    <DataTable<any>
                      rows={d.stteAudit ?? []}
                      rowKey={(e: any, i: number) => i}
                      emptyState={<EmptyState title="No settings changes recorded" />}
                      columns={[
                        { key: 'created_at', header: 'Time', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{e.created_at ? new Date(e.created_at).toLocaleString() : ''}</span> },
                        { key: 'action', header: 'Action', render: (e: any) => pill((e.action ?? '').replace(/_/g, ' ')) },
                        { key: 'section', header: 'Section', render: (e: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{e.section}</span> },
                        { key: 'actor', header: 'Actor', render: (e: any) => <span style={{ fontSize: 12, fontWeight: 600 }}>{e.actor}</span> },
                        { key: 'details', header: 'Details', render: (e: any) => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{e.details ?? '—'}</span> },
                      ]}
                    />
                  </SectionCard>

                  <SectionCard title="Platform Audit Log" padded={false}>
                    <DataTable<any>
                      rows={(d.auditLogs ?? []).slice(0, 50)}
                      rowKey={(e: any, i: number) => i}
                      emptyState={<EmptyState title="No audit logs" />}
                      columns={[
                        { key: 'created_at', header: 'Time', render: (e: any) => <span style={{ fontSize: 11, color: 'var(--text-3)', whiteSpace: 'nowrap' }}>{e.created_at ? new Date(e.created_at).toLocaleString() : ''}</span> },
                        { key: 'action', header: 'Action', render: (e: any) => <span style={{ fontSize: 12 }}>{e.action}</span> },
                        { key: 'actor', header: 'Actor', render: (e: any) => <span style={{ fontSize: 12, fontWeight: 600 }}>{e.username ?? e.actor ?? e.performed_by}</span> },
                        { key: 'target', header: 'Target', render: (e: any) => <span style={{ fontSize: 12, color: 'var(--text-2)' }}>{e.target ?? e.object_id ?? '—'}</span> },
                        { key: 'ip_address', header: 'IP', render: (e: any) => <span style={{ fontSize: 12, color: 'var(--text-3)' }}>{e.ip_address ?? '—'}</span> },
                      ]}
                    />
                  </SectionCard>
                </div>
              )}
            </>
          )}
        </div>
      </div>
      {confirmAction && (
        <Modal
          open={Boolean(confirmAction)}
          title={confirmAction.title}
          onClose={() => setConfirmAction(null)}
          maxWidth={440}
          footer={
            <>
              <button type="button" className="g-btn g-btn-ghost text-xs" onClick={() => setConfirmAction(null)}>Cancel</button>
              <button type="button" className="g-btn g-btn-danger text-xs" onClick={() => { const fn = confirmAction.run; setConfirmAction(null); fn(); }}>
                {confirmAction.cta}
              </button>
            </>
          }>
          <p className="text-xs" style={{ color: 'var(--text-2)' }}>{confirmAction.body}</p>
        </Modal>
      )}
    </RootLayout>
  );
}

function StarterPackCard({
  flash,
  fail,
  canManage,
}: {
  flash: (msg: string) => void;
  fail: (err: any, fallback: string) => void;
  canManage: boolean;
}) {
  const [status, setStatus] = useState<OnboardingChecklistStatus | null>(null);
  const [loadingPack, setLoadingPack] = useState(false);

  const loadStatus = useCallback(() => {
    onboardingAPI.getStatus().then(r => setStatus(r.data)).catch(() => null);
  }, []);

  useEffect(() => { loadStatus(); }, [loadStatus]);

  const handleLoad = async () => {
    setLoadingPack(true);
    try {
      const r = await onboardingAPI.loadStarterPack();
      if (r.data?.status) setStatus(r.data.status);
      else loadStatus();
      flash(r.data?.message || 'Built-in starter security packs loaded.');
    } catch (e) {
      fail(e, 'Failed to load starter packs.');
    } finally {
      setLoadingPack(false);
    }
  };

  const c = status?.counts;
  return (
    <div style={{ marginTop: 24 }}>
      <SectionCard
        title="Built-in Starter Security Packs"
        subtitle="Safe starter rules, threat intelligence feeds, hunting queries, and disabled draft playbooks & firewall templates."
      >
        <p style={{ fontSize: 12.5, color: 'var(--text-2)', marginBottom: 14, lineHeight: 1.55 }}>
          New installations load these automatically on first setup. Re-running is idempotent and safe —
          SOAR playbooks and firewall baselines are always added <strong>disabled</strong> so no traffic is blocked and no host is isolated until you review and enable them.
        </p>
        {c && (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 mb-4">
            {[
              ['Sigma Rules', c.sigma_rules],
              ['YARA Rules', c.yara_rules],
              ['Correlation', c.correlation_rules],
              ['Threat Actors', c.threat_actors],
              ['Threat Feeds', c.threat_feeds],
              ['Hunt Templates', c.hunt_templates],
              ['Playbooks', c.playbooks],
              ['Firewall Rules', c.firewall_rules],
            ].map(([label, val]) => (
              <div
                key={String(label)}
                className="rounded-lg px-3 py-2"
                style={{ background: 'var(--bg-0)', border: '1px solid var(--border)' }}
              >
                <div style={{ fontSize: 10.5, color: 'var(--text-3)' }}>{label}</div>
                <div style={{ fontSize: 15, fontWeight: 700, color: 'var(--text-1)' }} className="tabular-nums">
                  {val}
                </div>
              </div>
            ))}
          </div>
        )}
        <div className="flex flex-wrap items-center gap-2">
          {canManage && (
            <ActionButton variant="primary" icon={Sparkles} onClick={handleLoad} loading={loadingPack}>
              Load / Sync Starter Packs
            </ActionButton>
          )}
          <ActionButton
            variant="ghost"
            icon={RotateCcw}
            onClick={() => {
              localStorage.removeItem('xcloak-onboarding-tour-done');
              localStorage.removeItem('xcloak-getting-started-dismissed');
              window.dispatchEvent(new CustomEvent('xcloak:start-onboarding-tour'));
            }}
          >
            Replay Onboarding Tour
          </ActionButton>
        </div>
      </SectionCard>
    </div>
  );
}
