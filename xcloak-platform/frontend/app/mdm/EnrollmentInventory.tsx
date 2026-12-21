import { useEffect, useState } from 'react';
import Link from 'next/link';
import { isAxiosError } from 'axios';
import { ActionButton, DataTable, EmptyState, MetricCard, Modal, SectionCard } from '@/components/design-system';
import { useUser } from '@/context/UserContext';
import { mdmAPI, type EnrolledDevice, type MDMAppSnapshot, type MDMCommandRecord } from '@/lib/api';
import { showToast } from '@/lib/toast';
import {
  Battery, Cpu, HardDrive, KeyRound, Lock, Plus, RefreshCw, Shield, Smartphone, Trash2, Copy, Wifi,
} from 'lucide-react';

const appSnapshotOverdueMs = 60 * 60_000;

const refreshCommands = [
  { type: 'collect_posture', subject: 'Posture', button: 'Request posture refresh' },
  { type: 'collect_apps', subject: 'App inventory', button: 'Request app inventory' },
] as const;

function isActiveRefresh(record: MDMCommandRecord) {
  return refreshCommands.some(command => command.type === record.command_type) &&
    (record.status === 'pending' || record.status === 'sent');
}

const enrollmentActions = {
  block: {
    label: 'Block access',
    prompt: 'Pause this device’s access to Xcloak and cancel its pending and sent commands?',
    request: mdmAPI.blockDevice,
    variant: 'ghost' as const,
  },
  unblock: {
    label: 'Unblock access',
    prompt: 'Restore this device’s access to Xcloak using its existing credential?',
    request: mdmAPI.unblockDevice,
    variant: 'primary' as const,
  },
  unenroll: {
    label: 'Unenroll',
    prompt: 'Revoke this device’s Xcloak credential and cancel its pending and sent commands? Reconnecting requires a new enrollment grant.',
    request: mdmAPI.unenrollDevice,
    variant: 'danger' as const,
  },
};

function statusBadge(label: string) {
  const colors: Record<string, string> = {
    enrolled: '#22c55e', active: '#22c55e', acknowledged: '#22c55e', completed: '#22c55e',
    pending: '#eab308', sent: '#3b82f6',
    blocked: '#ef4444', failed: '#ef4444', timed_out: '#f97316',
    unenrolled: '#6b7280', cancelled: '#6b7280', revoked: '#6b7280',
  };
  const bg = colors[label?.toLowerCase()] ?? '#6b7280';
  return (
    <span style={{
      background: bg + '22', color: bg, border: `1px solid ${bg}44`,
      borderRadius: 4, padding: '2px 8px', fontSize: 11, fontWeight: 600,
      textTransform: 'uppercase', letterSpacing: 0.4, whiteSpace: 'nowrap', display: 'inline-block',
    }}>{(label || 'unknown').replace(/_/g, ' ')}</span>
  );
}

function boolBadge(val: boolean | undefined, trueLabel: string, falseLabel: string, goodWhenTrue = true) {
  if (val === undefined || val === null) {
    return <span style={{ fontSize: 12, color: 'var(--text-3)' }}>Unknown</span>;
  }
  const good = goodWhenTrue ? val : !val;
  const color = good ? '#22c55e' : '#ef4444';
  return (
    <span style={{
      background: color + '20', color, border: `1px solid ${color}44`,
      borderRadius: 4, padding: '2px 7px', fontSize: 11, fontWeight: 600,
    }}>{val ? trueLabel : falseLabel}</span>
  );
}

function deviceLabel(device: EnrolledDevice) {
  return device.device_name || device.model || `Device #${device.id}`;
}

function errorMessage(err: unknown, fallback: string) {
  return isAxiosError<{ error?: string }>(err) ? err.response?.data?.error || fallback : fallback;
}

export function AndroidAppInventory({ deviceId, refreshKey }: { deviceId: number; refreshKey: string }) {
  const [snapshot, setSnapshot] = useState<MDMAppSnapshot>();
  const [error, setError] = useState('');
  const [revision, setRevision] = useState(0);
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const pageSize = 25;

  useEffect(() => {
    let current = true;
    setSnapshot(undefined);
    setError('');
    setPage(0);
    mdmAPI.getAppSnapshot(deviceId).then(({ data }) => {
      if (current) setSnapshot(data);
    }).catch(err => {
      if (current) setError(errorMessage(err, 'Unable to load Android apps.'));
    });
    return () => { current = false; };
  }, [deviceId, refreshKey, revision]);

  const search = query.trim().toLowerCase();
  const matches = snapshot?.apps.filter(app =>
    app.package_name.toLowerCase().includes(search) || app.app_name.toLowerCase().includes(search),
  ) ?? [];
  const start = page * pageSize;

  return (
    <div className="mt-6 space-y-2">
      <h3 className="text-sm font-semibold">Android apps</h3>
      {error ? (
        <div role="alert">
          {error}{' '}<ActionButton onClick={() => setRevision(value => value + 1)}>Retry</ActionButton>
        </div>
      ) : (
        <>
          {snapshot?.captured_at && (
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="text-xs text-[var(--text-3)]">
                Received {new Date(snapshot.captured_at).toLocaleString()} · {snapshot.apps.length} packages
              </p>
              <input className="g-input" aria-label="Search Android apps" placeholder="Search name or package" value={query}
                onChange={event => { setQuery(event.target.value); setPage(0); }} />
            </div>
          )}
          <DataTable
            columns={[
              { key: 'app', header: 'App', render: (app: MDMAppSnapshot['apps'][number]) => <span className="font-medium">{app.app_name || app.package_name}</span> },
              { key: 'package', header: 'Package', render: app => <span className="font-mono text-xs text-[var(--text-2)]">{app.package_name}</span> },
              { key: 'version', header: 'Version', render: app => app.version || '—' },
              { key: 'installer', header: 'Installer', render: app => app.is_system_app ? 'System app' : app.installer || 'Unknown' },
            ]}
            rows={matches.slice(start, start + pageSize)}
            rowKey={app => app.id}
            loading={!snapshot}
            emptyState={<EmptyState title={snapshot?.captured_at ? 'No matching apps' : 'No app snapshot received'} />}
            footer={matches.length > pageSize && (
              <div className="flex flex-wrap items-center gap-3">
                <ActionButton disabled={page === 0} onClick={() => setPage(value => value - 1)}>Previous</ActionButton>
                <span>{start + 1}–{Math.min(start + pageSize, matches.length)} of {matches.length}</span>
                <ActionButton disabled={start + pageSize >= matches.length} onClick={() => setPage(value => value + 1)}>Next</ActionButton>
              </div>
            )}
          />
        </>
      )}
    </div>
  );
}

function EnrollmentTokensModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [tokens, setTokens] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [label, setLabel] = useState('');
  const [platform, setPlatform] = useState('android');
  const [maxUses, setMaxUses] = useState('5');
  const [creating, setCreating] = useState(false);
  const [newToken, setNewToken] = useState<string>('');

  const loadTokens = async () => {
    setLoading(true);
    try {
      const res = await mdmAPI.getTokens();
      const list = Array.isArray(res.data) ? res.data : (Array.isArray(res.data?.tokens) ? res.data.tokens : []);
      setTokens(list);
    } catch {
      setTokens([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (open) {
      setNewToken('');
      void loadTokens();
    }
  }, [open]);

  const createToken = async () => {
    if (!label.trim()) return;
    setCreating(true);
    try {
      const res = await mdmAPI.createToken(label.trim(), platform, Math.max(1, Number(maxUses) || 1));
      const tok = res.data?.token || res.data?.enrollment_token || '';
      setNewToken(tok);
      setLabel('');
      showToast('Enrollment token created', 'success');
      await loadTokens();
    } catch (err) {
      showToast(errorMessage(err, 'Failed to create enrollment token'), 'error');
    } finally {
      setCreating(false);
    }
  };

  const revokeToken = async (id: number) => {
    try {
      await mdmAPI.revokeToken(id);
      showToast('Enrollment token revoked', 'info');
      await loadTokens();
    } catch (err) {
      showToast(errorMessage(err, 'Failed to revoke token'), 'error');
    }
  };

  return (
    <Modal open={open} onClose={onClose} title="Mobile Enrollment Tokens" maxWidth={640}>
      <div className="space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-2">
          <input className="g-input sm:col-span-2" placeholder="Token label (e.g. Corp Android Fleet)" value={label}
            onChange={e => setLabel(e.target.value)} />
          <select className="g-input" value={platform} onChange={e => setPlatform(e.target.value)}>
            <option value="android">Android</option>
            <option value="any">Any Mobile</option>
          </select>
          <input className="g-input" type="number" min={1} max={1000} value={maxUses}
            onChange={e => setMaxUses(e.target.value)} placeholder="Max uses" title="Maximum uses" />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Link href="/agents/onboard" className="text-xs font-medium" style={{ color: 'var(--accent)', textDecoration: 'none' }}>
            Open full Mobile Onboarding Wizard →
          </Link>
          <ActionButton variant="primary" icon={Plus} disabled={creating || !label.trim()} onClick={createToken}>
            {creating ? 'Generating…' : 'Generate Token'}
          </ActionButton>
        </div>

        {newToken && (
          <div className="g-card space-y-2" style={{ padding: 12, borderColor: 'var(--accent-border)', background: 'var(--accent-glow)' }}>
            <div style={{ fontSize: 12, fontWeight: 600, color: 'var(--text-1)' }}>
              New enrollment token (shown once — copy now):
            </div>
            <div className="flex gap-2">
              <input className="g-input grow font-mono text-xs" readOnly value={newToken} onFocus={e => e.target.select()} />
              <ActionButton variant="primary" icon={Copy} onClick={() => {
                navigator.clipboard?.writeText(newToken);
                showToast('Token copied to clipboard', 'success');
              }}>Copy</ActionButton>
            </div>
          </div>
        )}

        <DataTable
          rows={tokens}
          rowKey={(t: any) => t.id ?? t.token_prefix}
          loading={loading}
          emptyState={<EmptyState title="No enrollment tokens" message="Generate a token above to enroll Android devices." />}
          columns={[
            { key: 'label', header: 'Label', render: (t: any) => <span className="font-medium">{t.label || 'Untitled'}</span> },
            { key: 'platform', header: 'Platform', render: (t: any) => t.platform || 'any' },
            { key: 'uses', header: 'Uses', render: (t: any) => `${t.use_count ?? t.uses ?? 0} / ${t.max_uses ?? '∞'}` },
            { key: 'status', header: 'Status', render: (t: any) => statusBadge(t.revoked ? 'revoked' : 'active') },
            { key: 'actions', header: '', render: (t: any) => !t.revoked ? (
              <ActionButton variant="ghost" icon={Trash2} style={{ fontSize: 11, color: '#ef4444' }}
                onClick={() => void revokeToken(t.id)}>Revoke</ActionButton>
            ) : null },
          ]}
        />
      </div>
    </Modal>
  );
}

export function EnrollmentInventory({ refresh }: { refresh: number }) {
  const [devices, setDevices] = useState<EnrolledDevice[]>([]);
  const [selectedId, setSelectedId] = useState<number>();
  const [now, setNow] = useState<number>();
  const { profile } = useUser();
  const canManage = profile?.can_manage_agents === true;
  const [loading, setLoading] = useState(true);
  const [listError, setListError] = useState('');
  const [actionError, setActionError] = useState('');
  const [queuedRefresh, setQueuedRefresh] = useState<{ deviceId: number; commandId: number; subject: string }>();
  const [busy, setBusy] = useState(false);
  const [recovery, setRecovery] = useState<{ token: string; expires_at: string }>();
  const [copied, setCopied] = useState(false);
  const [revision, setRevision] = useState(0);
  const [historyRevision, setHistoryRevision] = useState(0);
  const [history, setHistory] = useState<{ id: number; commands: MDMCommandRecord[]; error?: string }>();
  const [tokensModalOpen, setTokensModalOpen] = useState(false);
  const [confirmState, setConfirmState] = useState<{
    title: string;
    message: string;
    confirmLabel: string;
    variant: 'primary' | 'danger' | 'ghost';
    onConfirm: () => Promise<void>;
  } | null>(null);

  const selected = devices.find(device => device.id === selectedId);
  const canRequestRefresh = canManage && selected?.platform === 'android' && selected.status === 'enrolled' && !!selected.agent_id;

  useEffect(() => {
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 60_000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    let current = true;
    setLoading(true);
    setListError('');
    mdmAPI.getDevices().then(({ data }) => {
      if (current) setDevices(data.devices ?? []);
    }).catch(err => {
      if (current) setListError(errorMessage(err, 'Unable to load enrolled devices.'));
    }).finally(() => {
      if (current) setLoading(false);
    });
    return () => { current = false; };
  }, [refresh, revision]);

  useEffect(() => {
    if (selectedId === undefined) return;
    let current = true;
    setHistory(undefined);
    mdmAPI.getCommands(selectedId).then(({ data }) => {
      if (current) setHistory({ id: selectedId, commands: data.commands ?? [] });
    }).catch(err => {
      if (current) setHistory({ id: selectedId, commands: [], error: errorMessage(err, 'Unable to load command history.') });
    });
    return () => { current = false; };
  }, [selectedId, refresh, revision, historyRevision]);

  function selectDevice(device: EnrolledDevice) {
    setSelectedId(device.id);
    setRecovery(undefined);
    setCopied(false);
    setActionError('');
    setQueuedRefresh(undefined);
  }

  function promptEnrollmentChange(action: keyof typeof enrollmentActions) {
    if (!selected || busy || !canManage) return;
    const { label, prompt, request, variant } = enrollmentActions[action];
    setConfirmState({
      title: `${deviceLabel(selected)} — ${label}`,
      message: prompt,
      confirmLabel: label,
      variant,
      onConfirm: async () => {
        setBusy(true);
        setActionError('');
        try {
          const { data } = await request(selected.id);
          setDevices(previous => previous.map(device => device.id === selected.id ? { ...device, status: data.status } : device));
          setRevision(value => value + 1);
          showToast(`${deviceLabel(selected)}: ${label} succeeded`, 'success');
        } catch (err) {
          const msg = errorMessage(err, 'Unable to change device enrollment.');
          setActionError(msg);
          showToast(msg, 'error');
        } finally {
          setBusy(false);
        }
      },
    });
  }

  async function issueRecoveryGrant() {
    if (!selected || busy || !canManage) return;
    setBusy(true);
    setRecovery(undefined);
    setCopied(false);
    setActionError('');
    try {
      const { data } = await mdmAPI.createRecoveryGrant(selected.id);
      setRecovery(data);
      showToast('Recovery grant generated', 'success');
    } catch (err) {
      setActionError(errorMessage(err, 'Unable to issue a recovery grant.'));
    } finally {
      setBusy(false);
    }
  }

  async function requestRefresh(command: (typeof refreshCommands)[number]) {
    if (!selected || busy || !canRequestRefresh) return;
    setBusy(true);
    setActionError('');
    setQueuedRefresh(undefined);
    try {
      const { data } = await mdmAPI.queueCommand(selected.id, command.type);
      setQueuedRefresh({ deviceId: selected.id, commandId: data.command_id, subject: command.subject });
      setHistoryRevision(value => value + 1);
      showToast(`${command.subject} refresh queued (#${data.command_id})`, 'success');
    } catch (err) {
      const msg = errorMessage(err, `Unable to request ${command.subject.toLowerCase()}.`);
      setActionError(msg);
      showToast(msg, 'error');
      if (isAxiosError(err) && err.response?.status === 409) {
        setHistoryRevision(value => value + 1);
      }
    } finally {
      setBusy(false);
    }
  }

  function promptCancelRefresh(command: MDMCommandRecord) {
    if (!selected || busy || !canManage || !isActiveRefresh(command)) return;
    setConfirmState({
      title: `Cancel request #${command.id}`,
      message: `Cancel request #${command.id} on ${deviceLabel(selected)}? If the agent already received it, collection may still finish.`,
      confirmLabel: 'Cancel Request',
      variant: 'danger',
      onConfirm: async () => {
        setBusy(true);
        setActionError('');
        try {
          await mdmAPI.cancelRefresh(selected.id, command.id);
          showToast(`Cancelled request #${command.id}`, 'info');
        } catch (err) {
          setActionError(errorMessage(err, 'Unable to cancel the refresh.'));
        } finally {
          setHistoryRevision(value => value + 1);
          setBusy(false);
        }
      },
    });
  }

  async function copyRecoveryGrant() {
    if (!recovery) return;
    try {
      await navigator.clipboard.writeText(recovery.token);
      setCopied(true);
      showToast('Recovery grant copied', 'success');
    } catch {
      setActionError('Copy the selected grant text manually.');
    }
  }

  const currentHistory = history?.id === selectedId ? history : undefined;
  const requestedCommand = queuedRefresh?.deviceId === selectedId ? queuedRefresh : undefined;
  const requestedStatus = currentHistory?.commands.find(command => command.id === requestedCommand?.commandId)?.status;

  const activeCount = devices.filter(d => d.status === 'enrolled').length;
  const blockedCount = devices.filter(d => d.status === 'blocked').length;
  const scannedAppsTotal = devices.reduce((sum, d) => sum + (d.total_app_count || 0), 0);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <MetricCard label="Registered Devices" value={devices.length} color="var(--accent)" />
        <MetricCard label="Active Enrolled" value={activeCount} color="#22c55e" />
        <MetricCard label="Blocked" value={blockedCount} color={blockedCount > 0 ? '#ef4444' : 'var(--text-3)'} />
        <MetricCard label="Scanned Packages" value={scannedAppsTotal} color="#6366f1" />
      </div>

      <SectionCard
        title="Device enrollment"
        subtitle="Mobile devices enrolled directly with this Xcloak server."
        actions={canManage && (
          <div className="flex flex-wrap gap-2">
            <ActionButton variant="ghost" icon={KeyRound} onClick={() => setTokensModalOpen(true)}>
              Enrollment Tokens
            </ActionButton>
            <Link href="/agents/onboard" style={{
              display: 'inline-flex', alignItems: 'center', gap: 6,
              padding: '6px 12px', borderRadius: 6, fontSize: 12, fontWeight: 600,
              background: 'var(--accent)', color: '#fff', textDecoration: 'none',
            }}>
              <Smartphone className="h-3.5 w-3.5" /> Enroll Device
            </Link>
          </div>
        )}
      >
        {listError ? (
          <div role="alert">
            {listError}{' '}
            <ActionButton onClick={() => setRevision(value => value + 1)}>Retry</ActionButton>
          </div>
        ) : (
          <DataTable
            columns={[
              { key: 'device', header: 'Device', render: (device: EnrolledDevice) => (
                <ActionButton disabled={busy} onClick={e => { e.stopPropagation(); selectDevice(device); }}>
                  {deviceLabel(device)}
                </ActionButton>
              ) },
              { key: 'platform', header: 'Platform', render: device => [device.platform, device.os_version].filter(Boolean).join(' ') },
              { key: 'state', header: 'Enrollment', render: device => statusBadge(device.status) },
              { key: 'battery', header: 'Battery', render: device => device.battery_level != null ? `${device.battery_level}%${device.battery_charging ? ' (charging)' : ''}` : '—' },
              { key: 'check-in', header: 'Last check-in', render: device => device.last_check_in ? new Date(device.last_check_in).toLocaleString() : '—' },
              { key: 'app-snapshot', header: 'Android app inventory', render: device => {
                if (device.platform !== 'android') return '—';
                if (!device.app_snapshot_received_at) return 'Awaiting snapshot';
                const received = new Date(device.app_snapshot_received_at);
                const overdue = now !== undefined && now - received.getTime() >= appSnapshotOverdueMs;
                return (
                  <>
                    {overdue && device.status === 'enrolled' && <span className="mr-2 font-semibold text-amber-500">Overdue</span>}
                    <time dateTime={device.app_snapshot_received_at}>{received.toLocaleString()}</time>
                  </>
                );
              } },
            ]}
            rows={devices}
            rowKey={device => device.id}
            onRowClick={device => selectDevice(device)}
            loading={loading}
            emptyState={<EmptyState title="No registered devices" message="Generate an enrollment token or open the onboarding wizard to enroll your first Android device." />}
          />
        )}
      </SectionCard>

      {selected && !listError && (
        <SectionCard
          title={deviceLabel(selected)}
          subtitle={`Device #${selected.id}${(() => {
            const mfr = (selected.manufacturer || '').trim();
            const mod = (selected.model || '').trim();
            const hw = mfr && mod && mod.toLowerCase().startsWith(mfr.toLowerCase()) ? mod : [mfr, mod].filter(Boolean).join(' ');
            const plat = (selected.platform || '').trim();
            const osv = (selected.os_version || '').trim();
            const osLabel = plat && osv && osv.toLowerCase().startsWith(plat.toLowerCase()) ? osv : [plat, osv].filter(Boolean).join(' ');
            return `${hw ? ` · ${hw}` : ''}${osLabel ? ` · ${osLabel}` : ''}`;
          })()}`}
          actions={statusBadge(selected.status)}
        >
          {/* Live Hardware & Security Posture Grid */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mb-5">
            <div className="g-card" style={{ padding: 12, background: 'var(--bg-2)' }}>
              <div className="flex items-center gap-2 text-xs font-semibold mb-2" style={{ color: 'var(--text-2)' }}>
                <Shield className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} /> Security Posture
              </div>
              <div className="space-y-1.5 text-xs">
                <div className="flex justify-between items-center"><span style={{ color: 'var(--text-3)' }}>Encryption</span>{boolBadge(selected.is_encrypted, 'Encrypted', 'Unencrypted', true)}</div>
                <div className="flex justify-between items-center"><span style={{ color: 'var(--text-3)' }}>Screen Lock</span>{boolBadge(selected.has_passcode, 'Enabled', 'Disabled', true)}</div>
                <div className="flex justify-between items-center"><span style={{ color: 'var(--text-3)' }}>Biometrics</span>{boolBadge(selected.biometric_enrolled, 'Enrolled', 'Not set', true)}</div>
                <div className="flex justify-between items-center"><span style={{ color: 'var(--text-3)' }}>Root / Jailbreak</span>{boolBadge(selected.is_jailbroken, 'Detected', 'Clean', false)}</div>
              </div>
            </div>

            <div className="g-card" style={{ padding: 12, background: 'var(--bg-2)' }}>
              <div className="flex items-center gap-2 text-xs font-semibold mb-2" style={{ color: 'var(--text-2)' }}>
                <Lock className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} /> Attack Surface
              </div>
              <div className="space-y-1.5 text-xs">
                <div className="flex justify-between items-center"><span style={{ color: 'var(--text-3)' }}>Developer Mode</span>{boolBadge(selected.developer_mode_on, 'On', 'Off', false)}</div>
                <div className="flex justify-between items-center"><span style={{ color: 'var(--text-3)' }}>USB Debugging</span>{boolBadge(selected.usb_debugging_enabled, 'On', 'Off', false)}</div>
                <div className="flex justify-between items-center"><span style={{ color: 'var(--text-3)' }}>VPN Active</span>{boolBadge(selected.vpn_active, 'Connected', 'Inactive', true)}</div>
                <div className="flex justify-between items-center"><span style={{ color: 'var(--text-3)' }}>Security Patch</span><span style={{ color: 'var(--text-1)', fontWeight: 500 }}>{selected.security_patch_level || '—'}</span></div>
              </div>
            </div>

            <div className="g-card" style={{ padding: 12, background: 'var(--bg-2)' }}>
              <div className="flex items-center gap-2 text-xs font-semibold mb-2" style={{ color: 'var(--text-2)' }}>
                <HardDrive className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} /> Device Health
              </div>
              <div className="space-y-1.5 text-xs">
                <div className="flex justify-between items-center">
                  <span className="inline-flex items-center gap-1" style={{ color: 'var(--text-3)' }}><Battery className="h-3 w-3" /> Battery</span>
                  <span style={{ color: 'var(--text-1)', fontWeight: 500 }}>{selected.battery_level != null ? `${selected.battery_level}%${selected.battery_charging ? ' ⚡' : ''}` : '—'}</span>
                </div>
                <div className="flex justify-between items-center">
                  <span className="inline-flex items-center gap-1" style={{ color: 'var(--text-3)' }}><HardDrive className="h-3 w-3" /> Storage</span>
                  <span style={{ color: 'var(--text-1)', fontWeight: 500 }}>
                    {selected.storage_total_gb != null && selected.storage_free_gb != null
                      ? `${selected.storage_free_gb.toFixed(1)} GB free / ${selected.storage_total_gb.toFixed(0)} GB`
                      : '—'}
                  </span>
                </div>
                <div className="flex justify-between items-center">
                  <span className="inline-flex items-center gap-1" style={{ color: 'var(--text-3)' }}><Cpu className="h-3 w-3" /> RAM</span>
                  <span style={{ color: 'var(--text-1)', fontWeight: 500 }}>{selected.ram_total_mb ? `${(selected.ram_total_mb / 1024).toFixed(1)} GB` : '—'}</span>
                </div>
                <div className="flex justify-between items-center">
                  <span className="inline-flex items-center gap-1" style={{ color: 'var(--text-3)' }}><Wifi className="h-3 w-3" /> Network</span>
                  <span style={{ color: 'var(--text-1)', fontWeight: 500 }}>{selected.wifi_ssid || selected.network_type || '—'}</span>
                </div>
              </div>
            </div>
          </div>

          {canManage && selected.status !== 'unenrolled' && (
            <div className="mb-4 flex flex-wrap gap-2">
              {selected.status === 'blocked' ? (
                <ActionButton disabled={busy || loading} onClick={() => promptEnrollmentChange('unblock')}>Unblock access</ActionButton>
              ) : (
                <ActionButton disabled={busy || loading} onClick={() => promptEnrollmentChange('block')}>Block access</ActionButton>
              )}
              <ActionButton variant="danger" disabled={busy || loading} onClick={() => promptEnrollmentChange('unenroll')}>Unenroll</ActionButton>
            </div>
          )}
          {canManage && selected.status === 'unenrolled' && selected.platform === 'android' && selected.agent_id && !recovery && (
            <ActionButton className="mb-4" disabled={busy || loading} onClick={() => void issueRecoveryGrant()}>Issue recovery grant</ActionButton>
          )}
          {recovery && canManage && selected.status === 'unenrolled' && (
            <div className="mb-4 space-y-2 g-card" style={{ padding: 12, background: 'var(--bg-2)' }}>
              <p className="text-xs">Use this grant in the Android app to reconnect this record. It expires {new Date(recovery.expires_at).toLocaleString()} and can be used once.</p>
              <div className="flex flex-wrap gap-2">
                <input className="g-input grow font-mono text-xs" aria-label="Recovery grant" value={recovery.token} readOnly onFocus={event => event.target.select()} />
                <ActionButton onClick={() => void copyRecoveryGrant()}>{copied ? 'Copied' : 'Copy grant'}</ActionButton>
                <ActionButton variant="ghost" onClick={() => { setRecovery(undefined); setCopied(false); setActionError(''); }}>Hide grant</ActionButton>
              </div>
            </div>
          )}
          {actionError && <p role="alert" className="mb-3 text-sm text-red-500">{actionError}</p>}

          <h3 className="mb-2 text-sm font-semibold">Command history</h3>
          <div className="mb-2 flex flex-wrap gap-2">
            {canRequestRefresh && refreshCommands.map(command => (
              <ActionButton key={command.type}
                variant="primary"
                disabled={busy || loading || !currentHistory || !!currentHistory.error ||
                  currentHistory.commands.some(record => record.command_type === command.type && isActiveRefresh(record))}
                onClick={() => void requestRefresh(command)}>{command.button}</ActionButton>
            ))}
            <ActionButton variant="ghost" icon={RefreshCw} disabled={busy || loading} onClick={() => setRevision(value => value + 1)}>Reload device data</ActionButton>
          </div>
          {requestedCommand && (
            <p role="status" className="mb-2 text-xs text-[var(--text-2)]">
              {requestedCommand.subject} request #{requestedCommand.commandId} {requestedStatus === 'pending' ? 'queued' : requestedStatus ?? 'submitted'}.
            </p>
          )}
          {currentHistory?.error ? <p role="alert">{currentHistory.error}</p> : (
            <DataTable
              columns={[
                { key: 'type', header: 'Command', render: (command: MDMCommandRecord) => <span className="font-mono text-xs">{command.command_type}</span> },
                { key: 'status', header: 'Status', render: command => statusBadge(command.status) },
                { key: 'queued', header: 'Queued', render: command => new Date(command.queued_at).toLocaleString() },
                { key: 'result', header: 'Result details', render: command => command.error_msg || '—' },
                ...(canManage ? [{
                  key: 'actions', header: 'Actions', render: (command: MDMCommandRecord) => isActiveRefresh(command) && (
                    <ActionButton variant="ghost" disabled={busy || loading} onClick={() => promptCancelRefresh(command)}>
                      Cancel request #{command.id}
                    </ActionButton>
                  ),
                }] : []),
              ]}
              rows={currentHistory?.commands ?? []}
              rowKey={command => command.id}
              loading={!currentHistory}
              emptyState={<EmptyState title="No commands recorded" />}
            />
          )}
          {selected.platform === 'android' && <>
            <AndroidAppInventory key={selected.id} deviceId={selected.id} refreshKey={`${refresh}:${revision}`} />
            <p className="mt-2 text-xs text-[var(--text-3)]">{selected.last_app_scan_at
              ? `Last reported app scan: ${selected.total_app_count} packages · ${new Date(selected.last_app_scan_at).toLocaleString()}`
              : 'No app scan counts received'}</p>
          </>}
        </SectionCard>
      )}

      <EnrollmentTokensModal open={tokensModalOpen} onClose={() => setTokensModalOpen(false)} />

      <Modal open={!!confirmState} onClose={() => setConfirmState(null)} title={confirmState?.title} maxWidth={440}>
        {confirmState && (
          <div className="space-y-4">
            <p style={{ fontSize: 13, color: 'var(--text-2)', lineHeight: 1.5 }}>{confirmState.message}</p>
            <div className="flex justify-end gap-2">
              <ActionButton variant="ghost" onClick={() => setConfirmState(null)}>Cancel</ActionButton>
              <ActionButton variant={confirmState.variant} disabled={busy} onClick={async () => {
                const fn = confirmState.onConfirm;
                setConfirmState(null);
                await fn();
              }}>{confirmState.confirmLabel}</ActionButton>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
