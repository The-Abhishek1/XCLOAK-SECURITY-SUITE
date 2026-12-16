import { useEffect, useState } from 'react';
import { isAxiosError } from 'axios';
import { ActionButton, DataTable, EmptyState, SectionCard } from '@/components/design-system';
import { useUser } from '@/context/UserContext';
import { mdmAPI, type EnrolledDevice, type MDMAppSnapshot, type MDMCommandRecord } from '@/lib/api';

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
    prompt: 'Pause this device’s access to XCloak and cancel its pending and sent commands?',
    request: mdmAPI.blockDevice,
  },
  unblock: {
    label: 'Unblock access',
    prompt: 'Restore this device’s access to XCloak using its existing credential?',
    request: mdmAPI.unblockDevice,
  },
  unenroll: {
    label: 'Unenroll',
    prompt: 'Revoke this device’s XCloak credential and cancel its pending and sent commands? Reconnecting requires a new enrollment grant.',
    request: mdmAPI.unenrollDevice,
  },
};

function deviceLabel(device: EnrolledDevice) {
  return device.device_name || device.model || `Device #${device.id}`;
}

function errorMessage(err: unknown, fallback: string) {
  return isAxiosError<{ error?: string }>(err) ? err.response?.data?.error || fallback : fallback;
}

function AndroidAppInventory({ deviceId, refreshKey }: { deviceId: number; refreshKey: string }) {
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
            <div className="flex flex-wrap items-center gap-3">
              <p>Received {new Date(snapshot.captured_at).toLocaleString()} · {snapshot.apps.length} packages</p>
              <input className="g-input" aria-label="Search Android apps" placeholder="Search name or package" value={query}
                onChange={event => { setQuery(event.target.value); setPage(0); }} />
            </div>
          )}
          <DataTable
            columns={[
              { key: 'app', header: 'App', render: (app: MDMAppSnapshot['apps'][number]) => app.app_name || app.package_name },
              { key: 'package', header: 'Package', render: app => app.package_name },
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
      if (current) setDevices(data.devices);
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
      if (current) setHistory({ id: selectedId, commands: data.commands });
    }).catch(err => {
      if (current) setHistory({ id: selectedId, commands: [], error: errorMessage(err, 'Unable to load command history.') });
    });
    return () => { current = false; };
  }, [selectedId, refresh, revision, historyRevision]);

  async function changeEnrollment(action: keyof typeof enrollmentActions) {
    if (!selected || busy || !canManage) return;
    const { label, prompt, request } = enrollmentActions[action];
    if (!window.confirm(`${deviceLabel(selected)} — ${label}\n\n${prompt}`)) return;
    setBusy(true);
    setActionError('');
    try {
      const { data } = await request(selected.id);
      setDevices(previous => previous.map(device => device.id === selected.id ? { ...device, status: data.status } : device));
      setRevision(value => value + 1);
    } catch (err) {
      setActionError(errorMessage(err, 'Unable to change device enrollment.'));
    } finally {
      setBusy(false);
    }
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
    } catch (err) {
      setActionError(errorMessage(err, `Unable to request ${command.subject.toLowerCase()}.`));
      if (isAxiosError(err) && err.response?.status === 409) {
        setHistoryRevision(value => value + 1);
      }
    } finally {
      setBusy(false);
    }
  }

  async function cancelRefresh(command: MDMCommandRecord) {
    if (!selected || busy || !canManage || !isActiveRefresh(command)) return;
    if (!window.confirm(`Cancel request #${command.id} on ${deviceLabel(selected)}? If the agent already received it, collection may still finish.`)) return;
    setBusy(true);
    setActionError('');
    try {
      await mdmAPI.cancelRefresh(selected.id, command.id);
    } catch (err) {
      setActionError(errorMessage(err, 'Unable to cancel the refresh.'));
    } finally {
      setHistoryRevision(value => value + 1);
      setBusy(false);
    }
  }

  async function copyRecoveryGrant() {
    if (!recovery) return;
    try {
      await navigator.clipboard.writeText(recovery.token);
      setCopied(true);
    } catch {
      setActionError('Copy the selected grant text manually.');
    }
  }

  const currentHistory = history?.id === selectedId ? history : undefined;
  const requestedCommand = queuedRefresh?.deviceId === selectedId ? queuedRefresh : undefined;
  const requestedStatus = currentHistory?.commands.find(command => command.id === requestedCommand?.commandId)?.status;
  return (
    <div className="space-y-4">
      <SectionCard title="Device enrollment" subtitle="Devices registered with this XCloak server.">
        {listError ? (
          <div role="alert">
            {listError}{' '}
            <ActionButton onClick={() => setRevision(value => value + 1)}>Retry</ActionButton>
          </div>
        ) : (
          <DataTable
            columns={[
              { key: 'device', header: 'Device', render: (device: EnrolledDevice) => (
                <ActionButton disabled={busy} onClick={() => {
                  setSelectedId(device.id);
                  setRecovery(undefined);
                  setCopied(false);
                  setActionError('');
                  setQueuedRefresh(undefined);
                }}>{deviceLabel(device)}</ActionButton>
              ) },
              { key: 'platform', header: 'Platform', render: device => [device.platform, device.os_version].filter(Boolean).join(' ') },
              { key: 'state', header: 'Enrollment', render: device => device.status },
              { key: 'check-in', header: 'Last check-in', render: device => device.last_check_in ? new Date(device.last_check_in).toLocaleString() : '—' },
              { key: 'app-snapshot', header: 'Android app inventory', render: device => {
                if (device.platform !== 'android') return '—';
                if (!device.app_snapshot_received_at) return 'Awaiting snapshot';
                const received = new Date(device.app_snapshot_received_at);
                const overdue = now !== undefined && now - received.getTime() >= appSnapshotOverdueMs;
                return (
                  <>
                    {overdue && device.status === 'enrolled' && <span className="mr-2 font-semibold">Overdue</span>}
                    <time dateTime={device.app_snapshot_received_at}>{received.toLocaleString()}</time>
                  </>
                );
              } },
            ]}
            rows={devices}
            rowKey={device => device.id}
            loading={loading}
            emptyState={<EmptyState title="No registered devices" />}
          />
        )}
      </SectionCard>

      {selected && !listError && (
        <SectionCard title={deviceLabel(selected)} subtitle={`Device #${selected.id} · ${selected.status}`}>
          {canManage && selected.status !== 'unenrolled' && (
            <div className="mb-4 flex flex-wrap gap-2">
              {selected.status === 'blocked' ? (
                <ActionButton disabled={busy || loading} onClick={() => void changeEnrollment('unblock')}>Unblock access</ActionButton>
              ) : (
                <ActionButton disabled={busy || loading} onClick={() => void changeEnrollment('block')}>Block access</ActionButton>
              )}
              <ActionButton variant="danger" disabled={busy || loading} onClick={() => void changeEnrollment('unenroll')}>Unenroll</ActionButton>
            </div>
          )}
          {canManage && selected.status === 'unenrolled' && selected.platform === 'android' && selected.agent_id && !recovery && (
            <ActionButton className="mb-4" disabled={busy || loading} onClick={() => void issueRecoveryGrant()}>Issue recovery grant</ActionButton>
          )}
          {recovery && canManage && selected.status === 'unenrolled' && (
            <div className="mb-4 space-y-2">
              <p>Use this grant in the Android app to reconnect this record. It expires {new Date(recovery.expires_at).toLocaleString()} and can be used once.</p>
              <div className="flex flex-wrap gap-2">
                <input className="g-input grow" aria-label="Recovery grant" value={recovery.token} readOnly onFocus={event => event.target.select()} />
                <ActionButton onClick={() => void copyRecoveryGrant()}>{copied ? 'Copied' : 'Copy grant'}</ActionButton>
                <ActionButton onClick={() => { setRecovery(undefined); setCopied(false); setActionError(''); }}>Hide grant</ActionButton>
              </div>
            </div>
          )}
          {actionError && <p role="alert" className="mb-3">{actionError}</p>}
          <h3 className="mb-2 text-sm font-semibold">Command history</h3>
          <div className="mb-2 flex flex-wrap gap-2">
            {canRequestRefresh && refreshCommands.map(command => (
              <ActionButton key={command.type}
                disabled={busy || loading || !currentHistory || !!currentHistory.error ||
                  currentHistory.commands.some(record => record.command_type === command.type && isActiveRefresh(record))}
                onClick={() => void requestRefresh(command)}>{command.button}</ActionButton>
            ))}
            <ActionButton disabled={busy || loading} onClick={() => setRevision(value => value + 1)}>Reload device data</ActionButton>
          </div>
          {requestedCommand && (
            <p role="status" className="mb-2">
              {requestedCommand.subject} request #{requestedCommand.commandId} {requestedStatus === 'pending' ? 'queued' : requestedStatus ?? 'submitted'}.
            </p>
          )}
          {currentHistory?.error ? <p role="alert">{currentHistory.error}</p> : (
            <DataTable
              columns={[
                { key: 'type', header: 'Command', render: (command: MDMCommandRecord) => command.command_type },
                { key: 'status', header: 'Status', render: command => command.status },
                { key: 'queued', header: 'Queued', render: command => new Date(command.queued_at).toLocaleString() },
                { key: 'result', header: 'Result details', render: command => command.error_msg || '—' },
                ...(canManage ? [{
                  key: 'actions', header: 'Actions', render: (command: MDMCommandRecord) => isActiveRefresh(command) && (
                    <ActionButton disabled={busy || loading} onClick={() => void cancelRefresh(command)}>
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
            <p className="mt-2 text-sm">{selected.last_app_scan_at
              ? `Last reported app scan: ${selected.total_app_count} packages · ${new Date(selected.last_app_scan_at).toLocaleString()}`
              : 'No app scan counts received'}</p>
          </>}
        </SectionCard>
      )}
    </div>
  );
}
