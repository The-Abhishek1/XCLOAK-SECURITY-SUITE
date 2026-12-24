import { useCallback, useEffect, useState } from 'react';
import { isAxiosError } from 'axios';
import { Download, Pause, Play, Plus, Trash2 } from 'lucide-react';
import { ActionButton, DataTable, EmptyState, Modal, SectionCard } from '@/components/design-system';
import { rpeAPI, scheduledReportsAPI } from '@/lib/api';
import { reportDeliveryIssue, type ReportSMTPStatus } from '@/lib/reportDelivery';

type ExecutiveSchedule = {
  id: number;
  name: string;
  schedule: string;
  recipients: string[];
  enabled: boolean;
  next_run_at?: string;
  last_sent_at?: string;
  last_delivery_status?: string;
  last_delivery_error?: string;
  last_execution_id?: string;
  last_delivery_started_at?: string;
  last_delivery_finished_at?: string;
  last_smtp_message_id?: string;
};

const DEFAULT_FORM = { name: '', schedule: '0 8 * * 1', recipients: '', enabled: false };
const DELIVERY_STATUS: Record<string, string> = {
  running: 'Generating or sending',
  smtp_accepted: 'Accepted by SMTP relay',
  failed: 'Failed',
  unconfirmed: 'Acceptance unconfirmed',
};

function getError(error: unknown, fallback: string) {
  const response = (error as { response?: { data?: { error?: unknown } } } | undefined)?.response;
  return typeof response?.data?.error === 'string' ? response.data.error : fallback;
}

function localTime(value: string) {
  return new Date(value).toLocaleString(undefined, {
    day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit', timeZoneName: 'short',
  });
}

export function ExecutiveSchedules() {
  const [rows, setRows] = useState<ExecutiveSchedule[] | null>(null);
  const [canManage, setCanManage] = useState(false);
  const [workerEnabled, setWorkerEnabled] = useState<boolean | null>(null);
  const [smtpStatus, setSMTPStatus] = useState<ReportSMTPStatus | null>(null);
  const [loadError, setLoadError] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [editing, setEditing] = useState<ExecutiveSchedule | 'new' | null>(null);
  const [removing, setRemoving] = useState<ExecutiveSchedule | null>(null);
  const [skipping, setSkipping] = useState<ExecutiveSchedule | null>(null);
  const [form, setForm] = useState(DEFAULT_FORM);
  const [pending, setPending] = useState(false);

  const load = useCallback(async () => {
    const [list, options] = await Promise.allSettled([scheduledReportsAPI.getAll(), rpeAPI.getScheduleOptions()]);
    if (list.status === 'fulfilled') setRows(list.value.data);
    setCanManage(options.status === 'fulfilled' && options.value.data.can_manage === true);
    setWorkerEnabled(options.status === 'fulfilled' ? options.value.data.worker_enabled : null);
    setSMTPStatus(options.status === 'fulfilled' ? options.value.data.smtp_status ?? 'unavailable' : null);
    setLoadError(list.status === 'rejected' ? getError(list.reason, 'Could not load Executive email schedules.') :
      options.status === 'rejected' ? 'Could not load report delivery controls.' : '');
  }, []);

  useEffect(() => { void load(); }, [load]);

  const deliveryConfigured = workerEnabled === true && smtpStatus === 'configured';
  const deliveryIssue = reportDeliveryIssue(workerEnabled, smtpStatus, true);

  function openEditor(row: ExecutiveSchedule | 'new') {
    setEditing(row);
    setError('');
    setForm(row === 'new' ? { ...DEFAULT_FORM, enabled: deliveryConfigured } : {
      name: row.name, schedule: row.schedule, recipients: row.recipients.join(', '), enabled: row.enabled,
    });
  }

  async function change(action: () => Promise<unknown>, message: string, finish?: () => void) {
    setPending(true);
    setError('');
    setNotice('');
    try {
      await action();
      finish?.();
      setNotice(message);
      await load();
    } catch (err) {
      setError(getError(err, 'Could not change the Executive schedule.'));
      if (isAxiosError(err) && err.response?.status === 409) await load();
    } finally {
      setPending(false);
    }
  }

  function skipOverdue(row: ExecutiveSchedule) {
    if (!row.next_run_at || pending) return;
    setError('');
    setSkipping(row);
  }

  function save() {
    if (!editing) return;
    const payload = {
      name: form.name,
      schedule: form.schedule,
      recipients: form.recipients.split(',').map(value => value.trim()).filter(Boolean),
      enabled: form.enabled,
    };
    if (!payload.recipients.length) {
      setError('Enter at least one email address.');
      return;
    }
    const action = editing === 'new' ? () => scheduledReportsAPI.create(payload) : () => scheduledReportsAPI.update(editing.id, payload);
    void change(action, 'Executive schedule saved.', () => setEditing(null));
  }

  return <>
    <SectionCard title="Scheduled Executive PDFs">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        {/* API file download, not an app route */}
        {/* eslint-disable-next-line @next/next/no-html-link-for-pages */}
        <a className="g-btn g-btn-ghost" href="/api/executive/report/download"><Download size={14} /> Download Current PDF</a>
        {canManage && <ActionButton variant="primary" icon={Plus} disabled={pending} onClick={() => openEditor('new')}>New Email Schedule</ActionButton>}
        {rows !== null && <ActionButton variant="ghost" disabled={pending} onClick={() => void load()}>Refresh Schedules</ActionButton>}
      </div>
      {deliveryIssue && <p role="status" className="mb-3 text-sm">{deliveryIssue}</p>}
      {loadError && <div role="alert" className="mb-3 text-sm text-[var(--red)]">{loadError} {rows !== null && 'Showing the last loaded schedules.'} <button className="g-btn g-btn-ghost" onClick={() => void load()}>Retry</button></div>}
      {notice && <p role="status" className="mb-3 text-sm">{notice}</p>}
      {error && !editing && !removing && <p role="alert" className="mb-3 text-sm text-[var(--red)]">{error}</p>}
      {rows === null && !loadError && <p className="text-sm">Loading email schedules…</p>}
      {rows !== null && <DataTable<ExecutiveSchedule> rows={rows} rowKey={row => row.id}
        emptyState={<EmptyState title="No Executive email schedules" />}
        columns={[
          { key: 'name', header: 'Schedule', render: row => <div>
            <div className="font-medium">{row.name}</div>
            <div className="text-xs text-[var(--text-3)]">{row.enabled ? 'Active' : 'Paused'} · {row.schedule} UTC</div>
          </div> },
          ...(canManage ? [{ key: 'recipients', header: 'Recipients', render: (row: ExecutiveSchedule) => row.recipients.join(', ') }] : []),
          { key: 'next', header: deliveryConfigured ? 'Next Run' : 'Scheduled Time', render: row => row.enabled && row.next_run_at ? (
            <div>
              <time dateTime={row.next_run_at}>{localTime(row.next_run_at)}</time>
              {Date.parse(row.next_run_at) <= Date.now() && <small className="block">Overdue</small>}
            </div>
          ) : '—' },
          { key: 'delivery', header: 'Latest Attempt', render: row => <div className="flex flex-col items-start gap-1">
            <span>{row.last_delivery_status ? DELIVERY_STATUS[row.last_delivery_status] ?? row.last_delivery_status : '—'}</span>
            {row.last_delivery_finished_at ? (
              <small>Finished <time dateTime={row.last_delivery_finished_at}>{localTime(row.last_delivery_finished_at)}</time></small>
            ) : row.last_delivery_started_at && (
              <small>Started <time dateTime={row.last_delivery_started_at}>{localTime(row.last_delivery_started_at)}</time></small>
            )}
            {row.last_delivery_error && <small>{row.last_delivery_error}</small>}
            {row.last_sent_at && row.last_delivery_status !== 'smtp_accepted' &&
              <small>Last accepted <time dateTime={row.last_sent_at}>{localTime(row.last_sent_at)}</time></small>}
            {row.last_smtp_message_id && <small className="break-all">Message ID <code>{row.last_smtp_message_id}</code></small>}
            {row.last_execution_id && <a className="g-btn g-btn-ghost" href={`/api/rpe/download/${encodeURIComponent(row.last_execution_id)}`}>Download Run PDF</a>}
          </div> },
          ...(canManage ? [{ key: 'actions', header: 'Actions', render: (row: ExecutiveSchedule) => <div className="flex flex-wrap gap-1">
            <ActionButton variant="ghost" disabled={pending} onClick={() => openEditor(row)}>Edit</ActionButton>
            <ActionButton variant="ghost" disabled={pending} icon={row.enabled ? Pause : Play}
              onClick={() => void change(() => scheduledReportsAPI.setEnabled(row.id, !row.enabled), row.enabled ? 'Schedule paused.' : 'Schedule resumed.')}>
              {row.enabled ? 'Pause' : 'Resume'}
            </ActionButton>
            {row.enabled && row.next_run_at && Date.parse(row.next_run_at) <= Date.now() &&
              <ActionButton variant="ghost" disabled={pending} onClick={() => skipOverdue(row)}>Skip overdue run</ActionButton>}
            <ActionButton variant="danger" disabled={pending} icon={Trash2} onClick={() => { setError(''); setRemoving(row); }}>Delete</ActionButton>
          </div> }] : []),
        ]} />}
    </SectionCard>

    <Modal open={editing !== null} title={editing === 'new' ? 'New Executive Email Schedule' : 'Edit Executive Email Schedule'}
      onClose={() => { if (!pending) setEditing(null); }}>
      {deliveryIssue && <p className="mb-2 text-sm">{deliveryIssue} You can save the schedule as paused.</p>}
      {error && <p role="alert" className="mb-2 text-sm text-[var(--red)]">{error}</p>}
      <fieldset disabled={pending} className="flex flex-col gap-3">
        <label className="flex flex-col gap-1 text-xs">Schedule name
          <input className="g-input" maxLength={120} value={form.name} onChange={event => setForm({ ...form, name: event.target.value })} />
        </label>
        <label className="flex flex-col gap-1 text-xs">Cron expression (UTC)
          <input className="g-input" maxLength={128} value={form.schedule} onChange={event => setForm({ ...form, schedule: event.target.value })} />
          <small>Use five fields. For example, 0 8 * * 1 runs Mondays at 08:00 UTC.</small>
        </label>
        <label className="flex flex-col gap-1 text-xs">Recipients (comma-separated)
          <input className="g-input" maxLength={8000} value={form.recipients} onChange={event => setForm({ ...form, recipients: event.target.value })} />
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={form.enabled} onChange={event => setForm({ ...form, enabled: event.target.checked })} /> Enabled
        </label>
      </fieldset>
      <div className="mt-4 flex justify-end gap-2">
        <ActionButton variant="ghost" disabled={pending} onClick={() => setEditing(null)}>Cancel</ActionButton>
        <ActionButton variant="primary" disabled={pending || !form.name.trim() || !form.schedule.trim() || !form.recipients.trim()} onClick={save}>Save Schedule</ActionButton>
      </div>
    </Modal>

    <Modal open={removing !== null} title="Delete Executive Email Schedule" onClose={() => { if (!pending) setRemoving(null); }}>
      {error && <p role="alert" className="mb-2 text-sm text-[var(--red)]">{error}</p>}
      <p className="text-sm">Delete {removing?.name}? Existing PDFs stay in Compliance → History.</p>
      <div className="mt-4 flex justify-end gap-2">
        <ActionButton variant="ghost" disabled={pending} onClick={() => setRemoving(null)}>Cancel</ActionButton>
        <ActionButton variant="danger" disabled={pending}
          onClick={() => removing && void change(() => scheduledReportsAPI.delete(removing.id), 'Schedule deleted.', () => setRemoving(null))}>
          Delete Schedule
        </ActionButton>
      </div>
    </Modal>

    <Modal open={skipping !== null} title="Skip Overdue Executive Run" onClose={() => { if (!pending) setSkipping(null); }}>
      {error && <p role="alert" className="mb-2 text-sm text-[var(--red)]">{error}</p>}
      <p className="text-sm">
        Skip the overdue run of <strong>{skipping?.name}</strong> scheduled for {skipping?.next_run_at ? localTime(skipping.next_run_at) : '—'}? The schedule will advance to its next future time.
      </p>
      <div className="mt-4 flex justify-end gap-2">
        <ActionButton variant="ghost" disabled={pending} onClick={() => setSkipping(null)}>Cancel</ActionButton>
        <ActionButton variant="primary" disabled={pending}
          onClick={() => skipping?.next_run_at && void change(() => scheduledReportsAPI.skipOverdue(skipping.id, skipping.next_run_at!), 'Overdue run skipped.', () => setSkipping(null))}>
          Skip Overdue Run
        </ActionButton>
      </div>
    </Modal>
  </>;
}
