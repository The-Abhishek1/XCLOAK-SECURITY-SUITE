import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { isAxiosError } from 'axios';
import { ActionButton, DataTable, EmptyState, MetricCard, Modal, SectionCard } from '@/components/design-system';
import { useUser } from '@/context/UserContext';
import {
  mdmAPI, type MDMComplianceRow, type MDMComplianceSummary, type MDMDeviceCompliance,
  type MDMPolicy, type MDMPolicyInput, type MDMPolicyRule,
} from '@/lib/api';
import { showToast } from '@/lib/toast';
import { Plus, RefreshCw, Trash2 } from 'lucide-react';

const labels: Record<string, string> = {
  compliant: 'Compliant',
  non_compliant: 'Non-compliant',
  unknown: 'Unknown',
  pass: 'Pass',
  fail: 'Fail',
  encryption_required: 'Storage encryption',
  passcode_required: 'Secure screen lock',
  jailbreak_not_allowed: 'Root indicators absent',
  developer_mode_off: 'Developer options disabled',
  firewall_required: 'Firewall enabled',
  supervised_required: 'Supervision required',
  enrollment_type_req: 'Enrollment type',
  min_os_version: 'Minimum OS version',
  device_not_enrolled: 'Device enrollment is inactive',
  agent_not_linked: 'No linked agent',
  posture_stale: 'No posture report in the last 15 minutes',
  no_applicable_rules: 'No active rules apply to this platform',
  evidence_unavailable: 'One or more required observations are unavailable',
};

const ruleTypes = [
  'min_os_version', 'encryption_required', 'passcode_required', 'developer_mode_off',
  'jailbreak_not_allowed', 'firewall_required', 'supervised_required', 'enrollment_type_req',
];
const platforms = ['android', 'ios', 'macos', 'windows'];
const severities = ['low', 'medium', 'high', 'critical'];
const enrollmentTypes = ['user', 'supervised', 'corporate', 'byod'];

function text(value: string) {
  return labels[value] ?? value;
}

function badge(value: string) {
  const colorMap: Record<string, string> = {
    compliant: '#22c55e', pass: '#22c55e', active: '#22c55e', low: '#22c55e',
    non_compliant: '#ef4444', fail: '#ef4444', critical: '#ef4444',
    high: '#f97316', medium: '#eab308',
    unknown: '#6b7280', inactive: '#6b7280',
  };
  const bg = colorMap[value?.toLowerCase()] ?? '#6b7280';
  return (
    <span style={{
      background: bg + '22', color: bg, border: `1px solid ${bg}44`,
      borderRadius: 4, padding: '2px 8px', fontSize: 11, fontWeight: 600,
      textTransform: 'uppercase', letterSpacing: 0.4, whiteSpace: 'nowrap', display: 'inline-block',
    }}>{text(value)}</span>
  );
}

function apiError(error: unknown, fallback: string) {
  return isAxiosError<{ error?: string }>(error) ? error.response?.data?.error || fallback : fallback;
}

function useMDMRead<T>(load: () => Promise<{ data: T }>, refresh: number) {
  const [result, setResult] = useState<{ data?: T; error?: string }>();
  useEffect(() => {
    let active = true;
    setResult(undefined);
    load().then(({ data }) => {
      if (active) setResult({ data });
    }).catch(error => {
      if (active) setResult({ error: apiError(error, 'Unable to load mobile compliance data.') });
    });
    return () => { active = false; };
  }, [load, refresh]);
  return result;
}

export function EnrollmentCompliance({ refresh }: { refresh: number }) {
  const { profile } = useUser();
  const canManage = profile?.can_manage_agents === true;
  const [revision, setRevision] = useState(0);
  const [evaluating, setEvaluating] = useState(false);
  const summary = useMDMRead<MDMComplianceSummary>(mdmAPI.getComplianceSummary, refresh + revision);
  const [selectedId, setSelectedId] = useState<number>();

  async function reEvaluate() {
    setEvaluating(true);
    try {
      await mdmAPI.runCompliance();
      setRevision(v => v + 1);
      showToast('Compliance posture re-evaluated', 'success');
    } catch (err) {
      showToast(apiError(err, 'Failed to run compliance check'), 'error');
    } finally {
      setEvaluating(false);
    }
  }

  if (summary?.error) return <p role="alert">{summary.error}</p>;
  if (!summary?.data) return <p role="status">Loading compliance…</p>;
  const data = summary.data;
  const selected = data.devices.find(device => device.id === selectedId);
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <MetricCard label="Enrolled devices" value={data.total} color="var(--accent)" />
        <MetricCard label="Compliant" value={data.compliant} color="#22c55e" />
        <MetricCard label="Non-compliant" value={data.non_compliant} color="#ef4444" />
        <MetricCard label="Unknown" value={data.unknown} color="#6b7280" />
      </div>
      <SectionCard
        title="Mobile compliance"
        subtitle={`Evaluated ${new Date(data.as_of).toLocaleString()}`}
        actions={canManage && (
          <ActionButton variant="primary" icon={RefreshCw} disabled={evaluating} onClick={reEvaluate}>
            {evaluating ? 'Evaluating…' : 'Re-evaluate Compliance'}
          </ActionButton>
        )}
      >
        <DataTable
          columns={[
            { key: 'device', header: 'Device', render: (device: MDMComplianceRow) => (
              <ActionButton onClick={() => setSelectedId(device.id)} aria-pressed={selectedId === device.id}>
                {device.name || `Device #${device.id}`}
              </ActionButton>
            ) },
            { key: 'platform', header: 'Platform', render: device => device.platform },
            { key: 'status', header: 'Result', render: device => badge(device.status) },
            { key: 'reason', header: 'Details', render: device => text(device.reason) || '—' },
            { key: 'check-in', header: 'Last check-in', render: device => device.last_check_in ? new Date(device.last_check_in).toLocaleString() : '—' },
          ]}
          rows={data.devices}
          rowKey={device => device.id}
          onRowClick={device => setSelectedId(device.id)}
          emptyState={<EmptyState title="No enrolled devices" />}
        />
      </SectionCard>
      {selected && (
        <DeviceRuleResults key={selected.id} device={selected} refresh={refresh + revision} />
      )}
      {data.top_failures.length > 0 && (
        <SectionCard title="Failed controls">
          <DataTable
            columns={[
              { key: 'control', header: 'Control', render: (row: MDMComplianceSummary['top_failures'][number]) => text(row.rule_type) },
              { key: 'devices', header: 'Affected devices', render: row => row.count },
            ]}
            rows={data.top_failures}
            rowKey={row => row.rule_type}
          />
        </SectionCard>
      )}
    </div>
  );
}

function DeviceRuleResults({ device, refresh }: { device: MDMComplianceRow; refresh: number }) {
  const load = useCallback(() => mdmAPI.getCompliance(device.id), [device.id]);
  const result = useMDMRead<MDMDeviceCompliance>(load, refresh);
  return (
    <SectionCard title={device.name || `Device #${device.id}`} subtitle={result?.data ? text(result.data.reason || result.data.status) : undefined}>
      {result?.error ? <p role="alert">{result.error}</p> : (
        <DataTable
          columns={[
            { key: 'policy', header: 'Policy', render: (row: MDMDeviceCompliance['results'][number]) => row.policy_name },
            { key: 'rule', header: 'Control', render: row => text(row.rule_type) },
            { key: 'result', header: 'Result', render: row => badge(row.status) },
            { key: 'evidence', header: 'Evidence', render: row => text(row.actual_value) },
            { key: 'severity', header: 'Severity', render: row => badge(row.severity) },
          ]}
          rows={result?.data?.results ?? []}
          rowKey={row => row.rule_id}
          loading={!result}
          emptyState={<EmptyState title="No applicable policy rules" />}
        />
      )}
    </SectionCard>
  );
}

const newRule = (): MDMPolicyRule => ({ rule_type: 'encryption_required', value: '', severity: 'high' });

export function EnrollmentPolicies({ refresh }: { refresh: number }) {
  const { profile } = useUser();
  const canManage = profile?.can_manage_agents === true;
  const [revision, setRevision] = useState(0);
  const result = useMDMRead(mdmAPI.getPolicies, refresh + revision);
  const [draft, setDraft] = useState<MDMPolicyInput>();
  const [editing, setEditing] = useState<number>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [deletingPolicy, setDeletingPolicy] = useState<MDMPolicy | null>(null);
  const updateDraft = (change: Partial<MDMPolicyInput>) => setDraft(value => value && { ...value, ...change });

  function edit(policy?: MDMPolicy) {
    setEditing(policy?.id);
    setError('');
    setDraft(policy || { name: '', description: '', platforms: ['android'], is_active: true, rules: [newRule()] });
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!draft || busy || !canManage) return;
    setBusy(true);
    setError('');
    try {
      await mdmAPI.savePolicy(draft, editing);
      setDraft(undefined);
      setRevision(value => value + 1);
      showToast(editing === undefined ? 'Compliance policy created' : 'Compliance policy updated', 'success');
    } catch (err) {
      const msg = apiError(err, 'Unable to save policy.');
      setError(msg);
      showToast(msg, 'error');
    } finally {
      setBusy(false);
    }
  }

  async function confirmRemove() {
    if (!deletingPolicy || busy || !canManage) return;
    const target = deletingPolicy;
    setDeletingPolicy(null);
    setBusy(true);
    setError('');
    try {
      await mdmAPI.deletePolicy(target.id);
      if (editing === target.id) setDraft(undefined);
      setRevision(value => value + 1);
      showToast(`Deleted policy "${target.name}"`, 'info');
    } catch (err) {
      const msg = apiError(err, 'Unable to delete policy.');
      setError(msg);
      showToast(msg, 'error');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <SectionCard
        title="Mobile compliance policies"
        subtitle="Active rules are evaluated against the posture reported by enrolled agents."
        actions={canManage && <ActionButton variant="primary" icon={Plus} disabled={busy} onClick={() => edit()}>New policy</ActionButton>}
      >
        {((!draft && error) || result?.error) && <p role="alert" className="mb-3 text-sm text-red-500">{error || result?.error}</p>}
        {!result?.error && <DataTable
          columns={[
            { key: 'name', header: 'Policy', render: (policy: MDMPolicy) => (
              <div>
                <div className="font-semibold">{policy.name}</div>
                {policy.description && <div className="text-xs text-[var(--text-3)]">{policy.description}</div>}
              </div>
            ) },
            { key: 'platforms', header: 'Platforms', render: policy => policy.platforms.join(', ') || 'All platforms' },
            { key: 'rules', header: 'Rules', render: policy => (policy.rules ?? []).map(rule => text(rule.rule_type)).join(', ') || 'None' },
            { key: 'active', header: 'Status', render: policy => badge(policy.is_active ? 'active' : 'inactive') },
            ...(canManage ? [{
              key: 'actions',
              header: 'Actions',
              render: (policy: MDMPolicy) => (
                <div className="flex flex-wrap gap-2">
                  <ActionButton variant="ghost" disabled={busy} onClick={() => edit(policy)} aria-label={`Edit ${policy.name}`}>Edit</ActionButton>
                  <ActionButton disabled={busy} variant="danger" icon={Trash2} onClick={() => setDeletingPolicy(policy)} aria-label={`Delete ${policy.name}`}>Delete</ActionButton>
                </div>
              ),
            }] : []),
          ]}
          rows={result?.data?.policies ?? []}
          rowKey={policy => policy.id}
          loading={!result}
          emptyState={<EmptyState title="No mobile compliance policies" message="Create a policy to enforce encryption, screen lock, root checks, and minimum OS versions." />}
        />}
      </SectionCard>

      {draft && canManage && (
        <SectionCard title={editing === undefined ? 'New policy' : 'Edit policy'}>
          <form onSubmit={save}>
            {error && <p role="alert" className="mb-3 text-sm text-red-500">{error}</p>}
            <fieldset disabled={busy} className="space-y-4">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <label className="block space-y-1">
                  <span className="text-xs font-semibold text-[var(--text-2)]">Name</span>
                  <input className="g-input w-full" required maxLength={120} placeholder="e.g. Android Baseline Security"
                    value={draft.name} onChange={event => updateDraft({ name: event.target.value })} />
                </label>
                <label className="block space-y-1">
                  <span className="text-xs font-semibold text-[var(--text-2)]">Description</span>
                  <input className="g-input w-full" maxLength={2000} placeholder="Optional policy summary"
                    value={draft.description} onChange={event => updateDraft({ description: event.target.value })} />
                </label>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-4 g-card" style={{ padding: 12, background: 'var(--bg-2)' }}>
                <fieldset>
                  <legend className="text-xs font-semibold text-[var(--text-2)] mb-1.5">Platforms</legend>
                  <div className="flex flex-wrap gap-4 text-sm">
                    {platforms.map(platform => (
                      <label key={platform} className="inline-flex items-center gap-1.5 cursor-pointer">
                        <input type="checkbox" checked={draft.platforms.includes(platform)} onChange={event => updateDraft({
                          platforms: event.target.checked ? [...draft.platforms, platform] : draft.platforms.filter(value => value !== platform),
                        })} />
                        <span className="capitalize">{platform}</span>
                      </label>
                    ))}
                  </div>
                  {draft.platforms.length === 0 && <p className="text-xs text-[var(--text-3)] mt-1">Applies to all platforms.</p>}
                </fieldset>
                <label className="inline-flex items-center gap-2 text-sm font-medium cursor-pointer">
                  <input type="checkbox" checked={draft.is_active} onChange={event => updateDraft({ is_active: event.target.checked })} />
                  Active policy
                </label>
              </div>

              <fieldset className="space-y-2">
                <legend className="text-xs font-semibold text-[var(--text-2)]">Compliance Rules</legend>
                {draft.rules.map((rule, index) => {
                  const updateRule = (change: Partial<MDMPolicyRule>) => updateDraft({
                    rules: draft.rules.map((entry, i) => i === index ? { ...entry, ...change } : entry),
                  });
                  return (
                    <div key={index} className="flex flex-wrap items-center gap-2 p-2.5 rounded-lg" style={{ background: 'var(--bg-2)', border: '1px solid var(--border)' }}>
                      <select className="g-input" aria-label={`Control ${index + 1}`} value={rule.rule_type} onChange={event => updateRule({ rule_type: event.target.value, value: '' })}>
                        {ruleTypes.map(type => <option key={type} value={type}>{text(type)}</option>)}
                      </select>
                      {rule.rule_type === 'min_os_version' && (
                        <input className="g-input" required aria-label={`Minimum OS version ${index + 1}`} value={rule.value} placeholder="14.0" onChange={event => updateRule({ value: event.target.value })} />
                      )}
                      {rule.rule_type === 'enrollment_type_req' && (
                        <select className="g-input" required aria-label={`Enrollment type ${index + 1}`} value={rule.value} onChange={event => updateRule({ value: event.target.value })}>
                          <option value="">Select enrollment type</option>
                          {enrollmentTypes.map(value => <option key={value}>{value}</option>)}
                        </select>
                      )}
                      <select className="g-input" aria-label={`Severity ${index + 1}`} value={rule.severity} onChange={event => updateRule({ severity: event.target.value })}>
                        {severities.map(value => <option key={value}>{value}</option>)}
                      </select>
                      {draft.rules.length > 1 && (
                        <ActionButton variant="ghost" type="button" onClick={() => updateDraft({ rules: draft.rules.filter((_, i) => i !== index) })}>Remove rule</ActionButton>
                      )}
                    </div>
                  );
                })}
                {draft.rules.length < ruleTypes.length && (
                  <ActionButton variant="ghost" icon={Plus} type="button" onClick={() => updateDraft({ rules: [...draft.rules, newRule()] })}>Add rule</ActionButton>
                )}
              </fieldset>
              <div className="flex gap-2 pt-2">
                <ActionButton type="submit" variant="primary" loading={busy}>Save policy</ActionButton>
                <ActionButton variant="ghost" type="button" onClick={() => { setDraft(undefined); setError(''); }}>Cancel</ActionButton>
              </div>
            </fieldset>
          </form>
        </SectionCard>
      )}

      <Modal open={!!deletingPolicy} onClose={() => setDeletingPolicy(null)} title="Delete compliance policy" maxWidth={420}>
        {deletingPolicy && (
          <div className="space-y-4">
            <p style={{ fontSize: 13, color: 'var(--text-2)' }}>
              Delete the policy <strong>{deletingPolicy.name}</strong>? Devices will no longer be evaluated against its rules.
            </p>
            <div className="flex justify-end gap-2">
              <ActionButton variant="ghost" onClick={() => setDeletingPolicy(null)}>Cancel</ActionButton>
              <ActionButton variant="danger" onClick={() => void confirmRemove()}>Delete</ActionButton>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
}
