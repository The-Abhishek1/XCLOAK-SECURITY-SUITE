'use client';

import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Copy, KeyRound, RefreshCw, Trash2 } from 'lucide-react';
import { ActionButton, DataTable, EmptyState, Modal, SectionCard } from '@/components/design-system';
import { apiKeysAPI, type APIKey } from '@/lib/api';

function keyStatus(key: APIKey) {
  if (key.revoked_at) return 'Revoked';
  if (key.expires_at && Date.parse(key.expires_at) <= Date.now()) return 'Expired';
  if (key.role_unavailable) return 'Role removed';
  return 'Active';
}

function dateLabel(value: string | null) {
  return value ? new Date(value).toLocaleString() : 'Never';
}

export function APIKeyManagement({ canCreate, roles }: { canCreate: boolean; roles: string[] }) {
  const [keys, setKeys] = useState<APIKey[] | null>(null);
  const [loadError, setLoadError] = useState('');
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [label, setLabel] = useState('');
  const [role, setRole] = useState('viewer');
  const [lifetime, setLifetime] = useState(90);
  const [issuedKey, setIssuedKey] = useState('');
  const [confirmRevoke, setConfirmRevoke] = useState<APIKey | null>(null);

  const refresh = useCallback(async () => {
    setLoadError('');
    setLoading(true);
    try {
      const { data } = await apiKeysAPI.getAll();
      if (!Array.isArray(data)) {
        setKeys(null);
        setLoadError('API keys are unavailable in this session.');
        return;
      }
      setKeys(data);
    } catch (err: any) {
      setLoadError(err?.response?.status === 403 ? 'You do not have permission to manage API keys.' : 'Could not load API keys.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!label.trim() || busy || issuedKey) return;
    setError('');
    setNotice('');
    setBusy(true);
    try {
      const { data } = await apiKeysAPI.create(label.trim(), role, lifetime);
      if (!data?.key) throw new Error('API key was not returned');
      setIssuedKey(data.key);
      setLabel('');
      await refresh();
    } catch (err: any) {
      setError(err?.response?.data?.error || 'Could not create the API key.');
    } finally {
      setBusy(false);
    }
  }

  function revoke(key: APIKey) {
    if (busy) return;
    setConfirmRevoke(key);
  }

  async function executeRevoke(key: APIKey) {
    setConfirmRevoke(null);
    setError('');
    setNotice('');
    setBusy(true);
    try {
      const result = await apiKeysAPI.revoke(key.id);
      if (result.status !== 200) throw new Error('Revocation was not confirmed');
      setNotice(`Revoked ${key.label}.`);
      await refresh();
    } catch (err: any) {
      setError(err?.response?.data?.error || 'Could not revoke the API key.');
    } finally {
      setBusy(false);
    }
  }

  async function copy() {
    setError('');
    setNotice('');
    try {
      await navigator.clipboard.writeText(issuedKey);
      setNotice('API key copied.');
    } catch {
      setError('Clipboard unavailable. Select and copy the key manually.');
    }
  }

  return (
    <div>
      <h2 className="mb-1 text-base font-bold" style={{ color: 'var(--text-1)' }}>API Management</h2>
      <p className="mb-5 text-sm" style={{ color: 'var(--text-3)' }}>
        Give scripts and integrations access with their own credentials.
      </p>
      {error && <p role="alert" className="mb-3 text-sm" style={{ color: 'var(--red)' }}>{error}</p>}
      {notice && <p role="status" className="mb-3 text-sm">{notice}</p>}

      {canCreate && (
        <SectionCard title="Create API Key" className="mb-5">
          {issuedKey ? (
            <div className="space-y-3">
              <p className="text-sm">Copy this key now and store it in a secrets manager.</p>
              <code className="block select-all break-all rounded-md p-3 text-sm" style={{ background: 'var(--bg-2)' }}>{issuedKey}</code>
              <div className="flex flex-wrap gap-2">
                <ActionButton variant="ghost" icon={Copy} onClick={copy}>Copy key</ActionButton>
                <ActionButton variant="primary" onClick={() => { setIssuedKey(''); setError(''); setNotice(''); }}>Done</ActionButton>
              </div>
            </div>
          ) : (
            <form onSubmit={create} className="flex flex-wrap items-end gap-3">
              <label className="min-w-48 flex-1 text-sm">
                Key label
                <input className="g-input mt-1 block w-full" value={label} maxLength={80} required
                  placeholder="SIEM integration" onChange={event => setLabel(event.target.value)} />
              </label>
              <label className="text-sm">
                Role
                <select className="g-input mt-1 block w-full" value={role} onChange={event => setRole(event.target.value)}>
                  {roles.map(value => <option key={value} value={value}>{value}</option>)}
                </select>
              </label>
              <label className="text-sm">
                Expires after
                <select className="g-input mt-1 block w-full" value={lifetime} onChange={event => setLifetime(Number(event.target.value))}>
                  {[30, 90, 180, 365].map(days => <option key={days} value={days}>{days} days</option>)}
                  <option value={0}>Never</option>
                </select>
              </label>
              <button className="g-btn g-btn-primary inline-flex items-center gap-2" type="submit" disabled={!label.trim() || busy}>
                <KeyRound size={14} /> {busy ? 'Working…' : 'Generate Key'}
              </button>
            </form>
          )}
        </SectionCard>
      )}

      <SectionCard title={keys ? `API Keys (${keys.length})` : 'API Keys'} className="mb-5">
        <div className="mb-3 flex justify-end">
          <ActionButton variant="ghost" icon={RefreshCw} onClick={refresh} disabled={busy || loading}>Refresh keys</ActionButton>
        </div>
        {loading && <p role="status" className="text-sm">Loading API keys…</p>}
        {loadError && <p role="alert" className="text-sm">{loadError}</p>}
        {keys && !loadError && (
          <DataTable<APIKey>
            rows={keys}
            rowKey={key => key.id}
            emptyState={<EmptyState title="No API keys yet" />}
            columns={[
              { key: 'label', header: 'Label' },
              { key: 'role', header: 'Role' },
              { key: 'key_prefix', header: 'Key prefix', render: key => <code>{key.key_prefix}…</code> },
              { key: 'status', header: 'Status', render: keyStatus },
              { key: 'created_by', header: 'Created by' },
              { key: 'last_used_at', header: 'Last used', render: key => dateLabel(key.last_used_at) },
              { key: 'expires_at', header: 'Expires', render: key => dateLabel(key.expires_at) },
              { key: 'actions', header: 'Actions', render: key => !key.revoked_at ? (
                <ActionButton variant="danger" icon={Trash2} onClick={() => revoke(key)} disabled={busy || loading}>Revoke</ActionButton>
              ) : dateLabel(key.revoked_at) },
            ]}
          />
        )}
      </SectionCard>

      <SectionCard title="Rate Limits">
        <p className="text-sm" style={{ color: 'var(--text-2)' }}>
          With Redis available, rate-limited authentication routes accept up to 10 requests per minute.
          Other routes with the general limiter accept up to 120 per minute. Limits apply per client IP and route.
        </p>
      </SectionCard>

      {confirmRevoke && (
        <Modal
          open={Boolean(confirmRevoke)}
          title={`Revoke API key "${confirmRevoke.label}"?`}
          onClose={() => setConfirmRevoke(null)}
          maxWidth={420}
          footer={
            <>
              <button type="button" className="g-btn g-btn-ghost text-xs" onClick={() => setConfirmRevoke(null)}>Cancel</button>
              <button type="button" className="g-btn g-btn-danger text-xs" onClick={() => void executeRevoke(confirmRevoke)}>Revoke Key</button>
            </>
          }>
          <p className="text-xs" style={{ color: 'var(--text-2)' }}>
            Any integration or automation script authenticating with prefix <code className="mono">{confirmRevoke.key_prefix}…</code> will immediately lose access.
          </p>
        </Modal>
      )}
    </div>
  );
}
