'use client';

import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { RefreshCw, Save, Zap } from 'lucide-react';
import { ActionButton, DataTable, EmptyState, SectionCard } from '@/components/design-system';
import { integrationsAPI, type IntegrationDelivery, type SplunkSettings } from '@/lib/api';

export function SplunkIntegration({ settings, canManage, onSave }: {
  settings: SplunkSettings;
  canManage: boolean;
  onSave: (settings: SplunkSettings) => void;
}) {
  const [url, setURL] = useState(settings.config.url ?? '');
  const [index, setIndex] = useState(settings.config.index ?? '');
  const [token, setToken] = useState('');
  const [enabled, setEnabled] = useState(settings.enabled);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ message: string; ok: boolean }>();
  const [deliveries, setDeliveries] = useState<IntegrationDelivery[]>();
  const [loading, setLoading] = useState(true);
  const [historyError, setHistoryError] = useState(false);
  const dirty = enabled !== settings.enabled || url.trim() !== (settings.config.url ?? '') ||
    index.trim() !== (settings.config.index ?? '') || token.trim() !== '';

  useEffect(() => {
    setURL(settings.config.url ?? '');
    setIndex(settings.config.index ?? '');
    setEnabled(settings.enabled);
    setToken('');
  }, [settings]);

  const refresh = useCallback(async () => {
    setLoading(true);
    setHistoryError(false);
    try {
      const { data } = await integrationsAPI.getSplunkDeliveries();
      if (!Array.isArray(data)) throw new Error('Delivery history is unavailable');
      setDeliveries(data);
    } catch {
      setHistoryError(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void refresh(); }, [refresh]);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canManage || busy || !dirty) return;
    setBusy(true);
    setResult(undefined);
    const newToken = token.trim();
    const config = { url: url.trim(), index: index.trim(), ...(newToken ? { token: newToken } : {}) };
    try {
      const response = await integrationsAPI.save('splunk', { enabled, config });
      if (response.status !== 200) throw new Error('Server did not confirm the change');
      onSave({
        ...settings,
        enabled,
        config: { url: config.url, index: config.index, token: newToken ? '••••••••' : settings.config.token },
      });
      setToken('');
      setResult({ message: 'Splunk settings saved.', ok: true });
    } catch (error: any) {
      setResult({ message: error?.response?.data?.error || 'Could not save the Splunk settings.', ok: false });
    } finally {
      setBusy(false);
    }
  }

  async function test() {
    if (!canManage || !settings.enabled || dirty || busy) return;
    setBusy(true);
    setResult(undefined);
    try {
      const { data } = await integrationsAPI.testSplunk();
      if (!data?.message) throw new Error('Server did not report the test result');
      setResult({ message: data.message, ok: data.success === true });
    } catch (error: any) {
      setResult({ message: error?.response?.data?.error || 'Could not test the Splunk connection.', ok: false });
    } finally {
      await refresh();
      setBusy(false);
    }
  }

  return (
    <section className="space-y-4" aria-label="Splunk integration">
      <SectionCard title="Splunk HTTP Event Collector" subtitle={settings.enabled ? 'Enabled' : 'Disabled'}>
        <p className="mb-3 text-sm" style={{ color: 'var(--text-2)' }}>
          Send alerts and high-risk audit events to your organization’s HEC destination.
          {settings.audit_stream_configured === false && ' Enable Kafka on the server to forward audit events in real time.'}
        </p>
        {canManage ? (
          <form onSubmit={save} className="space-y-3">
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={enabled} onChange={event => setEnabled(event.target.checked)} />
              Enable Splunk
            </label>
            <div className="grid gap-3 md:grid-cols-3">
              <div>
                <label htmlFor="splunk-url" className="text-sm">HEC URL</label>
                <input id="splunk-url" className="g-input mt-1 w-full" type="url" placeholder="https://hec.example.com:8088"
                  value={url} required={enabled} onChange={event => setURL(event.target.value)} />
              </div>
              <div>
                <label htmlFor="splunk-index" className="text-sm">Index</label>
                <input id="splunk-index" className="g-input mt-1 w-full" placeholder="Use the token’s default index"
                  value={index} onChange={event => setIndex(event.target.value)} />
              </div>
              <div>
                <label htmlFor="splunk-token" className="text-sm">HEC token</label>
                <input id="splunk-token" className="g-input mt-1 w-full" type="password" autoComplete="new-password"
                  placeholder={settings.config.token ? 'Leave blank to keep saved token' : 'Enter the token'}
                  value={token} required={enabled && !settings.config.token} onChange={event => setToken(event.target.value)} />
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <button className="g-btn g-btn-primary inline-flex items-center gap-2" type="submit" disabled={busy || !dirty}>
                <Save size={14} /> Save Splunk settings
              </button>
              <ActionButton type="button" variant="ghost" icon={Zap} onClick={test} disabled={!settings.enabled || dirty || busy}>
                Test saved connection
              </ActionButton>
            </div>
          </form>
        ) : (
          <p className="text-sm">Managing this integration requires the Manage Integrations permission.</p>
        )}
        {result && <p role={result.ok ? 'status' : 'alert'} className="mt-3 text-sm"
          style={{ color: result.ok ? 'var(--green)' : 'var(--red)' }}>{result.message}</p>}
      </SectionCard>

      <SectionCard title="Recent Splunk Deliveries"
        actions={<ActionButton variant="ghost" icon={RefreshCw} onClick={refresh} disabled={loading || busy}>Refresh deliveries</ActionButton>}>
        {loading && <p role="status" className="text-sm">Loading deliveries…</p>}
        {historyError && <p role="alert" className="text-sm">Could not load Splunk deliveries.</p>}
        {deliveries && !historyError && (
          <DataTable<IntegrationDelivery>
            rows={deliveries}
            rowKey={row => row.id}
            emptyState={<EmptyState title="No Splunk deliveries yet" />}
            columns={[
              { key: 'event_type', header: 'Event' },
              { key: 'success', header: 'Result', render: row => row.success ? 'Accepted' : 'Failed' },
              { key: 'status_code', header: 'HTTP', render: row => row.status_code || '—' },
              { key: 'error_msg', header: 'Details' },
              { key: 'delivered_at', header: 'Time', render: row => new Date(row.delivered_at).toLocaleString() },
            ]}
          />
        )}
      </SectionCard>
    </section>
  );
}
