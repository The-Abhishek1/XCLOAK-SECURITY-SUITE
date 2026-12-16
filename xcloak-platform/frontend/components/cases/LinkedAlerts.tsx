import { useEffect, useState } from 'react';
import { casesAPI } from '@/lib/api';
import type { Alert } from '@/types';

export function LinkedAlerts({ caseId, canWrite }: { caseId: number; canWrite: boolean }) {
  const [alerts, setAlerts] = useState<Alert[] | null>(null);
  const [error, setError] = useState('');
  const [removing, setRemoving] = useState<number | null>(null);

  useEffect(() => {
    let current = true;
    casesAPI.getAlerts(caseId).then(response => {
      if (current) setAlerts(response.data);
    }).catch(() => {
      if (current) setError('Could not load linked alerts.');
    });
    return () => { current = false; };
  }, [caseId]);

  async function unlink(id: number) {
    setRemoving(id);
    setError('');
    try {
      await casesAPI.unlinkAlert(caseId, id);
      setAlerts(previous => previous?.filter(alert => alert.id !== id) ?? []);
    } catch {
      setError('Could not unlink the alert.');
    } finally {
      setRemoving(null);
    }
  }

  return (
    <section aria-label="Linked alerts" className="g-card p-4 space-y-3">
      <h3 className="text-sm font-semibold">Linked alerts</h3>
      {error && <p role="alert" className="text-xs">{error}</p>}
      {alerts === null && !error && <p role="status" className="text-xs">Loading linked alerts…</p>}
      {alerts?.length === 0 && <p className="text-xs">No linked alerts.</p>}
      <ul className="space-y-2">
        {alerts?.map(alert => (
          <li key={alert.id} className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span>#{alert.id} {alert.rule_name} · {alert.severity} · {alert.status}</span>
            {canWrite && <button type="button" className="g-btn g-btn-ghost text-xs" disabled={removing !== null}
              aria-label={`Unlink alert ${alert.id}`} onClick={() => unlink(alert.id)}>Unlink</button>}
          </li>
        ))}
      </ul>
    </section>
  );
}
