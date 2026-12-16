import { useState } from 'react';
import { investigateAPI } from '@/lib/api';
import { formatDate } from '@/lib/utils';
import type { AlertEvidence } from '@/types';

export function AlertEvidencePanel({ alertId }: { alertId: number }) {
  const [result, setResult] = useState<AlertEvidence | null>(null);
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);

  async function load() {
    setLoading(true);
    setFailed(false);
    try {
      const response = await investigateAPI.getEvidence(alertId);
      setResult(response.data);
    } catch {
      setFailed(true);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-3 text-xs">
      <p style={{ color: 'var(--text-3)' }}>Log previews from this endpoint within 15 minutes on either side of the alert.</p>
      <button type="button" onClick={load} disabled={loading} className="g-btn g-btn-ghost text-xs">
        {loading ? 'Loading nearby logs…' : result ? 'Refresh nearby logs' : 'Load nearby logs'}
      </button>
      {failed && <p role="alert" style={{ color: 'var(--red)' }}>Nearby logs could not be loaded.</p>}
      {result && (
        <>
          {result.events.length === 0 && <p role="status">No stored logs in this window.</p>}
          {result.truncated && <p>Showing the closest 25 events on each side of the alert.</p>}
          {result.events.length > 0 && (
            <ol className="divide-y divide-[var(--border)]">
              {result.events.map(event => (
                <li key={`${event.id}-${event.collected_at}`} className="py-2 space-y-1">
                  <div className="flex flex-wrap justify-between gap-2" style={{ color: 'var(--text-3)' }}>
                    <span>{event.source || 'Unknown source'}</span>
                    <time dateTime={event.collected_at}>{formatDate(event.collected_at)}</time>
                  </div>
                  <p className="font-mono whitespace-pre-wrap break-words">{event.message}</p>
                </li>
              ))}
            </ol>
          )}
        </>
      )}
    </div>
  );
}
