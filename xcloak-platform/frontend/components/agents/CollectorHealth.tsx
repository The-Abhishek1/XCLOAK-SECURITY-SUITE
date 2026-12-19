import { formatDate, formatUptime } from '@/lib/utils';
import type { CollectorStatus } from '@/types';

const collectors = [
  ['auth_logs', 'Authentication logs'],
  ['processes', 'Processes'],
  ['connections', 'Network connections'],
  ['services', 'Services'],
  ['startup', 'Startup programs'],
  ['drivers', 'Drivers'],
  ['scheduled_tasks', 'Endpoint scheduled tasks'],
  ['users', 'Local users'],
  ['packages', 'Packages'],
];

const states: Record<CollectorStatus['status'], { label: string; color: string }> = {
  pending: { label: 'Waiting for first run', color: 'var(--text-2)' },
  running: { label: 'Running', color: 'var(--accent)' },
  succeeded: { label: 'Succeeded', color: 'var(--green)' },
  failed: { label: 'Failed', color: 'var(--red)' },
  overdue: { label: 'Overdue', color: 'var(--text-2)' },
  stale: { label: 'Stale report', color: 'var(--text-2)' },
};

const failures: Record<NonNullable<CollectorStatus['failure']>, string> = {
  collection_error: 'Collection error',
  upload_error: 'Delivery failed',
  no_usable_records: 'No usable records',
  panic: 'Collector stopped unexpectedly',
};

export function CollectorHealth({ health, lastSeen, unavailable }: {
  health?: Record<string, CollectorStatus>;
  lastSeen: string;
  unavailable: boolean;
}) {
  const reported = collectors.filter(([id]) => health?.[id]);
  return (
    <section className="g-card p-4" aria-labelledby="collector-health-heading">
      <h2 id="collector-health-heading" className="text-sm font-semibold">Scheduled collectors</h2>
      {unavailable && <p role="status" className="mt-2 text-xs">Unable to refresh collector health.</p>}
      {health && reported.length > 0 ? (
        <>
          <p className="mt-1 mb-3 text-xs" style={{ color: 'var(--text-2)' }}>
            Report received <time dateTime={lastSeen} title={lastSeen}>{formatDate(lastSeen)}</time>
          </p>
          <div className="overflow-x-auto">
            <table className="g-table w-full text-xs text-left" aria-labelledby="collector-health-heading">
              <thead className="g-thead">
                <tr>
                  {['Collector', 'Status', 'Interval', 'Last successful run'].map(label => (
                    <th key={label} scope="col" className="px-3 py-2 whitespace-nowrap">{label}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {reported.map(([id, label]) => {
                  const report = health[id];
                  const state = states[unavailable ? 'stale' : report.status];
                  return (
                    <tr key={id} className="g-tr">
                      <th scope="row" className="px-3 py-2 font-medium">{label}</th>
                      <td className="px-3 py-2">
                        <span className="font-semibold" style={{ color: state.color }}>{state.label}</span>
                        {report.failure && (
                          <span className="block" style={{ color: 'var(--text-2)' }}>{failures[report.failure]}</span>
                        )}
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap">{formatUptime(report.interval_seconds)}</td>
                      <td className="px-3 py-2 whitespace-nowrap">
                        {report.last_success_at ? (
                          <time dateTime={report.last_success_at} title={report.last_success_at}>{formatDate(report.last_success_at)}</time>
                        ) : 'None reported'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      ) : !unavailable && (
        <p className="mt-2 text-xs" style={{ color: 'var(--text-2)' }}>No collector health reported yet.</p>
      )}
    </section>
  );
}
