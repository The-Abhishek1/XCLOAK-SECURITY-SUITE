import Link from 'next/link';
import type { FleetHealthSnapshot } from '@/types';
import { timeAgo } from '@/lib/utils';

const issueLabels: Record<string, string> = {
  offline: 'Offline',
  awaiting_reconnect: 'Awaiting reconnect',
  delayed: 'Delayed heartbeat',
  low_storage: 'Low storage',
  low_battery: 'Low battery',
};

export function FleetHealthPanel({ snapshot }: { snapshot: FleetHealthSnapshot }) {
  const metrics = [
    ['Current', snapshot.current],
    ['Delayed', snapshot.delayed],
    ['Offline', snapshot.offline],
    ['Low storage', snapshot.low_storage],
    ['Low battery', snapshot.low_battery],
  ] as const;

  return (
    <section className="g-card p-4 space-y-4" aria-label="Fleet health">
      <header className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold">Fleet health</h2>
        <span className="text-xs" style={{ color: 'var(--text-3)' }}>
          {snapshot.total} enrolled · Updated {timeAgo(snapshot.as_of)}
        </span>
      </header>
      <dl className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
        {metrics.map(([label, count]) => (
          <div key={label}>
            <dt style={{ color: 'var(--text-3)' }}>{label}</dt>
            <dd className="text-lg tabular-nums font-semibold">{count}</dd>
          </div>
        ))}
      </dl>
      {snapshot.total > 0 && (
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <h3 className="text-xs font-semibold mb-2">Needs attention ({snapshot.attention_count})</h3>
            {snapshot.attention.length === 0 ? <p className="text-xs">All reported checks are clear.</p> : (
              <ul className="space-y-2">
                {snapshot.attention.map(agent => (
                  <li key={agent.id} className="flex flex-wrap justify-between gap-1 text-xs">
                    <Link href={`/agents/${agent.id}`} style={{ color: 'var(--accent)' }}>
                      {agent.hostname || `Agent ${agent.id}`}
                    </Link>
                    <span style={{ color: 'var(--text-3)' }}>{agent.reasons.map(reason => issueLabels[reason] ?? reason).join(', ')}</span>
                  </li>
                ))}
              </ul>
            )}
            {snapshot.attention_count > snapshot.attention.length && (
              <p className="text-xs mt-2" style={{ color: 'var(--text-3)' }}>Showing {snapshot.attention.length} endpoints.</p>
            )}
          </div>
          <div>
            <h3 className="text-xs font-semibold mb-2">Agent versions</h3>
            <dl className="space-y-2 text-xs">
              {snapshot.versions.map(version => (
                <div key={version.version} className="flex justify-between gap-2">
                  <dt className="font-mono break-all">{version.version}</dt>
                  <dd className="tabular-nums">{version.count}</dd>
                </div>
              ))}
              {snapshot.other_version_count > 0 && <div className="flex justify-between gap-2"><dt>Other versions</dt><dd>{snapshot.other_version_count}</dd></div>}
            </dl>
          </div>
        </div>
      )}
    </section>
  );
}
