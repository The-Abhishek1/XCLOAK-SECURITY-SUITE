import { useState } from 'react';
import { Play } from 'lucide-react';
import { formatDate } from '@/lib/utils';
import type { AgentControlAssessment } from '@/types';

const labels = { all: 'All controls', fail: 'Failed', warn: 'Needs review', pass: 'Passed', unknown: 'Unknown' };
const outcomeColors = { pass: 'var(--green)', fail: 'var(--red)', warn: 'var(--orange)', unknown: 'var(--text-3)' };
const evidenceLabels: Record<string, string> = {
  local_policy: 'Local security policy',
  packages_dpkg: 'dpkg inventory',
  packages_rpm: 'RPM inventory',
  packages_pacman: 'pacman inventory',
  services: 'Service inventory',
  local_accounts: 'Local accounts',
};

export function ControlAssessmentPanel({ assessment, loading, readFailed, canRun, running, onRun }: {
  assessment: AgentControlAssessment | null;
  loading: boolean;
  readFailed: boolean;
  canRun: boolean;
  running: boolean;
  onRun(): Promise<void>;
}) {
  const [filter, setFilter] = useState<keyof typeof labels>('all');
  const findings = assessment?.findings.filter(f => filter === 'all' || filter === f.status) ?? [];

  return <div className="space-y-4 text-xs">
    <div className="flex flex-wrap items-start justify-between gap-2">
      <div>
        <h3 className="font-semibold">Endpoint Control Assessment</h3>
        <p style={{ color: 'var(--text-2)' }}>Selected CIS-aligned checks evaluated from stored inventory and policy observations.</p>
      </div>
      {canRun && <button onClick={() => void onRun()} disabled={loading || running || assessment?.review_state === 'unsupported'}
        className="g-btn g-btn-primary text-xs">
        <Play className="h-3 w-3" /> {running ? 'Assessing…' : 'Run Assessment'}
      </button>}
    </div>
    <div aria-live="polite" className="space-y-1">
      {loading && !assessment && <p>Loading control assessment…</p>}
      {assessment?.review_state === 'not_assessed' && <p>No assessment has been recorded for this endpoint.</p>}
      {assessment?.review_state === 'unsupported' && <p>Assessments are available for Linux and Windows endpoints.</p>}
      {assessment?.review_state === 'legacy' && <p>Run an assessment to verify the legacy findings with current evidence.</p>}
      {assessment?.checked_at && (
        <p style={{ color: readFailed || assessment.review_state === 'stale' ? 'var(--orange)' : 'var(--text-2)' }}>
          {readFailed || assessment.review_state === 'stale' ? 'Previous assessment' : 'Last assessment'} · {formatDate(assessment.checked_at)}
        </p>
      )}
    </div>

    {!!assessment?.total && (
      <section aria-label="Assessment results" className="g-card space-y-2 p-3">
        <p>Pass rate among verified checks · {assessment.score === null ? 'Unavailable' : `${assessment.score.toFixed(1)}%`}</p>
        <p>Verified coverage · {assessment.assessed} of {assessment.total}
          {assessment.coverage !== null && ` (${assessment.coverage.toFixed(1)}%)`}
        </p>
        <p>{assessment.pass} passed · {assessment.fail} failed · {assessment.warn} need review · {assessment.unknown} unknown</p>
      </section>
    )}

    {!!assessment?.inputs.length && (
      <details className="g-card p-3">
        <summary className="cursor-pointer font-semibold">Evidence used</summary>
        <ul className="space-y-1 pt-2">
          {assessment.inputs.map(input => (
            <li key={input.source}>
              {evidenceLabels[input.source] ?? input.source} · {input.state.replaceAll('_', ' ')}
              {input.observed_at && ` · ${formatDate(input.observed_at)}`}
            </li>
          ))}
        </ul>
      </details>
    )}

    {!!assessment?.total && (
      <section aria-label="Control findings" className="space-y-2">
        <label className="flex max-w-xs items-center gap-2">
          <span>Filter findings</span>
          <select className="g-select text-xs" value={filter} onChange={event => setFilter(event.target.value as keyof typeof labels)}>
            {Object.entries(labels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        {findings.length === 0 && <p>No controls match this filter.</p>}
        {findings.map(finding => (
          <details key={finding.control_id} className="g-card space-y-2 p-3">
            <summary className="cursor-pointer break-words">
              <span style={{ color: outcomeColors[finding.status] }}>{labels[finding.status]}</span>
              {' · '}{finding.title}
            </summary>
            <p style={{ color: 'var(--text-3)' }}>{finding.control_id} · {finding.category}</p>
            <p>{finding.description}</p>
            <p>{finding.evidence}</p>
            {finding.status !== 'pass' && <p style={{ color: 'var(--text-2)' }}>{finding.remediation}</p>}
          </details>
        ))}
      </section>
    )}
  </div>;
}
