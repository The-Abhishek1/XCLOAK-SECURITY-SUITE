import { Brain } from 'lucide-react';
import { formatDate, sevClass } from '@/lib/utils';
import type { AnomalyAssessmentView, AnomalyFinding } from '@/types';

const providers: Record<string, string> = { anthropic: 'Anthropic', ollama: 'Ollama' };
const statusMessages: Record<string, string> = {
  running: 'Assessment running.',
  complete: 'Assessment completed.',
  inventory_unavailable: 'Fresh endpoint inventory is required. Collect processes, connections, or local accounts.',
  provider_unconfigured: 'Configure an AI provider to run an assessment.',
  provider_unavailable: 'The AI provider could not complete the assessment.',
  response_invalid: 'The provider response could not be matched to the submitted evidence.',
  provider_timeout: 'The AI provider timed out.',
  interrupted: 'The assessment was interrupted.',
  storage_failed: 'The server could not save the assessment.',
};

const inputLabels: Record<string, string> = { process: 'Processes', connection: 'Sockets', user: 'Local accounts' };
const inputStatuses: Record<string, string> = {
  fresh: 'Fresh inventory', stale: 'Stale inventory',
  unavailable: 'Inventory unavailable', unusable: 'No usable observations',
};

function Findings({ findings }: { findings: AnomalyFinding[] }) {
  return <div className="space-y-2">
    {findings.map(finding => (
      <article key={finding.id} className="g-card space-y-1 p-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className={sevClass(finding.severity)}>{finding.severity}</span>
          <span className="capitalize">{finding.finding_type}</span>
          <span style={{ color: 'var(--text-3)' }}>
            {finding.source === 'ai' ? 'AI suggestion' : finding.source} · {formatDate(finding.created_at)}
          </span>
        </div>
        <p className="break-words">{finding.description}</p>
        {typeof finding.raw_context?.indicator === 'string' && finding.raw_context.indicator && <p className="mono break-words" style={{ color: 'var(--text-2)' }}>
          {finding.assessment_id ? 'Submitted evidence' : 'Stored indicator'} {finding.raw_context.indicator}
        </p>}
      </article>
    ))}
  </div>;
}

export function AnomalyAssessmentPanel({ view, loading, canRun, running, onRun }: {
  view: AnomalyAssessmentView | null;
  loading: boolean;
  canRun: boolean;
  running: boolean;
  onRun(): Promise<void>;
}) {
  const latest = view?.last_attempt;
  const complete = view?.last_complete;
  const busy = running || latest?.status === 'running';
  const provider = view ? providers[view.provider] : undefined;

  return <div className="space-y-4 text-xs">
    <div className="flex flex-wrap items-start justify-between gap-2">
      <div className="space-y-1">
        <p style={{ color: 'var(--text-2)' }}>Review a sample of current endpoint inventory with the configured AI provider.</p>
        {provider && view?.provider_configured && (
          <p style={{ color: 'var(--text-2)' }}>{provider} receives process names, socket profiles with address classes and ports, and local account counts.</p>
        )}
        {view && !view.provider_configured && <p style={{ color: 'var(--orange)' }}>AI provider configuration is required.</p>}
      </div>
      {canRun && <button onClick={() => void onRun()} disabled={!view?.provider_configured || loading || busy}
        className="g-btn g-btn-primary text-xs">
        <Brain className="h-3 w-3" /> {busy ? 'Analyzing…' : 'Run AI Assessment'}
      </button>}
    </div>

    <div aria-live="polite" className="space-y-1">
      {loading && !view && <p>Loading assessment history…</p>}
      {running && <p>Running assessment…</p>}
      {latest && <p>
        Latest attempt {formatDate(latest.finished_at ?? latest.started_at)} · {statusMessages[latest.status] ?? latest.status}
      </p>}
      {view && !latest && !running && <p>No assessment has been recorded for this endpoint.</p>}
    </div>

    {latest && latest.status !== 'running' && (
      <section aria-label="Evidence for latest attempt" className="space-y-2">
        <h3 className="font-semibold">Evidence for Latest Attempt</h3>
        <ul className="space-y-1">
          {latest.inputs.map(input => (
            <li key={input.kind}>
              {inputLabels[input.kind] ?? input.kind} · {inputStatuses[input.status] ?? input.status}
              {input.received_at && ` · Received ${formatDate(input.received_at)} · ${input.observed} records`}
              {input.status === 'fresh' && ` · ${input.submitted} evidence entries`}
            </li>
          ))}
        </ul>
      </section>
    )}

    {complete && view && (
      <section aria-label="Last completed assessment" className="space-y-2">
        <h3 className="font-semibold">Last Completed Assessment</h3>
        <p>{formatDate(complete.finished_at ?? complete.started_at)} · {providers[complete.provider] ?? complete.provider}</p>
        {latest?.id !== complete.id && <p>
          Evidence used {complete.inputs.filter(input => input.submitted > 0)
            .map(input => `${inputLabels[input.kind] ?? input.kind} (${input.submitted})`).join(', ')}.
        </p>}
        {view.findings.length > 0 ? <Findings findings={view.findings} /> :
          complete.finding_count === 0
            ? <p>The model flagged no findings in the reviewed sample.</p>
            : <p>Finding details for this assessment are unavailable.</p>}
      </section>
    )}

    {!!view?.history.length && (
      <section className="space-y-2" aria-label="Previous findings">
        <h3 className="font-semibold">Previous Findings</h3>
        <Findings findings={view.history} />
      </section>
    )}
  </div>;
}
