import { useId, useState } from 'react';
import { isAxiosError } from 'axios';
import { detectionAPI, type SigmaReplayResult, type SigmaReplaySample } from '@/lib/api';

const fixtureExample = JSON.stringify([
  { source: 'syslog', message: 'Nov 25 10:00:00 host backup: scheduled backup started', expected_match: true },
  { source: 'syslog', message: 'Nov 25 10:01:00 host backup: maintenance window ended', expected_match: false },
], null, 2);

export function SigmaReplayPanel({ rules }: { rules: Array<{ id: number; title: string; enabled: boolean }> }) {
  const fieldId = useId();
  const [ruleId, setRuleId] = useState(0);
  const [input, setInput] = useState<'history' | 'fixtures'>('history');
  const [hours, setHours] = useState(24);
  const [fixtureText, setFixtureText] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<SigmaReplayResult | null>(null);

  function clearResult() {
    setResult(null);
    setError('');
  }

  async function replay() {
    clearResult();
    let samples: SigmaReplaySample[] | undefined;
    if (input === 'fixtures') {
      try {
        const parsed = JSON.parse(fixtureText);
        if (!Array.isArray(parsed) || parsed.length === 0) {
          setError('Enter a JSON array of labeled events.');
          return;
        }
        samples = parsed;
      } catch {
        setError('The labeled events contain invalid JSON.');
        return;
      }
    }

    setLoading(true);
    try {
      const response = await detectionAPI.replaySigma(ruleId, hours, samples);
      setResult(response.data);
    } catch (err) {
      setError((isAxiosError<{ error: string }>(err) && err.response?.data?.error) || 'Replay failed. Try again.');
    } finally {
      setLoading(false);
    }
  }

  const outcomes = result?.rules[0]?.outcomes;

  return (
    <div className="space-y-4">
      <div className="g-card p-4 space-y-3">
        <p className="text-sm font-semibold">Sigma detection replay</p>
        <p className="text-xs" style={{ color: 'var(--text-3)' }}>
          Replay recent logs or check a rule with labeled events. Replay leaves live alerts and rule settings untouched.
        </p>
        <fieldset disabled={loading} className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="text-xs space-y-1">
              <label className="block" htmlFor={`${fieldId}-events`}>Events</label>
              <select id={`${fieldId}-events`} className="g-select text-xs w-full" value={input} onChange={e => {
                setInput(e.target.value === 'fixtures' ? 'fixtures' : 'history');
                clearResult();
              }}>
                <option value="history">Recent logs</option>
                <option value="fixtures">Labeled events</option>
              </select>
            </div>
            <div className="text-xs space-y-1">
              <label className="block" htmlFor={`${fieldId}-rule`}>Sigma rule</label>
              <select id={`${fieldId}-rule`} className="g-select text-xs w-full" value={ruleId} onChange={e => {
                setRuleId(Number(e.target.value));
                clearResult();
              }}>
                <option value={0} disabled={input === 'fixtures'}>{input === 'fixtures' ? 'Choose a rule' : 'All enabled rules'}</option>
                {rules.map(rule => <option key={rule.id} value={rule.id}>{rule.title}{rule.enabled ? '' : ' (disabled)'}</option>)}
              </select>
            </div>
            {input === 'history' && (
              <div className="text-xs space-y-1">
                <label className="block" htmlFor={`${fieldId}-window`}>Time window</label>
                <select id={`${fieldId}-window`} className="g-select text-xs w-full" value={hours} onChange={e => {
                  setHours(Number(e.target.value));
                  clearResult();
                }}>
                  {[1, 6, 12, 24, 48, 168].map(value => <option key={value} value={value}>{value} hours</option>)}
                </select>
              </div>
            )}
          </div>
          {input === 'fixtures' && (
            <div className="text-xs space-y-1">
              <label className="block" htmlFor={`${fieldId}-fixtures`}>Labeled events JSON</label>
              <textarea id={`${fieldId}-fixtures`} aria-describedby={`${fieldId}-fixtures-help`}
                className="g-input w-full font-mono text-xs" rows={7} value={fixtureText} placeholder={fixtureExample}
                onChange={e => { setFixtureText(e.target.value); clearResult(); }} />
              <p id={`${fieldId}-fixtures-help`} style={{ color: 'var(--text-3)' }}>Use up to 100 events. Each needs a message and an expected_match value of true or false. The source is optional.</p>
            </div>
          )}
          <button type="button" className="g-btn g-btn-primary text-xs"
            disabled={input === 'fixtures' && (!ruleId || !fixtureText.trim())} onClick={replay}>
            {loading ? 'Replaying…' : 'Run replay'}
          </button>
        </fieldset>
        {error && <p className="text-xs text-[var(--red)]" role="alert">{error}</p>}
      </div>

      {result && (
        <div className="g-card p-4 space-y-3">
          <p className="text-sm font-semibold" role="status">
            {result.events_replayed} events replayed · {result.rules.length} rules
          </p>
          {result.log_limit_hit && <p className="text-xs">Showing results for the latest 500 events in this window.</p>}
          {result.rule_limit_hit && <p className="text-xs">Showing the first 256 enabled rules by ID. Choose a specific rule to test it directly.</p>}
          {result.events_skipped > 0 && <p className="text-xs">{result.events_skipped} oversized events were skipped.</p>}
          {result.rules.length === 0 && <p className="text-xs">Enable a Sigma rule or choose a saved rule to replay.</p>}
          {result.rules.length > 0 && result.events_replayed === 0 && <p className="text-xs">No events were replayed for this window.</p>}
          {result.rules.length > 0 && (
            <div className="overflow-x-auto">
              <table className="g-table w-full text-left text-xs">
                <thead className="g-thead" style={{ color: 'var(--text-3)' }}>
                  <tr>{['Rule', 'Status', 'Eligible events', 'Matches', 'Match rate'].map(heading => <th className="p-2" key={heading} scope="col">{heading}</th>)}</tr>
                </thead>
                <tbody>
                  {result.rules.map(rule => (
                    <tr key={rule.id} className="border-t" style={{ borderColor: 'var(--border)' }}>
                      <th className="p-2 font-medium" scope="row">{rule.title}</th>
                      <td className="p-2">{[rule.status, !rule.enabled && 'disabled'].filter(Boolean).join(' · ') || '—'}</td>
                      <td className="p-2">{rule.eligible_events}</td>
                      <td className="p-2">{rule.matched_events}</td>
                      <td className="p-2">{rule.eligible_events ? `${(rule.matched_events * 100 / rule.eligible_events).toFixed(1)}%` : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {outcomes && (
            <div className="space-y-2 text-xs">
              <p>Expected matches: {outcomes.expected_matches} · Missed: {outcomes.missed_matches} · Unexpected: {outcomes.unexpected_matches}</p>
              <ul className="divide-y" style={{ borderColor: 'var(--border)' }}>
                {result.fixtures?.map(fixture => (
                  <li key={fixture.event_number} className="py-2 flex flex-wrap justify-between gap-2">
                    <span>Event {fixture.event_number}</span>
                    <span>
                      Expected {fixture.expected_match ? 'match' : 'no match'} · {fixture.matched ? 'Matched' : fixture.eligible ? 'No match' : 'Filtered by log source'}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
