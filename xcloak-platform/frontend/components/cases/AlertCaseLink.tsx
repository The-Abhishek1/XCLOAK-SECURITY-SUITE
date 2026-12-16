import { useState } from 'react';
import { casesAPI } from '@/lib/api';

interface CaseOption { id: number; case_id: string; title: string; }

export function AlertCaseLink({ alertId }: { alertId: number }) {
  const [cases, setCases] = useState<CaseOption[] | null>(null);
  const [selection, setSelection] = useState('');
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  async function load() {
    setPending(true);
    setError('');
    try {
      const response = await casesAPI.getCases({ limit: 200 });
      setCases(response.data);
    } catch {
      setError('Could not load cases.');
    } finally {
      setPending(false);
    }
  }

  async function link() {
    if (!selection) return;
    setPending(true);
    setError('');
    setMessage('');
    try {
      const { data } = await casesAPI.linkAlert(Number(selection), alertId);
      setMessage(data.changed ? 'Alert linked to case.' : 'Alert is already linked to this case.');
    } catch {
      setError('Could not link the alert. Check your access and that the case still exists.');
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-2">
      {cases === null ? (
        <button type="button" className="g-btn g-btn-ghost text-xs" onClick={load} disabled={pending}>
          {pending ? 'Loading cases…' : 'Link to case'}
        </button>
      ) : cases.length === 0 ? (
        <p className="text-xs">Create a case before linking this alert.</p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <select aria-label="Case to link" value={selection} className="g-select text-xs"
            onChange={event => { setSelection(event.target.value); setMessage(''); }} disabled={pending}>
            <option value="">Select a case</option>
            {cases.map(item => <option key={item.id} value={item.id}>{item.case_id} · {item.title}</option>)}
          </select>
          <button type="button" className="g-btn g-btn-primary text-xs" onClick={link} disabled={!selection || pending}>Link alert</button>
        </div>
      )}
      {error && <p role="alert" className="text-xs">{error}</p>}
      {message && <p role="status" className="text-xs">{message}</p>}
    </div>
  );
}
