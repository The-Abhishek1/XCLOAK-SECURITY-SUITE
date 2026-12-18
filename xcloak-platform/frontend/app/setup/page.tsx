'use client';

import { useEffect, useState, type FormEvent } from 'react';
import Link from 'next/link';
import { ShieldCheck } from 'lucide-react';

const fields = [
  { name: 'organization', label: 'Organization name', type: 'text', autoComplete: 'organization', maxLength: 120, required: true },
  { name: 'username', label: 'Admin username', type: 'text', autoComplete: 'username', pattern: '[A-Za-z0-9]{3,50}', hint: 'Use 3–50 letters or numbers.', required: true },
  { name: 'email', label: 'Admin email', type: 'email', autoComplete: 'email', maxLength: 254, required: true },
  { name: 'password', label: 'Password', type: 'password', autoComplete: 'new-password', minLength: 8, maxLength: 72, hint: 'Use at least 8 characters with uppercase, lowercase, a number, and a symbol.', required: true },
  { name: 'confirm', label: 'Confirm password', type: 'password', autoComplete: 'new-password', required: true },
  { name: 'code', label: 'One-time setup code', type: 'password', autoComplete: 'off', minLength: 48, maxLength: 48, required: true },
  { name: 'license_key', label: 'Commercial license key (optional)', type: 'text', autoComplete: 'off', maxLength: 2048, hint: 'Paste your xlk_v1.* key to activate immediately, or leave blank for Community Edition.', required: false },
];

export default function ServerSetupPage() {
  const [state, setState] = useState<'loading' | 'ready' | 'complete' | 'unavailable' | 'disabled'>('loading');
  const [release, setRelease] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    const request = new AbortController();
    fetch('/api/auth/setup', { cache: 'no-store', signal: request.signal })
      .then(async response => {
        if (response.status === 404) {
          setState('disabled');
          return;
        }
        if (!response.ok) throw new Error();
        const status = await response.json();
        setRelease(status.release || '');
        setState(status.enabled ? (status.required ? 'ready' : 'complete') : 'disabled');
      })
      .catch(() => { if (!request.signal.aborted) setState('unavailable'); });
    return () => request.abort();
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    const { confirm, ...values } = Object.fromEntries(new FormData(event.currentTarget));
    if (values.password !== confirm) {
      setError('Passwords do not match.');
      return;
    }
    setSubmitting(true);
    try {
      const response = await fetch('/api/auth/setup', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(values),
      });
      if (response.ok || response.status === 409) {
        setState('complete');
        return;
      }
      const result = await response.json().catch(() => null);
      setError(result?.error || 'Setup could not be completed. Try again.');
    } catch {
      setError('The server could not be reached. Check the connection and try again.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="min-h-screen px-5 py-10 flex items-center justify-center" style={{ background: 'var(--bg-0)' }}>
      <section className="relative w-full max-w-lg rounded-2xl border p-6 sm:p-8 space-y-5"
        style={{ background: 'var(--bg-1)', borderColor: 'var(--border)', color: 'var(--text-1)' }}>
        <div className="flex items-center gap-3">
          <ShieldCheck aria-hidden="true" className="h-8 w-8" style={{ color: 'var(--accent)' }} />
          <div>
            <p className="text-sm" style={{ color: 'var(--text-2)' }}>XCloak Security Suite {release}</p>
            <h1 className="text-2xl font-bold">Set up your server</h1>
          </div>
        </div>
        {state === 'loading' && <p role="status">Checking setup status…</p>}
        {state === 'unavailable' && (
          <>
            <p role="alert">Setup is temporarily unavailable. Check that the server is running.</p>
            <button className="g-btn g-btn-ghost" onClick={() => window.location.reload()}>Retry</button>
          </>
        )}
        {state === 'disabled' && <Link className="g-btn g-btn-ghost" href="/login">Go to sign in</Link>}
        {state === 'complete' && (
          <>
            <p role="status">Server setup is complete. Sign in to enroll your first endpoint.</p>
            <Link className="g-btn g-btn-primary" href="/login?next=%2Fagents%2Fonboard">Sign in</Link>
          </>
        )}
        {state === 'ready' && (
          <>
            <p className="text-sm" style={{ color: 'var(--text-2)' }}>
              Create your organization and first administrator. Enter the setup code from your server installation.
            </p>
            <form onSubmit={submit} className="space-y-3">
              {fields.map(({ label, hint, required, ...input }) => (
                <label key={input.name} className="block space-y-1 text-sm">
                  <span>{label}</span>
                  <input {...input} required={required} spellCheck={false} className="g-input w-full" />
                  {hint && <span className="block text-xs" style={{ color: 'var(--text-2)' }}>{hint}</span>}
                </label>
              ))}
              {error && <p role="alert" className="text-sm" style={{ color: 'var(--red)' }}>{error}</p>}
              <button type="submit" disabled={submitting} className="g-btn g-btn-primary w-full">
                {submitting ? 'Creating administrator…' : 'Create administrator'}
              </button>
            </form>
          </>
        )}
      </section>
    </main>
  );
}
