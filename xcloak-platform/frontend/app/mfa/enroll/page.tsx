'use client';

import { useEffect, useState } from 'react';
import { MFAEnrollment } from '@/components/auth/MFAEnrollment';
import { RecoveryCodes } from '@/components/auth/RecoveryCodes';
import { authAPI, type MFAChange } from '@/lib/api';
import { logout } from '@/lib/auth';

export default function EnrollMFAPage() {
  const [status, setStatus] = useState<'loading' | 'pending' | 'unavailable'>('loading');
  const [result, setResult] = useState<MFAChange>();

  useEffect(() => {
    authAPI.get2FAStatus().then(({ data }) => {
      if (data?.enabled === true) window.location.replace('/dashboard');
      else setStatus(data?.enabled === false ? 'pending' : 'unavailable');
    }).catch(() => setStatus('unavailable'));
  }, []);

  function finish(signInAgain: boolean) {
    window.location.replace(signInAgain ? '/login' : '/dashboard');
  }

  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      <div className="g-panel w-full max-w-lg space-y-5 p-6">
        <h1 className="text-xl font-bold" style={{ color: 'var(--text-1)' }}>Set up your authenticator</h1>
        <p className="text-sm" style={{ color: 'var(--text-2)' }}>
          Your organization requires multi-factor authentication before you can use the console.
        </p>
        {result?.recovery_codes?.length ? (
          <RecoveryCodes codes={result.recovery_codes} onDone={() => finish(result.reauthentication_required)}
            doneLabel={result.reauthentication_required ? 'Return to sign in' : 'Continue to dashboard'} />
        ) : status === 'pending' ? (
          <MFAEnrollment onEnabled={data => {
            if (data.recovery_codes?.length) setResult(data);
            else finish(data.reauthentication_required);
          }} />
        ) : status === 'loading' ? (
          <p role="status">Checking MFA status…</p>
        ) : (
          <div className="space-y-2">
            <p role="alert">Could not load MFA status.</p>
            <button className="g-btn g-btn-ghost" onClick={() => window.location.reload()}>Try again</button>
          </div>
        )}
        {!result && <button className="g-btn g-btn-ghost" onClick={logout}>Sign out</button>}
      </div>
    </main>
  );
}
