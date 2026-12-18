'use client';

import { useEffect, useState } from 'react';
import { MFAEnrollment } from '@/components/auth/MFAEnrollment';
import { RecoveryCodes } from '@/components/auth/RecoveryCodes';
import { AuthShell } from '@/components/layout/AuthShell';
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
    <AuthShell
      title="Set up your authenticator"
      subtitle="Multi-factor authentication required by your organization"
      maxWidthClass="max-w-lg"
    >
      <div className="space-y-5">
        {result?.recovery_codes?.length ? (
          <RecoveryCodes codes={result.recovery_codes} onDone={() => finish(result.reauthentication_required)}
            doneLabel={result.reauthentication_required ? 'Return to sign in' : 'Continue to dashboard'} />
        ) : status === 'pending' ? (
          <MFAEnrollment onEnabled={data => {
            if (data.recovery_codes?.length) setResult(data);
            else finish(data.reauthentication_required);
          }} />
        ) : status === 'loading' ? (
          <p role="status" className="text-sm text-center" style={{ color: 'var(--text-2)' }}>Checking MFA status…</p>
        ) : (
          <div className="space-y-2">
            <p role="alert" className="text-sm" style={{ color: 'var(--red)' }}>Could not load MFA status.</p>
            <button className="g-btn g-btn-ghost w-full justify-center" onClick={() => window.location.reload()}>Try again</button>
          </div>
        )}
        {!result && <button className="g-btn g-btn-ghost w-full justify-center" onClick={logout}>Sign out</button>}
      </div>
    </AuthShell>
  );
}
