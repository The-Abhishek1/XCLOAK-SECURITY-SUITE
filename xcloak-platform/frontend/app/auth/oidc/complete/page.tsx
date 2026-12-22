'use client';

import { useEffect, useRef, useState, Suspense } from 'react';
import { useSearchParams } from 'next/navigation';
import { AlertCircle } from 'lucide-react';
import { AuthShell } from '@/components/layout/AuthShell';
import { resolveSafeSsoError } from '@/lib/safe-url';

export default function OIDCCompletePage() {
  return (
    <Suspense>
      <OIDCCompleteContent />
    </Suspense>
  );
}

function OIDCCompleteContent() {
  const searchParams = useSearchParams();
  const code     = searchParams.get('code') || '';
  const ssoError = resolveSafeSsoError(searchParams.get('error'));
  const [error, setError] = useState(ssoError);

  const exchangedCode = useRef('');

  useEffect(() => {
    if (!code || exchangedCode.current === code) return;
    exchangedCode.current = code;

    // Exchange the one-time code for a session cookie. This request goes
    // through the Next.js proxy so Set-Cookie lands on the correct origin
    // (the backend OIDC callback runs on a different port in dev and can't
    // set an httpOnly cookie on the frontend's origin directly).
    fetch('/api/auth/oidc/exchange', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',
      body: JSON.stringify({ code }),
    })
      .then(async response => {
        if (!response.ok) throw new Error('exchange failed');
        const result = await response.json();
        const destination = result.needs_2fa ? '/login?oidc_mfa=1' : result.mfa_setup_required ? '/mfa/enroll' : '/dashboard';
        window.location.replace(destination);
      })
      .catch(() => setError('SSO sign-in succeeded but session setup failed — try logging in again.'));
  }, [code]);

  return (
    <AuthShell title="Xcloak Security Suite" subtitle="Single Sign-On">
      {error || !code ? (
        <div className="space-y-3 text-center">
          <div className="flex items-center gap-2 rounded-lg px-3 py-2.5 text-sm text-left"
            style={{ background: 'var(--red-bg)', border: '1px solid var(--red-border)', color: 'var(--red)' }}>
            <AlertCircle className="h-4 w-4 shrink-0" /> {error || 'SSO sign-in failed.'}
          </div>
          <a href="/login" className="g-btn g-btn-primary w-full justify-center py-2.5 text-sm font-semibold">
            Back to login
          </a>
        </div>
      ) : (
        <p className="text-sm text-center animate-pulse" style={{ color: 'var(--text-2)' }}>
          Signing you in…
        </p>
      )}
    </AuthShell>
  );
}
