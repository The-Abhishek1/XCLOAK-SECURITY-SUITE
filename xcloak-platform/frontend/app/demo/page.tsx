'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { Loader2 } from 'lucide-react';
import { AuthShell } from '@/components/layout/AuthShell';

export default function DemoPage() {
  const router = useRouter();
  const [error, setError] = useState('');

  useEffect(() => {
    (async () => {
      try {
        const res = await fetch('/api/demo/start', { method: 'POST', credentials: 'include' });
        if (!res.ok) throw new Error('Failed to start demo session');
        // Backend set cookies; mark tour as pending so it fires on dashboard load
        sessionStorage.setItem('xcloak-tour-pending', '1');
        router.replace('/dashboard');
      } catch (e) {
        setError('Could not start demo session. Please try again.');
        console.error(e);
      }
    })();
  }, [router]);

  return (
    <AuthShell title="Xcloak Security Suite" subtitle="Interactive Live Demo">
      <div className="flex flex-col items-center gap-3 text-center">
        {error ? (
          <div className="space-y-4 w-full">
            <p className="text-sm font-medium" style={{ color: 'var(--red)' }}>{error}</p>
            <button
              onClick={() => router.push('/login')}
              className="g-btn g-btn-ghost w-full justify-center"
            >
              Back to login
            </button>
          </div>
        ) : (
          <>
            <p className="text-base font-semibold" style={{ color: 'var(--text-1)' }}>
              Starting live demo…
            </p>
            <p className="text-xs" style={{ color: 'var(--text-3)' }}>
              Setting up your read-only session
            </p>
            <Loader2 className="h-5 w-5 animate-spin mt-1" style={{ color: 'var(--accent)' }} />
          </>
        )}
      </div>
    </AuthShell>
  );
}
