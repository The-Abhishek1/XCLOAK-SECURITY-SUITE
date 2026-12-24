'use client';

import Link from 'next/link';

export default function Error({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: 'var(--bg-0)',
        color: 'var(--text-1)',
        padding: 24,
      }}
    >
      <div
        style={{
          width: '100%',
          maxWidth: 480,
          background: 'var(--bg-2)',
          border: '1px solid var(--border)',
          borderRadius: 'var(--radius-md, 7px)',
          padding: 28,
        }}
      >
        <p style={{ margin: 0, color: 'var(--text-3)', fontSize: 12, letterSpacing: '0.08em', textTransform: 'uppercase' }}>
          Xcloak Security Suite
        </p>
        <h1 style={{ margin: '10px 0 8px', fontSize: 22, fontWeight: 650 }}>Something went wrong</h1>
        <p style={{ margin: '0 0 18px', color: 'var(--text-2)', lineHeight: 1.5 }}>
          This page failed to load. You can retry, or return to the dashboard.
        </p>
        {error?.digest ? (
          <p style={{ margin: '0 0 18px', color: 'var(--text-3)', fontSize: 12 }}>Reference: {error.digest}</p>
        ) : null}
        <div style={{ display: 'flex', gap: 10 }}>
          <button
            type="button"
            onClick={reset}
            style={{
              background: 'var(--accent)',
              color: '#fff',
              border: 0,
              borderRadius: 6,
              padding: '8px 14px',
              cursor: 'pointer',
            }}
          >
            Try again
          </button>
          <Link
            href="/dashboard"
            style={{
              color: 'var(--text-1)',
              border: '1px solid var(--border-md)',
              borderRadius: 6,
              padding: '8px 14px',
              textDecoration: 'none',
            }}
          >
            Dashboard
          </Link>
        </div>
      </div>
    </div>
  );
}
