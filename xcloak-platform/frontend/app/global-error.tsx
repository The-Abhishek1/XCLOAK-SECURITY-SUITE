'use client';

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <html lang="en" data-theme="dark">
      <body
        style={{
          margin: 0,
          minHeight: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          background: '#09090b',
          color: '#f4f4f5',
          fontFamily: 'ui-sans-serif, system-ui, sans-serif',
          padding: 24,
        }}
      >
        <div
          style={{
            width: '100%',
            maxWidth: 480,
            background: '#13141a',
            border: '1px solid rgba(255,255,255,0.08)',
            borderRadius: 7,
            padding: 28,
          }}
        >
          <p style={{ margin: 0, color: '#71717a', fontSize: 12, letterSpacing: '0.08em', textTransform: 'uppercase' }}>
            Xcloak Security Suite
          </p>
          <h1 style={{ margin: '10px 0 8px', fontSize: 22 }}>The console failed to load</h1>
          <p style={{ margin: '0 0 18px', color: '#a1a1aa', lineHeight: 1.5 }}>
            A root layout error interrupted this session. Retry, or reload the page.
          </p>
          {error?.digest ? (
            <p style={{ margin: '0 0 18px', color: '#71717a', fontSize: 12 }}>Reference: {error.digest}</p>
          ) : null}
          <button
            type="button"
            onClick={reset}
            style={{
              background: '#3b82f6',
              color: '#fff',
              border: 0,
              borderRadius: 6,
              padding: '8px 14px',
              cursor: 'pointer',
            }}
          >
            Try again
          </button>
        </div>
      </body>
    </html>
  );
}
