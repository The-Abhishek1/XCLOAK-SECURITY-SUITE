import Link from 'next/link';

export default function NotFound() {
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
          404
        </p>
        <h1 style={{ margin: '10px 0 8px', fontSize: 22, fontWeight: 650 }}>Page not found</h1>
        <p style={{ margin: '0 0 18px', color: 'var(--text-2)', lineHeight: 1.5 }}>
          That console route does not exist. Check the URL, or return to the dashboard.
        </p>
        <Link
          href="/dashboard"
          style={{
            display: 'inline-block',
            background: 'var(--accent)',
            color: '#fff',
            borderRadius: 6,
            padding: '8px 14px',
            textDecoration: 'none',
          }}
        >
          Dashboard
        </Link>
      </div>
    </div>
  );
}
