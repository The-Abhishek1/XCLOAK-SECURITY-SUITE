export default function Loading() {
  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        background: 'var(--bg-0)',
        color: 'var(--text-2)',
        padding: 24,
      }}
      role="status"
      aria-live="polite"
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
        <span
          aria-hidden="true"
          style={{
            width: 16,
            height: 16,
            borderRadius: '50%',
            border: '2px solid var(--border-md)',
            borderTopColor: 'var(--accent)',
            display: 'inline-block',
            animation: 'xc-spin 0.8s linear infinite',
          }}
        />
        <span>Loading Xcloak…</span>
      </div>
      <style>{`@keyframes xc-spin { to { transform: rotate(360deg); } }`}</style>
    </div>
  );
}
