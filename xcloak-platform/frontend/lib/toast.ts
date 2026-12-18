export function showToast(message: string, variant: 'info' | 'success' | 'error' = 'info') {
  if (typeof document === 'undefined' || !message) return;
  const existing = document.getElementById('xcloak-ui-toast');
  if (existing) existing.remove();

  const colors = {
    info: { bg: 'var(--bg-2)', border: 'var(--accent-border)', text: 'var(--text-1)' },
    success: { bg: 'var(--bg-2)', border: 'var(--green-border)', text: 'var(--green)' },
    error: { bg: 'var(--bg-2)', border: 'var(--red-border)', text: 'var(--red)' },
  }[variant];

  const el = document.createElement('div');
  el.id = 'xcloak-ui-toast';
  el.setAttribute('role', 'status');
  el.textContent = message;
  Object.assign(el.style, {
    position: 'fixed',
    bottom: '24px',
    right: '24px',
    zIndex: '99999',
    padding: '10px 16px',
    borderRadius: '10px',
    background: colors.bg,
    border: `1px solid ${colors.border}`,
    color: colors.text,
    fontSize: '13px',
    fontFamily: 'inherit',
    boxShadow: '0 8px 28px rgba(0,0,0,0.45)',
    maxWidth: '420px',
    transition: 'opacity 0.2s ease',
  });
  document.body.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    setTimeout(() => el.remove(), 220);
  }, variant === 'error' ? 5000 : 3200);
}
