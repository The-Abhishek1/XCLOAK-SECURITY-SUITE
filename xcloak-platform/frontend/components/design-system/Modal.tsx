'use client';

import { useEffect, type ReactNode } from 'react';
import { X } from 'lucide-react';

interface ModalProps {
  open: boolean;
  onClose: () => void;
  title?: string;
  subtitle?: string;
  footer?: ReactNode;
  children: ReactNode;
  maxWidth?: number;
}

export function Modal({ open, onClose, title, subtitle, footer, children, maxWidth = 480 }: ModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="g-modal-backdrop" onClick={e => e.target === e.currentTarget && onClose()}>
      <div role="dialog" aria-modal="true" aria-label={title} className="g-modal" style={{ maxWidth }}>
        {title && (
          <div
            className="flex items-start justify-between gap-3 px-4 py-3"
            style={{ borderBottom: '1px solid var(--border)', background: 'var(--bg-1)' }}
          >
            <div className="min-w-0">
              <h3 className="text-[13.5px] font-semibold tracking-tight truncate" style={{ color: 'var(--text-1)' }}>{title}</h3>
              {subtitle && <p className="text-[11px] mt-0.5 truncate" style={{ color: 'var(--text-3)' }}>{subtitle}</p>}
            </div>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close modal"
              className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-3)]"
            >
              <X className="h-3.5 w-3.5" style={{ color: 'var(--text-3)' }} />
            </button>
          </div>
        )}
        <div className="p-4">{children}</div>
        {footer && (
          <div
            className="flex items-center justify-end gap-2 px-4 py-3"
            style={{ borderTop: '1px solid var(--border)', background: 'var(--bg-1)' }}
          >
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
