'use client';

import type { ComponentType, CSSProperties, ReactNode } from 'react';

type IconComponent = ComponentType<{ className?: string; style?: CSSProperties }>;

interface EmptyStateProps {
  icon?: IconComponent;
  title: string;
  message?: string;
  action?: ReactNode;
}

export function EmptyState({ icon: Icon, title, message, action }: EmptyStateProps) {
  return (
    <div className="py-10 px-4 text-center flex flex-col items-center justify-center gap-2">
      {Icon && (
        <div className="flex h-9 w-9 items-center justify-center rounded-lg mb-1" style={{ background: 'var(--bg-3)', border: '1px solid var(--border)' }}>
          <Icon className="h-4 w-4" style={{ color: 'var(--text-3)' }} />
        </div>
      )}
      <p className="text-[13px] font-medium" style={{ color: 'var(--text-1)' }}>{title}</p>
      {message && <p className="text-[12px] max-w-sm" style={{ color: 'var(--text-3)' }}>{message}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}
