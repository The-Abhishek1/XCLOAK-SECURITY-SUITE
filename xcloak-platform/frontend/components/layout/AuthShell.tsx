'use client';

import type { ReactNode } from 'react';
import { Moon, Sun } from 'lucide-react';
import { useTheme } from '@/context/ThemeContext';

interface AuthShellProps {
  title?: string;
  subtitle?: string;
  maxWidthClass?: string;
  footer?: ReactNode;
  children: ReactNode;
}

export function XCloakBrandMark({ size = 44 }: { size?: number }) {
  const iconSize = Math.round(size * 0.54);
  return (
    <div
      className="flex items-center justify-center rounded-2xl shrink-0"
      style={{
        width: size,
        height: size,
        background: 'var(--accent-glow)',
        border: '1px solid var(--accent-border)',
        boxShadow: '0 0 28px var(--accent-glow)',
        color: 'var(--accent)',
      }}
    >
      <svg width={iconSize} height={iconSize} viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path
          d="M12 2.5 3 7v5c0 5.5 3.8 9.5 9 10.5 5.2-1 9-5 9-10.5V7Z"
          fill="currentColor"
          fillOpacity="0.15"
          stroke="currentColor"
          strokeWidth="1.7"
          strokeLinejoin="round"
        />
        <path
          d="M9 9l6 6M15 9l-6 6"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinecap="round"
        />
      </svg>
    </div>
  );
}

export function AuthShell({
  title = 'XCloak',
  subtitle = 'Security Operations Platform',
  maxWidthClass = 'max-w-[400px]',
  footer,
  children,
}: AuthShellProps) {
  const { theme, toggle } = useTheme();

  return (
    <div
      className="relative min-h-screen flex items-center justify-center p-4 overflow-hidden"
      style={{ background: 'var(--bg-0)', color: 'var(--text-1)' }}
    >
      <div className="bg-mesh" />
      <div className="grid-bg fixed inset-0 opacity-40 pointer-events-none" />
      <div
        className="fixed pointer-events-none"
        style={{
          width: 600,
          height: 600,
          top: '50%',
          left: '50%',
          transform: 'translate(-50%, -50%)',
          background: 'radial-gradient(circle, var(--accent-glow) 0%, transparent 65%)',
        }}
      />

      <button
        type="button"
        onClick={toggle}
        aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
        title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
        className="fixed top-4 right-4 z-20 flex h-9 w-9 items-center justify-center rounded-xl transition-colors"
        style={{
          background: 'var(--glass-bg)',
          border: '1px solid var(--border)',
          color: 'var(--text-2)',
          backdropFilter: 'var(--blur-sm)',
        }}
      >
        {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
      </button>

      <div className={`relative z-10 w-full ${maxWidthClass}`}>
        <div className="g-panel p-8">
          <div className="flex flex-col items-center mb-7 text-center">
            <XCloakBrandMark size={48} />
            <h1 className="text-xl font-bold tracking-tight mt-3" style={{ color: 'var(--text-1)' }}>
              {title}
            </h1>
            {subtitle && (
              <p className="text-xs mt-1" style={{ color: 'var(--text-3)' }}>
                {subtitle}
              </p>
            )}
          </div>

          {children}
        </div>

        {footer && (
          <div className="text-center text-xs mt-4" style={{ color: 'var(--text-3)' }}>
            {footer}
          </div>
        )}
      </div>
    </div>
  );
}
