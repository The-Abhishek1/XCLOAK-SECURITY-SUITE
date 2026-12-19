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

export function XCloakBrandMark({ size = 40 }: { size?: number }) {
  const iconSize = Math.round(size * 0.52);
  return (
    <div
      className="flex items-center justify-center rounded-lg shrink-0"
      style={{
        width: size,
        height: size,
        background: 'var(--accent)',
        color: '#ffffff',
      }}
    >
      <svg width={iconSize} height={iconSize} viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path
          d="M12 2.5 3 7v5c0 5.5 3.8 9.5 9 10.5 5.2-1 9-5 9-10.5V7Z"
          fill="currentColor"
          fillOpacity="0.18"
          stroke="currentColor"
          strokeWidth="1.9"
          strokeLinejoin="round"
        />
        <path
          d="M9 9l6 6M15 9l-6 6"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
        />
      </svg>
    </div>
  );
}

export function AuthShell({
  title = 'XCloak',
  subtitle = 'Enterprise Security Operations',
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
      <div className="grid-bg fixed inset-0 opacity-30 pointer-events-none" />

      <button
        type="button"
        onClick={toggle}
        aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
        title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
        className="fixed top-4 right-4 z-20 flex h-8 w-8 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-3)]"
        style={{
          background: 'var(--bg-2)',
          border: '1px solid var(--border-md)',
          color: 'var(--text-2)',
        }}
      >
        {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
      </button>

      <div className={`relative z-10 w-full ${maxWidthClass}`}>
        <div className="g-panel p-7">
          <div className="flex flex-col items-center mb-6 text-center">
            <XCloakBrandMark size={40} />
            <h1 className="text-lg font-semibold tracking-tight mt-3" style={{ color: 'var(--text-1)' }}>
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
