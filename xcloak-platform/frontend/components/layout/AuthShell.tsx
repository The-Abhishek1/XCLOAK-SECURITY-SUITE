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
  return (
    <img
      src="/xcloak-logo.svg"
      alt="Xcloak"
      width={size}
      height={size}
      className="shrink-0 block"
      style={{ width: size, height: size, borderRadius: Math.round(size * 0.22) }}
    />
  );
}

export function AuthShell({
  title = 'Xcloak',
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
