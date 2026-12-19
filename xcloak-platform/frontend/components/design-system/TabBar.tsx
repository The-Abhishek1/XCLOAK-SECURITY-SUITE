'use client';

import type { ComponentType, CSSProperties } from 'react';

type IconComponent = ComponentType<{ className?: string; style?: CSSProperties }>;

interface Tab {
  key: string;
  label: string;
  count?: number;
  icon?: IconComponent;
}

interface TabBarProps {
  tabs: Tab[];
  active: string;
  onChange: (key: string) => void;
  variant?: 'underline' | 'pills';
  className?: string;
}

export function TabBar({ tabs, active, onChange, variant = 'underline', className = '' }: TabBarProps) {
  if (variant === 'pills') {
    return (
      <div className={`flex items-center gap-1 flex-wrap ${className}`}>
        {tabs.map(tab => {
          const isActive = tab.key === active;
          const Icon = tab.icon;
          return (
            <button
              type="button"
              key={tab.key}
              aria-pressed={isActive}
              onClick={() => onChange(tab.key)}
              className="text-[12px] font-medium rounded-md px-2.5 py-1.5 transition-colors inline-flex items-center gap-1.5"
              style={{
                background: isActive ? 'var(--bg-3)' : 'transparent',
                color: isActive ? 'var(--text-1)' : 'var(--text-2)',
                border: `1px solid ${isActive ? 'var(--border-md)' : 'transparent'}`,
              }}
            >
              {Icon && <Icon className="h-3.5 w-3.5" style={{ color: isActive ? 'var(--accent)' : 'var(--text-3)' }} />}
              <span>{tab.label}</span>
              {tab.count !== undefined && (
                <span className="text-[10.5px] tabular-nums px-1.5 py-0.2 rounded" style={{ background: 'var(--bg-2)', color: 'var(--text-3)' }}>
                  {tab.count}
                </span>
              )}
            </button>
          );
        })}
      </div>
    );
  }

  return (
    <div className={`xc-tabs ${className}`}>
      {tabs.map(tab => {
        const isActive = tab.key === active;
        const Icon = tab.icon;
        return (
          <button
            type="button"
            key={tab.key}
            aria-pressed={isActive}
            onClick={() => onChange(tab.key)}
            className={`xc-tab ${isActive ? 'xc-tab-active' : ''}`}
          >
            {Icon && <Icon className="h-3.5 w-3.5 shrink-0" style={{ color: isActive ? 'var(--accent)' : 'var(--text-3)' }} />}
            <span>{tab.label}</span>
            {tab.count !== undefined && (
              <span
                className="text-[10.5px] tabular-nums px-1.5 rounded"
                style={{
                  background: isActive ? 'var(--accent-glow)' : 'var(--bg-3)',
                  color: isActive ? 'var(--accent)' : 'var(--text-3)',
                }}
              >
                {tab.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
