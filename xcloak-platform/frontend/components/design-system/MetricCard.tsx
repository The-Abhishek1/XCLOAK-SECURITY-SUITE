'use client';

import Link from 'next/link';
import { Minus, TrendingDown, TrendingUp } from 'lucide-react';
import type { ComponentType, CSSProperties } from 'react';

type IconComponent = ComponentType<{ className?: string; style?: CSSProperties }>;

interface MetricCardProps {
  label: string;
  value: string | number;
  sub?: string;
  color?: string;
  icon?: IconComponent;
  pulse?: boolean;
  delta?: number;
  deltaPct?: number;
  href?: string;
  variant?: 'default' | 'compact';
  layout?: 'inline' | 'icon-chip';
}

function safeMetricValue(value: string | number | null | undefined): string | number {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'number') {
    return Number.isFinite(value) ? value : '—';
  }
  const trimmed = String(value).trim();
  if (!trimmed || trimmed === 'null' || trimmed === 'undefined' || /\bNaN\b/.test(trimmed)) {
    return '—';
  }
  return value;
}

function DeltaTag({ delta, pct }: { delta: number; pct: number }) {
  if (!Number.isFinite(delta) || !Number.isFinite(pct) || delta === 0) {
    return (
      <span className="text-[10.5px] inline-flex items-center gap-0.5 tabular-nums" style={{ color: 'var(--text-3)' }}>
        <Minus className="h-2.5 w-2.5" /> 0%
      </span>
    );
  }
  const up = delta > 0;
  const Icon = up ? TrendingUp : TrendingDown;
  return (
    <span className="text-[10.5px] inline-flex items-center gap-0.5 font-semibold tabular-nums" style={{ color: up ? 'var(--red)' : 'var(--green)' }}>
      <Icon className="h-2.5 w-2.5" />{Math.abs(pct)}%
    </span>
  );
}

export function MetricCard({ label, value, sub, color, icon: Icon, pulse, delta, deltaPct, href, variant = 'default', layout = 'inline' }: MetricCardProps) {
  const compact = variant === 'compact';
  const displayValue = safeMetricValue(value);

  if (layout === 'icon-chip') {
    const chipContent = (
      <div className="g-card p-3.5 flex items-start gap-3 h-full flex-1 min-w-[140px]">
        {Icon && (
          <div
            className="w-8 h-8 rounded-md flex items-center justify-center shrink-0"
            style={{ background: 'var(--bg-3)', border: '1px solid var(--border)' }}
          >
            <Icon className="w-4 h-4" style={{ color: color || 'var(--accent)' }} />
          </div>
        )}
        <div className="min-w-0">
          <p className="text-[11px] font-medium truncate" style={{ color: 'var(--text-3)' }}>{label}</p>
          <p className="text-xl font-semibold tabular-nums tracking-tight leading-snug mt-0.5" style={{ color: color || 'var(--text-1)' }}>
            {displayValue}
          </p>
          {sub && <p className="text-[11px] mt-0.5 truncate" style={{ color: 'var(--text-3)' }}>{sub}</p>}
        </div>
      </div>
    );
    return href ? <Link href={href} className="h-full flex-1 min-w-[140px] block">{chipContent}</Link> : chipContent;
  }

  const content = (
    <div
      className={`g-card relative overflow-hidden h-full flex-1 min-w-[140px] ${href ? 'hover:border-[var(--accent-border)]' : ''} ${compact ? 'p-3' : 'p-3.5'} flex flex-col gap-1.5`}
    >
      {pulse && (
        <span
          className="absolute top-3 right-3 h-2 w-2 rounded-full"
          style={{ background: color || 'var(--accent)' }}
        />
      )}

      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-[11.5px] font-medium min-w-0" style={{ color: 'var(--text-3)' }}>
          {Icon && <Icon className="h-3.5 w-3.5 shrink-0" style={{ color: color || 'var(--text-3)' }} />}
          <span className="truncate">{label}</span>
        </div>
        {delta !== undefined && deltaPct !== undefined && <DeltaTag delta={delta} pct={deltaPct} />}
      </div>

      <p
        className={`font-semibold tabular-nums tracking-tight leading-none mt-1 ${compact ? 'text-xl' : 'text-[22px]'}`}
        style={{ color: color || 'var(--text-1)' }}
      >
        {displayValue}
      </p>

      {sub && <p className="text-[11px] truncate" style={{ color: 'var(--text-3)' }}>{sub}</p>}
    </div>
  );

  return href ? <Link href={href} className="h-full flex-1 min-w-[140px] block">{content}</Link> : content;
}
