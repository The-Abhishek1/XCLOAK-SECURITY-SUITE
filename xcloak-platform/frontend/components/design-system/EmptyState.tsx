'use client';

import type { ComponentType, CSSProperties, ReactNode } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { ArrowRight, Database, Sparkles } from 'lucide-react';
import { getPageGuide, categoryBadgeLabel } from '@/lib/pageGuide';

type IconComponent = ComponentType<{ className?: string; style?: CSSProperties }>;

interface EmptyStateProps {
  icon?: IconComponent;
  title?: string;
  message?: string;
  action?: ReactNode;
  hideGuide?: boolean;
}

export function EmptyState({ icon: Icon, title, message, action, hideGuide = false }: EmptyStateProps) {
  const pathname = usePathname();
  const guide = hideGuide ? null : getPageGuide(pathname);

  // If the caller only supplied a generic placeholder ("No records") or omitted
  // title/message, enrich automatically with the page's plain-English guide.
  const isGenericTitle = !title || /^no (records|data|items|results)$/i.test(title.trim());
  const displayTitle = isGenericTitle && guide ? guide.emptyTitle : (title ?? 'No records yet');
  const displayMessage = message || (guide ? guide.emptyBody : undefined);
  const showSource = !action && guide?.dataSource;
  const showAutoCta = !action && guide?.ctaHref && guide?.ctaLabel && guide.ctaHref !== pathname;

  return (
    <div className="py-10 px-5 text-center flex flex-col items-center justify-center gap-2">
      <div
        className="flex h-10 w-10 items-center justify-center rounded-xl mb-1"
        style={{ background: 'var(--accent-glow)', border: '1px solid var(--accent-border)' }}
      >
        {Icon ? (
          <Icon className="h-4.5 w-4.5" style={{ color: 'var(--accent)' }} />
        ) : (
          <Sparkles className="h-4 w-4" style={{ color: 'var(--accent)' }} />
        )}
      </div>

      {guide && isGenericTitle && (
        <span
          className="inline-flex items-center rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider"
          style={{ background: 'var(--bg-2)', border: '1px solid var(--border)', color: 'var(--text-3)' }}
        >
          {categoryBadgeLabel(guide.category)}
        </span>
      )}

      <p className="text-[13.5px] font-semibold" style={{ color: 'var(--text-1)' }}>
        {displayTitle}
      </p>

      {displayMessage && (
        <p className="text-[12px] max-w-md leading-relaxed" style={{ color: 'var(--text-2)' }}>
          {displayMessage}
        </p>
      )}

      {showSource && (
        <div
          className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[11px] mt-1 max-w-lg"
          style={{ background: 'var(--bg-2)', border: '1px solid var(--border)', color: 'var(--text-3)' }}
        >
          <Database className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--accent)' }} />
          <span className="text-left">{guide.dataSource}</span>
        </div>
      )}

      {action ? (
        <div className="mt-2">{action}</div>
      ) : showAutoCta ? (
        <div className="mt-2.5 flex flex-wrap items-center justify-center gap-2">
          <Link href={guide!.ctaHref!} className="g-btn g-btn-primary text-xs">
            {guide!.ctaLabel} <ArrowRight className="h-3.5 w-3.5" />
          </Link>
          <a
            href={guide!.docsUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="g-btn g-btn-ghost text-xs"
          >
            Read Guide
          </a>
        </div>
      ) : null}
    </div>
  );
}
