'use client';

import React, { useState, useRef, useEffect } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import Link from 'next/link';
import { Sidebar } from './Sidebar';
import { findNavContext } from './nav';
import { getPageGuide, categoryBadgeLabel } from '@/lib/pageGuide';
import { useNotifications } from '@/context/NotificationContext';
import { useTheme } from '@/context/ThemeContext';
import { useUser } from '@/context/UserContext';
import {
  RefreshCw, Bell, X, Sun, Moon, Check, AlertTriangle, Zap, Settings,
  Clock, FlaskConical, Menu, ChevronRight, HelpCircle, Compass, ListChecks,
  ExternalLink, Database, ArrowRight,
} from 'lucide-react';
import { GlobalSearch } from '@/components/GlobalSearch';
import { timeAgo } from '@/lib/utils';

interface RootLayoutProps {
  children: React.ReactNode;
  title?: string;
  subtitle?: string;
  onRefresh?: () => void;
  refreshing?: boolean;
  actions?: React.ReactNode;
}

export function RootLayout({ children, title, subtitle, onRefresh, refreshing, actions }: RootLayoutProps) {
  const [mobileOpen, setMobileOpen]             = useState(false);
  const [desktopCollapsed, setDesktopCollapsed] = useState(false);
  const [isDesktop, setIsDesktop]               = useState(false);

  useEffect(() => {
    setDesktopCollapsed(localStorage.getItem('sidebar-collapsed') === 'true');
    const mq = window.matchMedia('(min-width: 1024px)');
    setIsDesktop(mq.matches);
    const handler = (e: MediaQueryListEvent) => setIsDesktop(e.matches);
    mq.addEventListener('change', handler);
    return () => mq.removeEventListener('change', handler);
  }, []);

  const toggleMenu = () => setMobileOpen(o => !o);

  const toggleCollapse = () => {
    setDesktopCollapsed(c => {
      const next = !c;
      localStorage.setItem('sidebar-collapsed', String(next));
      return next;
    });
  };

  const COLLAPSED_W = 60;
  const EXPANDED_W  = 248;
  const sidebarW    = desktopCollapsed ? COLLAPSED_W : EXPANDED_W;

  return (
    <div className="flex min-h-screen" style={{ background: 'var(--bg-0)' }}>
      <Sidebar
        mobileOpen={mobileOpen}
        onToggle={toggleMenu}
        desktopCollapsed={desktopCollapsed}
        onToggleCollapse={toggleCollapse}
        collapsedWidth={COLLAPSED_W}
        expandedWidth={EXPANDED_W}
      />
      <div
        className="flex flex-1 flex-col min-w-0 transition-[margin-left] duration-150"
        style={{ marginLeft: isDesktop ? `${sidebarW}px` : '0px' }}
      >
        <AppHeader
          title={title}
          subtitle={subtitle}
          onRefresh={onRefresh}
          refreshing={refreshing}
          actions={actions}
          onToggleMenu={toggleMenu}
        />
        <main className="flex-1 px-4 py-5 sm:px-6">{children}</main>
      </div>
    </div>
  );
}

function AppHeader({
  title, subtitle, onRefresh, refreshing, actions, onToggleMenu,
}: Omit<RootLayoutProps, 'children'> & { onToggleMenu?: () => void }) {
  const pathname = usePathname();
  const router = useRouter();
  const navCtx = findNavContext(pathname);
  const pageGuide = getPageGuide(pathname);
  const { notifications, unread, markRead, markAllRead, dismiss } = useNotifications();
  const { theme, toggle } = useTheme();
  const { profile } = useUser();
  const [bellOpen, setBellOpen]   = useState(false);
  const [helpOpen, setHelpOpen]   = useState(false);
  const [isDemo, setIsDemo]       = useState(false);
  const [useUTC, setUseUTC]       = useState(false);
  const [time, setTime]           = useState('');
  const [tzLabel, setTzLabel]     = useState('');
  const bellRef = useRef<HTMLDivElement>(null);
  const helpRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setIsDemo(
      process.env.NEXT_PUBLIC_DEMO_ONLY === 'true' ||
      document.cookie.split(';').some(c => c.trim().startsWith('demo_mode=')),
    );
  }, []);

  useEffect(() => {
    const update = () => {
      const now = new Date();
      if (useUTC) {
        setTime(now.toLocaleTimeString('en-US', { timeZone: 'UTC', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }));
        setTzLabel('UTC');
      } else {
        setTime(now.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }));
        try {
          const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
          const abbr = now.toLocaleTimeString('en-US', { timeZoneName: 'short' }).split(' ').pop() || tz;
          setTzLabel(abbr);
        } catch { setTzLabel('Local'); }
      }
    };
    update();
    const t = setInterval(update, 1000);
    return () => clearInterval(t);
  }, [useUTC]);

  useEffect(() => {
    const handler = (e: MouseEvent) => {
      if (bellRef.current && !bellRef.current.contains(e.target as Node)) setBellOpen(false);
      if (helpRef.current && !helpRef.current.contains(e.target as Node)) setHelpOpen(false);
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

  const notifIcon = (type: string) => {
    switch (type) {
      case 'alert':    return <AlertTriangle className="h-3.5 w-3.5" style={{ color: 'var(--red)' }} />;
      case 'incident': return <Zap          className="h-3.5 w-3.5" style={{ color: 'var(--orange)' }} />;
      case 'task':     return <Settings     className="h-3.5 w-3.5" style={{ color: 'var(--accent)' }} />;
      default:         return <Bell         className="h-3.5 w-3.5" style={{ color: 'var(--text-2)' }} />;
    }
  };

  return (
    <header
      className="sticky top-0 z-30 flex h-12 items-center justify-between px-4 sm:px-6 gap-3"
      style={{
        background: 'var(--bg-1)',
        borderBottom: '1px solid var(--border)',
      }}
    >
      {/* Left: mobile menu + breadcrumb + page title */}
      <div className="flex items-center gap-2 min-w-0 flex-1">
        <button
          type="button"
          onClick={onToggleMenu}
          aria-label="Open navigation menu"
          className="lg:hidden flex h-7 w-7 items-center justify-center rounded-md shrink-0 hover:bg-[var(--bg-3)]"
          style={{ color: 'var(--text-2)', border: '1px solid var(--border)' }}
        >
          <Menu className="h-4 w-4" />
        </button>

        {navCtx && (
          <div className="hidden md:flex items-center gap-1.5 text-[12px] shrink-0" style={{ color: 'var(--text-3)' }}>
            <span>{navCtx.group}</span>
            <ChevronRight className="h-3 w-3 opacity-60" />
          </div>
        )}

        {title && (
          <div className="flex items-center gap-2 min-w-0">
            <h1 className="text-[14px] font-semibold tracking-tight truncate shrink-0" style={{ color: 'var(--text-1)', maxWidth: '100%' }}>
              {title}
            </h1>
            {subtitle && (
              <>
                <span className="hidden xl:inline shrink-0" style={{ color: 'var(--border-md)' }}>|</span>
                <p className="text-[12px] truncate hidden xl:block min-w-0" style={{ color: 'var(--text-3)' }}>
                  {subtitle}
                </p>
              </>
            )}
          </div>
        )}
      </div>

      {/* Right: page actions + utility strip */}
      <div className="flex items-center gap-1.5 shrink-0">
        {actions}
        <DemoBadge />

        <div className="hidden md:block"><GlobalSearch /></div>
        <div className="flex md:hidden"><GlobalSearch compact /></div>

        {/* Monospace UTC / Local clock */}
        <button
          type="button"
          onClick={() => setUseUTC(u => !u)}
          title={useUTC ? 'Switch to local time' : 'Switch to UTC'}
          className="hidden xl:flex items-center gap-1.5 h-7 px-2 rounded-md transition-colors hover:border-[var(--border-md)]"
          style={{ background: 'var(--bg-2)', border: '1px solid var(--border)' }}
        >
          <Clock className="h-3 w-3" style={{ color: 'var(--text-3)' }} />
          <span className="mono text-[11px] tabular-nums" style={{ color: 'var(--text-2)' }}>{time || '--:--:--'}</span>
          <span className="text-[9.5px] font-semibold uppercase" style={{ color: useUTC ? 'var(--accent)' : 'var(--text-3)' }}>{tzLabel}</span>
        </button>

        {onRefresh && (
          <button
            type="button"
            aria-label="Refresh"
            title="Refresh data"
            onClick={onRefresh}
            disabled={refreshing}
            className="flex h-7 w-7 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-3)] hover:text-[var(--text-1)]"
            style={{ background: 'var(--bg-2)', border: '1px solid var(--border)', color: 'var(--text-2)' }}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
          </button>
        )}

        <button
          type="button"
          onClick={toggle}
          aria-label="Toggle theme"
          title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
          className="flex h-7 w-7 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-3)] hover:text-[var(--text-1)]"
          style={{ background: 'var(--bg-2)', border: '1px solid var(--border)', color: 'var(--text-2)' }}
        >
          {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
        </button>

        {/* Page Guide & Onboarding Help popover */}
        <div className="relative" ref={helpRef} data-tour="page-help">
          <button
            type="button"
            onClick={() => setHelpOpen(p => !p)}
            aria-label="Page guide and onboarding help"
            aria-expanded={helpOpen}
            title="What is this page? / Onboarding tour"
            className="flex h-7 w-7 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-3)] hover:text-[var(--text-1)]"
            style={{
              background: helpOpen ? 'var(--bg-3)' : 'var(--bg-2)',
              border: `1px solid ${helpOpen ? 'var(--accent-border)' : 'var(--border)'}`,
              color: helpOpen ? 'var(--accent)' : 'var(--text-2)',
            }}
          >
            <HelpCircle className="h-3.5 w-3.5" />
          </button>

          {helpOpen && (
            <div
              className="absolute right-0 top-9 w-80 rounded-lg overflow-hidden"
              style={{
                background: 'var(--bg-2)',
                border: '1px solid var(--border-md)',
                boxShadow: 'var(--shadow-modal)',
                zIndex: 200,
                maxWidth: 'calc(100vw - 16px)',
              }}
            >
              <div className="px-3.5 py-2.5 flex items-center justify-between" style={{ borderBottom: '1px solid var(--border)' }}>
                <span className="text-xs font-semibold" style={{ color: 'var(--text-1)' }}>
                  {pageGuide?.title || title || 'About this page'}
                </span>
                {pageGuide && (
                  <span
                    className="rounded-full px-2 py-0.5 text-[9.5px] font-semibold uppercase tracking-wide"
                    style={{ background: 'var(--accent-glow)', color: 'var(--accent)', border: '1px solid var(--accent-border)' }}
                  >
                    {categoryBadgeLabel(pageGuide.category)}
                  </span>
                )}
              </div>

              <div className="p-3.5 space-y-3 text-xs">
                {pageGuide ? (
                  <>
                    <p className="leading-relaxed" style={{ color: 'var(--text-2)' }}>
                      {pageGuide.summary}
                    </p>
                    <div
                      className="rounded-md p-2.5 flex items-start gap-2 text-[11px]"
                      style={{ background: 'var(--bg-1)', border: '1px solid var(--border)', color: 'var(--text-3)' }}
                    >
                      <Database className="h-3.5 w-3.5 shrink-0 mt-0.5" style={{ color: 'var(--accent)' }} />
                      <div>
                        <span className="font-semibold block mb-0.5" style={{ color: 'var(--text-2)' }}>Where data comes from</span>
                        <span>{pageGuide.dataSource}</span>
                      </div>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 pt-0.5">
                      {pageGuide.ctaHref && pageGuide.ctaLabel && pageGuide.ctaHref !== pathname && (
                        <Link
                          href={pageGuide.ctaHref}
                          onClick={() => setHelpOpen(false)}
                          className="g-btn g-btn-primary text-[11px] py-1 px-2.5"
                        >
                          {pageGuide.ctaLabel} <ArrowRight className="h-3 w-3" />
                        </Link>
                      )}
                      <a
                        href={pageGuide.docsUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="g-btn g-btn-ghost text-[11px] py-1 px-2.5"
                      >
                        Docs <ExternalLink className="h-3 w-3" />
                      </a>
                    </div>
                  </>
                ) : (
                  <p style={{ color: 'var(--text-3)' }}>
                    Use ⌘K to search any module or replay the onboarding walkthrough below.
                  </p>
                )}

                <div className="pt-2.5 space-y-1.5" style={{ borderTop: '1px solid var(--border)' }}>
                  <button
                    type="button"
                    onClick={() => {
                      setHelpOpen(false);
                      window.dispatchEvent(new CustomEvent(isDemo ? 'xcloak:start-demo-tour' : 'xcloak:start-onboarding-tour'));
                    }}
                    className="w-full flex items-center gap-2 rounded-md px-2.5 py-1.5 text-[11.5px] font-medium transition-colors hover:bg-[var(--bg-3)] text-left"
                    style={{ color: 'var(--text-1)' }}
                  >
                    <Compass className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--accent)' }} />
                    {isDemo ? 'Replay Demo Tour (2 min)' : 'Take 1-Minute Onboarding Tour'}
                  </button>
                  {!isDemo && (
                    <button
                      type="button"
                      onClick={() => {
                        setHelpOpen(false);
                        localStorage.removeItem('xcloak-getting-started-dismissed');
                        window.dispatchEvent(new CustomEvent('xcloak:show-getting-started'));
                        if (pathname !== '/dashboard') router.push('/dashboard');
                      }}
                      className="w-full flex items-center gap-2 rounded-md px-2.5 py-1.5 text-[11.5px] font-medium transition-colors hover:bg-[var(--bg-3)] text-left"
                      style={{ color: 'var(--text-1)' }}
                    >
                      <ListChecks className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--green)' }} />
                      Show Getting Started Checklist
                    </button>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Notifications popover */}
        <div className="relative" ref={bellRef}>
          <button
            type="button"
            onClick={() => setBellOpen(p => !p)}
            aria-label="Notifications"
            aria-expanded={bellOpen}
            className="flex h-7 w-7 items-center justify-center rounded-md transition-colors relative hover:bg-[var(--bg-3)]"
            style={{
              background: bellOpen ? 'var(--bg-3)' : 'var(--bg-2)',
              border: `1px solid ${bellOpen ? 'var(--border-md)' : 'var(--border)'}`,
              color: bellOpen ? 'var(--text-1)' : 'var(--text-2)',
            }}
          >
            <Bell className="h-3.5 w-3.5" />
            {unread > 0 && (
              <span
                className="absolute -top-1 -right-1 flex h-4 min-w-4 items-center justify-center rounded-full px-1 text-[9px] font-bold tabular-nums"
                style={{ background: 'var(--red)', color: '#fff' }}
              >
                {unread > 9 ? '9+' : unread}
              </span>
            )}
          </button>

          {bellOpen && (
            <div
              className="absolute right-0 top-9 w-80 rounded-lg overflow-hidden"
              style={{
                background: 'var(--bg-2)',
                border: '1px solid var(--border-md)',
                boxShadow: 'var(--shadow-modal)',
                zIndex: 200,
                maxWidth: 'calc(100vw - 16px)',
              }}
            >
              <div className="flex items-center justify-between px-3.5 py-2.5" style={{ borderBottom: '1px solid var(--border)' }}>
                <div className="flex items-center gap-2">
                  <span className="text-xs font-semibold" style={{ color: 'var(--text-1)' }}>Notifications</span>
                  {unread > 0 && (
                    <span className="rounded px-1.5 py-0.5 text-[10px] font-semibold tabular-nums" style={{ background: 'var(--red-bg)', color: 'var(--red)' }}>
                      {unread}
                    </span>
                  )}
                </div>
                {unread > 0 && (
                  <button type="button" onClick={markAllRead} className="flex items-center gap-1 text-[11px] hover:underline" style={{ color: 'var(--accent)' }}>
                    <Check className="h-3 w-3" /> Mark all read
                  </button>
                )}
              </div>

              <div className="max-h-80 overflow-y-auto">
                {notifications.length === 0 ? (
                  <div className="py-10 text-center">
                    <Bell className="mx-auto h-6 w-6 mb-2" style={{ color: 'var(--text-3)' }} />
                    <p className="text-xs" style={{ color: 'var(--text-3)' }}>All caught up</p>
                  </div>
                ) : notifications.map(n => (
                  <div
                    key={n.id}
                    className="flex items-start gap-2.5 px-3.5 py-2.5 cursor-pointer transition-colors hover:bg-[var(--bg-3)]"
                    style={{
                      background: n.read ? 'transparent' : 'var(--accent-glow)',
                      borderBottom: '1px solid var(--border)',
                    }}
                    onClick={() => markRead(n.id)}
                  >
                    <div className="mt-0.5 shrink-0">{notifIcon(n.type)}</div>
                    <div className="flex-1 min-w-0">
                      <p className="text-xs font-medium" style={{ color: 'var(--text-1)' }}>{n.title}</p>
                      <p className="text-[11px] truncate mt-0.5" style={{ color: 'var(--text-2)' }}>{n.message}</p>
                      <p className="text-[10px] mt-0.5" style={{ color: 'var(--text-3)' }}>{timeAgo(n.created_at)}</p>
                    </div>
                    <button
                      type="button"
                      onClick={e => { e.stopPropagation(); dismiss(n.id); }}
                      aria-label="Dismiss notification"
                      className="shrink-0 mt-0.5 hover:text-[var(--text-1)]"
                      style={{ color: 'var(--text-3)' }}
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Compact profile badge on mobile/tablet (desktop has full account in sidebar footer) */}
        {profile && (
          <Link
            href="/settings?tab=profile"
            title={`${profile.username} (${profile.tenant_name})`}
            className="lg:hidden flex h-7 w-7 items-center justify-center rounded-md text-[11px] font-semibold shrink-0"
            style={{ background: 'var(--accent-glow)', border: '1px solid var(--accent-border)', color: 'var(--accent)' }}
          >
            {profile.username.charAt(0).toUpperCase()}
          </Link>
        )}
      </div>
    </header>
  );
}

function DemoBadge() {
  const [show, setShow] = useState(false);
  useEffect(() => {
    setShow(
      process.env.NEXT_PUBLIC_DEMO_ONLY === 'true' ||
      document.cookie.split(';').some(c => c.trim().startsWith('demo_mode=')),
    );
  }, []);
  if (!show) return null;
  return (
    <div className="flex items-center gap-1.5 shrink-0">
      <button
        type="button"
        onClick={() => window.dispatchEvent(new CustomEvent('xcloak:start-demo-tour'))}
        title="Start interactive guided tour of Xcloak"
        className="flex items-center gap-1 rounded px-2 py-0.5 shrink-0 transition-opacity hover:opacity-85 cursor-pointer"
        style={{ background: 'var(--accent-glow)', border: '1px solid var(--accent-border)', color: 'var(--accent)' }}
      >
        <Compass className="h-3 w-3" />
        <span className="hidden sm:inline text-[10px] font-semibold uppercase tracking-wide whitespace-nowrap">Take Tour</span>
      </button>
      <a
        href="https://xcloak.tech"
        target="_blank"
        rel="noopener noreferrer"
        title="Demo mode — visit xcloak.tech for full access"
        className="flex items-center gap-1 rounded px-2 py-0.5 shrink-0 transition-opacity hover:opacity-80"
        style={{ background: 'var(--yellow-bg)', border: '1px solid var(--yellow-border)', color: 'var(--yellow)' }}
      >
        <FlaskConical className="h-3 w-3" />
        <span className="hidden md:inline text-[10px] font-semibold uppercase tracking-wide whitespace-nowrap">Demo</span>
      </a>
    </div>
  );
}
