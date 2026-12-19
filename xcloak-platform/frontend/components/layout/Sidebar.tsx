'use client';

import { useState, useEffect, useMemo } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useUser } from '@/context/UserContext';
import { useTheme } from '@/context/ThemeContext';
import {
  ChevronDown, LogOut, PanelLeftClose, PanelLeftOpen, Search, Star, Sun, Moon, X,
} from 'lucide-react';
import api from '@/lib/api';
import { logout } from '@/lib/auth';
import type { UserProfile } from '@/types';
import {
  DEFAULT_PINNED_HREFS,
  getVisibleNavGroups,
  isNavItemActive,
  type NavItem,
} from './nav';

const PINNED_STORAGE_KEY = 'xcloak_pinned_nav_v1';

function NavBadge({ count }: { count: number }) {
  if (count <= 0) return null;
  return (
    <span
      className="inline-flex h-4 min-w-[18px] items-center justify-center rounded px-1 text-[10px] font-semibold tabular-nums"
      style={{ background: 'var(--red-bg)', color: 'var(--red)', border: '1px solid var(--red-border)', lineHeight: 1 }}
    >
      {count > 99 ? '99+' : count}
    </span>
  );
}

function BrandMark({ iconOnly = false, workspace }: { iconOnly?: boolean; workspace?: string }) {
  return (
    <div className="flex items-center gap-2.5 min-w-0">
      <div
        className="flex h-7 w-7 items-center justify-center rounded-md shrink-0"
        style={{
          background: 'var(--accent)',
          color: '#ffffff',
        }}
      >
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none">
          <path d="M12 2.5 3 7v5c0 5.5 3.8 9.5 9 10.5 5.2-1 9-5 9-10.5V7Z"
            fill="currentColor" fillOpacity="0.18" stroke="currentColor" strokeWidth="1.9" strokeLinejoin="round" />
          <path d="M9 9l6 6M15 9l-6 6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
        </svg>
      </div>
      {!iconOnly && (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <p className="text-[13px] font-semibold tracking-tight truncate" style={{ color: 'var(--text-1)' }}>
              XCloak
            </p>
            <span
              className="text-[9px] font-semibold uppercase px-1 py-0.5 rounded leading-none"
              style={{ background: 'var(--bg-3)', color: 'var(--text-3)', border: '1px solid var(--border)' }}
            >
              SOC
            </span>
          </div>
          <p className="text-[10.5px] truncate leading-tight" style={{ color: 'var(--text-3)' }}>
            {workspace || 'Security Suite'}
          </p>
        </div>
      )}
    </div>
  );
}

function triggerCommandPalette() {
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true, ctrlKey: true, bubbles: true }));
  }
}

// ── Collapsed icon rail ──────────────────────────────────────────────────────

function CollapsedNav({
  pathname,
  onNavigate,
  profile,
  badges,
  pinnedHrefs,
}: {
  pathname: string | null;
  onNavigate?: () => void;
  profile: UserProfile | null;
  badges: Record<string, number>;
  pinnedHrefs: string[];
}) {
  const visibleNav = getVisibleNavGroups(profile);
  const { theme, toggle } = useTheme();

  const pinnedItems = useMemo(() => {
    const all = visibleNav.flatMap(g => g.items);
    return pinnedHrefs.map(h => all.find(i => i.href === h)).filter((i): i is NavItem => Boolean(i));
  }, [visibleNav, pinnedHrefs]);

  return (
    <>
      <nav className="flex-1 overflow-y-auto py-2.5 flex flex-col items-center gap-1 px-1.5">
        <button
          type="button"
          onClick={triggerCommandPalette}
          title="Quick jump (⌘K)"
          className="flex h-8 w-8 items-center justify-center rounded-md mb-1 transition-colors hover:bg-[var(--bg-3)]"
          style={{ color: 'var(--text-3)', border: '1px solid var(--border)' }}
        >
          <Search className="h-3.5 w-3.5" />
        </button>

        {pinnedItems.length > 0 && (
          <div className="flex flex-col items-center gap-0.5 w-full pb-1.5 mb-1" style={{ borderBottom: '1px solid var(--border)' }}>
            {pinnedItems.map(item => {
              const Icon = item.icon;
              const active = isNavItemActive(pathname, item.href);
              const badge = badges[item.href] ?? 0;
              return (
                <Link
                  key={`pin-${item.href}`}
                  href={item.href}
                  title={`${item.label} (Pinned)`}
                  onClick={onNavigate}
                  className="relative flex h-8 w-8 items-center justify-center rounded-md transition-colors"
                  style={{
                    background: active ? 'var(--accent-glow)' : 'transparent',
                    color: active ? 'var(--accent)' : 'var(--text-2)',
                  }}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  {badge > 0 && (
                    <span className="absolute top-0.5 right-0.5 h-2 w-2 rounded-full" style={{ background: 'var(--red)' }} />
                  )}
                </Link>
              );
            })}
          </div>
        )}

        {visibleNav.map((section, si) => (
          <div key={section.group} className="flex flex-col items-center gap-0.5 w-full">
            {si > 0 && <div className="w-6 my-1" style={{ height: 1, background: 'var(--border)' }} />}
            {section.items.map(item => {
              const Icon = item.icon;
              const active = isNavItemActive(pathname, item.href);
              const badge = badges[item.href] ?? 0;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  title={item.label}
                  onClick={onNavigate}
                  className="relative flex h-8 w-8 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-3)]"
                  style={{
                    background: active ? 'var(--accent-glow)' : undefined,
                    color: active ? 'var(--accent)' : 'var(--text-3)',
                  }}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  {badge > 0 && (
                    <span className="absolute top-0.5 right-0.5 h-2 w-2 rounded-full" style={{ background: 'var(--red)' }} />
                  )}
                </Link>
              );
            })}
          </div>
        ))}
      </nav>

      <div className="flex flex-col items-center gap-1 py-2.5 shrink-0" style={{ borderTop: '1px solid var(--border)' }}>
        <button
          type="button"
          onClick={toggle}
          title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
          className="flex h-8 w-8 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-3)]"
          style={{ color: 'var(--text-3)' }}
        >
          {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>
        <button
          type="button"
          onClick={logout}
          title="Sign out"
          className="flex h-8 w-8 items-center justify-center rounded-md transition-colors hover:bg-[var(--red-bg)]"
          style={{ color: 'var(--text-3)' }}
        >
          <LogOut className="h-4 w-4" />
        </button>
      </div>
    </>
  );
}

// ── Expanded accordion nav ───────────────────────────────────────────────────

function NavContent({
  pathname,
  onNavigate,
  profile,
  badges,
  pinnedHrefs,
  onTogglePin,
}: {
  pathname: string | null;
  onNavigate?: () => void;
  profile: UserProfile | null;
  badges: Record<string, number>;
  pinnedHrefs: string[];
  onTogglePin: (href: string) => void;
}) {
  const { theme, toggle } = useTheme();
  const visibleNav = getVisibleNavGroups(profile);

  // Only expand active group + Overview by default so sidebar stays calm & scannable.
  const activeGroupKey = useMemo(() => {
    for (const g of visibleNav) {
      if (g.items.some(i => isNavItemActive(pathname, i.href))) return g.group;
    }
    return 'OVERVIEW';
  }, [visibleNav, pathname]);

  const [openGroups, setOpenGroups] = useState<Set<string>>(() => new Set(['OVERVIEW', activeGroupKey]));

  useEffect(() => {
    setOpenGroups(prev => {
      if (prev.has(activeGroupKey)) return prev;
      const next = new Set(prev);
      next.add(activeGroupKey);
      return next;
    });
  }, [activeGroupKey]);

  const toggleGroup = (group: string) => {
    setOpenGroups(prev => {
      const next = new Set(prev);
      next.has(group) ? next.delete(group) : next.add(group);
      return next;
    });
  };

  const pinnedItems = useMemo(() => {
    const all = visibleNav.flatMap(g => g.items);
    return pinnedHrefs.map(h => all.find(i => i.href === h)).filter((i): i is NavItem => Boolean(i));
  }, [visibleNav, pinnedHrefs]);

  const pinnedSet = useMemo(() => new Set(pinnedHrefs), [pinnedHrefs]);

  return (
    <>
      {/* Quick Jump Command Palette button */}
      <div className="px-2.5 pt-2.5 pb-1.5">
        <button
          type="button"
          onClick={triggerCommandPalette}
          className="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-[12px] transition-colors hover:border-[var(--border-md)]"
          style={{
            background: 'var(--bg-2)',
            border: '1px solid var(--border)',
            color: 'var(--text-3)',
          }}
        >
          <Search className="h-3.5 w-3.5 shrink-0" />
          <span className="flex-1 text-left">Jump to page…</span>
          <span className="xc-kbd">⌘K</span>
        </button>
      </div>

      {/* Scrollable Navigation */}
      <nav aria-label="Primary navigation" className="flex-1 overflow-y-auto px-2 py-1 space-y-1">
        {/* Pinned Favorites */}
        {pinnedItems.length > 0 && (
          <div className="pb-2 mb-1.5" style={{ borderBottom: '1px solid var(--border)' }}>
            <div className="flex items-center justify-between px-2 py-1">
              <span className="text-[10px] font-semibold uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>
                Pinned
              </span>
            </div>
            <div className="space-y-0.5">
              {pinnedItems.map(item => {
                const Icon = item.icon;
                const active = isNavItemActive(pathname, item.href);
                const badge = badges[item.href] ?? 0;
                return (
                  <div key={`fav-${item.href}`} className="group relative flex items-center">
                    <Link
                      href={item.href}
                      onClick={onNavigate}
                      className="flex flex-1 items-center justify-between rounded-md px-2 py-1.5 text-[12.5px] font-medium transition-colors min-w-0"
                      style={{
                        background: active ? 'var(--bg-3)' : 'transparent',
                        color: active ? 'var(--text-1)' : 'var(--text-2)',
                        boxShadow: active ? 'inset 2px 0 0 var(--accent)' : undefined,
                      }}
                    >
                      <span className="flex items-center gap-2 min-w-0">
                        <Icon className="h-3.5 w-3.5 shrink-0" style={{ color: active ? 'var(--accent)' : 'var(--text-3)' }} />
                        <span className="truncate">{item.label}</span>
                      </span>
                      <NavBadge count={badge} />
                    </Link>
                    <button
                      type="button"
                      onClick={e => { e.stopPropagation(); onTogglePin(item.href); }}
                      title="Unpin"
                      aria-label={`Unpin ${item.label}`}
                      className="opacity-0 group-hover:opacity-100 p-1 rounded transition-opacity shrink-0"
                      style={{ color: 'var(--yellow)' }}
                    >
                      <Star className="h-3 w-3 fill-current" />
                    </button>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Accordion Section Groups */}
        {visibleNav.map(section => {
          const isOpen = openGroups.has(section.group);
          const hasActiveItem = section.items.some(i => isNavItemActive(pathname, i.href));
          const groupBadgeCount = section.items.reduce((sum, i) => sum + (badges[i.href] ?? 0), 0);

          return (
            <div key={section.group}>
              <button
                type="button"
                onClick={() => toggleGroup(section.group)}
                aria-expanded={isOpen}
                className="flex w-full items-center justify-between rounded-md px-2 py-1.5 text-left transition-colors hover:bg-[var(--bg-2)]"
                style={{ color: hasActiveItem ? 'var(--text-1)' : 'var(--text-3)' }}
              >
                <span className="flex items-center gap-1.5 min-w-0">
                  <ChevronDown
                    className="h-3 w-3 shrink-0 transition-transform duration-150"
                    style={{ transform: isOpen ? 'rotate(0deg)' : 'rotate(-90deg)' }}
                  />
                  <span className="text-[10.5px] font-semibold uppercase tracking-wider truncate">
                    {section.label}
                  </span>
                </span>
                <span className="flex items-center gap-1.5 shrink-0">
                  {!isOpen && groupBadgeCount > 0 && <NavBadge count={groupBadgeCount} />}
                  {!isOpen && hasActiveItem && (
                    <span className="h-1.5 w-1.5 rounded-full" style={{ background: 'var(--accent)' }} />
                  )}
                </span>
              </button>

              {isOpen && (
                <div className="mt-0.5 space-y-0.5 pl-2">
                  {section.items.map(item => {
                    const Icon = item.icon;
                    const active = isNavItemActive(pathname, item.href);
                    const badge = badges[item.href] ?? 0;
                    const pinned = pinnedSet.has(item.href);
                    return (
                      <div key={item.href} className="group relative flex items-center">
                        <Link
                          href={item.href}
                          data-tour={item.href.slice(1)}
                          onClick={onNavigate}
                          className="flex flex-1 items-center justify-between rounded-md px-2 py-1.5 text-[12.5px] font-medium transition-colors min-w-0 hover:bg-[var(--bg-2)] hover:text-[var(--text-1)]"
                          style={{
                            background: active ? 'var(--bg-3)' : undefined,
                            color: active ? 'var(--text-1)' : 'var(--text-2)',
                            boxShadow: active ? 'inset 2px 0 0 var(--accent)' : undefined,
                          }}
                        >
                          <span className="flex items-center gap-2 min-w-0">
                            <Icon className="h-3.5 w-3.5 shrink-0" style={{ color: active ? 'var(--accent)' : 'var(--text-3)' }} />
                            <span className="truncate">{item.label}</span>
                          </span>
                          <NavBadge count={badge} />
                        </Link>
                        <button
                          type="button"
                          onClick={e => { e.stopPropagation(); onTogglePin(item.href); }}
                          title={pinned ? 'Unpin from favorites' : 'Pin to favorites'}
                          aria-label={pinned ? `Unpin ${item.label}` : `Pin ${item.label}`}
                          className={`p-1 rounded transition-opacity shrink-0 ${pinned ? 'opacity-70 hover:opacity-100' : 'opacity-0 group-hover:opacity-70 hover:!opacity-100'}`}
                          style={{ color: pinned ? 'var(--yellow)' : 'var(--text-3)' }}
                        >
                          <Star className={`h-3 w-3 ${pinned ? 'fill-current' : ''}`} />
                        </button>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </nav>

      {/* Clean Footer: Account + Theme + Sign Out */}
      <div className="px-2.5 py-2 shrink-0 flex items-center gap-1.5" style={{ borderTop: '1px solid var(--border)' }}>
        <Link
          href="/settings?tab=profile"
          onClick={onNavigate}
          className="flex flex-1 items-center gap-2 rounded-md px-2 py-1.5 min-w-0 transition-colors hover:bg-[var(--bg-2)]"
        >
          <div
            className="flex h-6 w-6 items-center justify-center rounded-md text-[11px] font-semibold shrink-0"
            style={{ background: 'var(--accent-glow)', color: 'var(--accent)', border: '1px solid var(--accent-border)' }}
          >
            {(profile?.username || 'A').charAt(0).toUpperCase()}
          </div>
          <div className="min-w-0 flex-1">
            <p className="text-[12px] font-medium truncate leading-tight" style={{ color: 'var(--text-1)' }}>
              {profile?.username || 'Account'}
            </p>
            <p className="text-[10px] truncate leading-tight capitalize" style={{ color: 'var(--text-3)' }}>
              {profile?.role || 'operator'}
            </p>
          </div>
        </Link>
        <button
          type="button"
          onClick={toggle}
          title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
          aria-label="Toggle theme"
          className="flex h-7 w-7 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-3)] shrink-0"
          style={{ color: 'var(--text-3)' }}
        >
          {theme === 'dark' ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
        </button>
        <button
          type="button"
          onClick={logout}
          title="Sign out"
          aria-label="Sign out"
          className="flex h-7 w-7 items-center justify-center rounded-md transition-colors hover:bg-[var(--red-bg)] hover:text-[var(--red)] shrink-0"
          style={{ color: 'var(--text-3)' }}
        >
          <LogOut className="h-3.5 w-3.5" />
        </button>
      </div>
    </>
  );
}

// ── Main export ──────────────────────────────────────────────────────────────

export function Sidebar({
  mobileOpen,
  onToggle,
  desktopCollapsed,
  onToggleCollapse,
  collapsedWidth = 60,
  expandedWidth = 248,
}: {
  mobileOpen: boolean;
  onToggle: () => void;
  desktopCollapsed: boolean;
  onToggleCollapse: () => void;
  collapsedWidth?: number;
  expandedWidth?: number;
}) {
  const pathname = usePathname();
  const { profile } = useUser();
  const [badges, setBadges] = useState<Record<string, number>>({});
  const [pinnedHrefs, setPinnedHrefs] = useState<string[]>(DEFAULT_PINNED_HREFS);

  useEffect(() => {
    try {
      const saved = localStorage.getItem(PINNED_STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed)) setPinnedHrefs(parsed.filter(v => typeof v === 'string'));
      }
    } catch { /* keep defaults */ }
  }, []);

  const togglePin = (href: string) => {
    setPinnedHrefs(prev => {
      const next = prev.includes(href) ? prev.filter(h => h !== href) : [...prev, href].slice(0, 8);
      try { localStorage.setItem(PINNED_STORAGE_KEY, JSON.stringify(next)); } catch { /* ignore */ }
      return next;
    });
  };

  useEffect(() => {
    const loadBadges = async () => {
      const [alertRes, approvalRes] = await Promise.allSettled([
        api.get('/alerts/paginated', { params: { page: 1, per_page: 1, severity: 'critical' } }),
        api.get('/tasks/pending-approval').catch(() => ({ data: [] })),
      ]);
      const next: Record<string, number> = {};
      if (alertRes.status === 'fulfilled') {
        const n = alertRes.value.data?.total ?? 0;
        if (n > 0) next['/alerts'] = n;
      }
      if (approvalRes.status === 'fulfilled') {
        const n = (approvalRes.value.data || []).length;
        if (n > 0) next['/soar-approvals'] = n;
      }
      setBadges(next);
    };
    loadBadges();
    const t = setInterval(loadBadges, 60000);
    return () => clearInterval(t);
  }, []);

  const railStyle = {
    background: 'var(--bg-1)',
    borderRight: '1px solid var(--border)',
  } as const;

  return (
    <>
      {/* ── DESKTOP SIDEBAR (≥ lg) ───────────────────────────────── */}
      <aside
        className="hidden lg:flex flex-col fixed left-0 top-0 h-screen z-40 transition-[width] duration-150"
        style={{ width: desktopCollapsed ? collapsedWidth : expandedWidth, ...railStyle }}
      >
        <div
          className="flex items-center h-12 shrink-0 px-3"
          style={{
            borderBottom: '1px solid var(--border)',
            justifyContent: desktopCollapsed ? 'center' : 'space-between',
          }}
        >
          {desktopCollapsed ? (
            <button
              type="button"
              onClick={onToggleCollapse}
              title="Expand sidebar"
              aria-label="Expand sidebar"
              className="flex h-8 w-8 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-3)]"
            >
              <PanelLeftOpen className="h-4 w-4" style={{ color: 'var(--text-2)' }} />
            </button>
          ) : (
            <>
              <Link href="/dashboard" className="min-w-0">
                <BrandMark workspace={profile?.tenant_name} />
              </Link>
              <button
                type="button"
                onClick={onToggleCollapse}
                title="Collapse sidebar"
                aria-label="Collapse sidebar"
                className="flex h-7 w-7 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-3)] shrink-0"
                style={{ color: 'var(--text-3)' }}
              >
                <PanelLeftClose className="h-4 w-4" />
              </button>
            </>
          )}
        </div>

        {desktopCollapsed ? (
          <CollapsedNav pathname={pathname} profile={profile} badges={badges} pinnedHrefs={pinnedHrefs} />
        ) : (
          <NavContent
            pathname={pathname}
            profile={profile}
            badges={badges}
            pinnedHrefs={pinnedHrefs}
            onTogglePin={togglePin}
          />
        )}
      </aside>

      {/* ── MOBILE DRAWER (< lg) ─────────────────────────────────── */}
      <div className="lg:hidden">
        {mobileOpen && (
          <div className="fixed inset-0 z-50" style={{ background: 'rgba(0,0,0,0.6)' }} onClick={onToggle} />
        )}
        <aside
          className="fixed top-0 left-0 h-screen z-[60] flex flex-col transition-transform duration-200 ease-out"
          style={{
            width: expandedWidth,
            ...railStyle,
            transform: mobileOpen ? 'translateX(0)' : 'translateX(-100%)',
          }}
        >
          <div className="flex items-center justify-between px-3 h-12 shrink-0" style={{ borderBottom: '1px solid var(--border)' }}>
            <BrandMark workspace={profile?.tenant_name} />
            <button
              type="button"
              onClick={onToggle}
              aria-label="Close navigation menu"
              className="flex h-7 w-7 items-center justify-center rounded-md hover:bg-[var(--bg-3)]"
              style={{ color: 'var(--text-2)' }}
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <NavContent
            pathname={pathname}
            onNavigate={onToggle}
            profile={profile}
            badges={badges}
            pinnedHrefs={pinnedHrefs}
            onTogglePin={togglePin}
          />
        </aside>
      </div>
    </>
  );
}
