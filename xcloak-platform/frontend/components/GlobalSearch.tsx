'use client';

import { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { useRouter } from 'next/navigation';
import api from '@/lib/api';
import { useUser } from '@/context/UserContext';
import { getVisibleNavGroups } from '@/components/layout/nav';
import {
  Search, X, Cpu, Bell, AlertTriangle,
  Shield, FileCode, Bug, Package, Loader2, ArrowRight,
} from 'lucide-react';

interface SearchResult {
  type: string;
  id: string | number;
  title: string;
  subtitle: string;
  severity?: string;
  href: string;
  isPage?: boolean;
}

const TYPE_ICONS: Record<string, any> = {
  agent:      Cpu,
  alert:      Bell,
  incident:   AlertTriangle,
  ioc:        Shield,
  sigma_rule: FileCode,
  yara_rule:  Bug,
  package:    Package,
};

const TYPE_LABELS: Record<string, string> = {
  agent:      'Agent',
  alert:      'Alert',
  incident:   'Incident',
  ioc:        'IOC',
  sigma_rule: 'Sigma',
  yara_rule:  'YARA',
  package:    'Package',
  page:       'Page',
};

const SEV_COLORS: Record<string, string> = {
  critical: 'var(--red)',
  high:     'var(--orange)',
  medium:   'var(--yellow)',
  low:      'var(--blue)',
};

export function GlobalSearch({ compact = false }: { compact?: boolean }) {
  const [open, setOpen]           = useState(false);
  const [query, setQuery]         = useState('');
  const [apiResults, setApiResults] = useState<SearchResult[]>([]);
  const [loading, setLoading]     = useState(false);
  const [selected, setSelected]   = useState(0);
  const inputRef                  = useRef<HTMLInputElement>(null);
  const router                    = useRouter();
  const { profile }               = useUser();
  const debounceRef               = useRef<NodeJS.Timeout>();

  const allPages = useMemo(() => {
    return getVisibleNavGroups(profile).flatMap(g =>
      g.items.map(item => ({
        type: 'page',
        id: item.href,
        title: item.label,
        subtitle: g.label,
        href: item.href,
        isPage: true,
        keywords: `${item.label} ${g.label} ${item.keywords ?? ''}`.toLowerCase(),
        icon: item.icon,
      }))
    );
  }, [profile]);

  const pageMatches = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allPages.slice(0, 8);
    return allPages.filter(p => p.keywords.includes(q)).slice(0, 8);
  }, [allPages, query]);

  const combinedResults: SearchResult[] = useMemo(() => {
    return [...pageMatches, ...apiResults];
  }, [pageMatches, apiResults]);

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setOpen(o => !o);
      }
      if (e.key === 'Escape') setOpen(false);
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, []);

  useEffect(() => {
    if (open) {
      setTimeout(() => inputRef.current?.focus(), 40);
      setQuery('');
      setApiResults([]);
      setSelected(0);
    }
  }, [open]);

  const runSearch = useCallback(async (q: string) => {
    if (q.trim().length < 2) { setApiResults([]); return; }
    setLoading(true);
    try {
      const r = await api.get('/search', { params: { q: q.trim() } });
      setApiResults(r.data?.results || []);
    } catch {
      setApiResults([]);
    } finally {
      setLoading(false);
    }
  }, []);

  const onChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const q = e.target.value;
    setQuery(q);
    setSelected(0);
    clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => runSearch(q), 220);
  };

  const navigate = (result: SearchResult) => {
    router.push(result.href);
    setOpen(false);
  };

  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); setSelected(s => Math.min(s + 1, Math.max(0, combinedResults.length - 1))); }
    if (e.key === 'ArrowUp')   { e.preventDefault(); setSelected(s => Math.max(s - 1, 0)); }
    if (e.key === 'Enter' && combinedResults[selected]) navigate(combinedResults[selected]);
  };

  if (!open) {
    if (compact) {
      return (
        <button
          type="button"
          onClick={() => setOpen(true)}
          className="flex h-7 w-7 items-center justify-center rounded-md transition-colors hover:bg-[var(--bg-3)]"
          style={{ background: 'var(--bg-2)', border: '1px solid var(--border)', color: 'var(--text-2)' }}
          title="Command Palette (⌘K)"
          aria-label="Open command palette"
        >
          <Search className="h-3.5 w-3.5" />
        </button>
      );
    }
    return (
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="flex items-center gap-2 h-7 px-2.5 rounded-md text-[12px] transition-colors hover:border-[var(--border-md)]"
        style={{
          background: 'var(--bg-2)',
          border: '1px solid var(--border)',
          color: 'var(--text-3)',
          minWidth: 196,
        }}
        title="Command Palette (⌘K)"
      >
        <Search className="h-3.5 w-3.5" />
        <span className="flex-1 text-left">Search or jump…</span>
        <span className="xc-kbd">⌘K</span>
      </button>
    );
  }

  return (
    <>
      <div className="fixed inset-0 z-[100]" style={{ background: 'rgba(0,0,0,0.6)' }} onClick={() => setOpen(false)} />

      <div
        role="dialog"
        aria-label="Command palette"
        className="fixed top-[14%] left-1/2 -translate-x-1/2 z-[101] w-[calc(100vw-24px)] max-w-lg rounded-xl overflow-hidden"
        style={{
          background: 'var(--bg-2)',
          border: '1px solid var(--border-md)',
          boxShadow: 'var(--shadow-modal)',
        }}
      >
        <div className="flex items-center gap-2.5 px-3.5 py-3" style={{ borderBottom: '1px solid var(--border)' }}>
          {loading
            ? <Loader2 className="h-4 w-4 shrink-0 animate-spin" style={{ color: 'var(--accent)' }} />
            : <Search className="h-4 w-4 shrink-0" style={{ color: 'var(--text-3)' }} />}
          <input
            ref={inputRef}
            value={query}
            onChange={onChange}
            onKeyDown={onKeyDown}
            placeholder="Jump to a page or search agents, alerts, incidents, IOCs…"
            className="flex-1 bg-transparent text-[13px] outline-none"
            style={{ color: 'var(--text-1)' }}
          />
          {query && (
            <button type="button" onClick={() => { setQuery(''); setApiResults([]); setSelected(0); }} style={{ color: 'var(--text-3)' }}>
              <X className="h-3.5 w-3.5" />
            </button>
          )}
          <span className="xc-kbd">ESC</span>
        </div>

        <div className="max-h-96 overflow-y-auto py-1.5">
          {combinedResults.length === 0 ? (
            <p className="py-8 text-center text-xs" style={{ color: 'var(--text-3)' }}>
              No pages or telemetry matched &quot;{query}&quot;
            </p>
          ) : (
            combinedResults.map((r, i) => {
              const Icon = (r as any).icon || TYPE_ICONS[r.type] || Search;
              const isSelected = i === selected;
              return (
                <button
                  type="button"
                  key={`${r.type}-${r.id}-${i}`}
                  onClick={() => navigate(r)}
                  onMouseEnter={() => setSelected(i)}
                  className="flex w-full items-center gap-2.5 px-3.5 py-2 text-left transition-colors"
                  style={{
                    background: isSelected ? 'var(--bg-3)' : 'transparent',
                  }}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" style={{ color: isSelected ? 'var(--accent)' : 'var(--text-3)' }} />
                  <div className="min-w-0 flex-1">
                    <p className="text-[12.5px] font-medium truncate" style={{ color: 'var(--text-1)' }}>{r.title}</p>
                    {r.subtitle && <p className="text-[11px] truncate" style={{ color: 'var(--text-3)' }}>{r.subtitle}</p>}
                  </div>
                  {r.severity && (
                    <span className="text-[10px] font-semibold uppercase" style={{ color: SEV_COLORS[r.severity] || 'var(--text-3)' }}>
                      {r.severity}
                    </span>
                  )}
                  <span className="text-[10px] px-1.5 py-0.5 rounded" style={{ background: 'var(--bg-1)', color: 'var(--text-3)', border: '1px solid var(--border)' }}>
                    {TYPE_LABELS[r.type] || r.type}
                  </span>
                  {isSelected && <ArrowRight className="h-3 w-3 shrink-0" style={{ color: 'var(--accent)' }} />}
                </button>
              );
            })
          )}
        </div>

        <div className="flex items-center justify-between px-3.5 py-2 text-[10.5px]" style={{ borderTop: '1px solid var(--border)', background: 'var(--bg-1)', color: 'var(--text-3)' }}>
          <span className="flex items-center gap-2">
            <span><span className="xc-kbd">↑</span> <span className="xc-kbd">↓</span> navigate</span>
            <span><span className="xc-kbd">↵</span> open</span>
          </span>
          <span>{allPages.length} pages indexed</span>
        </div>
      </div>
    </>
  );
}
