'use client';

import { isAxiosError } from 'axios';
import { useCallback, useEffect, useRef, useState } from 'react';
import type { InventorySnapshotPage, PackageSourceHealth } from '@/types';

const PAGE_SIZE = 50;

type Position = { query: string; page: number; snapshot?: string };

type InventoryKind = 'connection' | 'process' | 'package' | 'service' | 'startup' | 'driver' | 'scheduled_task';
type DatedRow = { collected_at: string };
type SnapshotMetadata = InventorySnapshotPage & { metadata_only?: boolean; sources?: Record<string, PackageSourceHealth> };
type SnapshotPayload<T> = SnapshotMetadata & { connections?: T[]; processes?: T[]; packages?: T[]; rows?: T[] };
type SnapshotResult<T> = SnapshotMetadata & { rows: T[] };
type ReadSnapshot<T> = (id: number, params: { q?: string; page: number; limit: number; snapshot?: string }, signal?: AbortSignal) =>
  Promise<{ data: SnapshotPayload<T> | T[] }>;

function parseSnapshot<T extends DatedRow>(data: SnapshotPayload<T> | T[], kind: InventoryKind): SnapshotResult<T> {
  if (!Array.isArray(data)) {
    const rows = kind === 'connection' ? data?.connections : kind === 'process' ? data?.processes : kind === 'package' ? data?.packages : data?.rows;
    if (!Array.isArray(rows)) throw new Error('Invalid inventory snapshot response.');
    return { ...data, rows };
  }
  const latest = data.reduce((last, row) => Math.max(last, Date.parse(row.collected_at) || 0), 0);
  const staleAfter = { package: 361, service: 16, startup: 61, driver: 31, scheduled_task: 61, connection: 6, process: 6 }[kind] * 60000;
  return {
    rows: data, total: null, received_at: latest ? new Date(latest).toISOString() : null,
    status: latest ? (Date.now() - latest > staleAfter ? 'stale' : 'current') : 'awaiting_snapshot',
  };
}

export function useInventorySnapshot<T extends DatedRow>(agentId: number, active: boolean, kind: InventoryKind, fetchSnapshot: ReadSnapshot<T>) {
  const [search, setSearch] = useState('');
  const [snapshot, setSnapshot] = useState<SnapshotResult<T> | null>(null);
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);
  const [notice, setNotice] = useState('');
  const position = useRef<Position>({ query: '', page: 1 });
  const pending = useRef<AbortController>();
  const debounce = useRef<ReturnType<typeof setTimeout>>();

  const load = useCallback(async (at: Position, background = false) => {
    pending.current?.abort();
    const request = new AbortController();
    pending.current = request;
    position.current = at;
    if (!background) {
      setLoading(true);
      setNotice('');
    }
    const read = (p: Position) => fetchSnapshot(agentId, {
      q: p.query || undefined, page: p.page, limit: PAGE_SIZE, snapshot: p.snapshot,
    }, request.signal);

    try {
      let resolved = at;
      let changed = false;
      let data;
      try {
        ({ data } = await read(at));
      } catch (error) {
        if (request.signal.aborted || !at.snapshot || !isAxiosError(error) ||
            error.response?.status !== 409 || error.response.data?.code !== `${kind}_snapshot_changed`) {
          throw error;
        }
        resolved = { query: at.query, page: 1 };
        ({ data } = await read(resolved));
        changed = true;
      }
      if (request.signal.aborted) return;
      const next = parseSnapshot(data, kind);
      position.current = { query: resolved.query, page: next.page ?? 1, snapshot: (next.page ?? 1) > 1 ? next.snapshot : undefined };
      setSnapshot(next);
      setFailed(false);
      if (changed) setNotice(`A new ${kind === 'connection' ? 'socket' : kind.replace('_', ' ')} snapshot arrived. Showing the first page.`);
    } catch {
      if (!request.signal.aborted) setFailed(true);
    } finally {
      if (pending.current === request) {
        pending.current = undefined;
        setLoading(false);
      }
    }
  }, [agentId, fetchSnapshot, kind]);

  const refresh = useCallback(() => {
    clearTimeout(debounce.current);
    debounce.current = undefined;
    return load({ query: position.current.query, page: 1 });
  }, [load]);

  const updateSearch = useCallback((value: string) => {
    setSearch(value);
    const query = value.trim();
    if (query === position.current.query) return;
    clearTimeout(debounce.current);
    pending.current?.abort();
    pending.current = undefined;
    const next = { query, page: 1 };
    position.current = next;
    setLoading(true);
    setNotice('');
    debounce.current = setTimeout(() => {
      debounce.current = undefined;
      void load(next);
    }, 250);
  }, [load]);

  const navigate = (page: number) => {
    if (snapshot?.snapshot && !loading && !failed) {
      void load({ query: position.current.query, page, snapshot: snapshot.snapshot });
    }
  };

  useEffect(() => {
    if (!active) return;
    let stopped = false;
    let timeout: ReturnType<typeof setTimeout>;
    void refresh();
    const tick = async () => {
      if (document.visibilityState === 'visible' && !debounce.current && !pending.current) {
        await load(position.current, true);
      }
      if (!stopped) timeout = setTimeout(tick, 30000);
    };
    timeout = setTimeout(tick, 30000);
    return () => {
      stopped = true;
      clearTimeout(timeout);
      clearTimeout(debounce.current);
      debounce.current = undefined;
      pending.current?.abort();
      pending.current = undefined;
    };
  }, [active, load, refresh]);

  return { search, updateSearch, snapshot, loading, failed, notice, refresh, navigate };
}
