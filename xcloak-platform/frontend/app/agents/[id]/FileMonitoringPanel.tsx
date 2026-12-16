import { useState } from 'react';
import { Hash, Play } from 'lucide-react';
import { formatDate } from '@/lib/utils';
import type { FIMAlert, FIMBaselineView, IndexedFileHash } from '@/types';

const changes: Record<string, string> = {
  created: 'File created',
  deleted: 'File deleted',
  modified: 'Content changed',
  permission_change: 'Permissions or ownership changed',
};

const reviewLabels: Record<string, string> = {
  pending: 'Pending review',
  accepted: 'Accepted',
  resolved: 'Returned to baseline',
  superseded: 'Newer change observed',
  historical: 'Historical',
  unverified: 'Latest scan could not verify this path',
};

function receiptStatus(scan: NonNullable<FIMBaselineView['scan']>) {
  if (scan.coverage === 'unreported') return 'Agent did not report verified scan coverage.';
  const coverage = scan.coverage === 'complete' ? 'Complete' : 'Partial';
  return `${coverage} · ${scan.files} files observed · ${scan.checked_roots} of ${scan.watched_roots} roots checked${scan.excluded_paths ? ` · ${scan.excluded_paths} paths excluded` : ''}`;
}

export function FileMonitoringPanel({ baseline, alerts, hashes, loading, reviewUnavailable, canCollect, scanSupported, canReview, busy, onScan, onCollect, onAccept }: {
  baseline: FIMBaselineView | null;
  alerts: FIMAlert[] | null;
  hashes: IndexedFileHash[] | null;
  loading: boolean;
  reviewUnavailable: boolean;
  canCollect: boolean;
  scanSupported: boolean;
  canReview: boolean;
  busy: boolean;
  onScan(): void;
  onCollect(): void;
  onAccept(change: FIMAlert): Promise<void>;
}) {
  const [confirm, setConfirm] = useState<number | null>(null);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(0);
  const files = (baseline?.files ?? []).filter(file => file.file_path.toLowerCase().includes(search.trim().toLowerCase()));
  const pageIndex = Math.min(page, Math.max(0, Math.ceil(files.length / 25) - 1));
  const scan = baseline?.scan;
  const canAccept = canReview && !busy && !loading && !reviewUnavailable;

  return (
    <div className="space-y-4 text-xs">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="space-y-1" aria-live="polite">
          {scan && <>
            <p>Last scan received {formatDate(scan.received_at)}</p>
            <p style={{ color: scan.coverage === 'complete' ? 'var(--text-2)' : 'var(--orange)' }}>{receiptStatus(scan)}</p>
          </>}
          {!loading && !scan && baseline && <p>No scan receipt is available for this endpoint.</p>}
          {!scanSupported && <p>On-demand file monitoring scans are available for Linux endpoints.</p>}
        </div>
        {canCollect && <div className="flex flex-wrap gap-2">
          <button onClick={onCollect} disabled={busy} className="g-btn g-btn-ghost text-xs">
            <Hash className="h-3 w-3" /> Collect Hashes
          </button>
          <button onClick={onScan} disabled={busy} className="g-btn g-btn-primary text-xs">
            <Play className="h-3 w-3" /> Run FIM Scan
          </button>
        </div>}
      </div>
      {loading && <p role="status">Loading file monitoring data…</p>}
      <section aria-label="File integrity changes" className="space-y-2">
        <h3 className="font-semibold">File Integrity Changes</h3>
        {alerts?.length === 0 && <p>No file integrity changes are stored.</p>}
        {alerts?.length === 100 && <p>Showing 100 changes, with pending reviews first.</p>}
        {alerts?.map(change => (
          <details key={change.id} className="rounded-lg border border-[var(--border)] px-3 py-2">
            <summary className="cursor-pointer break-all">
              {changes[change.change_type] ?? change.change_type} · {change.file_path} · {reviewLabels[change.review_state ?? 'historical'] ?? change.review_state}
            </summary>
            <div className="space-y-2 pt-2">
              <p>Detected {formatDate(change.created_at)}</p>
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
                <dt>Previous SHA-256</dt><dd className="mono break-all">{change.old_hash || '—'}</dd>
                <dt>Observed SHA-256</dt><dd className="mono break-all">{change.new_hash || '—'}</dd>
                {(change.old_mode || change.new_mode) && <>
                  <dt>Mode</dt><dd className="mono">{change.old_mode || '—'} → {change.new_mode || '—'}</dd>
                  <dt>UID / GID</dt><dd className="mono">{change.old_mode ? `${change.old_uid} / ${change.old_gid}` : '—'} → {change.new_mode ? `${change.new_uid} / ${change.new_gid}` : '—'}</dd>
                </>}
              </dl>
              {canReview && change.review_state === 'pending' && (confirm === change.id ? (
                <div className="space-y-2">
                  <p>{change.change_type === 'deleted' ? 'Remove this file from the trusted baseline?' : 'Use this observed file state as the trusted baseline?'}</p>
                  <div className="flex gap-2">
                    <button disabled={!canAccept} className="g-btn g-btn-primary text-xs" onClick={async () => {
                      await onAccept(change);
                      setConfirm(null);
                    }}>Confirm Baseline Change</button>
                    <button disabled={busy} className="g-btn g-btn-ghost text-xs" onClick={() => setConfirm(null)}>Cancel</button>
                  </div>
                </div>
              ) : <button disabled={!canAccept} className="g-btn g-btn-ghost text-xs" onClick={() => setConfirm(change.id)}>Accept Into Baseline</button>)}
            </div>
          </details>
        ))}
      </section>
      {baseline && (
        <section aria-label="Trusted baseline" className="space-y-2">
          <h3 className="font-semibold">Trusted Baseline ({baseline.files.length})</h3>
          {baseline.files.length === 0 ? <p>No files are in the trusted baseline.</p> : <>
            <input aria-label="Search baseline paths" placeholder="Search baseline paths" className="g-input max-w-sm" value={search}
              onChange={event => { setSearch(event.target.value); setPage(0); }} />
            {files.length === 0 && <p>No baseline paths match this search.</p>}
            {files.slice(pageIndex * 25, (pageIndex + 1) * 25).map(file => (
              <details key={file.id} className="rounded-lg border border-[var(--border)] px-3 py-2">
                <summary className="mono cursor-pointer break-all">{file.file_path}</summary>
                <p className="mono break-all pt-2">SHA-256 {file.sha256_hash}</p>
                <p>{file.file_size} bytes{file.file_mode ? ` · ${file.file_mode} · UID ${file.file_uid} / GID ${file.file_gid}` : ''}</p>
                <p>Baseline recorded {formatDate(file.created_at)}</p>
              </details>
            ))}
            {files.length > 25 && <div className="flex items-center gap-2">
              <button className="g-btn g-btn-ghost text-xs" disabled={pageIndex === 0} onClick={() => setPage(pageIndex - 1)}>Previous</button>
              <span>{pageIndex * 25 + 1}–{Math.min((pageIndex + 1) * 25, files.length)} of {files.length}</span>
              <button className="g-btn g-btn-ghost text-xs" disabled={(pageIndex + 1) * 25 >= files.length} onClick={() => setPage(pageIndex + 1)}>Next</button>
            </div>}
          </>}
        </section>
      )}
      {hashes && (
        <section aria-label="Collected file hashes" className="space-y-2">
          <h3 className="font-semibold">Collected File Hashes ({hashes.length})</h3>
          {hashes.length === 0 && <p>No file hashes have been collected.</p>}
          {hashes.length > 100 && <p>Showing the 100 most recently recorded hashes.</p>}
          {hashes.slice(0, 100).map(hash => (
            <details key={hash.id} className="rounded-lg border border-[var(--border)] px-3 py-2">
              <summary className="mono cursor-pointer break-all">{hash.file_path}</summary>
              <p className="mono break-all pt-2">SHA-256 {hash.sha256_hash || '—'}</p>
              <p className="mono break-all">MD5 {hash.md5_hash || '—'}</p>
              <p>{hash.file_size} bytes · Recorded {formatDate(hash.collected_at)}</p>
            </details>
          ))}
        </section>
      )}
    </div>
  );
}
