import type { InventorySnapshotPage } from '@/types';

export function InventoryPagination({ snapshot, displayed, searching, disabled, label, noun, navigate }: {
  snapshot: InventorySnapshotPage;
  displayed: number;
  searching: boolean;
  disabled: boolean;
  label: string;
  noun: string;
  navigate: (page: number) => void;
}) {
  const page = snapshot.page ?? 1;
  const limit = snapshot.limit ?? 0;
  const matched = snapshot.matched ?? 0;
  if (!snapshot.snapshot || limit === 0 || matched === 0) return null;
  const start = (page - 1) * limit;
  const end = start + displayed;
  return (
    <nav aria-label={label} className="flex flex-wrap items-center justify-between gap-2 text-xs">
      <span aria-live="polite">Showing {start + 1}–{end} of {matched} {searching ? 'matches' : noun}
        {searching && ` · ${snapshot.total} ${noun} in the snapshot`}
      </span>
      <div className="flex items-center gap-2">
        <button className="g-btn g-btn-ghost text-xs" disabled={page <= 1 || disabled} onClick={() => navigate(page - 1)}>Previous</button>
        <button className="g-btn g-btn-ghost text-xs" disabled={end >= matched || disabled} onClick={() => navigate(page + 1)}>Next</button>
      </div>
    </nav>
  );
}
