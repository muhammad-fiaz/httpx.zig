import { useMemo, useState } from 'react';
import {
  CATEGORIES,
  FEATURES,
  LIB_ORDER,
  STATUS_LABELS,
  type LibId,
  type SupportStatus,
} from '@/lib/feature-matrix';

const STATUS_BADGE: Record<SupportStatus, string> = {
  supported:
    'bg-emerald-500/12 text-emerald-700 border-emerald-500/30 dark:text-emerald-300 dark:border-emerald-400/30',
  partial:
    'bg-amber-500/12 text-amber-800 border-amber-500/30 dark:text-amber-300 dark:border-amber-400/30',
  external:
    'bg-sky-500/12 text-sky-800 border-sky-500/30 dark:text-sky-300 dark:border-sky-400/30',
  unsupported:
    'bg-rose-500/10 text-rose-700 border-rose-500/25 dark:text-rose-300 dark:border-rose-400/25',
  na: 'bg-zinc-500/10 text-zinc-600 border-zinc-500/20 dark:text-zinc-400 dark:border-zinc-500/30',
  unverified:
    'bg-violet-500/10 text-violet-700 border-violet-500/25 dark:text-violet-300 dark:border-violet-400/25',
};

const FILTER_OPTIONS: Array<{ value: 'all' | SupportStatus; label: string }> = [
  { value: 'all', label: 'All' },
  { value: 'supported', label: 'Supported' },
  { value: 'partial', label: 'Partial' },
  { value: 'external', label: 'External' },
  { value: 'unsupported', label: 'Not supported' },
  { value: 'na', label: 'N/A' },
];

export function FeatureMatrix() {
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | SupportStatus>('all');
  const [libFilter, setLibFilter] = useState<'any' | LibId>('any');

  const normQuery = query.trim().toLowerCase();

  const grouped = useMemo(() => {
    return CATEGORIES.map((cat) => {
      const rows = FEATURES.filter((f) => {
        if (f.category !== cat.id) return false;
        if (normQuery) {
          const hay =
            `${f.name} ${f.id} ${LIB_ORDER.map((l) => f.libraries[l].note ?? '').join(' ')}`.toLowerCase();
          if (!hay.includes(normQuery)) return false;
        }
        if (statusFilter !== 'all') {
          if (libFilter === 'any') {
            return LIB_ORDER.some((l) => f.libraries[l].status === statusFilter);
          }
          return f.libraries[libFilter].status === statusFilter;
        }
        return true;
      });
      return { cat, rows };
    }).filter((g) => g.rows.length > 0);
  }, [normQuery, statusFilter, libFilter]);

  const totalMatches = grouped.reduce((acc, g) => acc + g.rows.length, 0);

  return (
    <div className="not-prose space-y-6 text-sm">
      <section className="space-y-3 rounded-lg border border-fd-border bg-fd-card p-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <label className="sr-only" htmlFor="feature-matrix-search">
            Search features
          </label>
          <input
            id="feature-matrix-search"
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by feature name, protocol, or note…"
            className="w-full rounded-md border border-fd-border bg-fd-background px-3 py-2 text-sm outline-none focus:border-fd-primary sm:max-w-sm"
          />
          <div className="flex items-center gap-2 text-xs text-fd-muted-foreground">
            <span>
              Showing <strong className="text-fd-foreground">{totalMatches}</strong> of{' '}
              {FEATURES.length} features
            </span>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {FILTER_OPTIONS.map((opt) => (
            <button
              key={opt.value}
              type="button"
              onClick={() => setStatusFilter(opt.value)}
              className={`rounded-md border px-2.5 py-1 text-xs font-medium transition-colors ${
                statusFilter === opt.value
                  ? 'border-fd-primary bg-fd-primary text-fd-primary-foreground'
                  : 'border-fd-border bg-fd-background text-fd-muted-foreground hover:text-fd-foreground'
              }`}
            >
              {opt.label}
            </button>
          ))}
          {statusFilter !== 'all' ? (
            <select
              aria-label="Filter library scope"
              value={libFilter}
              onChange={(e) => setLibFilter(e.target.value as 'any' | LibId)}
              className="ml-auto rounded-md border border-fd-border bg-fd-background px-2 py-1 text-xs"
            >
              <option value="any">Any library</option>
              {LIB_ORDER.map((id) => (
                <option key={id} value={id}>
                  {id}
                </option>
              ))}
            </select>
          ) : null}
        </div>
        <nav aria-label="Feature categories" className="flex flex-wrap gap-1.5 pt-1">
          {CATEGORIES.map((cat) => (
            <a
              key={cat.id}
              href={`#${cat.anchor}`}
              className="rounded border border-fd-border bg-fd-background px-2 py-0.5 text-xs text-fd-muted-foreground hover:border-fd-primary hover:text-fd-foreground"
            >
              {cat.code}. {cat.title}
            </a>
          ))}
        </nav>
      </section>

      <div className="space-y-4">
        {grouped.map(({ cat, rows }) => (
          <details
            key={cat.id}
            id={cat.anchor}
            open
            className="scroll-mt-24 rounded-lg border border-fd-border bg-fd-card"
          >
            <summary className="cursor-pointer select-none px-4 py-3 font-semibold tracking-tight hover:bg-fd-muted/40">
              <span>
                {cat.code}. {cat.title}
              </span>
              <span className="ml-2 text-xs font-normal text-fd-muted-foreground">
                ({rows.length})
              </span>
            </summary>
            <div className="httpx-table-scroll border-t border-fd-border">
              <table className="w-full border-collapse text-xs">
                <thead className="sticky top-0 z-10 bg-fd-muted/95 backdrop-blur">
                  <tr className="border-b border-fd-border">
                    <th className="min-w-56 px-3 py-2 text-left font-semibold">Feature</th>
                    {LIB_ORDER.map((id) => (
                      <th key={id} className="min-w-32 px-3 py-2 text-left font-semibold">
                        <code>{id}</code>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((f) => (
                    <tr
                      key={f.id}
                      className="border-b border-fd-border align-top last:border-b-0 hover:bg-fd-muted/30"
                    >
                      <td className="whitespace-normal px-3 py-2 font-medium text-fd-foreground">
                        {f.name}
                      </td>
                      {LIB_ORDER.map((libId) => {
                        const cell = f.libraries[libId];
                        return (
                          <td key={libId} className="whitespace-normal px-3 py-2">
                            <span
                              className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium ${STATUS_BADGE[cell.status]}`}
                            >
                              {STATUS_LABELS[cell.status]}
                            </span>
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        ))}
        {grouped.length === 0 ? (
          <p className="rounded-lg border border-fd-border p-6 text-center text-fd-muted-foreground">
            No features match the current search and filter criteria.
          </p>
        ) : null}
      </div>
    </div>
  );
}
