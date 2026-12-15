import type { ReactNode } from "react";

/** Bordered section with a heading. */
export function Panel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="border-line bg-surface mb-6 rounded-lg border">
      <h2 className="border-line border-b px-4 py-3 text-sm font-medium">{title}</h2>
      <div className="p-4 text-sm">{children}</div>
    </section>
  );
}

/** Placeholder shown while a panel's data loads. */
export function PanelSkeleton({ label }: { label: string }) {
  return (
    <div className="border-line bg-surface rounded-lg border p-4" aria-busy="true" aria-label={label}>
      <div className="bg-surface-raised h-4 w-40 animate-pulse rounded" />
      <div className="bg-surface-raised mt-3 h-4 w-64 animate-pulse rounded" />
      <div className="bg-surface-raised mt-3 h-4 w-52 animate-pulse rounded" />
    </div>
  );
}
