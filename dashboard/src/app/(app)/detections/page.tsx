import Link from "next/link";
import { Suspense } from "react";

import { DetectionsTable, DetectionsTableSkeleton } from "@/components/detections/detections-table";
import { PageHeader } from "@/components/ui/page-header";
import { THREAT_LEVELS, isThreatLevel } from "@/lib/types";

type SearchParams = Promise<{ min_level?: string | string[] }>;

/** Level filter plus table; reads ?min_level=, e.g. from the overview's link. */
async function FilteredDetections({ searchParams }: { searchParams: SearchParams }) {
  const { min_level } = await searchParams;
  const minLevel = isThreatLevel(min_level) ? min_level : "LOW";

  return (
    <>
      <nav aria-label="Minimum threat level" className="mb-4 flex flex-wrap gap-2 text-sm">
        {THREAT_LEVELS.map((level) => (
          <Link
            key={level}
            href={level === "LOW" ? "/detections" : `/detections?min_level=${level}`}
            aria-current={level === minLevel ? "page" : undefined}
            className={`border-line rounded-md border px-3 py-1 ${
              level === minLevel ? "bg-surface-raised font-medium" : "text-muted hover:bg-surface-raised"
            }`}
          >
            {level === "LOW" ? "All" : level === "CRITICAL" ? "CRITICAL" : `${level} and above`}
          </Link>
        ))}
      </nav>
      <DetectionsTable minLevel={minLevel} />
    </>
  );
}

export default function DetectionsPage({ searchParams }: { searchParams: SearchParams }) {
  return (
    <>
      <PageHeader title="Detections" description="Flows the agent analyzed, newest first." />
      <Suspense fallback={<DetectionsTableSkeleton />}>
        <FilteredDetections searchParams={searchParams} />
      </Suspense>
    </>
  );
}
