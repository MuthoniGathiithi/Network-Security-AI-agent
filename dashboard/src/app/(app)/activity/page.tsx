import { Suspense } from "react";

import { ActivityTable } from "@/components/activity/activity-table";
import { PageHeader } from "@/components/ui/page-header";
import { PanelSkeleton } from "@/components/ui/panel";

export default function ActivityPage() {
  return (
    <>
      <PageHeader title="Activity" description="Blocks, alerts and other response actions, newest first." />
      <Suspense fallback={<PanelSkeleton label="Loading activity" />}>
        <ActivityTable />
      </Suspense>
    </>
  );
}
