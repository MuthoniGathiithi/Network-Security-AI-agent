import { Suspense } from "react";

import { BlocklistManager } from "@/components/blocklist/blocklist-manager";
import { PageHeader } from "@/components/ui/page-header";
import { PanelSkeleton } from "@/components/ui/panel";
import { SensorError, isDisplayableError } from "@/components/ui/sensor-error";
import { soc } from "@/lib/server/soc-client";
import type { Blocklist } from "@/lib/types";

async function BlocklistSection() {
  let blocklist: Blocklist;
  try {
    blocklist = await soc.blocklist();
  } catch (error) {
    if (isDisplayableError(error)) return <SensorError title="Can't load the blocklist" error={error} />;
    throw error;
  }
  return <BlocklistManager ips={blocklist.ips} dryRun={blocklist.dry_run} />;
}

export default function BlocklistPage() {
  return (
    <>
      <PageHeader title="Blocklist" description="IP addresses blocked by the agent or by hand." />
      <Suspense fallback={<PanelSkeleton label="Loading blocklist" />}>
        <BlocklistSection />
      </Suspense>
    </>
  );
}
