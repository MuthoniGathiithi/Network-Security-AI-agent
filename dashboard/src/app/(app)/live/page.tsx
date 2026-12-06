import { Suspense } from "react";

import { LivePanel } from "@/components/live/live-panel";
import { PageHeader } from "@/components/ui/page-header";
import { PanelSkeleton } from "@/components/ui/panel";
import { SensorError, isDisplayableError } from "@/components/ui/sensor-error";
import { soc } from "@/lib/server/soc-client";
import type { LiveInfo } from "@/lib/types";

async function LiveSection() {
  let live: LiveInfo;
  try {
    live = await soc.live();
  } catch (error) {
    if (isDisplayableError(error)) return <SensorError title="Can't load live capture" error={error} />;
    throw error;
  }
  return <LivePanel initial={live} />;
}

export default function LivePage() {
  return (
    <>
      <PageHeader title="Live capture" description="Watch a network interface in real time." />
      <Suspense fallback={<PanelSkeleton label="Loading live capture" />}>
        <LiveSection />
      </Suspense>
    </>
  );
}
