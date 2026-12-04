import { Suspense } from "react";

import { SettingsList } from "@/components/settings/settings-list";
import { PageHeader } from "@/components/ui/page-header";
import { PanelSkeleton } from "@/components/ui/panel";

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings" description="How the sensor is configured." />
      <Suspense fallback={<PanelSkeleton label="Loading settings" />}>
        <SettingsList />
      </Suspense>
    </>
  );
}
