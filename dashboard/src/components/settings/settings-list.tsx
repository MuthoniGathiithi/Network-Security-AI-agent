import { Panel } from "@/components/ui/panel";
import { SensorError, isDisplayableError } from "@/components/ui/sensor-error";
import { formatDateTime, formatNumber } from "@/lib/format";
import { soc } from "@/lib/server/soc-client";
import type { SensorStatus } from "@/lib/types";

const yesNo = (value: boolean) => (value ? "Yes" : "No");

function Rows({ rows }: { rows: [label: string, value: string][] }) {
  return (
    <dl className="divide-line divide-y">
      {rows.map(([label, value]) => (
        <div key={label} className="grid gap-1 py-2 sm:grid-cols-3">
          <dt className="text-muted">{label}</dt>
          <dd className="break-words sm:col-span-2">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** The sensor's settings, read-only. The sensor never sends secrets. */
export async function SettingsList() {
  let status: SensorStatus;
  try {
    status = await soc.status();
  } catch (error) {
    if (isDisplayableError(error)) return <SensorError title="Can't load settings" error={error} />;
    throw error;
  }

  const { settings, model } = status;
  const thresholds = Object.entries(model.thresholds)
    .map(([level, value]) => `${level} above ${value.toFixed(3)}`)
    .join(", ");

  return (
    <>
      <Panel title="Response">
        <Rows
          rows={[
            ["Dry-run mode", settings.dry_run ? "On: nothing is blocked or sent" : "Off: actions are real"],
            ["Block critical sources", yesNo(settings.auto_block_critical)],
            ["Never block", settings.allowlist.join(", ") || "No addresses listed"],
            ["Slack alerts", yesNo(settings.slack_configured)],
            ["Other webhooks", formatNumber(settings.webhook_count)],
            ["Wait between repeat alerts", `${formatNumber(settings.alert_cooldown_seconds)} seconds`],
          ]}
        />
      </Panel>
      <Panel title="Detection model">
        <Rows
          rows={[
            ["Trained", model.trained ? formatDateTime(model.trained_at) : "No"],
            ["Training flows", formatNumber(model.training_samples ?? 0)],
            ["Score limits", thresholds || "Set when the model is trained"],
            ["Model file", settings.model_path ?? "Not set: the model is lost on restart"],
          ]}
        />
      </Panel>
      <Panel title="Sensor">
        <Rows
          rows={[
            ["Version", status.version],
            ["API key set", yesNo(settings.api_key_configured)],
            ["Largest upload", `${formatNumber(settings.max_upload_mb)} MB`],
            ["Log level", settings.log_level],
          ]}
        />
      </Panel>
      <p className="text-muted text-xs">Change these in the .env file on the sensor, then restart it.</p>
    </>
  );
}
