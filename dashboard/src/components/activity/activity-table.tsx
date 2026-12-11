import { SensorError, isDisplayableError } from "@/components/ui/sensor-error";
import { actionLabel, actionSummary } from "@/lib/action-text";
import { formatDateTime } from "@/lib/format";
import { soc } from "@/lib/server/soc-client";
import type { ResponseAction } from "@/lib/types";

const LIMIT = 200;
const COLUMNS = ["Time", "Action", "Target", "Status", "Details"];

const STATUS_CLASS: Record<string, string> = {
  SUCCESS: "text-threat-low",
  PARTIAL: "text-threat-medium",
  FAILED: "text-threat-critical",
};

/** Newest response actions first: blocks, alerts and log entries. */
export async function ActivityTable() {
  let actions: ResponseAction[];
  try {
    actions = await soc.responses(LIMIT);
  } catch (error) {
    if (isDisplayableError(error)) return <SensorError title="Can't load activity" error={error} />;
    throw error;
  }

  if (actions.length === 0) {
    return (
      <div className="border-line bg-surface text-muted rounded-lg border px-4 py-12 text-center text-sm">
        No actions yet. The agent acts on HIGH and CRITICAL detections.
      </div>
    );
  }

  return (
    <div className="border-line bg-surface overflow-x-auto rounded-lg border">
      <table className="w-full min-w-[44rem] text-left text-sm">
        <caption className="sr-only">Response actions, newest first</caption>
        <thead className="border-line text-muted border-b text-xs">
          <tr>
            {COLUMNS.map((column) => (
              <th key={column} scope="col" className="px-4 py-2.5 font-medium">
                {column}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-line divide-y">
          {actions.map((action, i) => (
            <tr key={`${action.timestamp}-${i}`}>
              <td className="text-muted px-4 py-2.5 text-xs whitespace-nowrap">
                {formatDateTime(action.timestamp)}
              </td>
              <td className="px-4 py-2.5 whitespace-nowrap">{actionLabel(action.action_type)}</td>
              <td className="px-4 py-2.5 font-mono text-xs">{action.target}</td>
              <td className={`px-4 py-2.5 text-xs font-semibold ${STATUS_CLASS[action.status] ?? "text-muted"}`}>
                {action.status}
                {action.details.dry_run === true && <span className="text-muted font-normal"> (dry run)</span>}
              </td>
              <td className="px-4 py-2.5">{actionSummary(action)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
