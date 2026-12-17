import type { ResponseAction } from "./types";

const LABELS: Record<string, string> = {
  BLOCK_IP: "Block IP",
  UNBLOCK_IP: "Unblock IP",
  ALERT: "Alert",
  LOG: "Log entry",
};

export function actionLabel(type: string): string {
  return LABELS[type] ?? type;
}

/** One line saying what an action did, from its type-specific details. */
export function actionSummary(action: ResponseAction): string {
  const { details } = action;
  for (const key of ["error", "message", "title", "attack_type"]) {
    const value = details[key];
    if (typeof value === "string" && value) return value;
  }
  return "—";
}
