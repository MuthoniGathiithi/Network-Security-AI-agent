"use client";

import { useEffect, useState } from "react";

import { Button } from "@/components/ui/button";
import { FormMessage, type FormMessageState } from "@/components/ui/form-message";
import { Panel } from "@/components/ui/panel";
import { StatCard } from "@/components/ui/stat-card";
import { formatDateTime, formatNumber } from "@/lib/format";
import { SessionExpiredError, callSensor, sensorActions } from "@/lib/sensor-client";
import type { LiveInfo, LiveStatus } from "@/lib/types";

const POLL_MS = 3000;

/** Start and stop live capture, with counters that update while it runs. */
export function LivePanel({ initial }: { initial: LiveInfo }) {
  const [status, setStatus] = useState<LiveStatus>(initial);
  const [selected, setSelected] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<FormMessageState>(null);

  useEffect(() => {
    if (!status.running) return;
    const timer = setInterval(() => {
      callSensor<LiveInfo>("live")
        .then(setStatus)
        .catch((error: unknown) => {
          if (error instanceof SessionExpiredError) return;
          setMessage({ kind: "error", text: "Lost contact with the sensor. Trying again." });
        });
    }, POLL_MS);
    return () => clearInterval(timer);
  }, [status.running]);

  async function run(action: () => Promise<LiveStatus>) {
    setBusy(true);
    setMessage(null);
    try {
      setStatus(await action());
    } catch (error) {
      if (error instanceof SessionExpiredError) return;
      setMessage({ kind: "error", text: error instanceof Error ? error.message : "Request failed" });
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="mb-6 grid grid-cols-1 gap-4 sm:grid-cols-3">
        <StatCard
          label="Capture"
          value={status.running ? "Running" : "Stopped"}
          tone={status.running ? "ok" : "default"}
          hint={status.started_at ? `Started ${formatDateTime(status.started_at)}` : "Not started yet"}
        />
        <StatCard label="Flows" value={formatNumber(status.flows)} hint="In this session" />
        <StatCard
          label="Threats"
          value={formatNumber(status.threats)}
          hint="Rated MEDIUM or higher"
          tone={status.threats > 0 ? "warning" : "default"}
        />
      </div>
      <Panel title="Control">
        <div className="flex flex-wrap items-end gap-3">
          <label className="space-y-1.5">
            <span className="block font-medium">Network interface</span>
            <select
              value={selected}
              onChange={(event) => setSelected(event.target.value)}
              disabled={status.running || busy}
              className="border-line bg-background block rounded-md border px-3 py-1.5"
            >
              <option value="">Default</option>
              {initial.interfaces.map((name) => (
                <option key={name}>{name}</option>
              ))}
            </select>
          </label>
          {status.running ? (
            <Button variant="danger" disabled={busy} onClick={() => void run(sensorActions.stopLive)}>
              {busy ? "Stopping…" : "Stop capture"}
            </Button>
          ) : (
            <Button
              variant="primary"
              disabled={busy}
              onClick={() => void run(() => sensorActions.startLive({ interface: selected || undefined }))}
            >
              {busy ? "Starting…" : "Start capture"}
            </Button>
          )}
        </div>
        <FormMessage message={message ?? (status.error ? { kind: "error", text: status.error } : null)} />
      </Panel>
    </>
  );
}
