"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import { FormMessage, type FormMessageState } from "@/components/ui/form-message";
import { Panel } from "@/components/ui/panel";
import { actionSummary } from "@/lib/action-text";
import { SessionExpiredError, sensorActions } from "@/lib/sensor-client";
import type { ResponseAction } from "@/lib/types";

/** Block and unblock addresses. The sensor validates every address. */
export function BlocklistManager({ ips, dryRun }: { ips: string[]; dryRun: boolean }) {
  const router = useRouter();
  const [ip, setIp] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<FormMessageState>(null);

  async function run(action: () => Promise<ResponseAction>, onDone?: () => void) {
    setBusy(true);
    setMessage(null);
    try {
      const result = await action();
      const ok = result.status === "SUCCESS";
      const summary = actionSummary(result);
      setMessage({ kind: ok ? "ok" : "error", text: `${result.target}: ${summary === "—" ? "Done" : summary}` });
      if (ok) onDone?.();
      router.refresh(); // re-reads the list from the sensor
    } catch (error) {
      if (error instanceof SessionExpiredError) return;
      setMessage({ kind: "error", text: error instanceof Error ? error.message : "Request failed" });
    } finally {
      setBusy(false);
    }
  }

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    void run(() => sensorActions.block(ip.trim()), () => setIp(""));
  }

  return (
    <>
      <Panel title="Block an address">
        {dryRun && (
          <p className="text-muted mb-3">
            Dry-run mode is on: requests are recorded under Activity, but nothing is really blocked.
          </p>
        )}
        <form onSubmit={onSubmit} className="flex flex-wrap items-end gap-3">
          <div className="space-y-1.5">
            <label htmlFor="ip" className="font-medium">
              IP address
            </label>
            <input
              id="ip"
              required
              maxLength={45}
              placeholder="203.0.113.9"
              value={ip}
              onChange={(event) => setIp(event.target.value)}
              className="border-line bg-background focus:border-accent block w-64 rounded-md border px-3 py-1.5 font-mono"
            />
          </div>
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? "Working…" : "Block"}
          </Button>
        </form>
        <FormMessage message={message} />
      </Panel>

      <Panel title={`Blocked addresses (${ips.length})`}>
        {ips.length === 0 ? (
          <p className="text-muted">No addresses are blocked.</p>
        ) : (
          <ul className="divide-line divide-y">
            {ips.map((blocked) => (
              <li key={blocked} className="flex items-center justify-between gap-4 py-2">
                <span className="font-mono">{blocked}</span>
                <Button
                  variant="danger"
                  disabled={busy}
                  aria-label={`Unblock ${blocked}`}
                  onClick={() => void run(() => sensorActions.unblock(blocked))}
                >
                  Unblock
                </Button>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </>
  );
}
