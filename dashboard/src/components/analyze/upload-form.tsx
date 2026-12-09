"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";

import { Button } from "@/components/ui/button";
import { FormMessage, type FormMessageState } from "@/components/ui/form-message";
import { Panel } from "@/components/ui/panel";
import { formatNumber } from "@/lib/format";
import { SessionExpiredError, callSensor } from "@/lib/sensor-client";
import type { AnalyzeResult, TrainResult } from "@/lib/types";

const COPY = {
  analyze: {
    title: "Analyze a capture",
    help: "Upload a .pcap or .pcapng file to look for threats in it.",
    button: "Analyze",
    busy: "Analyzing…",
  },
  train: {
    title: "Train the model",
    help: "Upload traffic you know is normal. It replaces the current model.",
    button: "Train",
    busy: "Training…",
  },
};

function describe(kind: "analyze" | "train", body: AnalyzeResult | TrainResult): string {
  if (kind === "train") {
    const { model, saved_to } = body as TrainResult;
    const saved = saved_to ? "The model was saved." : "It lasts until the sensor restarts, because SOC_MODEL_PATH is not set.";
    return `Trained on ${formatNumber(model.training_samples ?? 0)} flows. ${saved}`;
  }
  const result = body as AnalyzeResult;
  const untrained = result.model_trained ? "" : " The model is not trained, so only port scans can be detected.";
  return `${formatNumber(result.flows_analyzed)} flows analyzed, ${formatNumber(result.threats_detected)} threats found.${untrained}`;
}

/** Uploads one capture to the sensor, to analyze it or to train on it. */
export function UploadForm({ kind }: { kind: "analyze" | "train" }) {
  const copy = COPY[kind];
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<FormMessageState>(null);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const body = new FormData(event.currentTarget);
    setBusy(true);
    setMessage(null);
    try {
      const result = await callSensor<AnalyzeResult | TrainResult>(kind, { method: "POST", body });
      setMessage({ kind: "ok", text: describe(kind, result) });
    } catch (error) {
      if (error instanceof SessionExpiredError) return;
      setMessage({ kind: "error", text: error instanceof Error ? error.message : "Upload failed" });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Panel title={copy.title}>
      <p className="text-muted mb-3">{copy.help}</p>
      <form onSubmit={onSubmit} className="flex flex-wrap items-center gap-3">
        <input
          type="file"
          name="file"
          required
          accept=".pcap,.pcapng,.cap"
          aria-label={`${copy.title}: capture file`}
          className="border-line rounded-md border px-3 py-1.5"
        />
        <Button type="submit" variant="primary" disabled={busy}>
          {busy ? copy.busy : copy.button}
        </Button>
      </form>
      <FormMessage message={message} />
      {kind === "analyze" && message?.kind === "ok" && (
        <Link href="/detections" className="text-accent hover:underline">
          View detections
        </Link>
      )}
    </Panel>
  );
}
