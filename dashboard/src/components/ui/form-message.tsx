export type FormMessageState = { kind: "ok" | "error"; text: string } | null;

/** Result of an action, announced to screen readers when it changes. */
export function FormMessage({ message }: { message: FormMessageState }) {
  return (
    <p
      role={message?.kind === "error" ? "alert" : "status"}
      className={`mt-3 min-h-5 text-sm ${message?.kind === "error" ? "text-threat-critical" : "text-threat-low"}`}
    >
      {message?.text}
    </p>
  );
}
