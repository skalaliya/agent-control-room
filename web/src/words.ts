import type { Call, LogEvent } from "./api";

const TOOLS: Record<string, string> = {
  get_user: "Look up a person",
  get_device: "Look up a device",
  get_email: "Read the reported email",
  lookup_indicator: "Check threat intelligence",
  query_logs: "Search the logs",
  search_playbooks: "Find the procedure",
  revoke_sessions: "Sign out everywhere",
  disable_account: "Disable the account",
  isolate_device: "Isolate the device",
  block_sender: "Block the sender",
  close_case: "Finish the case",
};

export const toolName = (tool: string) => TOOLS[tool] ?? tool;

export const target = (call: Call) =>
  Object.values(call.arguments)
    .map((v) => (typeof v === "string" ? v : JSON.stringify(v)))
    .join(", ");

export const clock = (iso: string) =>
  new Date(iso).toLocaleTimeString("en-AU", { hour: "2-digit", minute: "2-digit", second: "2-digit" });

export type Line = { title: string; text?: string; detail?: unknown; tone?: "stop" | "ask" | "act" };

/** What one event means for a reader. Null leaves it out, because the next event says the same. */
export function line(event: LogEvent): Line | null {
  const d = event.data;
  switch (event.kind) {
    case "run_started":
      return { title: `${event.actor} started the case`, detail: d.scope };
    case "model_decided":
      return { title: toolName(d.tool), text: d.reason, detail: d.arguments };
    case "call_started":
      return null;
    case "call_returned":
      return d.access === "act"
        ? { title: "Carried out", tone: "act" }
        : {
            title: d.untrusted ? "Result, with text from an outsider" : "Result",
            detail: d.result,
          };
    case "call_refused":
      return { title: `Refused: ${toolName(d.tool)}`, text: d.reason, tone: "stop" };
    case "approval_requested":
      return {
        title: d.level === "lead" ? "Asked the security lead" : "Asked an analyst",
        tone: "ask",
      };
    case "approval_decided":
      return {
        title: `${event.actor === "system" ? "Nobody answered" : event.actor} (${d.decision})`,
        text: d.note,
        tone: d.decision === "approved" ? "act" : "stop",
      };
    case "run_closed":
      return { title: `Closed as ${d.verdict}`, text: d.summary };
    case "run_escalated":
      return { title: "Handed to a person", text: d.reason, tone: "ask" };
    default:
      return { title: event.kind };
  }
}
