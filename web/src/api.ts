export type Alert = {
  id: string;
  at: string;
  type: string;
  severity: "low" | "medium" | "high" | "critical";
  title: string;
};

export type Call = { tool: string; arguments: Record<string, unknown> };

export type Pending = Call & {
  id: string;
  digest: string;
  level: "analyst" | "lead";
  reason: string;
  warnings: string[];
  expires_at: string;
};

export type Run = {
  id: string;
  alert: Alert;
  status: "investigating" | "waiting for approval" | "closed" | "handed to a person";
  verdict: string | null;
  summary: string;
  started_by: string;
  model: string;
  steps: number;
  done: Call[];
  pending: Pending | null;
};

export type LogEvent = {
  seq: number;
  at: string;
  actor: string;
  kind: string;
  data: Record<string, any>;
};

export type RunDetail = Run & { events: LogEvent[]; log_intact: boolean };

export type DemoUser = { name: string; role: string; token: string };

export async function request<T>(path: string, token = "", body?: unknown): Promise<T> {
  const response = await fetch(`/api${path}`, {
    method: body ? "POST" : "GET",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const answer = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = (answer as { detail?: unknown }).detail;
    throw new Error(typeof detail === "string" ? detail : `Request failed (${response.status})`);
  }
  return answer as T;
}
