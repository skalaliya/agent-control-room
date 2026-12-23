import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, test, vi } from "vitest";
import type { LogEvent, Pending } from "./api";
import { Approval } from "./Approval";
import { Timeline } from "./Timeline";

afterEach(cleanup);

const pending: Pending = {
  id: "R-1-9",
  tool: "isolate_device",
  arguments: { device_id: "D100" },
  digest: "abc",
  level: "lead",
  reason: "Known malware.",
  warnings: ["This is a server."],
  expires_at: "2026-08-14T13:00:00Z",
};

const button = (name: string) => screen.getByRole("button", { name }) as HTMLButtonElement;

test("an analyst sees the request but cannot answer for the lead", () => {
  render(<Approval pending={pending} role="analyst" answer={vi.fn()} />);
  expect(screen.getByText("Isolate the device: D100?")).toBeTruthy();
  expect(screen.getByText("This is a server.")).toBeTruthy();
  expect(button("Approve").disabled).toBe(true);
});

test("rejecting needs a reason", async () => {
  const answer = vi.fn().mockResolvedValue({});
  render(<Approval pending={pending} role="lead" answer={answer} />);
  expect(button("Reject").disabled).toBe(true);
  await userEvent.type(screen.getByRole("textbox"), "Test server");
  await userEvent.click(button("Reject"));
  expect(answer).toHaveBeenCalledWith(false, "Test server");
});

test("a refusal from the server is shown", async () => {
  const answer = vi.fn().mockRejectedValue(new Error("This request has expired."));
  render(<Approval pending={pending} role="lead" answer={answer} />);
  await userEvent.click(button("Approve"));
  expect((await screen.findByRole("alert")).textContent).toBe("This request has expired.");
});

test("HTML in an email stays text", () => {
  const body = '<img src=x onerror="alert(1)">';
  const event: LogEvent = {
    seq: 5, at: "2026-08-14T09:00:00Z", actor: "tool", kind: "call_returned",
    data: { access: "read", untrusted: true, result: { untrusted: { body } } },
  };
  const { container } = render(<Timeline events={[event]} />);
  expect(container.querySelector("img")).toBeNull();
  expect(container.textContent).toContain("onerror");
});
