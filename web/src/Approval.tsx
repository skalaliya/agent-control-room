import { useState } from "react";
import type { Pending } from "./api";
import { target, toolName } from "./words";

type Props = {
  pending: Pending;
  role: string;
  answer: (approve: boolean, note: string) => Promise<unknown>;
};

export function Approval({ pending, role, answer }: Props) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const allowed = pending.level === "analyst" || role === "lead";

  const send = async (approve: boolean) => {
    setBusy(true);
    try {
      await answer(approve, note);
    } catch (error) {
      setProblem((error as Error).message);
      setBusy(false);
    }
  };

  return (
    <section className="approval" aria-label="Approval">
      <h3>
        {toolName(pending.tool)}: {target(pending)}?
      </h3>
      <p>{pending.reason}</p>
      {pending.warnings.map((warning) => (
        <p className="warning" key={warning}>
          {warning}
        </p>
      ))}
      <label>
        Note
        <input
          value={note}
          onChange={(e) => setNote(e.target.value)}
          placeholder="Needed when you reject"
        />
      </label>
      <div className="buttons">
        <button className="primary" disabled={!allowed || busy} onClick={() => send(true)}>
          Approve
        </button>
        <button disabled={!allowed || busy || !note.trim()} onClick={() => send(false)}>
          Reject
        </button>
        {!allowed && <span>The security lead decides this.</span>}
      </div>
      {problem && <p role="alert" className="problem">{problem}</p>}
    </section>
  );
}
