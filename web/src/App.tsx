import { useCallback, useEffect, useState } from "react";
import { type Alert, type DemoUser, type Run, type RunDetail, request } from "./api";
import { Approval } from "./Approval";
import { Timeline } from "./Timeline";

const EVERY = 1000;

export function App() {
  const [users, setUsers] = useState<DemoUser[]>([]);
  const [user, setUser] = useState<DemoUser>();
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [runs, setRuns] = useState<Run[]>([]);
  const [chosen, setChosen] = useState<string>();
  const [detail, setDetail] = useState<RunDetail>();
  const [problem, setProblem] = useState("");

  useEffect(() => {
    request<DemoUser[]>("/demo-users")
      .then((found) => {
        setUsers(found);
        setUser(found[0]);
      })
      .catch(() => setProblem("Sign-in is not set up for this page."));
  }, []);

  const refresh = useCallback(async () => {
    if (!user) return;
    try {
      setRuns(await request<Run[]>("/runs", user.token));
      if (chosen) setDetail(await request<RunDetail>(`/runs/${chosen}`, user.token));
      setProblem("");
    } catch (error) {
      setProblem((error as Error).message);
    }
  }, [user, chosen]);

  useEffect(() => {
    if (user) request<Alert[]>("/alerts", user.token).then(setAlerts, () => {});
  }, [user]);

  useEffect(() => {
    void refresh();
    const timer = setInterval(refresh, EVERY);
    return () => clearInterval(timer);
  }, [refresh]);

  const start = async (alert: Alert) => {
    const run = await request<Run>("/runs", user!.token, { alert_id: alert.id });
    setDetail(undefined);
    setChosen(run.id);
  };

  const latest = new Map([...runs].reverse().map((r) => [r.alert.id, r]));
  const waiting = runs.filter((r) => r.pending).length;
  const shown = detail?.id === chosen ? detail : undefined;

  return (
    <div className="page">
      <header>
        <h1>Agent control room</h1>
        <span className={waiting ? "count waiting" : "count"}>
          {waiting === 0 ? "Nothing to approve" : `${waiting} to approve`}
        </span>
        <label>
          Signed in as{" "}
          <select
            value={user?.name ?? ""}
            onChange={(e) => setUser(users.find((u) => u.name === e.target.value))}
          >
            {users.map((u) => (
              <option key={u.name} value={u.name}>
                {u.name}, {u.role}
              </option>
            ))}
          </select>
        </label>
      </header>
      {problem && <p className="problem" role="alert">{problem}</p>}

      <nav aria-label="Alerts">
        {alerts.map((alert) => {
          const run = latest.get(alert.id);
          return (
            <button
              key={alert.id}
              className="alert"
              aria-current={run !== undefined && run.id === chosen}
              onClick={() => (run ? setChosen(run.id) : void start(alert))}
            >
              <span className={`severity ${alert.severity}`}>{alert.severity}</span>
              <span className="title">{alert.title}</span>
              <span className={`status ${run?.pending ? "waiting" : ""}`}>
                {run ? (run.verdict ?? run.status) : "Start"}
              </span>
            </button>
          );
        })}
      </nav>

      <main>
        {shown ? (
          <>
            <h2>{shown.alert.title}</h2>
            <p className="facts">
              {shown.alert.id}. {shown.steps} steps with the model “{shown.model}”.{" "}
              {shown.log_intact ? "Log signatures match." : "This log was changed."}
            </p>
            {shown.pending && user && (
              <Approval
                key={shown.pending.id}
                pending={shown.pending}
                role={user.role}
                answer={(approve, note) =>
                  request(`/runs/${shown.id}/approvals/${shown.pending!.id}`, user.token, {
                    approve,
                    note,
                    digest: shown.pending!.digest,
                  }).then(refresh)
                }
              />
            )}
            <Timeline events={shown.events} />
          </>
        ) : (
          <p className="empty">Choose an alert. An agent will investigate it and show each step here.</p>
        )}
      </main>
    </div>
  );
}
