import type { LogEvent } from "./api";
import { clock, line } from "./words";

export function Timeline({ events }: { events: LogEvent[] }) {
  return (
    <ol className="timeline">
      {events.map((event) => {
        const content = line(event);
        if (!content) return null;
        return (
          <li key={event.seq} className={content.tone}>
            <span className="number">{event.seq}</span>
            <div>
              <strong>{content.title}</strong>
              {/* React shows this as text. HTML from an email never becomes part of the page. */}
              {content.text && <p>{content.text}</p>}
              {content.detail !== undefined && (
                <details>
                  <summary>Details</summary>
                  <pre>{JSON.stringify(content.detail, null, 2)}</pre>
                </details>
              )}
            </div>
            <time dateTime={event.at}>{clock(event.at)}</time>
          </li>
        );
      })}
    </ol>
  );
}
