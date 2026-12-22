import { type ReactNode, useEffect, useRef } from "react";

const day = 86_400_000;
const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });
const timeFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const relative = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

export const formatDate = (iso: string) => dateFormat.format(new Date(iso));
export const formatTime = (iso: string) => timeFormat.format(new Date(iso));

export function fromNow(iso: string) {
  const ms = new Date(iso).getTime() - Date.now();
  const units: [Intl.RelativeTimeFormatUnit, number][] = [
    ["day", day],
    ["hour", 3_600_000],
    ["minute", 60_000],
  ];
  for (const [unit, size] of units) {
    if (Math.abs(ms) >= size) return relative.format(Math.trunc(ms / size), unit);
  }
  return "just now";
}

/** Such as "every 6 hours". */
export function every(minutes: number) {
  const [size, unit] = [[1440, "day"] as const, [60, "hour"] as const].find(([s]) => minutes % s === 0) ?? [1, "minute"];
  const n = minutes / size;
  return n === 1 ? `every ${unit}` : `every ${n} ${unit}s`;
}

/** Choices for how often something runs, in minutes. */
export const intervals = [5, 15, 30, 60, 120, 240, 360, 720, 1440, 2880, 10080, 20160, 43200];

export function ErrorNote({ error }: { error: Error | null }) {
  return error ? (
    <p className="error" role="alert">
      {error.message}
    </p>
  ) : null;
}

export function SearchBox({ label, placeholder, value, onChange }: { label: string; placeholder: string; value: string; onChange: (text: string) => void }) {
  const input = useRef<HTMLInputElement>(null);
  return (
    <span className="search">
      <input ref={input} type="search" aria-label={label} placeholder={placeholder} value={value} onChange={(e) => onChange(e.target.value)} />
      {value && (
        <button
          type="button"
          aria-label="Clear search"
          title="Clear search"
          onClick={() => {
            onChange("");
            input.current?.focus();
          }}
        >
          <svg viewBox="0 0 12 12" aria-hidden="true">
            <path d="m2 2 8 8m0-8-8 8" />
          </svg>
        </button>
      )}
    </span>
  );
}

export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => ref.current?.showModal(), []);
  return (
    <dialog ref={ref} onClose={onClose} aria-labelledby="dialog-title">
      <header>
        <h2 id="dialog-title">{title}</h2>
        <button type="button" className="plain" onClick={() => ref.current?.close()}>
          Close
        </button>
      </header>
      {children}
    </dialog>
  );
}

export function Pager(props: { offset: number; limit: number; total: number; onChange: (offset: number) => void }) {
  const { offset, limit, total, onChange } = props;
  if (total <= limit && offset === 0) return null;
  return (
    <nav className="pager" aria-label="Pages">
      <span>
        {Math.min(offset + 1, total)} to {Math.min(offset + limit, total)} of {total}
      </span>
      <button type="button" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>
        Previous
      </button>
      <button type="button" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>
        Next
      </button>
    </nav>
  );
}

/** How much of a certificate's life is used up. */
export function Life({ from, to, status }: { from: string | null; to: string; status: string }) {
  if (!from) return null;
  const start = new Date(from).getTime();
  const used = Math.min(1, Math.max(0, (Date.now() - start) / (new Date(to).getTime() - start)));
  return (
    <span className={`life ${status}`} aria-hidden="true">
      <span style={{ width: `${used * 100}%` }} />
    </span>
  );
}
