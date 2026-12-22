import { type KeyboardEvent, type PointerEvent, type ReactNode, useRef, useState } from "react";
import { Link } from "react-router";

/** One part of a whole, or one series of a chart. The tone is a class that sets its color. */
export interface Part {
  label: string;
  tone: string;
  n: number;
  to?: string;
  note?: string;
}

const number = new Intl.NumberFormat();
export const count = (n: number) => number.format(n);
const share = (n: number, total: number) => (total ? `${n > 0 && n / total < 0.01 ? "<1" : Math.round((n / total) * 100)}%` : "0%");

/** A ring for a few parts of a whole. The list beside it has every number, and the links. */
export function Ring({ parts, total, label }: { parts: Part[]; total: number; label: string }) {
  const [on, setOn] = useState<string>();
  const radius = 40;
  const around = 2 * Math.PI * radius;
  const shown = parts.filter((p) => p.n > 0);
  const gap = shown.length > 1 ? 2 : 0;
  let at = 0;
  const center = shown.find((p) => p.label === on);
  return (
    <div className="ring">
      <div className="ring-plot">
        <svg viewBox="0 0 100 100" aria-hidden="true">
          <circle cx="50" cy="50" r={radius} className="track" />
          {shown.map((p) => {
            const length = (p.n / total) * around;
            const from = at;
            at += length;
            return (
              <circle
                key={p.label}
                cx="50"
                cy="50"
                r={radius}
                className={`arc ${p.tone}${on && on !== p.label ? " dim" : ""}`}
                // A tiny part still gets a visible sliver.
                strokeDasharray={`${Math.max(1, length - gap)} ${around}`}
                strokeDashoffset={-from}
                onPointerEnter={() => setOn(p.label)}
                onPointerLeave={() => setOn(undefined)}
              />
            );
          })}
        </svg>
        <p>
          <strong>{count(center?.n ?? total)}</strong>
          <small>{center?.label ?? label}</small>
        </p>
      </div>
      <Parts parts={parts} total={total} onHover={setOn} />
    </div>
  );
}

/** The parts with their numbers, which is also the legend. */
export function Parts({ parts, total, onHover }: { parts: Part[]; total: number; onHover?: (label?: string) => void }) {
  return (
    <ul className="parts">
      {parts.map((p) => (
        <li key={p.label} onPointerEnter={() => onHover?.(p.label)} onPointerLeave={() => onHover?.(undefined)}>
          <span className={`swatch ${p.tone}`} aria-hidden="true" />
          <span>
            {p.to && p.n > 0 ? <Link to={p.to}>{p.label}</Link> : p.label}
            {p.note && <small>{p.note}</small>}
          </span>
          <strong>{count(p.n)}</strong>
          <span className="muted">{share(p.n, total)}</span>
        </li>
      ))}
    </ul>
  );
}

/** One bar for a whole. Whatever is beside it must give the numbers. */
export function Split({ parts, of }: { parts: Part[]; of?: number }) {
  const total = parts.reduce((sum, p) => sum + p.n, 0);
  return (
    <span className="split" aria-hidden="true">
      <span style={{ width: `${of ? (total / of) * 100 : 100}%` }}>
        {parts
          .filter((p) => p.n > 0)
          .map((p) => (
            <span key={p.label} className={p.tone} style={{ flexGrow: p.n }} title={`${p.label}: ${count(p.n)}`} />
          ))}
      </span>
    </span>
  );
}

/** The top of an axis with four steps: a whole number for each, and not much above n. */
function ceiling(n: number) {
  const quarter = Math.max(1, n / 4);
  const size = 10 ** Math.floor(Math.log10(quarter));
  const step = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find((s) => s * size >= quarter && Number.isInteger(s * size)) ?? 10;
  return step * size * 4;
}

export interface Column {
  label: string; // under the axis
  title: string; // in full
  values: number[];
}

const width = 640;
const height = 220;
const left = 44;
const bottom = 26;
const top = 10;

/**
 * Stacked columns, or stacked areas for a line of days. Both read out all the
 * series at the pointer, or with the arrow keys, and have a table with the same.
 */
export function Stack({ kind, columns, series, caption, children }: {
  kind: "columns" | "areas";
  columns: Column[];
  series: { label: string; tone: string }[];
  caption: string;
  children?: ReactNode;
}) {
  const [on, setOn] = useState<number>();
  const plot = useRef<SVGSVGElement>(null);
  const most = ceiling(Math.max(...columns.map((c) => c.values.reduce((a, b) => a + b, 0))));
  const inner = width - left - 8;
  const band = inner / (kind === "columns" ? columns.length : Math.max(1, columns.length - 1));
  const x = (i: number) => left + (kind === "columns" ? band * (i + 0.5) : columns.length === 1 ? inner / 2 : band * i);
  const y = (n: number) => top + (height - top - bottom) * (1 - n / most);
  // Series 0 is at the bottom.
  const base = (c: Column, s: number) => c.values.slice(0, s).reduce((a, b) => a + b, 0);

  const move = (e: PointerEvent) => {
    const box = plot.current?.getBoundingClientRect();
    if (!box) return;
    const at = ((e.clientX - box.left) / box.width) * width - left;
    const i = kind === "columns" ? Math.floor(at / band) : Math.round(at / band);
    setOn(Math.min(columns.length - 1, Math.max(0, i)));
  };
  const key = (e: KeyboardEvent) => {
    const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
    if (!step) return;
    e.preventDefault();
    setOn((i) => Math.min(columns.length - 1, Math.max(0, (i ?? (step > 0 ? -1 : columns.length)) + step)));
  };
  const every = Math.ceil(columns.length / 7);
  const thick = Math.min(24, band * 0.6);
  const read = on === undefined ? undefined : columns[on];
  return (
    <figure className="chart">
      <figcaption className="legend">
        {series.map((s) => (
          <span key={s.label}>
            <span className={`swatch ${s.tone}`} aria-hidden="true" />
            {s.label}
          </span>
        ))}
        {children}
      </figcaption>
      <div className="plot">
        {/* biome-ignore lint: the chart takes focus so that arrow keys can read it out */}
        <svg
          ref={plot}
          viewBox={`0 0 ${width} ${height}`}
          role="img"
          aria-label={`${caption}. Use the arrow keys to read the values.`}
          tabIndex={0}
          onPointerMove={move}
          onPointerLeave={() => setOn(undefined)}
          onKeyDown={key}
          onBlur={() => setOn(undefined)}
        >
          {[0, 0.25, 0.5, 0.75, 1].map((f) => (
            <g key={f}>
              <line x1={left} x2={width - 8} y1={y(most * f)} y2={y(most * f)} className={f ? "grid" : "axis"} />
              <text x={left - 8} y={y(most * f) + 4} textAnchor="end">
                {count(most * f)}
              </text>
            </g>
          ))}
          {kind === "columns"
            ? columns.map((c, i) =>
                series.map((s, n) => {
                  const v = c.values[n] ?? 0;
                  if (!v) return null;
                  const last = c.values.slice(n + 1).every((later) => !later);
                  const low = y(base(c, n)) - (n && base(c, n) ? 2 : 0);
                  const high = Math.min(y(base(c, n) + v), low - 1);
                  const r = last ? Math.min(4, low - high) : 0;
                  return (
                    <path
                      key={s.label}
                      className={`fill ${s.tone}${on !== undefined && on !== i ? " dim" : ""}`}
                      d={`M${x(i) - thick / 2} ${low}V${high + r}q0 ${-r} ${r} ${-r}h${thick - 2 * r}q${r} 0 ${r} ${r}V${low}z`}
                    />
                  );
                }),
              )
            : series.map((s, n) => {
                const upper = columns.map((c, i) => `${x(i)} ${y(base(c, n) + (c.values[n] ?? 0))}`);
                const lower = columns.map((c, i) => `${x(i)} ${y(base(c, n))}`).reverse();
                const only = columns.length === 1 && columns[0];
                return only ? (
                  <circle key={s.label} cx={x(0)} cy={y(base(only, n + 1))} r="5" className={`fill ${s.tone}`} />
                ) : (
                  <g key={s.label}>
                    <path className={`area ${s.tone}`} d={`M${upper.join("L")}L${lower.join("L")}z`} />
                    <path className={`line ${s.tone}`} d={`M${upper.join("L")}`} />
                  </g>
                );
              })}
          {kind === "areas" && on !== undefined && <line x1={x(on)} x2={x(on)} y1={top} y2={height - bottom} className="cross" />}
          {columns.map(
            (c, i) =>
              (columns.length - 1 - i) % every === 0 && (
                <text key={c.title} x={x(i)} y={height - 8} textAnchor={kind === "areas" && columns.length > 1 ? (i === 0 ? "start" : i === columns.length - 1 ? "end" : "middle") : "middle"}>
                  {c.label}
                </text>
              ),
          )}
        </svg>
        {read && on !== undefined && (
          <div className="tip" role="status" style={x(on) > width / 2 ? { right: `${(1 - x(on) / width) * 100 + 3}%` } : { left: `${(x(on) / width) * 100 + 3}%` }}>
            <small>{read.title}</small>
            {series
              .map((s, n) => ({ ...s, v: read.values[n] ?? 0 }))
              .reverse()
              .map((s) => (
                <span key={s.label}>
                  <span className={`key ${s.tone}`} aria-hidden="true" />
                  <strong>{count(s.v)}</strong> {s.label}
                </span>
              ))}
          </div>
        )}
      </div>
      <details>
        <summary>Show as a table</summary>
        <div className="scroll">
          <table className="figures">
            <thead>
              <tr>
                <th>{kind === "columns" ? "Month" : "Day"}</th>
                {series.map((s) => (
                  <th key={s.label}>{s.label}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {columns.map((c) => (
                <tr key={c.title}>
                  <td data-label="">{c.title}</td>
                  {series.map((s, n) => (
                    <td key={s.label} data-label={s.label}>
                      {count(c.values[n] ?? 0)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}

/** Bars on one baseline, for comparing. */
export function Bars({ items }: { items: { name: string; count: number; to?: string }[] }) {
  const most = Math.max(1, ...items.map((i) => i.count));
  return (
    <ul className="bars">
      {items.map((i) => (
        <li key={i.name}>
          <span>{i.to ? <Link to={i.to}>{i.name}</Link> : i.name}</span>
          <span className="bar" aria-hidden="true">
            <span style={{ width: `${(i.count / most) * 100}%` }} />
          </span>
          <strong>{count(i.count)}</strong>
        </li>
      ))}
    </ul>
  );
}
