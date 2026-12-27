import { type ReactNode, useLayoutEffect, useRef, useState } from "react";
import { Link } from "react-router";
import type { Schemas } from "./api";
import { formatDate, fromNow } from "./ui";

type Detail = Schemas["CertificateDetail"];
type Sighting = Schemas["Sighting"];
type Tone = "bad" | "warn" | "good" | "none";
type Place = { key: string; name: string; to: string; tone: Tone; news: ReactNode; note: string };

const tones: Tone[] = ["bad", "warn", "good", "none"];
const worst = (places: Place[]) => tones.find((t) => places.some((p) => p.tone === t)) ?? "none";
const shown = 4;

/** Who says so: a place belongs to one of these, and so does the first time that the certificate was seen. */
const seenBy = (s: Sighting) =>
  s.scanner
    ? `Scanner ${s.scanner}`
    : { scan: "Hostname checks", import: "Import", integration: s.integration ?? "", log: s.integration ?? "Public logs" }[s.source];

function linkTo(s: Sighting) {
  if (s.deploymentId) return `/locations/platforms?q=${encodeURIComponent(s.location ?? "")}`;
  const host = (s.location ?? "").replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
  return `/locations${s.scanner ? "/scanned" : ""}?q=${encodeURIComponent(host)}`;
}

function toPlace(s: Sighting, served: Schemas["LocationCertificate"], older: boolean, outdated: boolean): Place {
  const dead = served.status === "expired" ? "expired" : served.status === "revoked" ? "revoked" : "";
  let tone: Tone = "good";
  let news: ReactNode = null;
  if (!s.inUse) {
    tone = "none";
    news = "Stored, but nothing uses it";
  } else if (older) {
    tone = dead ? "bad" : "warn";
    news = (
      <>
        Still serves <Link to={`/certificates/${served.id}`}>the older one</Link>,{" "}
        {dead === "revoked" ? "which was revoked" : `which ${dead ? "ended" : "ends"} ${fromNow(served.notAfter)}`}
      </>
    );
  } else if (dead || s.problem) {
    tone = "bad";
    news = dead ? `Still served, though ${dead}` : s.problem;
  } else if (outdated) {
    tone = "warn";
    news = "Still serves this one, not the newer one";
  }
  // The usual case is recent, and goes without saying.
  const stale = Date.now() - Date.parse(s.lastSeen) > 86_400_000 && `last seen ${fromNow(s.lastSeen)}`;
  const where = s.place || s.dnsName;
  const note = [where, `${where ? "since" : "Since"} ${formatDate(s.firstSeen)}`, stale].filter(Boolean).join(", ");
  return {
    key: `${s.locationId ?? s.deploymentId}/${served.id}`,
    name: s.location ?? "",
    to: linkTo(s),
    tone,
    news,
    note,
  };
}

/** Where a certificate comes from and everywhere it is, from left to right. */
export function CertificateMap({ detail }: { detail: Detail }) {
  const { certificate: c, sightings, olderServed, issuedHere, newer } = detail;
  const systems = new Map<string, Place[]>();
  const add = (s: Sighting, served: Schemas["LocationCertificate"], older: boolean) => {
    const name = seenBy(s);
    systems.set(name, [...(systems.get(name) ?? []), toPlace(s, served, older, !older && !!newer)]);
  };
  for (const s of sightings) if (s.current && s.location) add(s, c, false);
  for (const o of olderServed) add(o.sighting, o.certificate, true);
  const groups = [...systems].sort(
    ([a, x], [b, y]) => tones.indexOf(worst(x)) - tones.indexOf(worst(y)) || y.length - x.length || a.localeCompare(b),
  );

  const found = new Map<string, string>();
  for (const s of sightings) {
    const first = found.get(seenBy(s));
    if (!first || s.firstSeen < first) found.set(seenBy(s), s.firstSeen);
  }
  const finders = [...found].sort(([, a], [, b]) => a.localeCompare(b));

  return (
    <Lines>
      <div className="map-side">
        <h2>Comes from</h2>
        <div className="node" data-from="plain-line">
          <small>Issued by</small>
          <strong>{c.issuer || "Not known"}</strong>
          {c.notBefore && <small>{formatDate(c.notBefore)}</small>}
          {issuedHere && (
            <small>
              {issuedHere.requester === "Automatic renewal" ? "Renewed automatically from here" : `Requested here by ${issuedHere.requester}`}
              {issuedHere.integration && `, through ${issuedHere.integration}`}
            </small>
          )}
        </div>
        {finders.length > 0 && (
          <div className="node" data-from="plain-line">
            <small>Found by</small>
            <ul>
              {finders.map(([name, at]) => (
                <li key={name}>
                  <strong>{name}</strong>
                  <small>{formatDate(at)}</small>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
      <div className="map-middle">
        <div className="node" data-hub>
          <small>This certificate</small>
          <strong>{c.name}</strong>
          <small>{[c.keyType, c.owner?.name ?? "no owner"].filter(Boolean).join(", ")}</small>
          {newer && (
            <span className="status expiring">
              <Link to={`/certificates/${newer.id}`}>A newer one</Link> ends {formatDate(newer.notAfter)}
            </span>
          )}
        </div>
      </div>
      <div className="map-side">
        <h2>Where it is served</h2>
        {groups.length === 0 && (
          <div className="node nowhere" data-to="none">
            <span>
              Not seen anywhere right now. <Link to="/locations">Add the hostname</Link> that uses it to track it.
            </span>
          </div>
        )}
        {groups.map(([name, places]) => (
          <System key={name} name={name} places={places} />
        ))}
      </div>
    </Lines>
  );
}

function System({ name, places }: { name: string; places: Place[] }) {
  const [all, setAll] = useState(false);
  const sorted = [...places].sort((a, b) => tones.indexOf(a.tone) - tones.indexOf(b.tone) || a.name.localeCompare(b.name, undefined, { numeric: true }));
  const wrong = places.filter((p) => p.tone === "bad" || p.tone === "warn").length;
  const tone = worst(places);
  return (
    <div className={`node ${tone}`} data-to={tone}>
      <div className="node-head">
        <strong>{name}</strong>
        <small>
          {places.length} place{places.length > 1 ? "s" : ""}
          {wrong > 0 && (
            <>
              , <span className={`status ${tone === "bad" ? "expired" : "expiring"}`}>{wrong} to look at</span>
            </>
          )}
        </small>
      </div>
      <ul className={all ? "scroll-places" : undefined}>
        {(all || places.length <= shown ? sorted : sorted.slice(0, shown - 1)).map((p) => (
          <li key={p.key} className={p.tone}>
            <Link to={p.to}>{p.name}</Link>
            {p.news && <span className="news">{p.news}</span>}
            <small>{p.note}</small>
          </li>
        ))}
      </ul>
      {places.length > shown && (
        <button type="button" className="plain" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show all ${places.length}`}
        </button>
      )}
    </div>
  );
}

/** Draws a line between the hub and each node, wherever the layout puts them. */
function Lines({ children }: { children: ReactNode }) {
  const map = useRef<HTMLElement>(null);
  const [lines, setLines] = useState<{ d: string; tone: string }[]>([]);
  useLayoutEffect(() => {
    const el = map.current;
    const hub = el?.querySelector("[data-hub]");
    if (!el || !hub) return;
    const nodes = [...el.querySelectorAll<HTMLElement>("[data-from], [data-to]")];
    const draw = () => {
      const origin = el.getBoundingClientRect();
      const h = hub.getBoundingClientRect();
      const middle = (r: DOMRect) => r.top + r.height / 2 - origin.top;
      const next = nodes.map((n) => {
        const r = n.getBoundingClientRect();
        const [x1, y1, x2, y2] = n.dataset.from
          ? [r.right - origin.left, middle(r), h.left - origin.left, middle(h)]
          : [h.right - origin.left, middle(h), r.left - origin.left, middle(r)];
        const bend = (x1 + x2) / 2;
        return { d: `M${x1} ${y1}C${bend} ${y1} ${bend} ${y2} ${x2} ${y2}`, tone: n.dataset.from ?? n.dataset.to ?? "none" };
      });
      setLines((old) => (JSON.stringify(old) === JSON.stringify(next) ? old : next));
    };
    draw();
    const watch = new ResizeObserver(draw);
    for (const n of [el, hub, ...nodes]) watch.observe(n);
    return () => watch.disconnect();
  }, [children]);
  return (
    <section className="map" ref={map} aria-label="Map of this certificate">
      <svg aria-hidden="true">
        {lines.map((l, i) => (
          <path key={i} className={l.tone} d={l.d} />
        ))}
      </svg>
      {children}
    </section>
  );
}
