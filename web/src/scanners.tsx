import { useMutation, useQuery } from "@tanstack/react-query";
import { type FormEvent, useState } from "react";
import { Link } from "react-router";
import { api, atLeast, call, queryClient, type Schemas } from "./api";
import { useMe } from "./session";
import { Dialog, ErrorNote, every, fromNow, intervals } from "./ui";

type Scanner = Schemas["Scanner"];
type Input = Schemas["ScannerInput"];

const refresh = () =>
  Promise.all(
    ["scanners", "scanned-servers", "certificates"].map((k) => queryClient.invalidateQueries({ queryKey: [k] })),
  );

export const useScanners = () =>
  useQuery({
    queryKey: ["scanners"],
    queryFn: () => call(api.GET("/scanners")),
    refetchInterval: 5_000,
  });

export function Scanners() {
  const me = useMe();
  const admin = me.role === "admin";
  const list = useScanners();
  const [editing, setEditing] = useState<Scanner | "new" | null>(null);
  const [deploying, setDeploying] = useState<Schemas["NewScanner"] | null>(null);
  return (
    <main>
      <div className="title">
        <h1>Scanners</h1>
        {admin && (
          <button type="button" className="primary" onClick={() => setEditing("new")}>
            Add a scanner
          </button>
        )}
      </div>
      <p className="intro">
        A scanner is a small container that you run inside a network. It looks for certificates on the addresses and ports
        that you choose here, and only makes connections itself, so no firewall has to let anything in.
      </p>
      <ErrorNote error={list.error} />
      {list.data?.length === 0 && (
        <p className="empty">No scanners yet. {admin ? "Add one for each network" : "An admin can add one for each network"} that you want to search.</p>
      )}
      <ul className="rows">
        {list.data?.map((s) => (
          <Row
            key={s.id}
            scanner={s}
            canScan={atLeast(me.role, "operator")}
            onEdit={admin ? () => setEditing(s) : undefined}
          />
        ))}
      </ul>
      {editing && (
        <EditDialog
          scanner={editing === "new" ? null : editing}
          onClose={() => setEditing(null)}
          onToken={(made) => {
            setEditing(null);
            setDeploying(made);
          }}
        />
      )}
      {deploying && <DeployDialog made={deploying} onClose={() => setDeploying(null)} />}
    </main>
  );
}

function duration(seconds: number) {
  if (seconds < 60) return "less than a minute";
  if (seconds < 90) return "about a minute";
  const [size, unit] = seconds < 5400 ? [60, "minutes"] : seconds < 172_800 ? [3600, "hours"] : [86_400, "days"];
  return `about ${Math.round(seconds / (size as number))} ${unit}`;
}

function Row({ scanner: s, canScan, onEdit }: { scanner: Scanner; canScan: boolean; onEdit?: () => void }) {
  const start = useMutation({
    mutationFn: () => call(api.POST("/scanners/{id}/scan", { params: { path: { id: s.id } } })),
    onSuccess: refresh,
  });
  const { settings: set, scan } = s;
  const [tone, label] = !set.enabled
    ? ["replaced", "Turned off"]
    : !s.lastSeenAt
      ? ["replaced", "Waiting for it to connect"]
      : !s.connected
        ? ["expired", `Not connected, last seen ${fromNow(s.lastSeenAt)}`]
        : scan
          ? ["valid", `Scanning, ${Math.floor((100 * scan.position) / s.size)}% done`]
          : ["valid", "Connected"];
  const takes = s.size / set.perSecond;
  const waiting = !scan && !!s.nextScanAt && new Date(s.nextScanAt).getTime() <= Date.now();
  return (
    <li>
      <strong>{set.name}</strong>
      <small>
        <span className={`status ${tone}`}>{label}</span>
      </small>
      <small title={set.ranges.join("\n")}>
        {set.ranges.slice(0, 3).join(", ")}
        {set.ranges.length > 3 && ` and ${set.ranges.length - 3} more`}, {set.ports === "all" ? "all ports" : `ports ${set.ports}`}. A scan
        takes {duration(takes)}.
      </small>
      <small>
        {s.serverCount > 0 && (
          <>
            <Link to={`/locations/scanned?scanner=${s.id}`}>
              Found {s.serverCount} {s.serverCount === 1 ? "place" : "places"} with a certificate
            </Link>
            .{" "}
          </>
        )}
        {s.lastScanAt ? `Last complete scan ${fromNow(s.lastScanAt)}.` : "No complete scan yet."}
        {set.enabled && ` Scans ${every(set.scanMinutes)}`}
        {set.enabled && s.nextScanAt && !waiting && `, next ${fromNow(s.nextScanAt).replace("just now", "in less than a minute")}`}
        {set.enabled && "."}
      </small>
      {takes > set.scanMinutes * 60 && (
        <small>
          <span className="status expiring">A scan takes longer than the time between scans</span>
        </small>
      )}
      <ErrorNote error={start.error} />
      <span className="actions">
        {canScan && set.enabled && s.connected && (
          <button type="button" disabled={!!scan || waiting || start.isPending} onClick={() => start.mutate()}>
            {scan ? "Scanning" : waiting ? "Starting" : "Scan now"}
          </button>
        )}
        {onEdit && (
          <button type="button" onClick={onEdit}>
            Edit
          </button>
        )}
      </span>
    </li>
  );
}

const defaults: Input = {
  name: "",
  enabled: true,
  ranges: [],
  excluded: [],
  ports: "443, 465, 636, 993, 995, 5671, 6443, 8443, 9443",
  perSecond: 100,
  scanMinutes: 1440,
  adds: "issued",
};

const lines = (text: string) => text.split(/[\n,]+/).map((l) => l.trim()).filter(Boolean);

function EditDialog(props: {
  scanner: Scanner | null;
  onClose: () => void;
  onToken: (made: Schemas["NewScanner"]) => void;
}) {
  const { scanner, onClose, onToken } = props;
  const [input, setInput] = useState<Input>(scanner?.settings ?? defaults);
  const [ranges, setRanges] = useState(input.ranges.join("\n"));
  const [excluded, setExcluded] = useState(input.excluded.join("\n"));
  const [confirming, setConfirming] = useState<"token" | "remove" | null>(null);
  const set = (change: Partial<Input>) => setInput({ ...input, ...change });
  const save = useMutation({
    mutationFn: async () => {
      const body = { ...input, ranges: lines(ranges), excluded: lines(excluded) };
      if (scanner) await call(api.PUT("/scanners/{id}", { params: { path: { id: scanner.id } }, body }));
      else return call(api.POST("/scanners", { body }));
    },
    onSuccess: async (made) => {
      await refresh();
      made ? onToken(made) : onClose();
    },
  });
  const token = useMutation({
    mutationFn: (id: string) => call(api.POST("/scanners/{id}/token", { params: { path: { id } } })),
    onSuccess: onToken,
  });
  const remove = useMutation({
    mutationFn: (id: string) => call(api.DELETE("/scanners/{id}", { params: { path: { id } } })),
    onSuccess: async () => {
      await refresh();
      onClose();
    },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate();
  };
  return (
    <Dialog title={scanner ? `Edit ${scanner.settings.name}` : "Add a scanner"} onClose={onClose}>
      <form onSubmit={submit}>
        <label>
          Name
          <input
            required
            maxLength={100}
            placeholder="Office network"
            value={input.name}
            onChange={(e) => set({ name: e.target.value })}
          />
        </label>
        <label>
          Addresses to scan
          <textarea
            rows={3}
            required
            spellCheck={false}
            placeholder={"10.1.0.0/24\n10.1.4.10-10.1.4.40"}
            value={ranges}
            onChange={(e) => setRanges(e.target.value)}
          />
          <small>Subnets, ranges or single addresses, one per line. Only scan networks where you are allowed to.</small>
        </label>
        <label>
          Never connect to (optional)
          <textarea rows={2} spellCheck={false} value={excluded} onChange={(e) => setExcluded(e.target.value)} />
          <small>For fragile devices. Written the same way.</small>
        </label>
        <label>
          Ports
          <input required spellCheck={false} value={input.ports} onChange={(e) => set({ ports: e.target.value })} />
          <small>
            Ports and ranges such as 8000-8100, or the word all. Ports 9100 to 9107 are only scanned if you list them one by
            one, because printers print what they receive there.
          </small>
        </label>
        <label>
          Connections per second
          <input
            type="number"
            required
            min={1}
            max={1000}
            value={input.perSecond || ""}
            onChange={(e) => set({ perSecond: Number(e.target.value) })}
          />
          <small>A /24 takes about 25 seconds per 10 ports at 100, and almost two days for all ports.</small>
        </label>
        <label>
          Scan
          <select value={input.scanMinutes} onChange={(e) => set({ scanMinutes: Number(e.target.value) })}>
            {[...new Set([...intervals, input.scanMinutes])]
              .sort((a, b) => a - b)
              .map((m) => (
                <option key={m} value={m}>
                  {every(m).replace("e", "E")}
                </option>
              ))}
          </select>
        </label>
        <label>
          Certificates that are not in the inventory yet
          <select value={input.adds} onChange={(e) => set({ adds: e.target.value as Input["adds"] })}>
            <option value="issued">Add them, except self-signed ones</option>
            <option value="all">Add them all</option>
            <option value="none">Do not add them</option>
          </select>
          <small>
            Certificates in the inventory always show where they were found. The rest is only listed under Locations, and
            gets no alerts.
          </small>
        </label>
        {scanner && (
          <label className="check">
            <input type="checkbox" checked={input.enabled} onChange={(e) => set({ enabled: e.target.checked })} />
            Scan automatically
          </label>
        )}
        {confirming === "token" && <p>The scanner stops working until you give it the new token.</p>}
        {confirming === "remove" && <p>The places it found are forgotten. Certificates stay in the inventory.</p>}
        <ErrorNote error={save.error ?? token.error ?? remove.error} />
        <span className="actions">
          <button className="primary" disabled={save.isPending}>
            {scanner ? "Save" : "Add"}
          </button>
          {scanner && (
            <>
              <button
                type="button"
                disabled={token.isPending}
                onClick={() => (confirming === "token" ? token.mutate(scanner.id) : setConfirming("token"))}
              >
                {confirming === "token" ? "Confirm new token" : "New token"}
              </button>
              <button
                type="button"
                className="danger"
                disabled={remove.isPending}
                onClick={() => (confirming === "remove" ? remove.mutate(scanner.id) : setConfirming("remove"))}
              >
                {confirming === "remove" ? "Confirm remove" : "Remove"}
              </button>
            </>
          )}
        </span>
      </form>
    </Dialog>
  );
}

function DeployDialog({ made, onClose }: { made: Schemas["NewScanner"]; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  const text = `services:
  scanner:
    image: ghcr.io/pheerlessliter/clusterfuck-clm-scanner:main
    pull_policy: always
    environment:
      CLM_URL: ${window.location.origin}
      CLM_SCANNER_TOKEN: ${made.token}
    restart: unless-stopped
`;
  return (
    <Dialog title={`Run ${made.scanner.settings.name}`} onClose={onClose}>
      <form>
        <p>
          On a Docker host in that network, add this as a stack in Portainer, or save it as compose.yaml and run{" "}
          <code>docker compose up --detach</code>.
        </p>
        <div className="secret">
          <strong>Copy this now. The token will not be shown again.</strong>
          <pre className="code">{text}</pre>
          {/* Browsers only offer the clipboard over HTTPS and on localhost. */}
          {navigator.clipboard && (
            <button
              type="button"
              onClick={async () => {
                await navigator.clipboard.writeText(text);
                setCopied(true);
              }}
            >
              {copied ? "Copied" : "Copy"}
            </button>
          )}
        </div>
        <p>
          CLM_URL has to be an address that works from there. The first scan starts as soon as the scanner connects.
        </p>
      </form>
    </Dialog>
  );
}
