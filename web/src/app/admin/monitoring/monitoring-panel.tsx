import { Fragment, useEffect, useMemo, useState } from "react";
import { Bell, ChevronDown, ChevronRight, Cpu, HardDrive, Loader2, MemoryStick, Network, Send } from "lucide-react";
import { alertsSave, alertsTest, metricsSeries, metricsSnapshot, type Range } from "./actions";
import { useAction } from "@/components/use-action";
import { LineChart } from "@/components/line-chart";
import { StatusDot } from "@/components/status-dot";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { bytes, locale, messages, pct, useT } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import type { AlertsConfig, ContainerSnap, MetricsSeries, MetricsSnapshot } from "@/lib/types";

const RANGES: Range[] = ["1h", "24h", "7d", "30d"];
const S1 = "var(--series-1)";
const S2 = "var(--series-2)";

const rate = (v: number) => `${bytes(v)}/s`;
const num = (v: number, digits: number) => v.toLocaleString(locale(), { minimumFractionDigits: digits, maximumFractionDigits: digits });

function column(s: MetricsSeries, name: string) {
  const i = s.columns.indexOf(name);
  return s.rows.map((r) => (r[i] === null ? null : Number(r[i])));
}

export function MonitoringPanel({ initialSnapshot, initialSeries, alerts }: {
  initialSnapshot: MetricsSnapshot; initialSeries: MetricsSeries; alerts: AlertsConfig;
}) {
  const t = useT();
  const m = t.monitoring;
  const [snap, setSnap] = useState(initialSnapshot);
  const [range, setRange] = useState<Range>("24h");
  const [series, setSeries] = useState(initialSeries);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const id = setInterval(() => metricsSnapshot().then(setSnap).catch(() => {}), (snap.interval || 20) * 1000);
    return () => clearInterval(id);
  }, [snap.interval]);

  useEffect(() => {
    let stop = false;
    const load = () => metricsSeries(range).then((s) => !stop && setSeries(s)).finally(() => !stop && setLoading(false));
    setLoading(true);
    load();
    // En 1 h et 24 h, les graphiques suivent la collecte
    const id = range === "1h" || range === "24h" ? setInterval(load, 60_000) : undefined;
    return () => { stop = true; clearInterval(id); };
  }, [range]);

  const ts = series.rows.map((r) => Number(r[0]));
  const memTotal = snap.host?.mem_total ?? Math.max(0, ...column(series, "mem_total").map((v) => v ?? 0));
  const h = snap.host;

  return (
    <div className="grid gap-6 [&>*]:min-w-0">
      {h ? (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Tile icon={Cpu} label="CPU" value={pct(h.cpu)} sub={m.load(num(h.load1, 2), snap.cores)} level={h.cpu} />
          <Tile icon={MemoryStick} label="RAM" value={pct((100 * h.mem_used) / h.mem_total)} sub={`${bytes(h.mem_used)} / ${bytes(h.mem_total)}`} level={(100 * h.mem_used) / h.mem_total} />
          <Tile icon={HardDrive} label={m.rootDisk} value={pct((100 * h.disk_used) / h.disk_total)} sub={`${bytes(h.disk_used)} / ${bytes(h.disk_total)}`} level={(100 * h.disk_used) / h.disk_total} />
          <Tile icon={Network} label={m.network} value={`↓ ${rate(h.net_rx)}`} sub={`↑ ${rate(h.net_tx)}`} />
        </div>
      ) : (
        <Card className="p-6 text-sm text-muted-foreground">{m.firstReadings}</Card>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-lg font-semibold">{m.server}</h2>
        {loading && <Loader2 className="size-4 animate-spin text-muted-foreground" />}
        <div className="ml-auto flex rounded-lg border bg-card p-0.5">
          {RANGES.map((r) => (
            <button key={r} type="button" onClick={() => setRange(r)}
              className={cn("cursor-pointer rounded-md px-3 py-1 text-sm transition", range === r ? "bg-muted font-medium" : "text-muted-foreground hover:text-foreground")}>
              {m.ranges[r]}
            </button>
          ))}
        </div>
      </div>
      <div className="grid gap-4 lg:grid-cols-2 [&>*]:min-w-0">
        <ChartCard title="CPU" desc={m.cpuDesc}>
          <LineChart ts={ts} series={[{ name: "CPU", color: S1, values: column(series, "cpu") }]} format={pct} yMax={100} />
        </ChartCard>
        <ChartCard title="RAM" desc={memTotal ? m.ramUsedOf(bytes(memTotal)) : m.ramUsed}>
          <LineChart ts={ts} series={[{ name: "RAM", color: S1, values: column(series, "mem_used") }]} format={bytes} yMax={memTotal || undefined} />
        </ChartCard>
        <ChartCard title={m.disk} desc={m.diskDesc}>
          <LineChart ts={ts} series={[
            { name: m.read, color: S1, values: column(series, "disk_read") },
            { name: m.write, color: S2, values: column(series, "disk_write") },
          ]} format={rate} area={false} />
        </ChartCard>
        <ChartCard title={m.network} desc={m.networkDesc}>
          <LineChart ts={ts} series={[
            { name: m.inbound, color: S1, values: column(series, "net_rx") },
            { name: m.outbound, color: S2, values: column(series, "net_tx") },
          ]} format={rate} area={false} />
        </ChartCard>
      </div>

      <Containers snap={snap} range={range} />
      <Alerts initial={alerts} />
    </div>
  );
}

function Tile({ icon: Icon, label, value, sub, level }: {
  icon: React.ComponentType<{ className?: string }>; label: string; value: string; sub: string; level?: number;
}) {
  const t = useT();
  // Niveau : jauge neutre, couleurs d'état réservées aux dépassements (avec libellé)
  const state = level === undefined ? null : level >= 90 ? "critical" : level >= 75 ? "high" : null;
  return (
    <Card className="p-4">
      <div className="flex items-center gap-2 text-sm text-muted-foreground">
        <Icon className="size-4" /> {label}
        {state && <Badge variant={state === "critical" ? "danger" : "warning"} className="ml-auto">{t.monitoring.levels[state]}</Badge>}
      </div>
      <div className="mt-1 text-2xl font-semibold tabular-nums">{value}</div>
      <div className="text-xs text-muted-foreground tabular-nums">{sub}</div>
      {level !== undefined && (
        <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-muted">
          <div className={cn("h-full rounded-full", state === "critical" ? "bg-destructive" : state ? "bg-warning" : "bg-series-1")}
            style={{ width: `${Math.min(100, level)}%` }} />
        </div>
      )}
    </Card>
  );
}

function ChartCard({ title, desc, children }: { title: string; desc: string; children: React.ReactNode }) {
  return (
    <Card>
      <CardHeader className="pb-1">
        <CardTitle className="text-sm">{title}</CardTitle>
        <CardDescription className="text-xs">{desc}</CardDescription>
      </CardHeader>
      <CardContent>{children}</CardContent>
    </Card>
  );
}

// --- Conteneurs ---------------------------------------------------------------------------------------

function Containers({ snap, range }: { snap: MetricsSnapshot; range: Range }) {
  const t = useT();
  const m = t.monitoring.containers;
  const [sort, setSort] = useState<"cpu" | "mem">("cpu");
  const [open, setOpen] = useState<string | null>(null);
  const rows = useMemo(
    () => [...snap.containers].sort((a, b) => (b[sort] ?? -1) - (a[sort] ?? -1) || a.name.localeCompare(b.name)),
    [snap.containers, sort],
  );
  const down = snap.containers.filter((c) => c.state !== "running");
  return (
    <Card className="overflow-hidden">
      <CardHeader className="flex-row flex-wrap items-center justify-between gap-3">
        <div>
          <CardTitle>{m.title}</CardTitle>
          <CardDescription>
            {m.running(snap.containers.length - down.length, snap.containers.length)}
            {down.length > 0 && m.stopped(down.map((c) => c.name).join(", "))}
          </CardDescription>
        </div>
        <div className="flex rounded-lg border bg-card p-0.5 text-xs">
          {(["cpu", "mem"] as const).map((k) => (
            <button key={k} type="button" onClick={() => setSort(k)}
              className={cn("cursor-pointer rounded-md px-2.5 py-1", sort === k ? "bg-muted font-medium" : "text-muted-foreground")}>
              {m.sortBy(k === "cpu" ? "CPU" : "RAM")}
            </button>
          ))}
        </div>
      </CardHeader>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="border-y bg-muted/30 text-left text-xs text-muted-foreground">
            <tr>
              <th className="px-3 py-2 font-medium sm:px-4">{m.container}</th>
              <th className="px-3 py-2 font-medium sm:px-4">CPU</th>
              <th className="px-3 py-2 font-medium sm:px-4">RAM</th>
              <th className="hidden px-4 py-2 text-right font-medium sm:table-cell">{m.network}</th>
            </tr>
          </thead>
          <tbody className="divide-y">
            {rows.map((c) => (
              <Fragment key={c.name}>
                <tr className="cursor-pointer hover:bg-muted/40" onClick={() => setOpen(open === c.name ? null : c.name)}>
                  <td className="px-3 py-2 sm:px-4">
                    <div className="flex min-w-0 items-center gap-2 whitespace-nowrap">
                      {open === c.name ? <ChevronDown className="size-3.5 shrink-0 text-muted-foreground" /> : <ChevronRight className="size-3.5 shrink-0 text-muted-foreground" />}
                      <StatusDot up={c.state === "running" && c.health !== "unhealthy"} />
                      <span className="max-w-[8.5rem] truncate font-medium sm:max-w-none" title={c.name}>{c.name}</span>
                      <span className="hidden text-xs text-muted-foreground sm:inline">{c.stack}</span>
                      {c.state !== "running" && <Badge variant="danger">{c.state}</Badge>}
                    </div>
                  </td>
                  <td className="px-3 py-2 sm:px-4"><Bar value={c.cpu} max={snap.cores * 100} label={c.cpu === undefined ? "–" : cores(c.cpu)} short={c.cpu === undefined ? "–" : pct(c.cpu)} /></td>
                  <td className="px-3 py-2 sm:px-4"><Bar value={c.mem} max={c.mem_limit} label={c.mem === undefined ? "–" : bytes(c.mem)} /></td>
                  <td className="hidden px-4 py-2 text-right text-xs whitespace-nowrap text-muted-foreground tabular-nums sm:table-cell">
                    {c.net_rx === undefined ? "–" : `${rate(c.net_rx)} / ${rate(c.net_tx ?? 0)}`}
                  </td>
                </tr>
                {open === c.name && (
                  <tr>
                    <td colSpan={4} className="bg-muted/20 px-4 py-3"><ContainerCharts name={c.name} range={range} cores={snap.cores} /></td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function cores(cpuPct: number) {
  // docker stats : 100 % = un cœur
  const m = messages().monitoring.containers;
  return cpuPct >= 100 ? m.cores(num(cpuPct / 100, 1)) : m.ofCore(pct(cpuPct));
}

function Bar({ value, max, label, short }: { value?: number; max?: number; label: string; short?: string }) {
  const f = value !== undefined && max ? Math.min(1, value / max) : 0;
  return (
    <div className="flex items-center gap-2 sm:min-w-36">
      <div className="hidden h-1.5 w-20 overflow-hidden rounded-full bg-muted sm:block">
        <div className="h-full rounded-full bg-series-1" style={{ width: `${f * 100}%` }} />
      </div>
      <span className="text-xs whitespace-nowrap tabular-nums" title={label}>
        {short ? <><span className="sm:hidden">{short}</span><span className="hidden sm:inline">{label}</span></> : label}
      </span>
    </div>
  );
}

function ContainerCharts({ name, range, cores: n }: { name: string; range: Range; cores: number }) {
  const t = useT();
  const m = t.monitoring.containers;
  const [s, setS] = useState<MetricsSeries | null>(null);
  useEffect(() => {
    let stop = false;
    metricsSeries(range, name).then((r) => !stop && setS(r));
    return () => { stop = true; };
  }, [name, range]);
  if (!s) return <p className="flex items-center gap-2 text-xs text-muted-foreground"><Loader2 className="size-3.5 animate-spin" /> {m.loading}</p>;
  const ts = s.rows.map((r) => Number(r[0]));
  const limit = Math.max(0, ...column(s, "mem_limit").map((v) => v ?? 0));
  return (
    <div className="grid gap-4 md:grid-cols-2 [&>*]:min-w-0">
      <div>
        <p className="mb-1 text-xs text-muted-foreground">{m.cpuChart(n)}</p>
        <LineChart ts={ts} height={130} series={[{ name: "CPU", color: S1, values: column(s, "cpu") }]} format={pct} />
      </div>
      <div>
        <p className="mb-1 text-xs text-muted-foreground">{limit ? m.ramLimit(bytes(limit)) : "RAM"}</p>
        <LineChart ts={ts} height={130} series={[{ name: "RAM", color: S1, values: column(s, "mem") }]} format={bytes} />
      </div>
    </div>
  );
}

// --- Alertes Discord ----------------------------------------------------------------------------------

function Alerts({ initial }: { initial: AlertsConfig }) {
  const t = useT();
  const m = t.monitoring.alerts;
  const { pending, run } = useAction();
  const [cfg, setCfg] = useState(initial);
  const [webhook, setWebhook] = useState(initial.webhook);
  const rule = (k: "cpu" | "mem" | "disk", label: string) => (
    <div className="flex flex-wrap items-center gap-2 text-sm">
      <label className="flex w-28 items-center gap-2">
        <input type="checkbox" checked={cfg[k].enabled} onChange={(e) => setCfg({ ...cfg, [k]: { ...cfg[k], enabled: e.target.checked } })} className="accent-[var(--primary)]" />
        {label}
      </label>
      <span className="text-muted-foreground">{m.above}</span>
      <Input type="number" min={1} max={100} value={cfg[k].threshold} className="h-8 w-20"
        onChange={(e) => setCfg({ ...cfg, [k]: { ...cfg[k], threshold: Number(e.target.value) } })} />
      <span className="text-muted-foreground">{m.pctFor}</span>
      <Input type="number" min={1} max={120} value={cfg[k].minutes} className="h-8 w-20"
        onChange={(e) => setCfg({ ...cfg, [k]: { ...cfg[k], minutes: Number(e.target.value) } })} />
      <span className="text-muted-foreground">{m.min}</span>
      {cfg.active.includes(k) && <Badge variant="danger">{m.active}</Badge>}
    </div>
  );
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2"><Bell className="size-4 text-primary" /> {m.title}</CardTitle>
        <CardDescription>{m.desc}</CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4">
        <div className="grid gap-1.5">
          <Label htmlFor="webhook">{m.webhook}</Label>
          <Input id="webhook" value={webhook} onChange={(e) => setWebhook(e.target.value)} placeholder="https://discord.com/api/webhooks/..." className="font-mono text-xs" />
        </div>
        <label className="flex items-center gap-2 text-sm font-medium">
          <input type="checkbox" checked={cfg.enabled} onChange={(e) => setCfg({ ...cfg, enabled: e.target.checked })} className="accent-[var(--primary)]" />
          {m.enabled}
        </label>
        <div className={cn("grid gap-2.5", !cfg.enabled && "opacity-50")}>
          {rule("cpu", "CPU")}
          {rule("mem", "RAM")}
          {rule("disk", t.monitoring.disk)}
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={cfg.containers.enabled} onChange={(e) => setCfg({ ...cfg, containers: { enabled: e.target.checked } })} className="accent-[var(--primary)]" />
            {m.containers}
          </label>
        </div>
        <div className="flex gap-2">
          <Button disabled={pending} onClick={() => run(() => alertsSave({ ...cfg, webhook }))}>
            {pending ? <Loader2 className="animate-spin" /> : null} {m.save}
          </Button>
          <Button variant="outline" disabled={pending || !(cfg.webhookSet || webhook)} onClick={() => run(async () => {
            const saved = await alertsSave({ ...cfg, webhook });
            return saved.ok ? alertsTest() : saved;
          })}><Send /> {m.test}</Button>
        </div>
      </CardContent>
    </Card>
  );
}
