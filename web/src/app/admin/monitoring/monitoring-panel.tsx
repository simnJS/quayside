import { Fragment, useEffect, useMemo, useState } from "react";
import { ArrowDown, ChevronRight, Loader2, Send } from "lucide-react";
import { isFine } from "../stacks/stacks-panel";
import { alertsSave, alertsTest, metricsSeries, metricsSnapshot, type Range } from "./actions";
import { LineChart } from "@/components/line-chart";
import { PageHeader } from "@/components/page-header";
import { StatusDot } from "@/components/status-dot";
import { useAction } from "@/components/use-action";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, Section } from "@/components/ui/card";
import { Checkbox, Field, Input } from "@/components/ui/input";
import { EmptyState, Progress, Skeleton } from "@/components/ui/states";
import { Table, Td, Th, Tr } from "@/components/ui/table";
import { Segmented } from "@/components/ui/tabs";
import { dockerStatus } from "@/lib/docker";
import { bytes, locale, pct, useT } from "@/lib/i18n";
import type { AlertsConfig, MetricsSeries, MetricsSnapshot } from "@/lib/types";
import { cn } from "@/lib/utils";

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
  const m = useT().monitoring;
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
    const load = () => metricsSeries(range).then((s) => !stop && setSeries(s)).catch(() => {}).finally(() => !stop && setLoading(false));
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
    <>
      <PageHeader
        title={m.title} description={m.description}
        actions={
          <>
            {loading && <Loader2 className="size-4 animate-spin text-muted-foreground" />}
            <Segmented label={m.range} value={range} onChange={setRange} items={RANGES.map((r) => ({ value: r, label: m.ranges[r] }))} />
          </>
        }
      />
      <div className="grid gap-4 [&>*]:min-w-0">
        {h ? (
          <div className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
            <Tile label="CPU" value={pct(h.cpu)} sub={m.load(num(h.load1, 2), snap.cores)} level={h.cpu} />
            <Tile label="RAM" value={pct((100 * h.mem_used) / h.mem_total)} sub={m.of(bytes(h.mem_used), bytes(h.mem_total))} level={(100 * h.mem_used) / h.mem_total} />
            <Tile label={m.rootDisk} value={pct((100 * h.disk_used) / h.disk_total)} sub={m.of(bytes(h.disk_used), bytes(h.disk_total))} level={(100 * h.disk_used) / h.disk_total} />
            <Tile label={m.network} value={rate(h.net_rx)} sub={m.sent(rate(h.net_tx))} />
          </div>
        ) : <Card><EmptyState title={m.firstReadings} /></Card>}

        <div className="grid gap-4 xl:grid-cols-2 [&>*]:min-w-0">
          <ChartCard title="CPU" desc={m.cpuDesc}>
            <LineChart label="CPU" ts={ts} series={[{ name: "CPU", color: S1, values: column(series, "cpu") }]} format={pct} yMax={100} />
          </ChartCard>
          <ChartCard title="RAM" desc={memTotal ? m.ramUsedOf(bytes(memTotal)) : m.ramUsed}>
            <LineChart label="RAM" ts={ts} series={[{ name: "RAM", color: S1, values: column(series, "mem_used") }]} format={bytes} yMax={memTotal || undefined} />
          </ChartCard>
          <ChartCard title={m.disk}>
            <LineChart label={m.disk} ts={ts} series={[
              { name: m.read, color: S1, values: column(series, "disk_read") },
              { name: m.write, color: S2, values: column(series, "disk_write") },
            ]} format={rate} area={false} />
          </ChartCard>
          <ChartCard title={m.network}>
            <LineChart label={m.network} ts={ts} series={[
              { name: m.inbound, color: S1, values: column(series, "net_rx") },
              { name: m.outbound, color: S2, values: column(series, "net_tx") },
            ]} format={rate} area={false} />
          </ChartCard>
        </div>

        <Containers snap={snap} range={range} />
        <Alerts initial={alerts} />
      </div>
    </>
  );
}

function Tile({ label, value, sub, level }: { label: string; value: string; sub: string; level?: number }) {
  const t = useT().monitoring;
  // The accent up to 75 %; state colours, always with their word, are for what needs a look
  const state = level === undefined ? null : level >= 90 ? "critical" : level >= 75 ? "high" : null;
  return (
    <Card className="p-4">
      <div className="flex h-5 items-center justify-between gap-2 text-muted-foreground">
        <span className="truncate">{label}</span>
        {state && <Badge variant={state === "critical" ? "danger" : "warning"}>{t.levels[state]}</Badge>}
      </div>
      <div className="mt-1 text-xl font-semibold tracking-tight tabular-nums sm:text-2xl">{value}</div>
      <div className="mt-0.5 truncate text-xs text-muted-foreground tabular-nums" title={sub}>{sub}</div>
      {level !== undefined && <Progress value={level} tone={state === "critical" ? "danger" : state ? "warning" : "accent"} className="mt-3" />}
    </Card>
  );
}

function ChartCard({ title, desc, children }: { title: string; desc?: string; children: React.ReactNode }) {
  return (
    <Card className="p-4">
      <h2 className="mb-3 flex flex-wrap items-baseline gap-x-2 font-semibold">{title}{desc && <span className="text-xs font-normal text-muted-foreground">{desc}</span>}</h2>
      {children}
    </Card>
  );
}

// --- Conteneurs ---------------------------------------------------------------------------------------

function Containers({ snap, range }: { snap: MetricsSnapshot; range: Range }) {
  const t = useT().monitoring;
  const m = t.containers;
  const [sort, setSort] = useState<"cpu" | "mem">("cpu");
  const [open, setOpen] = useState<string | null>(null);
  const rows = useMemo(
    () => [...snap.containers].sort((a, b) => (b[sort] ?? -1) - (a[sort] ?? -1) || a.name.localeCompare(b.name)),
    [snap.containers, sort],
  );
  const running = snap.containers.filter((c) => c.state === "running").length;
  const sortable = (k: "cpu" | "mem", label: string) => (
    <Th aria-sort={sort === k ? "descending" : "none"}>
      <button type="button" onClick={() => setSort(k)} title={m.sortBy(label)} className={cn("-mx-1.5 inline-flex h-7 items-center gap-1 rounded-sm px-1.5 hover:text-foreground pointer-coarse:h-10", sort === k && "text-foreground")}>
        {label} <ArrowDown className={cn("size-3.5", sort !== k && "opacity-0")} />
      </button>
    </Th>
  );
  return (
    <Section title={m.title} description={m.running(running, snap.containers.length)} className="border-t">
      <Table>
        <thead>
          <tr>
            <Th>{m.container}</Th>
            {sortable("cpu", "CPU")}
            {sortable("mem", "RAM")}
            <Th className="hidden text-right md:table-cell">{m.network}</Th>
          </tr>
        </thead>
        <tbody>
          {rows.map((c) => (
            <Fragment key={c.name}>
              {/* The row is the target of the mouse; the button is the one of the keyboard, and its click reaches the row */}
              <Tr className="cursor-pointer hover:bg-muted/40" onClick={() => setOpen(open === c.name ? null : c.name)}>
                <Td className="w-1/2 max-w-0">
                  <span className="flex min-w-0 items-center gap-2.5">
                    <button type="button" aria-expanded={open === c.name} aria-label={m.details(c.name)} className="hit -m-1 grid size-6 shrink-0 place-items-center rounded-sm text-muted-foreground">
                      <ChevronRight className={cn("size-4 transition-transform", open === c.name && "rotate-90")} />
                    </button>
                    <StatusDot up={isFine(c)} />
                    <span className="truncate font-medium" title={c.name}>{c.name}</span>
                    {c.stack !== c.name && <span className="truncate text-xs text-muted-foreground max-lg:hidden">{c.stack}</span>}
                    {!isFine(c) && <Badge variant="danger" className="max-sm:hidden" title={c.status}>{dockerStatus(c.status)}</Badge>}
                  </span>
                </Td>
                <Td><Meter value={c.cpu} max={snap.cores * 100} label={c.cpu === undefined ? "–" : pct(c.cpu)} /></Td>
                <Td><Meter value={c.mem} max={c.mem_limit} label={c.mem === undefined ? "–" : bytes(c.mem)} /></Td>
                <Td className="hidden text-right whitespace-nowrap text-muted-foreground tabular-nums md:table-cell">
                  {c.net_rx === undefined ? "–" : `${rate(c.net_rx)} / ${rate(c.net_tx ?? 0)}`}
                </Td>
              </Tr>
              {open === c.name && (
                <Tr className="border-t-0">
                  <td colSpan={4} className="px-4 pt-2 pb-5 sm:px-5"><ContainerCharts name={c.name} range={range} cores={snap.cores} /></td>
                </Tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </Table>
    </Section>
  );
}

function Meter({ value, max, label }: { value?: number; max?: number; label: string }) {
  return (
    <div className="flex items-center gap-2.5">
      <Progress value={value !== undefined && max ? (100 * value) / max : 0} className="w-20 shrink-0 max-sm:hidden" />
      <span className="whitespace-nowrap tabular-nums">{label}</span>
    </div>
  );
}

function ContainerCharts({ name, range, cores: n }: { name: string; range: Range; cores: number }) {
  const m = useT().monitoring.containers;
  const [s, setS] = useState<MetricsSeries | null>(null);
  useEffect(() => {
    let stop = false;
    metricsSeries(range, name).then((r) => !stop && setS(r)).catch(() => {});
    return () => { stop = true; };
  }, [name, range]);
  const ts = s?.rows.map((r) => Number(r[0])) ?? [];
  const limit = s ? Math.max(0, ...column(s, "mem_limit").map((v) => v ?? 0)) : 0;
  const chart = (title: string, col: "cpu" | "mem", format: (v: number) => string) => (
    <div>
      <p className="mb-2 text-xs text-muted-foreground">{title}</p>
      {s ? <LineChart label={title} ts={ts} height={130} series={[{ name: col === "cpu" ? "CPU" : "RAM", color: S1, values: column(s, col) }]} format={format} /> : <Skeleton className="h-[130px]" />}
    </div>
  );
  return (
    <div className="grid gap-5 md:grid-cols-2 [&>*]:min-w-0">
      {chart(m.cpuChart(n), "cpu", pct)}
      {chart(limit ? m.ramLimit(bytes(limit)) : "RAM", "mem", bytes)}
    </div>
  );
}

// --- Alertes Discord ----------------------------------------------------------------------------------

function Alerts({ initial }: { initial: AlertsConfig }) {
  const t = useT().monitoring;
  const m = t.alerts;
  const { pending, run } = useAction();
  const [cfg, setCfg] = useState(initial);
  const [webhook, setWebhook] = useState(initial.webhook);
  const number = (k: "cpu" | "mem" | "disk", field: "threshold" | "minutes", max: number, label: string) => (
    <Input type="number" min={1} max={max} value={cfg[k][field]} disabled={!cfg[k].enabled} aria-label={label} className="w-18 px-2.5 tabular-nums"
      onChange={(e) => setCfg({ ...cfg, [k]: { ...cfg[k], [field]: Number(e.target.value) } })} />
  );
  const rule = (k: "cpu" | "mem" | "disk", label: string) => (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-2 py-2.5">
      <label className="flex min-h-9 w-24 pointer-coarse:min-h-10 items-center gap-2.5 font-medium">
        <Checkbox checked={cfg[k].enabled} onChange={(e) => setCfg({ ...cfg, [k]: { ...cfg[k], enabled: e.target.checked } })} /> {label}
      </label>
      <span className="flex items-center gap-2 text-muted-foreground">
        {m.above} {number(k, "threshold", 100, m.thresholdOf(label))} {m.pctFor} {number(k, "minutes", 120, m.minutesOf(label))} {m.min}
      </span>
      {cfg.active.includes(k) && <Badge variant="danger">{m.active}</Badge>}
    </div>
  );
  return (
    <Section title={m.title} description={m.desc} className="border-t">
      <form onSubmit={(e) => { e.preventDefault(); run(() => alertsSave({ ...cfg, webhook })); }}>
        <div className="grid gap-4 px-4 py-4 sm:px-5">
          <Field label={m.webhook} hint={m.webhookHint} className="max-w-xl">
            {(id, help) => <Input id={id} aria-describedby={help} value={webhook} onChange={(e) => setWebhook(e.target.value)} placeholder="https://discord.com/api/webhooks/…" autoComplete="off" spellCheck={false} />}
          </Field>
          <label className="flex min-h-9 items-center gap-2.5 font-medium pointer-coarse:min-h-10">
            <Checkbox checked={cfg.enabled} onChange={(e) => setCfg({ ...cfg, enabled: e.target.checked })} /> {m.enabled}
          </label>
          <fieldset disabled={!cfg.enabled} className="min-w-0 divide-y border-y disabled:opacity-50">
            <legend className="sr-only">{m.rules}</legend>
            {rule("cpu", "CPU")}
            {rule("mem", "RAM")}
            {rule("disk", t.disk)}
            <label className="flex min-h-14 items-center gap-2.5 py-2.5 font-medium">
              <Checkbox checked={cfg.containers.enabled} onChange={(e) => setCfg({ ...cfg, containers: { enabled: e.target.checked } })} /> {m.containers}
            </label>
          </fieldset>
        </div>
        <div className="flex justify-end gap-2 border-t bg-muted/40 px-4 py-3 sm:px-5">
          <Button type="button" variant="outline" disabled={pending || !(cfg.webhookSet || webhook)} onClick={() => run(async () => {
            const saved = await alertsSave({ ...cfg, webhook });
            return saved.ok ? alertsTest() : saved;
          })}><Send /> {m.test}</Button>
          <Button loading={pending}>{m.save}</Button>
        </div>
      </form>
    </Section>
  );
}
