import { useEffect, useMemo, useRef, useState } from "react";
import { dateTime, locale } from "@/lib/i18n";

export type Series = { name: string; color: string; values: (number | null)[] };

/**
 * Graphique temporel léger en SVG : 1 ou 2 séries (palette validée), un seul axe Y, grille discrète,
 * réticule + infobulle au survol. La légende n'apparaît qu'à partir de 2 séries.
 */
export function LineChart({
  ts, series, format, label, yMax, height = 160, area = true,
}: {
  /** What the chart shows, for screen readers (the last values are added to it) */
  label: string;
  ts: number[];
  series: Series[];
  format: (v: number) => string;
  yMax?: number;
  height?: number;
  area?: boolean;
}) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(600);
  const [hover, setHover] = useState<number | null>(null);
  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(([e]) => setWidth(Math.max(200, e.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const pad = { l: 72, r: 8, t: 8, b: 24 };
  const w = width - pad.l - pad.r;
  const h = height - pad.t - pad.b;
  const max = useMemo(() => {
    const m = Math.max(0, ...series.flatMap((s) => s.values.filter((v): v is number => v !== null)));
    return yMax ?? (m > 0 ? niceCeil(m * 1.1) : 1);
  }, [series, yMax]);
  const t0 = ts[0] ?? 0;
  const t1 = ts[ts.length - 1] ?? 1;
  const x = (t: number) => pad.l + (t1 === t0 ? w : ((t - t0) / (t1 - t0)) * w);
  const y = (v: number) => pad.t + h - (Math.min(v, max) / max) * h;
  // Trous (null ou écart > 3 pas) : le tracé est coupé plutôt que relié
  const gap = ts.length > 2 ? 3 * Math.min(...ts.slice(1).map((t, i) => t - ts[i])) : Infinity;

  const paths = series.map((s) => {
    let d = "";
    let a = "";
    let start: number | null = null;
    let prevX = 0;
    s.values.forEach((v, i) => {
      const brk = v === null || (i > 0 && ts[i] - ts[i - 1] > gap);
      if (brk && start !== null) {
        a += `L${prevX},${pad.t + h}Z`;
        start = null;
      }
      if (v === null) return;
      const px = x(ts[i]);
      const py = y(v);
      if (start === null) {
        d += `M${px},${py}`;
        a += `M${px},${pad.t + h}L${px},${py}`;
        start = px;
      } else {
        d += `L${px},${py}`;
        a += `L${px},${py}`;
      }
      prevX = px;
    });
    if (start !== null) a += `L${prevX},${pad.t + h}Z`;
    return { d, a };
  });

  const ticksY = [0, 0.5, 1].map((f) => f * max);
  const ticksX = timeTicks(t0, t1, Math.max(3, Math.floor(w / 80)));

  const last = series.map((s) => [s.name, s.values.findLast((v) => v !== null)] as const).map(([n, v]) => `${n} ${v == null ? "–" : format(v)}`).join(", ");

  const onMove = (e: React.PointerEvent<SVGRectElement>) => {
    const r = e.currentTarget.getBoundingClientRect();
    const t = t0 + ((e.clientX - r.left) / r.width) * (t1 - t0);
    let best = 0;
    for (let i = 1; i < ts.length; i++) if (Math.abs(ts[i] - t) < Math.abs(ts[best] - t)) best = i;
    setHover(ts.length ? best : null);
  };

  return (
    <div ref={box} className="relative">
      {series.length > 1 && (
        <div className="mb-2 flex gap-4 text-xs text-muted-foreground">
          {series.map((s) => (
            <span key={s.name} className="flex items-center gap-1.5">
              <span className="size-2 rounded-full" style={{ background: s.color }} /> {s.name}
            </span>
          ))}
        </div>
      )}
      <svg width={width} height={height} className="block overflow-visible" role="img" aria-label={`${label}. ${last}`}>
        {ticksY.map((v) => (
          <g key={v}>
            <line x1={pad.l} x2={pad.l + w} y1={y(v)} y2={y(v)} className="stroke-border" />
            <text x={pad.l - 12} y={y(v)} dy="0.32em" textAnchor="end" className="fill-muted-foreground text-xs tabular-nums">{format(v)}</text>
          </g>
        ))}
        {ticksX.map((t) => (
          <text key={t} x={x(t)} y={height - 6} textAnchor="middle" className="fill-muted-foreground text-xs">{fmtTick(t, t1 - t0)}</text>
        ))}
        {area && paths.map((p, i) => <path key={`a${i}`} d={p.a} fill={series[i].color} opacity={series.length > 1 ? 0.08 : 0.14} />)}
        {paths.map((p, i) => (
          <path key={`l${i}`} d={p.d} fill="none" stroke={series[i].color} strokeWidth={1.5} strokeLinejoin="round" strokeLinecap="round" />
        ))}
        {hover !== null && ts[hover] !== undefined && (
          <g>
            <line x1={x(ts[hover])} x2={x(ts[hover])} y1={pad.t} y2={pad.t + h} className="stroke-muted-foreground" strokeWidth={1} />
            {series.map((s) => s.values[hover] !== null && (
              <circle key={s.name} cx={x(ts[hover])} cy={y(s.values[hover]!)} r={4} fill={s.color} className="stroke-card" strokeWidth={1.5} />
            ))}
          </g>
        )}
        <rect x={pad.l} y={pad.t} width={w} height={h} fill="transparent" onPointerMove={onMove} onPointerLeave={() => setHover(null)} />
      </svg>
      {hover !== null && ts[hover] !== undefined && (
        <div
          className="pointer-events-none absolute top-6 z-10 rounded-md border bg-popover px-2.5 py-1.5 text-xs shadow-pop"
          style={{ left: Math.min(x(ts[hover]) + 12, width - 170) }}
        >
          <div className="mb-0.5 text-muted-foreground">{dateTime(ts[hover] * 1000, { dateStyle: "short", timeStyle: "short" })}</div>
          {series.map((s) => (
            <div key={s.name} className="flex items-center gap-1.5">
              <span className="size-2 rounded-full" style={{ background: s.color }} />
              <span className="text-muted-foreground">{s.name}</span>
              <span className="ml-auto pl-3 font-medium tabular-nums">{s.values[hover] === null ? "–" : format(s.values[hover]!)}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function niceCeil(v: number) {
  const p = 10 ** Math.floor(Math.log10(v));
  const n = v / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10) * p;
}

function timeTicks(t0: number, t1: number, n: number) {
  if (t1 <= t0) return [];
  const steps = [300, 600, 900, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400, 2 * 86400, 7 * 86400];
  const step = steps.find((s) => (t1 - t0) / s <= n) ?? steps[steps.length - 1];
  const offset = new Date().getTimezoneOffset() * 60;
  const out: number[] = [];
  for (let t = Math.ceil((t0 - offset) / step) * step + offset; t <= t1; t += step) out.push(t);
  return out;
}

function fmtTick(t: number, span: number) {
  const d = new Date(t * 1000);
  return span > 2 * 86400
    ? d.toLocaleDateString(locale(), { day: "numeric", month: "short" })
    : d.toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit" });
}
