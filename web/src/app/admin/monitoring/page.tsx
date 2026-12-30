import { usePage } from "@/lib/nav";
import type { AlertsConfig, MetricsSeries, MetricsSnapshot } from "@/lib/types";
import { MonitoringPanel } from "./monitoring-panel";

export default function MonitoringPage() {
  const { data } = usePage<{ initialSnapshot: MetricsSnapshot; initialSeries: MetricsSeries; alerts: AlertsConfig }>();
  return <MonitoringPanel initialSnapshot={data.initialSnapshot} initialSeries={data.initialSeries} alerts={data.alerts} />;
}
