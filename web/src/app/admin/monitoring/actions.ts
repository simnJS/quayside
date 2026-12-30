import { call } from "@/lib/api";
import type { ActionResult, AlertsConfig, MetricsSeries, MetricsSnapshot } from "@/lib/types";

export type Range = "1h" | "24h" | "7d" | "30d";

export const metricsSnapshot = () => call<MetricsSnapshot>("metricsSnapshot");
export const metricsSeries = (range: Range, container?: string) => call<MetricsSeries>("metricsSeries", range, container ?? null);
export const alertsSave = (config: Partial<AlertsConfig>) => call<ActionResult>("alertsSave", config);
export const alertsTest = () => call<ActionResult>("alertsTest");
