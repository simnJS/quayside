import { cn } from "@/lib/utils";

/** Nothing to show: what this place is for, and what to do next */
export function EmptyState({ icon: Icon, title, hint, action, className }: {
  icon?: React.ComponentType<{ className?: string }>; title: React.ReactNode; hint?: React.ReactNode; action?: React.ReactNode; className?: string;
}) {
  return (
    <div className={cn("grid justify-items-center px-6 py-12 text-center", className)}>
      {Icon && <Icon className="mb-3 size-6 text-muted-foreground" />}
      <p className="font-medium">{title}</p>
      {hint && <p className="mt-1 max-w-sm text-sm text-pretty text-muted-foreground">{hint}</p>}
      {action && <div className="mt-4 flex flex-wrap justify-center gap-2">{action}</div>}
    </div>
  );
}

/** Place of a content being loaded, at its future size */
export function Skeleton({ className }: { className?: string }) {
  return <span aria-hidden className={cn("block animate-pulse rounded-sm bg-muted", className)} />;
}

/** `value` from 0 to 100 */
export function Progress({ value, tone = "accent", label, className }: { value: number; tone?: "accent" | "warning" | "danger"; label?: string; className?: string }) {
  const v = Math.min(100, Math.max(0, value));
  return (
    <div role={label ? "progressbar" : undefined} aria-label={label} aria-valuenow={label ? Math.round(v) : undefined} className={cn("h-1.5 overflow-hidden rounded-full bg-muted", className)}>
      <div className={cn("h-full rounded-full", tone === "danger" ? "bg-destructive" : tone === "warning" ? "bg-warning" : "bg-series-1")} style={{ width: `${v}%` }} />
    </div>
  );
}

const NOTICE = {
  info: "border-border bg-muted/50",
  warning: "border-warning/40 bg-warning-soft [&>svg]:text-warning-text",
  danger: "border-destructive/30 bg-destructive-soft text-destructive-text",
};

/** Message that stays in the page */
export function Notice({ tone = "info", icon: Icon, action, className, children, ...props }: React.ComponentProps<"div"> & { tone?: keyof typeof NOTICE; icon?: React.ComponentType<{ className?: string }>; action?: React.ReactNode }) {
  return (
    <div className={cn("flex gap-2.5 rounded-lg border px-3.5 text-sm [&>svg]:size-4 [&>svg]:shrink-0", action ? "items-center py-2" : "items-start py-3 [&>svg]:mt-0.5", NOTICE[tone], className)} {...props}>
      {Icon && <Icon />}
      <div className="min-w-0 flex-1">{children}</div>
      {action}
    </div>
  );
}

export function Kbd({ children, className }: { children: React.ReactNode; className?: string }) {
  return <kbd className={cn("inline-grid h-5 min-w-5 place-items-center rounded-sm border bg-card px-1 font-sans text-xs text-muted-foreground", className)}>{children}</kbd>;
}
