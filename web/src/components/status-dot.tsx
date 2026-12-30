import { cn } from "@/lib/utils";

export function StatusDot({ up, pending }: { up?: boolean; pending?: boolean }) {
  return (
    <span className="relative flex size-2.5 shrink-0">
      {up && !pending && <span className="absolute inline-flex size-full animate-ping rounded-full bg-success opacity-40" />}
      <span className={cn("relative inline-flex size-2.5 rounded-full", pending ? "bg-muted-foreground/40" : up ? "bg-success" : "bg-destructive")} />
    </span>
  );
}
