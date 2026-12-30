import { cn } from "@/lib/utils";

/** State of something that runs. Always next to a text that says it: the colour alone is not enough. */
export function StatusDot({ up, pending, className }: { up?: boolean; pending?: boolean; className?: string }) {
  return <span aria-hidden className={cn("size-2 shrink-0 rounded-full", pending ? "bg-muted-foreground/40" : up ? "bg-success" : "bg-destructive", className)} />;
}
